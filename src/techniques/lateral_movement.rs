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
use crate::utils::bounded::Command;
use crate::utils::run_files::{param, remove_artifacts, trusted_dir, undo, RunFiles};
use super::protocol_lateral_movement::{attack_victim, is_victim, rfb_steps, serve_rfb, with_log, Attack};
use tokio::time::Duration;
use uuid::Uuid;

/// T1021.004's result (val110 net-04: success:true even with 0 connections).
pub fn ssh_lateral_outcome(ok: usize, total: usize, user: &str) -> (bool, String) {
    if ok == 0 {
        (
            false,
            format!("SSH lateral movement: none of the {total} commands connected as {user}@127.0.0.1 (no SSH server accepting the generated key?)"),
        )
    } else if ok < total {
        (
            true,
            format!("[PARTIAL] SSH lateral movement: generated key pair, modified authorized_keys, {ok} of {total} commands ran via SSH, attempted port forwarding and tunnelling"),
        )
    } else {
        (
            true,
            format!("Successfully executed SSH lateral movement: generated key pair, modified authorized_keys, executed {total} commands via SSH ({ok} successful), attempted port forwarding and tunnelling"),
        )
    }
}

/// What one run changed under ~/.ssh, recorded in the artifacts before the
/// change is made, so an error, a Ctrl-C and the cleanup all undo the same
/// list.
#[derive(Debug)]
struct SshHome {
    ssh_dir: String,
    authorized_keys: String,
    backup: String,
}

const SSH_KEYS: &str = "authorized_keys:";
const SSH_KEYS_CREATED: &str = "authorized_keys_created:";
const SSH_DIR_CREATED: &str = "ssh_dir_created:";
const SSH_DIR_MODE: &str = "ssh_dir_mode:";
/// The comment of every key this technique makes.
const SSH_KEY_COMMENT: &str = "signalbench_lateral_";

impl SshHome {
    /// `home` must be the caller's own, and no other user able to change it:
    /// under a HOME that sudo kept, root would write through whatever links
    /// that user makes.
    fn of(home: &str, session_id: &str) -> Result<Self, String> {
        use std::os::unix::fs::MetadataExt;
        let home = trusted_dir(Path::new(home)).map_err(|e| format!("home directory refused: {e}"))?;
        let ssh_dir = format!("{}/.ssh", home.display());
        let authorized_keys = format!("{ssh_dir}/authorized_keys");
        for (path, dir) in [(&ssh_dir, true), (&authorized_keys, false)] {
            if let Ok(m) = fs::symlink_metadata(path) {
                let kind = if dir { m.is_dir() } else { m.is_file() };
                if !kind || m.uid() != unsafe { libc::geteuid() } {
                    return Err(format!(
                        "{path} is not this user's own {}",
                        if dir { "directory" } else { "file" }
                    ));
                }
            }
        }
        Ok(SshHome {
            backup: format!("{authorized_keys}.signalbench_backup_{session_id}"),
            ssh_dir,
            authorized_keys,
        })
    }

    /// Add `public_key` to authorized_keys, noting in `changes` first what
    /// each step will change.
    fn add_key(&self, public_key: &str, changes: &mut Vec<String>) -> Result<(), String> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
        match fs::symlink_metadata(&self.ssh_dir) {
            Ok(m) => {
                let mode = m.permissions().mode() & 0o7777;
                if mode != 0o700 {
                    changes.push(format!("{SSH_DIR_MODE}{mode:o}:{}", self.ssh_dir));
                    fs::set_permissions(&self.ssh_dir, fs::Permissions::from_mode(0o700))
                        .map_err(|e| format!("Failed to set permissions on .ssh directory: {e}"))?;
                }
            }
            Err(_) => {
                changes.push(format!("{SSH_DIR_CREATED}{}", self.ssh_dir));
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&self.ssh_dir)
                    .map_err(|e| format!("Failed to create .ssh directory: {e}"))?;
            }
        }
        let keys = Path::new(&self.authorized_keys);
        let mut glue = "";
        if keys.exists() {
            // A copy of this user's own file, beside it: new, and with the
            // original's mode, group and times
            let failed = |e: std::io::Error| format!("Failed to backup authorized_keys: {e}");
            let backup = Path::new(&self.backup);
            crate::safety::workdir::create_private_file(backup).map_err(failed)?;
            if let Err(e) = crate::safety::copy_backup_preserving_times(keys, backup) {
                let _ = fs::remove_file(backup);
                return Err(failed(e));
            }
            changes.push(self.backup.clone());
            // A file without a final newline must not have the key join its
            // last line.
            if fs::read(keys).is_ok_and(|c| !c.is_empty() && !c.ends_with(b"\n")) {
                glue = "\n";
            }
        } else {
            changes.push(format!("{SSH_KEYS_CREATED}{}", self.authorized_keys));
        }
        changes.push(format!("{SSH_KEYS}{}", self.authorized_keys));
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(keys)
            .map_err(|e| format!("Failed to open authorized_keys: {e}"))?;
        file.write_all(format!("{glue}{}\n", public_key.trim()).as_bytes())
            .map_err(|e| format!("Failed to write to authorized_keys: {e}"))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set permissions on authorized_keys: {e}"))
    }
}

/// Undo what `SshHome::add_key` recorded: authorized_keys from its backup,
/// or our key's line taken out of it; what the run created, removed; the
/// directory's mode put back.  Then checked: our key still being there is a
/// login for whoever holds it, so that is an Err (val110 G-1 audit), and a
/// backup that was not restored stays.
fn undo_ssh_home(changes: &[String]) -> Result<(), String> {
    let find = |prefix: &str| changes.iter().find_map(|a| a.strip_prefix(prefix));
    let mut problems: Vec<String> = Vec::new();
    if let Some(keys) = find(SSH_KEYS) {
        let path = Path::new(keys);
        let backup = changes.iter().find(|a| a.contains("authorized_keys.signalbench_backup_"));
        if let Some(backup) = backup {
            info!("Restoring authorized_keys from backup: {backup}");
            match crate::safety::restore_file_backup(Path::new(backup), path) {
                Ok(()) => info!("Successfully restored authorized_keys"),
                Err(e) => {
                    warn!("Failed to restore authorized_keys from backup: {e}");
                    problems.push(format!("{keys} not restored from {backup}: {e}"));
                }
            }
        }
        // Our line taken out by hand: there was no backup, or it did not go back
        if let Err(e) = drop_our_key(path) {
            problems.push(format!("SignalBench key not removed from {keys}: {e}"));
        }
        if find(SSH_KEYS_CREATED).is_some()
            && fs::read(path).is_ok_and(|c| c.trim_ascii().is_empty())
        {
            match fs::remove_file(path) {
                Ok(()) => info!("Removed authorized_keys this run created: {keys}"),
                Err(e) => problems.push(format!("{keys} not removed: {e}")),
            }
        }
        match fs::read(path) {
            Ok(content) if has_our_key(&content) => {
                problems.push(format!("{keys} still contains the SignalBench key"));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                problems.push(format!("{keys} not checked: {e}"));
            }
            _ => info!("Verified: authorized_keys does not contain SignalBench key"),
        }
    }
    for change in changes {
        use std::os::unix::fs::PermissionsExt;
        if let Some(dir) = change.strip_prefix(SSH_DIR_CREATED) {
            if fs::remove_dir(dir).is_ok() {
                info!("Removed {dir} (created by this run, now empty)");
            }
        } else if let Some((mode, dir)) =
            change.strip_prefix(SSH_DIR_MODE).and_then(|r| r.split_once(':'))
        {
            let restored = u32::from_str_radix(mode, 8)
                .map_err(|e| e.to_string())
                .and_then(|m| {
                    fs::set_permissions(dir, fs::Permissions::from_mode(m)).map_err(|e| e.to_string())
                });
            if let Err(e) = restored {
                problems.push(format!("mode {mode} not put back on {dir}: {e}"));
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Whether the bytes of an authorized_keys file, or of one line of it, name
/// a key this technique added.  Bytes: a comment in it may be Latin-1.
fn has_our_key(content: &[u8]) -> bool {
    content.windows(SSH_KEY_COMMENT.len()).any(|w| w == SSH_KEY_COMMENT.as_bytes())
}

/// Rewrite authorized_keys (in one rename, its mode kept) without the lines
/// this technique adds; nothing is written when there are none.
fn drop_our_key(keys: &Path) -> std::io::Result<()> {
    let content = match fs::read(keys) {
        Ok(content) if has_our_key(&content) => content,
        _ => return Ok(()),
    };
    let mut kept: Vec<u8> = Vec::with_capacity(content.len());
    for line in content.strip_suffix(b"\n").unwrap_or(&content).split(|b| *b == b'\n') {
        if !has_our_key(line) {
            kept.extend(line);
            kept.push(b'\n');
        }
    }
    let mode = fs::metadata(keys)?.permissions();
    let mut staged = tempfile::NamedTempFile::new_in(keys.parent().unwrap_or(Path::new("/")))?;
    staged.write_all(&kept)?;
    staged.as_file().set_permissions(mode)?;
    staged.persist(keys).map_err(|e| e.error)?;
    info!("Removed SignalBench key from authorized_keys");
    Ok(())
}

/// Start one `ssh -f` forwarder, leave it up for the command's second, then
/// stop it -- by the run's key directory on its command line, so no other
/// ssh is ever touched -- however the command ended.  What happened, for
/// the log.
async fn run_tunnel(command: &str, key_dir: &str) -> String {
    let said = match Command::new("bash")
        .args(["-c", command])
        .limit(Duration::from_secs(20))
        .output()
        .await
    {
        Ok(out) => {
            let mut text = format!(
                "Exit code: {}\nStdout: {}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stdout)
            );
            if !out.stderr.is_empty() {
                text.push_str(&format!("\nStderr: {}", String::from_utf8_lossy(&out.stderr)));
            }
            text
        }
        Err(e) => format!("Not completed: {e}"),
    };
    let _ = Command::new("pkill").args(["-f", key_dir]).output().await;
    said
}

pub struct SshLateralMovement {}

#[async_trait]
impl AttackTechnique for SshLateralMovement {
    fn info(&self) -> Technique {
        Technique {
            id: "T1021.004".to_string(),
            name: "SSH Lateral Movement".to_string(),
            description: "Performs REAL SSH lateral movement by generating an RSA key pair, modifying ~/.ssh/authorized_keys, and executing genuine SSH connections to localhost (127.0.0.1). Executes multiple commands via SSH including whoami, uname, hostname, env, and id. Attempts SSH port forwarding (-L) and dynamic tunnelling (-D) to simulate advanced lateral movement tactics. Generates authentic SSH connection logs and authorized_keys modifications detectable by EDR/XDR systems. Includes comprehensive backup and restore of authorized_keys.".to_string(),
            category: "lateral_movement".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save detailed SSH lateral movement execution log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_ssh_lateral_movement.log".to_string()),
                },
                TechniqueParameter {
                    name: "commands".to_string(),
                    description: "Comma-separated list of commands to execute via SSH".to_string(),
                    required: false,
                    default: Some("whoami,uname -a,hostname,id,env".to_string()),
                },
            ],
            detection: "Monitor for SSH key generation (ssh-keygen), authorized_keys file modifications, SSH connections to localhost/127.0.0.1, rapid succession of SSH connection attempts, SSH port forwarding attempts (-L/-D flags), unusual command execution patterns via SSH, and systematic credential-based lateral movement".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            const DEFAULT_LOG: &str = "/tmp/signalbench_ssh_lateral_movement.log";
            const KEY_DIR: &str = "/tmp/signalbench_ssh_lateral";
            let requested_log = param(config, "log_file");

            let commands_str = config
                .parameters
                .get("commands")
                .unwrap_or(&"whoami,uname -a,hostname,id,env".to_string())
                .clone();

            let session_id = Uuid::new_v4()
                .to_string()
                .split('-')
                .next()
                .unwrap_or("default")
                .to_string();

            let home_dir = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());

            // The effective user, not $USER with a "runner" fallback (val110
            // net-04: under a service without USER it would ssh as runner@)
            let current_user = whoami::username();

            if dry_run {
                info!("[DRY RUN] Would generate SSH key pair in: {KEY_DIR}_<random>");
                info!("[DRY RUN] Would backup {home_dir}/.ssh/authorized_keys beside it");
                info!("[DRY RUN] Would execute REAL SSH connections to {current_user}@127.0.0.1");
                info!("[DRY RUN] Would execute commands: {commands_str}");
                info!("[DRY RUN] Would attempt SSH port forwarding and tunnelling");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!("DRY RUN: Would perform REAL SSH lateral movement to {current_user}@127.0.0.1 with key generation and authorized_keys modification"),
                    artifacts: vec![
                        requested_log.unwrap_or_else(|| DEFAULT_LOG.to_string()),
                        format!("{KEY_DIR}_<random>"),
                    ],
                    cleanup_required: false,
                });
            }

            info!("Starting SSH lateral movement technique...");
            info!("Session ID: {session_id}");

            let home = SshHome::of(&home_dir, &session_id)?;
            // The key directory exists, 0700, before anything names it (rc
            // safety S20: its name was in a world-readable log first, and
            // whoever made it first chose the key root authorised).
            let mut run = RunFiles::new();
            let key_dir = run.dir(None, KEY_DIR)?;
            let private_key = format!("{key_dir}/id_rsa");
            let public_key = format!("{key_dir}/id_rsa.pub");
            let (log_file, mut log) = run.log(requested_log.as_deref(), DEFAULT_LOG)?;

            writeln!(log, "=== SignalBench SSH Lateral Movement ===").unwrap();
            writeln!(log, "Session ID: {session_id}").unwrap();
            writeln!(log, "Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(log, "Target User: {current_user}@127.0.0.1").unwrap();
            writeln!(log).unwrap();

            // Generate SSH key pair
            info!("Generating SSH key pair...");
            writeln!(log, "=== SSH Key Generation ===").unwrap();

            let keygen_output = Command::new("ssh-keygen")
                .args([
                    "-t",
                    "rsa",
                    "-b",
                    "2048",
                    "-f",
                    &private_key,
                    "-N",
                    "",
                    "-C",
                    &format!("signalbench_lateral_{session_id}"),
                ])
                .output()
                .await
                .map_err(|e| format!("Failed to generate SSH key: {e}"))?;

            writeln!(
                log,
                "ssh-keygen exit code: {}",
                keygen_output.status.code().unwrap_or(-1)
            )
            .unwrap();
            writeln!(
                log,
                "ssh-keygen output: {}",
                String::from_utf8_lossy(&keygen_output.stdout)
            )
            .unwrap();
            if !keygen_output.stderr.is_empty() {
                writeln!(
                    log,
                    "ssh-keygen stderr: {}",
                    String::from_utf8_lossy(&keygen_output.stderr)
                )
                .unwrap();
            }

            if !keygen_output.status.success() {
                return Err(format!(
                    "SSH key generation failed: {}",
                    String::from_utf8_lossy(&keygen_output.stderr)
                ));
            }

            info!("Generated SSH key pair: {private_key}, {public_key}");
            writeln!(log, "Generated key pair: {private_key}, {public_key}").unwrap();
            writeln!(log).unwrap();

            // Backup and modify authorized_keys
            info!("Modifying authorized_keys...");
            writeln!(log, "=== Authorized Keys Modification ===").unwrap();

            let pub_key_content = fs::read_to_string(&public_key)
                .map_err(|e| format!("Failed to read public key: {e}"))?;
            // Everything changed from here on is in `changes` before it is
            // changed; an error undoes it at once.
            let mut changes: Vec<String> = Vec::new();
            if let Err(e) = home.add_key(&pub_key_content, &mut changes) {
                return Err(undo(e, async { undo_ssh_home(&changes) }).await);
            }
            changes.iter().for_each(run_record::register);
            let authorized_keys = &home.authorized_keys;
            if changes.contains(&home.backup) {
                info!("Backed up authorized_keys to: {}", home.backup);
                writeln!(log, "Backed up existing authorized_keys to: {}", home.backup).unwrap();
            } else {
                writeln!(log, "No existing authorized_keys file found").unwrap();
            }

            info!("Appended public key to authorized_keys");
            writeln!(log, "Appended public key to: {authorized_keys}").unwrap();
            writeln!(log, "Set permissions to 600 on authorized_keys").unwrap();
            writeln!(log).unwrap();

            // Execute REAL SSH connections
            info!("Executing REAL SSH connections to 127.0.0.1...");
            writeln!(log, "=== SSH Connection Attempts ===").unwrap();

            let commands: Vec<&str> = commands_str.split(',').collect();
            let mut successful_connections = 0;

            // Execute each command via SSH
            for (idx, cmd) in commands.iter().enumerate() {
                let cmd = cmd.trim();
                if cmd.is_empty() {
                    continue;
                }

                info!("Executing command {}: {cmd}", idx + 1);
                writeln!(log, "--- Command {} ---", idx + 1).unwrap();
                writeln!(log, "Command: {cmd}").unwrap();

                let ssh_cmd = format!(
                    "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -i {private_key} {current_user}@127.0.0.1 '{cmd}'"
                );

                // Not run, or not done in time: a failed connection, never an
                // error -- the key is in authorized_keys now, and cleanup
                // must run.
                let output = match Command::new("bash")
                    .args(["-c", &ssh_cmd])
                    .limit(Duration::from_secs(30))
                    .output()
                    .await
                {
                    Ok(output) => output,
                    Err(e) => {
                        writeln!(log, "Result: FAILED ({e})\n").unwrap();
                        continue;
                    }
                };

                writeln!(log, "Exit code: {}", output.status.code().unwrap_or(-1)).unwrap();
                writeln!(log, "Stdout:\n{}", String::from_utf8_lossy(&output.stdout)).unwrap();
                if !output.stderr.is_empty() {
                    writeln!(log, "Stderr:\n{}", String::from_utf8_lossy(&output.stderr)).unwrap();
                }

                if output.status.success() {
                    successful_connections += 1;
                    writeln!(log, "Result: SUCCESS").unwrap();
                } else {
                    writeln!(log, "Result: FAILED").unwrap();
                }
                writeln!(log).unwrap();
            }

            // Attempt SSH port forwarding
            info!("Attempting SSH port forwarding (-L)...");
            writeln!(log, "=== SSH Port Forwarding Attempt ===").unwrap();

            let port_forward_cmd = format!(
                "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -i {private_key} -L 8080:localhost:80 -N -f {current_user}@127.0.0.1 && sleep 1 && pkill -f '^ssh .*{private_key} -L 8080:localhost:80'"
            );

            let pf_output = run_tunnel(&port_forward_cmd, &key_dir).await;

            writeln!(log, "Port forwarding command: ssh -L 8080:localhost:80").unwrap();
            writeln!(log, "{pf_output}\n").unwrap();

            // Attempt SSH dynamic tunnelling
            info!("Attempting SSH dynamic tunnelling (-D)...");
            writeln!(log, "=== SSH Dynamic Tunnelling Attempt ===").unwrap();

            let tunnel_cmd = format!(
                "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes -o ConnectTimeout=5 -i {private_key} -D 1080 -N -f {current_user}@127.0.0.1 && sleep 1 && pkill -f '^ssh .*{private_key} -D 1080'"
            );

            let tunnel_output = run_tunnel(&tunnel_cmd, &key_dir).await;

            writeln!(log, "Dynamic tunnelling command: ssh -D 1080").unwrap();
            writeln!(log, "{tunnel_output}\n").unwrap();

            writeln!(log, "=== Summary ===").unwrap();
            writeln!(log, "Total commands executed: {}", commands.len()).unwrap();
            writeln!(log, "Successful connections: {successful_connections}").unwrap();
            writeln!(log, "Log file: {log_file}").unwrap();

            info!("SSH lateral movement technique complete!");
            info!(
                "Successful SSH connections: {successful_connections}/{}",
                commands.len()
            );
            // The changes under ~/.ssh first: cleanup undoes them before the
            // key's directory goes
            let mut artifacts = changes;
            artifacts.extend(run.finish());
            info!("Artifacts: {}", artifacts.join(", "));

            let (success, message) = ssh_lateral_outcome(successful_connections, commands.len(), &current_user);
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
            info!("Starting comprehensive cleanup of SSH lateral movement artifacts...");
            let mut problems: Vec<String> = Vec::new();
            // A forwarder still up (its second cut short) is found by the
            // run's own key directory
            for dir in artifacts.iter().filter(|a| a.contains("/signalbench_ssh_lateral_") && Path::new(a).is_dir()) {
                let _ = Command::new("pkill").args(["-f", dir]).output().await;
            }
            if let Err(e) = undo_ssh_home(artifacts) {
                problems.push(e);
            }
            // The rest: the log and the key directory (a backup left at this
            // point was not restored, and stays)
            let files: Vec<String> = artifacts
                .iter()
                .filter(|a| {
                    !a.contains("authorized_keys.signalbench_backup_")
                        && ![SSH_KEYS, SSH_KEYS_CREATED, SSH_DIR_CREATED, SSH_DIR_MODE]
                            .iter()
                            .any(|p| a.starts_with(p))
                })
                .cloned()
                .collect();
            if let Err(e) = remove_artifacts(&files) {
                problems.push(e);
            }
            if !problems.is_empty() {
                return Err(problems.join("; "));
            }
            info!("SSH lateral movement cleanup complete");
            Ok(())
        })
    }
}

// ======================================
// T1021.005 - VNC Lateral Movement
// ======================================
pub struct VncLateralMovement {}

const VNC_DEFAULT_LOG: &str = "/tmp/signalbench_vnc_lateral_movement.log";
const VNC_DEFAULT_PASSWORD: &str = "signalbench";
/// Per-read wait, connect wait and whole-session bound of the standalone run.
const VNC_READ_WAIT: Duration = Duration::from_secs(5);
const VNC_CONNECT_WAIT: Duration = Duration::from_secs(5);
const VNC_SESSION_WAIT: Duration = Duration::from_secs(30);

/// The VNC port: `vnc_port` when given, else 5900 + `display` (both default
/// to display :0, port 5900).
fn vnc_target_port(config: &TechniqueConfig) -> Result<u16, String> {
    if let Some(port) = param(config, "vnc_port") {
        return port
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("vnc_port must be 1-65535, not '{port}'"));
    }
    let display = match param(config, "display") {
        Some(d) => d
            .parse::<u16>()
            .ok()
            .filter(|d| *d <= 99)
            .ok_or_else(|| format!("display must be 0-99, not '{d}'"))?,
        None => 0,
    };
    Ok(5900 + display)
}

/// A host name or address for the viewer's command line: no option (a
/// leading '-') and nothing but what names a host.
fn viewer_host(host: &str) -> Result<&str, String> {
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_' | '[' | ']'));
    if ok {
        Ok(host)
    } else {
        Err(format!("'{host}' is not a host name or address"))
    }
}

/// The viewer an operator would start: `vncviewer -viewonly host::port`
/// (the double colon names a port, not a display) under `timeout 5`.
fn viewer_argv(host: &str, port: u16) -> Vec<String> {
    let target = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]::{port}")
    } else {
        format!("{host}::{port}")
    };
    ["timeout", "5", "vncviewer", "-viewonly", &target]
        .iter()
        .map(|a| a.to_string())
        .collect()
}

/// The viewer's `bash -c` line, as v1.8 ran it:
/// `timeout 5 vncviewer -viewonly host::port || true` (every argument
/// quoted).  The `|| true` keeps bash as timeout's parent -- signalbench ->
/// bash -> timeout -> vncviewer -- where bash would exec a lone command in
/// its own place (`utils::shell_line_or_true`).
fn viewer_line(host: &str, port: u16) -> String {
    let argv = viewer_argv(host, port);
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    crate::utils::shell_line_or_true(&words)
}

/// The first line of a process's stderr, at most 200 characters.
fn first_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    text.lines().next().unwrap_or("").chars().take(200).collect()
}

/// Start the viewer through bash (`viewer_line`), so EDR sees signalbench
/// -> bash -> timeout -> vncviewer whether or not vncviewer is installed;
/// what it did, for the log (the line's status is 0 by its `|| true`, so
/// the viewer's own complaint is logged from stderr).
async fn run_viewer(host: &str, port: u16) -> String {
    let line = viewer_line(host, port);
    match Command::new("bash").args(["-c", &line]).limit(Duration::from_secs(10)).output().await {
        Ok(out) => format!(
            "Viewer: bash -c \"{line}\" exited {}; stderr: {}",
            out.status.code().unwrap_or(-1),
            first_line(&out.stderr)
        ),
        Err(e) => format!("Viewer: bash -c \"{line}\": {e}"),
    }
}

/// T1021.005 with no Voltron context: an RFB viewer session against the
/// sinkhole's VNC service (sinkhole_responder.py handle_vnc), or the VNC
/// server `target_host` names, then the viewer process 1.8 always started
/// (signalbench -> bash -> timeout -> vncviewer), aimed at the same server.
/// Resolved by the system resolver: no fallback address (the fallback
/// sinkhole speaks no RFB).
async fn vnc_standalone(
    info: Technique,
    config: &TechniqueConfig,
    dry_run: bool,
) -> Result<SimulationResult, String> {
    let requested_log = param(config, "log_file");
    let log_file = requested_log.clone().unwrap_or_else(|| VNC_DEFAULT_LOG.to_string());
    let host = param(config, "target_host")
        .unwrap_or_else(|| crate::techniques::SINKHOLE_LOOKUP_DOMAIN.to_string());
    viewer_host(&host).map_err(|e| format!("target_host: {e}"))?;
    let port = vnc_target_port(config)?;
    crate::techniques::refuse_sinkhole_ssh(&host, port).await?;
    let password = param(config, "vnc_password").unwrap_or_else(|| VNC_DEFAULT_PASSWORD.to_string());

    if dry_run {
        return Ok(SimulationResult {
            technique_id: info.id,
            success: true,
            message: format!(
                "DRY RUN: would open an RFB session to {host}:{port} -- VNC Authentication \
                 with the lab password, ClientInit, SetEncodings, a full-screen and an \
                 incremental FramebufferUpdateRequest -- then start `bash -c \"{}\"`, \
                 and log it to {log_file}; nothing sent",
                viewer_line(&host, port)
            ),
            artifacts: vec![log_file],
            cleanup_required: false,
        });
    }

    // The default log, or a new one beside it when an earlier run kept it.
    let mut run = RunFiles::new();
    let (_, mut log) = run.log(requested_log.as_deref(), VNC_DEFAULT_LOG)?;
    let mut line = |text: &str| {
        let _ = writeln!(log, "{text}");
    };
    line("=== SignalBench VNC Lateral Movement (standalone RFB session) ===");
    line("Technique ID: T1021.005");
    line(&format!("Timestamp: {}", chrono::Local::now()));
    line(&format!("Target: {host}:{port}"));

    info!("[T1021.005] RFB session to {host}:{port}");
    let (success, message) = vnc_session(&host, port, &password, &mut line).await;
    line(&format!("Result: {message}"));
    line(&run_viewer(&host, port).await);
    if success {
        info!("[T1021.005] {message}");
    } else {
        warn!("[T1021.005] {message}");
    }
    Ok(SimulationResult {
        technique_id: info.id,
        success,
        message,
        artifacts: run.finish(),
        cleanup_required: true,
    })
}

/// What a completed RFB session established, in a sentence.
fn session_text(session: &super::rfb_client::RfbSession) -> String {
    format!(
        "{} (spoken as {}), {}, desktop {:?} {}x{}, {} framebuffer update(s) ({} bytes)",
        session.server_version,
        session.client_version,
        if session.security_type == 2 {
            "VNC Authentication accepted"
        } else {
            "no authentication (security type None)"
        },
        session.desktop_name,
        session.width,
        session.height,
        session.updates,
        session.pixel_bytes
    )
}

/// T1021.005 between two Voltron peers.  The victim logs its VNC posture and
/// serves the attacker alone an RFB session on its own address on the hive's
/// network; the attacker holds the session the standalone run holds with the
/// sinkhole, at the port the victim's dispatch says it listens on, once the
/// victim's device has confirmed the connection (`attack_victim`).  No viewer
/// is started, unlike standalone: it opens a connection of its own, which
/// nobody could confirm, and a port forward may take that one elsewhere.
/// Both ends report to the hive's verdict.
async fn vnc_peer(info: Technique, config: &TechniqueConfig, dry_run: bool) -> Result<SimulationResult, String> {
    let port = vnc_target_port(config)?;
    let password = param(config, "vnc_password").unwrap_or_else(|| VNC_DEFAULT_PASSWORD.to_string());
    let victim = is_victim(config);
    if dry_run {
        let message = match config.voltron_peer.as_ref().filter(|_| !victim) {
            Some(peer) => {
                let (host, port) = (peer.ip().to_string(), peer.port().unwrap_or(port));
                format!(
                    "DRY RUN: would open an RFB session to the victim at {host}:{port} once its device confirms the \
                     connection; no viewer is started at a victim; nothing sent"
                )
            }
            None => format!(
                "DRY RUN: would log this victim's VNC posture and serve the attacker an RFB session on port {port}; \
                 nothing listened"
            ),
        };
        return Ok(SimulationResult {
            technique_id: info.id,
            success: true,
            message,
            artifacts: vec![],
            cleanup_required: false,
        });
    }
    let ran = with_log(config, VNC_DEFAULT_LOG, |mut log| {
        let id = info.id.clone();
        async move {
            let _ = writeln!(log, "=== SignalBench VNC Lateral Movement (Voltron) ===\nTechnique ID: {id}");
            let _ = writeln!(log, "Role: {}", if victim { "victim" } else { "attacker" });
            let _ = writeln!(log, "Timestamp: {}", chrono::Local::now());
            if victim {
                vnc_posture(&mut log).await;
                return serve_rfb(config, port, log, password).await;
            }
            let mut steps = log.try_clone().map_err(|e| format!("the log: {e}"))?;
            let session: Attack = Box::new(move |stream, record| {
                Box::pin(async move {
                    let (mut session, result) =
                        super::rfb_client::run_session(stream, &password, VNC_READ_WAIT).await;
                    rfb_steps(&mut session, record, &mut steps);
                    result?;
                    record.identity = Some(format!("{:?} {}x{}", session.desktop_name, session.width, session.height));
                    Ok(format!("RFB session -- {}", session_text(&session)))
                })
            });
            let result = attack_victim(&id, config, port, session).await;
            let _ = writeln!(log, "Result: {}", result.as_ref().unwrap_or_else(|e| e));
            result
        }
    })
    .await;
    let (message, log_file) = ran?;
    Ok(SimulationResult {
        technique_id: info.id,
        success: true,
        message: format!("VNC lateral movement: {message}"),
        artifacts: vec![log_file],
        cleanup_required: true,
    })
}

/// The victim's VNC processes and listening ports, for its log.
async fn vnc_posture(log: &mut std::fs::File) {
    for (what, command) in [
        ("VNC process check", "ps aux | grep -E 'vnc|x11vnc|tightvnc' | grep -v grep || echo 'No VNC server running'"),
        (
            "VNC port check (5900-5909)",
            "ss -tlnp 2>/dev/null | grep -E ':590[0-9]' || echo 'No VNC ports listening'",
        ),
    ] {
        let seen = match Command::new("bash").args(["-c", command]).output().await {
            Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
            Err(e) => format!("not run: {e}"),
        };
        let _ = writeln!(log, "{what}:\n{seen}");
    }
}

/// The standalone run's RFB session: whether it completed, and the result
/// line; every step goes to `line`.
async fn vnc_session(host: &str, port: u16, password: &str, line: &mut impl FnMut(&str)) -> (bool, String) {
    let connect = tokio::time::timeout(VNC_CONNECT_WAIT, tokio::net::TcpStream::connect((host, port))).await;
    let mut stream = match connect {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return (
                false,
                format!("VNC lateral movement: could not reach {host}:{port}: {e} (no fallback address is used)"),
            )
        }
        Err(_) => {
            return (
                false,
                format!(
                    "VNC lateral movement: no TCP connection to {host}:{port} within {} s",
                    VNC_CONNECT_WAIT.as_secs()
                ),
            )
        }
    };
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());
    line(&format!("Connected: {peer}"));

    let (session, error) = match tokio::time::timeout(
        VNC_SESSION_WAIT,
        super::rfb_client::run_session(&mut stream, password, VNC_READ_WAIT),
    )
    .await
    {
        Ok((session, result)) => (session, result.err()),
        Err(_) => (
            super::rfb_client::RfbSession::default(),
            Some(format!(
                "session not done within {} s",
                VNC_SESSION_WAIT.as_secs()
            )),
        ),
    };
    for step in &session.transcript {
        line(step);
    }
    let message = match &error {
        None => format!(
            "VNC lateral movement: RFB session with {host}:{port} ({peer}) -- {}",
            session_text(&session)
        ),
        Some(e) => format!(
            "VNC lateral movement: RFB session with {host}:{port} ({peer}) ended early: {e}"
        ),
    };
    (error.is_none(), message)
}

#[async_trait]
impl AttackTechnique for VncLateralMovement {
    fn info(&self) -> Technique {
        Technique {
            id: "T1021.005".to_string(),
            name: "VNC Lateral Movement".to_string(),
            description: "VNC lateral movement over RFB. Standalone: a VNC viewer's RFB 3.8 session against the sinkhole's VNC service (sinkhole.signalbench.sigre.xyz:5900; target_host and vnc_port override it, resolved by the system resolver with no fallback) -- ProtocolVersion, VNC Authentication with the DES challenge response of a lab password, ClientInit, SetEncodings, a full-screen FramebufferUpdateRequest, a PointerEvent and an incremental request, each update read and discarded -- then timeout 5 vncviewer -viewonly <host>::<port> started through bash. In Voltron mode with a victim, the victim serves the attacker alone an RFB session on its own address on the hive's network (vnc_port, or 5900 + display) and the attacker holds the same viewer session with it once the victim's device confirms the connection (no vncviewer is started there: it would open one nobody confirms); the hive says FLOW PROVEN only when both ends report the same session.".to_string(),
            category: "lateral_movement".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "target_host".to_string(),
                    description: "VNC server of the standalone run (default the sinkhole, sinkhole.signalbench.sigre.xyz; no fallback address)".to_string(),
                    required: false,
                    default: Some(crate::techniques::SINKHOLE_LOOKUP_DOMAIN.to_string()),
                },
                TechniqueParameter {
                    name: "vnc_port".to_string(),
                    description: "VNC port to connect to (default 5900 + display)".to_string(),
                    required: false,
                    default: Some("5900".to_string()),
                },
                TechniqueParameter {
                    name: "display".to_string(),
                    description: "Display number to target (adds to base port 5900)".to_string(),
                    required: false,
                    default: Some("0".to_string()),
                },
                TechniqueParameter {
                    name: "vnc_password".to_string(),
                    description: "Lab password for the VNC Authentication challenge (both ends, in Voltron mode)".to_string(),
                    required: false,
                    default: Some(VNC_DEFAULT_PASSWORD.to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save VNC connection attempt log".to_string(),
                    required: false,
                    default: Some(VNC_DEFAULT_LOG.to_string()),
                },
            ],
            detection: "Monitor for VNC connection attempts on ports 5900-5909, cleartext RFB handshakes (RFB 003.008 banners, security type 2 VNC Authentication, 16-byte challenge and response), FramebufferUpdateRequests and framebuffer data to an internet host, VNC client process execution (vncviewer, tightvnc, etc.), and network connections to uncommon VNC ports. EDR/XDR systems can detect VNC lateral movement through process telemetry and network flow analysis.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let technique_info = self.info();

            // A Voltron dispatch with a victim: the two halves.  Else (no
            // Voltron, or an attacker dispatched with no victim) the
            // standalone RFB session to the sinkhole.
            if is_victim(config) || config.voltron_peer.is_some() {
                return vnc_peer(technique_info, config, dry_run).await;
            }
            vnc_standalone(technique_info, config, dry_run).await
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            crate::utils::remove_artifacts(artifacts)
        })
    }
}

#[cfg(test)]
mod val110_tests {
    use super::ssh_lateral_outcome;

    /// val110 net-04: 0 of 5 SSH connections was still a success.
    #[test]
    fn no_ssh_connection_is_not_a_success() {
        let (ok, m) = ssh_lateral_outcome(0, 5, "root");
        assert!(!ok, "{m}");
        let (ok, m) = ssh_lateral_outcome(2, 5, "root");
        assert!(ok && m.starts_with("[PARTIAL]"), "{m}");
        let (ok, _) = ssh_lateral_outcome(5, 5, "root");
        assert!(ok);
    }
}

#[cfg(test)]
mod vnc_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn config(pairs: &[(&str, &str)]) -> TechniqueConfig {
        let mut c = TechniqueConfig::default();
        for (k, v) in pairs {
            c.parameters.insert(k.to_string(), v.to_string());
        }
        c
    }

    #[test]
    fn the_port_is_vnc_port_or_5900_plus_display() {
        assert_eq!(vnc_target_port(&config(&[])).unwrap(), 5900);
        assert_eq!(vnc_target_port(&config(&[("display", "3")])).unwrap(), 5903);
        assert_eq!(vnc_target_port(&config(&[("vnc_port", "5999"), ("display", "3")])).unwrap(), 5999);
        assert!(vnc_target_port(&config(&[("vnc_port", "0")])).is_err());
        assert!(vnc_target_port(&config(&[("display", "500")])).is_err());
    }

    #[tokio::test]
    async fn the_standalone_dry_run_names_the_sinkhole_and_sends_nothing() {
        let r = VncLateralMovement {}.execute(&config(&[]), true).await.unwrap();
        assert!(r.success);
        assert!(r.message.contains("sinkhole.signalbench.sigre.xyz:5900"), "{}", r.message);
        assert!(r.message.contains("nothing sent"), "{}", r.message);
        assert!(!r.cleanup_required);
    }

    #[tokio::test]
    async fn the_viewer_command_names_the_port_the_session_uses() {
        let c = config(&[("target_host", "192.0.2.7"), ("vnc_port", "5901")]);
        let r = VncLateralMovement {}.execute(&c, true).await.unwrap();
        assert!(r.message.contains("RFB session to 192.0.2.7:5901"), "{}", r.message);
        assert!(r.message.contains("timeout 5 vncviewer -viewonly 192.0.2.7::5901 || true"), "{}", r.message);
        // bash stays the viewer's parent, as in 1.8.8 (utils::shell_line_or_true).
        assert_eq!(viewer_line("192.0.2.7", 5901), "timeout 5 vncviewer -viewonly 192.0.2.7::5901 || true");
        assert_eq!(viewer_line("fd00::5", 5900), "timeout 5 vncviewer -viewonly '[fd00::5]::5900' || true");
        let c = config(&[("target_host", "192.0.2.7"), ("display", "2")]);
        let r = VncLateralMovement {}.execute(&c, true).await.unwrap();
        assert!(r.message.contains("vncviewer -viewonly 192.0.2.7::5902"), "{}", r.message);
        assert_eq!(viewer_argv("fd00::5", 5900).last().unwrap(), "[fd00::5]::5900");
        for bad in ["-via=gw", "a;b", "a b", "$(id)", ""] {
            assert!(viewer_host(bad).is_err(), "{bad:?}");
        }
        let c = config(&[("target_host", "-via=gw")]);
        assert!(VncLateralMovement {}.execute(&c, true).await.is_err());
    }

    #[tokio::test]
    async fn an_existing_log_file_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let precious = dir.path().join("notes.txt");
        std::fs::write(&precious, "keep me").unwrap();
        let c = config(&[("target_host", "127.0.0.1"), ("vnc_port", "9"), ("log_file", precious.to_str().unwrap())]);
        let e = VncLateralMovement {}.execute(&c, false).await.unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(std::fs::read_to_string(&precious).unwrap(), "keep me");
    }

    #[tokio::test]
    async fn a_log_kept_by_no_cleanup_does_not_stop_the_next_run() {
        // --no-cleanup keeps the default log; the next run with no log_file
        // logs to a new file beside it and leaves the kept one alone.
        let c = config(&[("target_host", "127.0.0.1"), ("vnc_port", "9")]);
        let first = VncLateralMovement {}.execute(&c, false).await.unwrap();
        let second = VncLateralMovement {}.execute(&c, false).await.unwrap();
        assert_ne!(first.artifacts, second.artifacts);
        for r in [&first, &second] {
            let log = &r.artifacts[0];
            assert!(log.starts_with("/tmp/signalbench_vnc_lateral_movement."), "{log}");
            assert!(std::fs::read_to_string(log).unwrap().contains("Technique ID: T1021.005"));
        }
        VncLateralMovement {}.cleanup(&first.artifacts).await.unwrap();
        VncLateralMovement {}.cleanup(&second.artifacts).await.unwrap();
        assert!(!std::path::Path::new(&second.artifacts[0]).exists());
    }

    #[tokio::test]
    async fn a_cleanup_that_leaves_an_artifact_is_an_error() {
        // Every artifact is tried, and what is still there is named.
        let dir = tempfile::tempdir().unwrap();
        // (a protected name, which nothing here may remove)
        let stuck = dir.path().join("pam_unix.so");
        std::fs::write(&stuck, "x").unwrap();
        let log = dir.path().join("vnc.log");
        std::fs::write(&log, "x").unwrap();
        let artifacts = vec![stuck.to_string_lossy().into_owned(), log.to_string_lossy().into_owned()];
        let e = VncLateralMovement {}.cleanup(&artifacts).await.unwrap_err();
        assert!(e.contains("pam_unix.so"), "{e}");
        assert!(!log.exists(), "the first failure stopped the rest");
    }

    #[tokio::test]
    async fn a_parameter_is_no_voltron_peer() {
        // Only an authenticated dispatch names one: with none, an attacker
        // runs the standalone session, whatever its parameters say.
        let c = config(&[("__voltron_role", "Attacker"), ("__voltron_target_ip", "192.0.2.7")]);
        let r = VncLateralMovement {}.execute(&c, true).await.unwrap();
        assert!(r.message.contains("sinkhole.signalbench.sigre.xyz:5900"), "{}", r.message);
        // A victim told of no attacker listens for nobody, and says so.
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("vnc.log");
        let c = config(&[("__voltron_role", "Victim"), ("log_file", log.to_str().unwrap())]);
        let e = VncLateralMovement {}.execute(&c, false).await.unwrap_err();
        assert!(e.contains("names no attacker") && e.contains("nothing listened"), "{e}");
        assert!(!log.exists(), "a failed run left its log");
    }

    #[tokio::test]
    async fn the_standalone_run_completes_an_rfb_session_and_logs_it() {
        // A one-connection server answering as the sinkhole's handle_vnc does.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"RFB 003.008\n").await.unwrap();
            let mut buf = vec![0u8; 64];
            s.read_exact(&mut buf[..12]).await.unwrap();
            s.write_all(&[1, 2]).await.unwrap();
            s.read_exact(&mut buf[..1]).await.unwrap();
            s.write_all(&[3u8; 16]).await.unwrap();
            s.read_exact(&mut buf[..16]).await.unwrap();
            s.write_all(&[0, 0, 0, 0]).await.unwrap();
            s.read_exact(&mut buf[..1]).await.unwrap();
            let mut init = vec![4, 0, 3, 0, 24, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 4];
            init.extend_from_slice(b"Test");
            s.write_all(&init).await.unwrap();
            s.read_exact(&mut buf[..16 + 10]).await.unwrap(); // SetEncodings + FBUR
            let mut update = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 10, 0, 10, 0, 0, 0, 0];
            update.extend(std::iter::repeat_n(0u8, 300));
            s.write_all(&update).await.unwrap();
            s.read_exact(&mut buf[..6 + 10]).await.unwrap(); // PointerEvent + FBUR
            s.write_all(&update).await.unwrap();
            let _ = s.read(&mut buf).await;
        });
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("vnc.log");
        let c = config(&[
            ("target_host", "127.0.0.1"),
            ("vnc_port", &port.to_string()),
            ("log_file", log.to_str().unwrap()),
        ]);
        let r = VncLateralMovement {}.execute(&c, false).await.unwrap();
        assert!(r.success, "{}", r.message);
        assert!(r.message.contains("2 framebuffer update(s) (600 bytes)"), "{}", r.message);
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("C->S DES-encrypted challenge response"), "{text}");
        assert!(text.contains("S->C ServerInit: 1024x768, 24 bpp"), "{text}");
        // The viewer process 1.8.8's standalone run started is still started,
        // at the same server and port.
        let viewer = format!("Viewer: bash -c \"timeout 5 vncviewer -viewonly 127.0.0.1::{port} || true\" exited 0");
        assert!(text.contains(&viewer), "{text}");
        VncLateralMovement {}.cleanup(&r.artifacts).await.unwrap();
        assert!(!log.exists());
    }

    #[tokio::test]
    async fn an_unreachable_server_is_a_failure_not_an_error() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener); // nothing listens now
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("vnc.log");
        let c = config(&[
            ("target_host", "127.0.0.1"),
            ("vnc_port", &port.to_string()),
            ("log_file", log.to_str().unwrap()),
        ]);
        let r = VncLateralMovement {}.execute(&c, false).await.unwrap();
        assert!(!r.success);
        assert!(r.message.contains("could not reach"), "{}", r.message);
    }
}

#[cfg(test)]
mod ssh_home_tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const KEY: &str = "ssh-rsa AAAA signalbench_lateral_test";

    fn mode(p: &str) -> u32 {
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// authorized_keys, its mode and ~/.ssh's come back as they were, and
    /// what the run created goes.
    #[test]
    fn the_key_goes_in_and_comes_out_and_everything_is_as_it_was() {
        let t = tempfile::tempdir().unwrap();
        let home = SshHome::of(t.path().to_str().unwrap(), "s1").unwrap();
        // no ~/.ssh at all
        let mut changes = Vec::new();
        home.add_key(KEY, &mut changes).unwrap();
        assert_eq!((mode(&home.ssh_dir), mode(&home.authorized_keys)), (0o700, 0o600));
        undo_ssh_home(&changes).unwrap();
        assert!(!Path::new(&home.ssh_dir).exists());
        // one with keys and modes of its own, and no final newline
        fs::create_dir(&home.ssh_dir).unwrap();
        fs::set_permissions(&home.ssh_dir, fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(&home.authorized_keys, "ssh-ed25519 BBBB admin").unwrap();
        fs::set_permissions(&home.authorized_keys, fs::Permissions::from_mode(0o644)).unwrap();
        let mut changes = Vec::new();
        home.add_key(KEY, &mut changes).unwrap();
        let with = fs::read_to_string(&home.authorized_keys).unwrap();
        assert_eq!(with, format!("ssh-ed25519 BBBB admin\n{KEY}\n"));
        undo_ssh_home(&changes).unwrap();
        assert_eq!(fs::read_to_string(&home.authorized_keys).unwrap(), "ssh-ed25519 BBBB admin");
        assert_eq!((mode(&home.ssh_dir), mode(&home.authorized_keys)), (0o750, 0o644));
        assert_eq!(fs::read_dir(&home.ssh_dir).unwrap().count(), 1, "no backup left");
    }

    /// rc safety S14's class: an error after the key was added left it there.
    /// What was changed is in the list before it is changed, and a backup
    /// that is gone still gets the key out -- and is said.
    #[tokio::test]
    async fn an_error_after_the_key_undoes_it_and_a_lost_backup_is_said() {
        let t = tempfile::tempdir().unwrap();
        let home = SshHome::of(t.path().to_str().unwrap(), "s2").unwrap();
        fs::create_dir(&home.ssh_dir).unwrap();
        fs::write(&home.authorized_keys, "ssh-ed25519 BBBB admin\n").unwrap();
        let mut changes = Vec::new();
        home.add_key(KEY, &mut changes).unwrap();
        let e = undo("later step failed".into(), async { undo_ssh_home(&changes) }).await;
        assert_eq!(e, "later step failed (what the run had done until then was undone)");
        assert_eq!(fs::read_to_string(&home.authorized_keys).unwrap(), "ssh-ed25519 BBBB admin\n");
        let mut changes = Vec::new();
        home.add_key(KEY, &mut changes).unwrap();
        fs::remove_file(&home.backup).unwrap();
        let e = undo_ssh_home(&changes).unwrap_err();
        assert!(e.contains("not restored from"), "{e}");
        assert_eq!(fs::read_to_string(&home.authorized_keys).unwrap(), "ssh-ed25519 BBBB admin\n");
    }

    /// rc3 RA-9: a key comment that is not UTF-8 made a cleanup that had put
    /// everything back a failure, and kept our key when the backup was lost.
    #[test]
    fn a_comment_that_is_not_utf8_changes_nothing() {
        for backup_lost in [false, true] {
            let t = tempfile::tempdir().unwrap();
            let home = SshHome::of(t.path().to_str().unwrap(), "s3").unwrap();
            fs::create_dir(&home.ssh_dir).unwrap();
            let original = b"ssh-rsa CCCC J\xe9r\xf4me\r\n\nssh-ed25519 BBBB admin\n";
            fs::write(&home.authorized_keys, original).unwrap();
            let mut changes = Vec::new();
            home.add_key(KEY, &mut changes).unwrap();
            if backup_lost {
                fs::remove_file(&home.backup).unwrap();
            }
            let undone = undo_ssh_home(&changes);
            assert_eq!(fs::read(&home.authorized_keys).unwrap(), original);
            match undone {
                Ok(()) => assert!(!backup_lost),
                Err(e) => assert!(backup_lost && !e.contains("not checked") && !e.contains("still contains"), "{e}"),
            }
        }
    }

    /// Root under another user's HOME writes through nothing they made.
    #[test]
    fn a_home_somebody_else_can_change_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("alice");
        fs::create_dir(&home).unwrap();
        symlink("/etc", home.join(".ssh")).unwrap();
        let e = SshHome::of(home.to_str().unwrap(), "s3").unwrap_err();
        assert!(e.contains("not this user's own directory"), "{e}");
        fs::remove_file(home.join(".ssh")).unwrap();
        fs::create_dir(home.join(".ssh")).unwrap();
        symlink("/etc/passwd", home.join(".ssh/authorized_keys")).unwrap();
        assert!(SshHome::of(home.to_str().unwrap(), "s3").is_err());
        fs::remove_file(home.join(".ssh/authorized_keys")).unwrap();
        SshHome::of(home.to_str().unwrap(), "s3").unwrap();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(SshHome::of(home.to_str().unwrap(), "s3").unwrap_err().contains("home directory refused"));
    }
}
