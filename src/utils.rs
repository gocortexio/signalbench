// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use rand::distr::Alphanumeric;
use rand::Rng;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use uuid::Uuid;

pub mod bounded;
pub mod run_files;
pub mod subprocess;
pub mod signals;

pub use run_files::remove_artifacts;

/// Generate a random string of specified length
#[allow(dead_code)]
pub fn random_string(length: usize) -> String {
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

/// Generate a unique ID for tracking attacks
#[allow(dead_code)]
pub fn generate_unique_id() -> String {
    Uuid::new_v4().to_string()
}

/// Why a log could not be created: `Exists` when something is already at
/// the path (a file, a directory, or a symlink, dangling or not).
enum LogRefusal {
    Exists(String),
    Other(String),
}

impl LogRefusal {
    fn message(self) -> String {
        match self {
            LogRefusal::Exists(m) | LogRefusal::Other(m) => m,
        }
    }
}

fn open_private_log(path: &str) -> Result<File, LogRefusal> {
    use crate::safety::workdir::{create_new_private, resolve_guarded, NewFileRefusal};
    let real = resolve_guarded(Path::new(path)).map_err(|e| {
        LogRefusal::Other(match e {
            NewFileRefusal::Protected(reason) => format!("log file {path} refused: {reason}"),
            NewFileRefusal::Io(e) => format!("log file refused: {e}"),
            NewFileRefusal::Exists => format!("log file {path} refused: something is there"),
        })
    })?;
    create_new_private(&real).map_err(|e| match e {
        NewFileRefusal::Exists => LogRefusal::Exists(format!(
            "log file {path} already exists: SignalBench never overwrites an existing file \
             (remove it, or set log_file to a new path)"
        )),
        NewFileRefusal::Protected(reason) => {
            LogRefusal::Other(format!("log file {path} refused: {reason}"))
        }
        NewFileRefusal::Io(e) => {
            LogRefusal::Other(format!("Failed to create log file {path}: {e}"))
        }
    })
}

/// Create a technique's log file, owner-only (0600), through the
/// destructive-write chokepoint (`safety::destructive_write`, not
/// overridable by --force): its directory resolved, a protected path
/// refused, and the file created new -- O_CREAT|O_EXCL|O_NOFOLLOW -- so a
/// `log_file` from --config or Voltron --params can never truncate, replace
/// or follow a link to an existing file.  Anything already at `path` is
/// refused (`create_run_log` gives a run with no `log_file` a path of its
/// own instead).
pub fn create_private_log(path: &str) -> Result<File, String> {
    open_private_log(path).map_err(LogRefusal::message)
}

/// `default` with a random tag before its extension:
/// /tmp/signalbench_x.log -> /tmp/signalbench_x.<8 hex>.log.
fn tagged_log_path(default: &str) -> String {
    let p = std::path::Path::new(default);
    let tag = format!("{:08x}", rand::random::<u32>());
    match (p.file_stem(), p.extension()) {
        (Some(stem), Some(ext)) => p
            .with_file_name(format!("{}.{tag}.{}", stem.to_string_lossy(), ext.to_string_lossy()))
            .to_string_lossy()
            .into_owned(),
        _ => format!("{default}.{tag}"),
    }
}

/// The log of one technique run, created as `create_private_log` creates
/// it, and its path (for the run's artifacts, so cleanup removes what was
/// made).  A `log_file` the operator named is used exactly, and refused if
/// anything is there.  With none (or `default` itself, as a config copied
/// from the documentation has it), the run logs to `default`; when a log an
/// earlier run kept is still there (--no-cleanup, cleanup_after false, or
/// anything else at that path), it is left as it is and this run logs to a
/// new file beside it, `<stem>.<8 hex>.<ext>`, so a kept log never stops the
/// next run and is never overwritten.
pub fn create_run_log(requested: Option<&str>, default: &str) -> Result<(String, File), String> {
    if let Some(path) = requested.filter(|path| *path != default) {
        return create_private_log(path).map(|f| (path.to_string(), f));
    }
    let mut path = default.to_string();
    for _ in 0..8 {
        match open_private_log(&path) {
            Ok(file) => return Ok((path, file)),
            Err(LogRefusal::Exists(_)) => path = tagged_log_path(default),
            Err(LogRefusal::Other(e)) => return Err(e),
        }
    }
    Err(format!(
        "log file refused: {default} and every new name beside it tried already exist"
    ))
}

/// Remove a technique's artifact file through the destructive-write
/// chokepoint: its directory resolved, a protected path refused, and only a
/// file removed -- a symlink itself, never what it points to, and never a
/// directory.  Ok(false) when there is nothing at `path`.
pub fn remove_artifact(path: &str) -> Result<bool, String> {
    use crate::safety::destructive_write::guarded_can_remove;
    // As given and as resolved: either name may be the protected one.
    if fs::symlink_metadata(path).is_ok() {
        guarded_can_remove(Path::new(path))
            .map_err(|reason| format!("artifact {path} not removed: {reason}"))?;
    }
    let real = match crate::safety::workdir::resolve_parent(Path::new(path)) {
        Ok(real) => real,
        Err(_) if fs::symlink_metadata(path).is_err() => return Ok(false),
        Err(e) => return Err(format!("artifact refused: {e}")),
    };
    let meta = match fs::symlink_metadata(&real) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("artifact {path}: {e}")),
    };
    guarded_can_remove(&real).map_err(|reason| format!("artifact {path} not removed: {reason}"))?;
    if meta.is_dir() {
        return Err(format!("artifact {path} not removed: it is a directory"));
    }
    fs::remove_file(&real).map_err(|e| format!("Failed to remove {path}: {e}"))?;
    Ok(true)
}

/// Read a file's content
#[allow(dead_code)]
pub fn read_file(path: &str) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open file: {e}"))?;

    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("Failed to read file: {e}"))?;

    Ok(content)
}

/// Check if current user has root privileges
#[allow(dead_code)]
pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Get current username
#[allow(dead_code)]
pub fn get_username() -> String {
    whoami::username()
}

/// Check if a command is available on the system.
///
/// Scans `$PATH` for an executable file directly rather than shelling out to
/// `which`/`command -v` — those helpers are themselves frequently absent on the
/// lean / container hosts this check exists to protect, which would make every
/// lookup spuriously report "missing".
#[allow(dead_code)]
pub async fn is_command_available(command: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let is_exec = |p: &std::path::Path| {
        std::fs::metadata(p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };

    // An explicit path is checked as-is rather than searched on PATH.
    if command.contains('/') {
        return is_exec(std::path::Path::new(command));
    }

    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|dir| is_exec(&dir.join(command)))
}

/// Map a binary name to a human-readable install hint (Debian / RHEL style).
///
/// Turns a missing-tool condition into actionable operator output, e.g.
/// "install dnsutils / bind-utils". Unknown binaries echo their own name.
#[allow(dead_code)]
pub fn tool_package(bin: &str) -> String {
    match bin {
        "dig" | "nslookup" | "host" => "dnsutils / bind-utils",
        "nc" | "ncat" => "netcat-openbsd / nmap-ncat",
        "socat" => "socat",
        "nmap" => "nmap",
        "hydra" => "hydra",
        "sshpass" => "sshpass",
        "gcc" | "cc" => "gcc / build-essential",
        "gcore" | "gdb" => "gdb",
        "strace" => "strace",
        "setfattr" | "getfattr" => "attr",
        "getcap" | "capsh" => "libcap2-bin / libcap",
        "brctl" => "bridge-utils",
        "arp" | "netstat" | "route" => "net-tools",
        "nft" => "nftables",
        "iptables" => "iptables",
        "lsof" => "lsof",
        "docker" => "docker.io / docker-ce",
        "kubectl" => "kubernetes-client / kubectl",
        "containerd" | "runc" | "crictl" => "containerd",
        "python3" | "python" => "python3",
        "perl" => "perl",
        "ruby" => "ruby",
        "php" => "php-cli",
        "crontab" => "cron / cronie",
        "auditctl" => "auditd",
        "modprobe" | "modinfo" | "lsmod" => "kmod",
        "ssh" | "ssh-keygen" | "scp" => "openssh-client",
        "wipe" => "wipe",
        "debugfs" => "e2fsprogs",
        "ldconfig" => "libc-bin",
        _ => return bin.to_string(),
    }
    .to_string()
}

/// Return the subset of `bins` that are NOT available on this host.
#[allow(dead_code)]
pub async fn missing_tools(bins: &[&str]) -> Vec<String> {
    let mut missing = Vec::new();
    for bin in bins {
        if !is_command_available(bin).await {
            missing.push((*bin).to_string());
        }
    }
    missing
}

/// `argv` as one `bash -c` line, every argument quoted (`shell_quote`), for a
/// tool whose attempt is the signal: started directly, a missing binary is an
/// ENOENT and no process at all, where bash's command line carries the argv
/// EDR rules match even then (it exits 127).
///
/// bash runs a `-c` string that is one simple command by exec'ing it in its
/// own place, so the tree is signalbench -> argv[0], with no bash left in it;
/// `shell_line_or_true` keeps bash as argv[0]'s parent.
pub fn shell_line(argv: &[&str]) -> String {
    argv.iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `shell_line(argv)` followed by `|| true`, the shape v1.8 ran its tools
/// in (`timeout 5 vncviewer ... || true`): bash has to wait for argv[0] to
/// read its status, so bash stays argv[0]'s parent -- signalbench -> bash
/// -> argv[0] -- where a lone command would be exec'd in bash's place.  The
/// line's status is 0 whatever argv[0] did.
pub fn shell_line_or_true(argv: &[&str]) -> String {
    format!("{} || true", shell_line(argv))
}

/// POSIX single-quote a shell argument so it survives `bash -c` unmodified.
fn shell_quote(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    let safe = arg.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@' | '=' | ',' | '+')
    });
    if safe {
        return arg.to_string();
    }
    // Close the quote, emit an escaped literal quote, reopen — the POSIX idiom.
    format!("'{}'", arg.replace('\'', r"'\''"))
}

/// Format file size for display
#[allow(dead_code)]
pub fn format_file_size(size: u64) -> String {
    const KILO: u64 = 1024;
    const MEGA: u64 = KILO * 1024;
    const GIGA: u64 = MEGA * 1024;

    if size >= GIGA {
        format!("{:.2} GB", size as f64 / GIGA as f64)
    } else if size >= MEGA {
        format!("{:.2} MB", size as f64 / MEGA as f64)
    } else if size >= KILO {
        format!("{:.2} KB", size as f64 / KILO as f64)
    } else {
        format!("{size} bytes")
    }
}

/// Get file permissions as an octal string
#[allow(dead_code)]
pub fn get_file_permissions(path: &str) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("Failed to get file metadata: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode();
        Ok(format!("{:o}", mode & 0o777))
    }

    #[cfg(not(unix))]
    {
        Ok("unknown".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parent's name, as the process `argv` starts sees it.
    const PARENT: [&str; 3] = ["sh", "-c", "cat /proc/$PPID/comm"];

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn or_true_keeps_bash_as_the_tools_parent() {
        let line = shell_line_or_true(&PARENT);
        assert_eq!(line, "sh -c 'cat /proc/$PPID/comm' || true");
        let bash = |line: String| subprocess::Command::new("bash").arg("-c").arg(line).output();
        let out = bash(line).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "bash");
        // Why it is needed: a lone command is exec'd in bash's place, so its
        // parent is this process.
        let out = bash(shell_line(&PARENT)).await.unwrap();
        let parent = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(!parent.is_empty() && parent != "bash", "{parent:?}");
    }

    #[test]
    fn a_tagged_log_path_stays_beside_the_default() {
        let p = tagged_log_path("/tmp/signalbench_vnc_lateral_movement.log");
        let rest = p.strip_prefix("/tmp/signalbench_vnc_lateral_movement.").unwrap();
        let tag = rest.strip_suffix(".log").unwrap();
        assert!(tag.len() == 8 && tag.chars().all(|c| c.is_ascii_hexdigit()), "{p}");
        assert!(tagged_log_path("/tmp/x").starts_with("/tmp/x."));
    }
}
