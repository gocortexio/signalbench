// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::safety::ics_device::VoltronDevice;
use crate::safety::ics_target::VoltronPeer;
use crate::safety::workdir::{file_has_access_acl, others_may_write};
use log::{debug, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TechniqueConfig {
    pub parameters: HashMap<String, String>,
    pub timeout_seconds: Option<u64>,
    pub cleanup_after: Option<bool>,
    /// Force execution of all operations regardless of pre-check results.
    /// When true, techniques attempt ALL operations even when guards indicate
    /// they will fail. The attempt itself generates security product detections.
    #[serde(default)]
    pub force: bool,
    /// The peer an authenticated Voltron dispatch named, set only by the
    /// Voltron client (`VoltronPeer` has no public constructor).  Skipped by
    /// serde, so a --config file can never supply one: the ICS target guard
    /// (safety::ics_target) trusts this and nothing else as a non-sinkhole
    /// destination.
    #[serde(skip)]
    pub voltron_peer: Option<VoltronPeer>,
    /// The device of an authenticated Voltron VICTIM dispatch (the attacker
    /// it serves, the address it listens on, its deadline), set only by the
    /// Voltron client (`VoltronDevice` has no public constructor).  Skipped
    /// by serde, like `voltron_peer`; the ICS executor reaches it only
    /// through `safety::ics_device::IcsDevices::for_dispatch`.
    #[serde(skip)]
    pub voltron_device: Option<VoltronDevice>,
}

impl Default for TechniqueConfig {
    fn default() -> Self {
        TechniqueConfig {
            parameters: HashMap::new(),
            timeout_seconds: Some(30),
            cleanup_after: Some(true),
            force: false,
            voltron_peer: None,
            voltron_device: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct SimulatorConfig {
    pub techniques: HashMap<String, TechniqueConfig>,
    pub global: GlobalConfig,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GlobalConfig {
    pub dry_run: Option<bool>,
    pub default_timeout_seconds: Option<u64>,
    pub default_cleanup_after: Option<bool>,
    /// Keys that are none of the above, to say so: a misspelt `dry_run`
    /// must not go by without a word.
    #[serde(flatten)]
    pub unknown: HashMap<String, serde_json::Value>,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        GlobalConfig {
            dry_run: Some(false),
            default_timeout_seconds: Some(30),
            default_cleanup_after: Some(true),
            unknown: HashMap::new(),
        }
    }
}

/// Most bytes of a configuration file read.
const MAX_CONFIG_FILE: u64 = 16 << 20;

/// Why root must not take its parameters -- commands, URLs, paths -- from a
/// configuration file with this owner and mode (None: it may): one another
/// user owns or can write to is theirs to change.  `caller` is the user sudo
/// was run by, whose own file it may be.
fn config_file_risk(
    (uid, gid, mode, acl): (u32, u32, u32, bool),
    euid: u32,
    caller: Option<u32>,
) -> Option<String> {
    if euid != 0 {
        return None;
    }
    if uid != 0 && Some(uid) != caller {
        return Some(format!("it belongs to uid {uid}"));
    }
    // A user's own group (its number the user's) is no one else.
    if others_may_write(mode, gid, &[0, uid], || acl) {
        return Some(format!("others may write to it (mode {:o})", mode & 0o7777));
    }
    None
}

/// How long a pipe given as the configuration may take to say something.
const PIPE_WAIT_MS: i32 = 10_000;

/// Why the open configuration file is not read (None: it is).  A pipe has an
/// owner like any file: that of `--config <(...)` is the caller's own, 0600,
/// and one another user made with mkfifo where the file was expected is
/// theirs to write to.
fn refusal(file: &std::fs::File, euid: u32, caller: Option<u32>) -> std::io::Result<Option<String>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    // The open file's own metadata: what is read is what was checked.
    let meta = file.metadata()?;
    if !meta.is_file() && !meta.file_type().is_fifo() {
        return Ok(Some("it is neither a file nor a pipe".into()));
    }
    let of = (meta.uid(), meta.gid(), meta.mode(), file_has_access_acl(file));
    Ok(config_file_risk(of, euid, caller).map(|why| {
        format!("{why}, and signalbench runs as root on what it says. Copy it to a file only you can write")
    }))
}

/// Whether `file`, opened without waiting (O_NONBLOCK), has something to read:
/// a pipe gets PIPE_WAIT_MS for it, and anything else has.  From here on a read
/// waits for the writer.
pub(crate) fn pipe_ready(file: &std::fs::File) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileTypeExt;
    if file.metadata()?.file_type().is_fifo() {
        let mut ready = libc::pollfd { fd: file.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd, of a descriptor `file` keeps open.
        if unsafe { libc::poll(&mut ready, 1, PIPE_WAIT_MS) } == 0 {
            return Ok(false);
        }
        // SAFETY: takes flags only.
        unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, libc::O_RDONLY) };
    }
    Ok(true)
}

fn read_config_file(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let failed = |e: std::io::Error| format!("Failed to read config file: {e}");
    // Without waiting: a pipe nobody writes to would hold the run for ever.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(failed)?;
    let caller = std::env::var("SUDO_UID").ok().and_then(|u| u.parse().ok());
    // SAFETY: geteuid cannot fail and takes nothing.
    let euid = unsafe { libc::geteuid() };
    if let Some(why) = refusal(&file, euid, caller).map_err(failed)? {
        return Err(format!("Config file {path:?} refused: {why}"));
    }
    if !pipe_ready(&file).map_err(failed)? {
        return Err(format!("Config file {path:?} is a pipe nobody wrote to"));
    }
    let mut content = String::new();
    file.take(MAX_CONFIG_FILE).read_to_string(&mut content).map_err(failed)?;
    Ok(content)
}

/// What a configuration given as a pipe (`--config <(...)`) says: it can be
/// read only once, and each process of a chain needs it.  None for a file.
pub fn piped_config(path: Option<&Path>) -> Result<Option<String>, String> {
    use std::os::unix::fs::FileTypeExt;
    match path {
        Some(p) if std::fs::metadata(p).is_ok_and(|m| m.file_type().is_fifo()) => read_config_file(p).map(Some),
        _ => Ok(None),
    }
}

pub fn load_config(path: Option<&Path>) -> Result<SimulatorConfig, String> {
    match path {
        Some(config_path) => {
            if !config_path.exists() {
                return Err(format!("Config file not found: {config_path:?}"));
            }

            let config_content = read_config_file(config_path)?;

            match serde_json::from_str::<SimulatorConfig>(&config_content) {
                Ok(config) => {
                    debug!("Loaded configuration from {config_path:?}");
                    for key in config.global.unknown.keys().filter(|k| !k.starts_with('_')) {
                        warn!("{config_path:?}: \"global\" has no setting {key:?}: ignored");
                    }
                    Ok(config)
                }
                Err(e) => Err(format!("Failed to parse config file: {e}")),
            }
        }
        None => {
            debug!("No config file provided, using default configuration");
            Ok(SimulatorConfig::default())
        }
    }
}

pub fn get_technique_config(technique_id: &str, config: &SimulatorConfig) -> TechniqueConfig {
    match config.techniques.get(technique_id) {
        Some(technique_config) => technique_config.clone(),
        None => {
            let default_config = TechniqueConfig {
                parameters: HashMap::new(),
                timeout_seconds: config.global.default_timeout_seconds,
                cleanup_after: config.global.default_cleanup_after,
                force: false,
                voltron_peer: None,
                voltron_device: None,
            };
            debug!("No configuration found for technique {technique_id}, using defaults");
            default_config
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_takes_no_parameters_from_a_file_another_user_can_change() {
        let risk = |uid, gid, mode, euid, caller| config_file_risk((uid, gid, mode, false), euid, caller).is_some();
        // an ACL's mask is no right of root's group
        assert!(config_file_risk((0, 0, 0o100664, true), 0, None).is_some());
        assert!(config_file_risk((0, 0, 0o100644, true), 0, None).is_none());
        assert!(!risk(0, 0, 0o100664, 0, None));
        // root's own, and that of the user who ran sudo (with a user's own group)
        assert!(!risk(0, 0, 0o100644, 0, None));
        assert!(!risk(1000, 1000, 0o100664, 0, Some(1000)));
        // another user's; anyone's; a shared group's
        assert!(risk(1001, 1001, 0o100600, 0, Some(1000)));
        assert!(risk(1000, 1000, 0o100644, 0, None));
        assert!(risk(0, 0, 0o100666, 0, None));
        assert!(risk(0, 100, 0o100664, 0, None));
        // not root: nothing to gain
        assert!(!risk(1001, 1001, 0o100666, 1000, None));
    }

    /// rc3 CFG-1: the owner was asked of regular files only, so root ran the
    /// commands in a FIFO another user had put where the file was expected.
    #[test]
    fn a_pipe_is_checked_like_a_file_and_never_waited_for_in_vain() {
        use std::io::Write;
        use std::os::fd::{AsRawFd, FromRawFd};
        let uid = unsafe { libc::geteuid() };
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("sb.json");
        let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let open = std::fs::OpenOptions::new().read(true).write(true).open(&fifo).unwrap();
        // to root it is another user's: `uid` (when the tests run as root, to
        // root in the eyes of a caller, a pipe others may write to)
        if uid != 0 {
            let why = refusal(&open, 0, None).unwrap().unwrap();
            assert!(why.contains(&format!("belongs to uid {uid}")), "{why}");
            assert_eq!(refusal(&open, 0, Some(uid)).unwrap(), None, "the sudo caller's own");
        }
        open.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
        assert!(refusal(&open, 0, Some(uid)).unwrap().unwrap().contains("others may write"));
        assert!(refusal(&std::fs::File::open("/dev/null").unwrap(), 1, None).unwrap().unwrap().contains("neither"));

        // `--config <(...)`: read to its end, across writes
        let config = br#"{"techniques": {}, "global": {"default_timeout_seconds": 9}}"#;
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read, mut write) = unsafe { (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) };
        let writer = std::thread::spawn(move || {
            for half in config.chunks(20) {
                write.write_all(half).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
        });
        let path = format!("/proc/self/fd/{}", read.as_raw_fd());
        let config = load_config(Some(Path::new(&path))).unwrap();
        writer.join().unwrap();
        assert_eq!(config.global.default_timeout_seconds, Some(9));
    }

    #[test]
    fn a_config_file_is_read_whole() {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        std::io::Write::write_all(
            &mut f,
            br#"{"techniques": {"T1082": {"parameters": {"a": "b"}, "timeout_seconds": 5, "cleanup_after": true}},
                "global": {"dry_run": false, "default_timeout_seconds": 7, "default_cleanup_after": true, "log_level": "info"}}"#,
        )
        .unwrap();
        let config = load_config(Some(f.path())).unwrap();
        assert_eq!(get_technique_config("T1082", &config).parameters["a"], "b");
        assert_eq!(get_technique_config("T1016", &config).timeout_seconds, Some(7));
        assert!(load_config(Some(Path::new("/nonexistent/c.json"))).unwrap_err().contains("not found"));
    }
}
