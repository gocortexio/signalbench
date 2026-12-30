// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the signalbench process sets for itself, and so for every command a
//! technique starts, before anything runs (`harden`, called by main.rs):
//!
//! * umask 077: a file a technique or its child creates without saying a
//!   mode -- `tar` of collected credentials, `dd` of process memory,
//!   `strace -o` -- is readable by its owner only, from its first byte
//!   (v1.10 safety review S7, S8).  The commands a cleanup starts, and a
//!   chain's next process, get the umask signalbench was started with: they
//!   put the system back, and may restart a daemon that would keep ours.
//! * PATH, as root: only absolute directories that root alone can change.
//!   A technique starts its tools by name.
//! * HOME, when it is not set (a systemd service, such as a Voltron client's):
//!   the home /etc/passwd gives the user signalbench runs as.  The techniques
//!   that look there took /tmp for it, where any local user makes the files.

use super::workdir::{has_access_acl, others_may_write};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

/// The umask signalbench was started with; -1 until `harden` changed it.
static ORIGINAL_UMASK: AtomicI32 = AtomicI32::new(-1);

const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The home directory `passwd` (the text of /etc/passwd) gives `uid`.
pub fn home_in(passwd: &str, uid: u32) -> Option<PathBuf> {
    passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() >= 7 && f[2] == uid.to_string())
        .map(|f| PathBuf::from(f[5]))
        .filter(|home| home.is_absolute())
}

/// Set the process up (see the module docs).  Returns a line for each PATH
/// directory dropped, for the log.
pub fn harden() -> Vec<String> {
    // SAFETY: umask always succeeds and only changes this process.
    let before = unsafe { libc::umask(0o077) };
    ORIGINAL_UMASK.store(before as i32, Ordering::SeqCst);
    let euid = unsafe { libc::geteuid() };
    if std::env::var_os("HOME").is_none_or(|h| h.is_empty()) {
        if let Some(home) = std::fs::read_to_string("/etc/passwd").ok().and_then(|p| home_in(&p, euid)) {
            std::env::set_var("HOME", home);
        }
    }
    if euid != 0 {
        return Vec::new();
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let (kept, dropped) = trusted_path(&path, 0);
    if !dropped.is_empty() || path.is_empty() {
        std::env::set_var("PATH", &kept);
    }
    dropped
}

/// In a child, between fork and exec: the umask signalbench was started
/// with.  Async-signal-safe.
pub fn restore_umask() {
    let before = ORIGINAL_UMASK.load(Ordering::SeqCst);
    if before >= 0 {
        // SAFETY: as in `harden`.
        unsafe { libc::umask(before as libc::mode_t) };
    }
}

/// Why `uid` cannot trust the programs in `dir` (None: it can).  Resolved
/// first, then it and every directory above it must be `uid`'s or root's and
/// not writable by anyone else (the sticky bit does not help here: a
/// directory to be made in one can be anyone's, but this one exists).
fn untrusted(dir: &Path, uid: u32) -> Option<String> {
    if !dir.is_absolute() {
        return Some("not an absolute path".into());
    }
    let real = match std::fs::canonicalize(dir) {
        Ok(real) => real,
        Err(e) => return Some(e.to_string()),
    };
    // The directories a symlink on the way lies in count as well.
    for path in dir.ancestors().chain(real.ancestors()) {
        let Ok(link) = std::fs::symlink_metadata(path) else {
            return Some(format!("{} cannot be read", path.display()));
        };
        let of_another = link.uid() != 0 && link.uid() != uid;
        let is_the_dir = path == dir || path == real;
        let open = link.is_dir()
            // group root's write bit is root's, unless it is an ACL's mask; a
            // sticky directory above lets no one else rename what is in it
            && others_may_write(link.mode(), link.gid(), &[0], || has_access_acl(path))
            && (is_the_dir || link.mode() & 0o1000 == 0);
        if of_another || open {
            return Some(format!("another user can change {}", path.display()));
        }
    }
    None
}

/// `path` without the directories `uid` cannot trust, and a line for each
/// one dropped.  With none left, the system's own default.
fn trusted_path(path: &OsStr, uid: u32) -> (OsString, Vec<String>) {
    let mut kept: Vec<PathBuf> = Vec::new();
    let mut dropped = Vec::new();
    for dir in std::env::split_paths(path) {
        // A directory that is not there finds nothing; dropped without a
        // word, as it could be made later.
        if dir.is_absolute() && std::fs::symlink_metadata(&dir).is_err() {
            continue;
        }
        match untrusted(&dir, uid) {
            None => kept.push(dir),
            Some(why) => dropped.push(format!(
                "PATH: '{}' is not used: {why}",
                String::from_utf8_lossy(dir.as_os_str().as_bytes())
            )),
        }
    }
    if kept.is_empty() {
        return (DEFAULT_PATH.into(), dropped);
    }
    (std::env::join_paths(kept).unwrap_or_else(|_| DEFAULT_PATH.into()), dropped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_home_not_set_is_the_one_in_passwd() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\nsvc:x:990:990::nonexistent:/bin/false\nbad\nu:x:1000:1000::/home/u:/bin/sh\n";
        assert_eq!(home_in(passwd, 0), Some(PathBuf::from("/root")));
        assert_eq!(home_in(passwd, 1000), Some(PathBuf::from("/home/u")));
        assert_eq!(home_in(passwd, 990), None, "not an absolute path");
        assert_eq!(home_in(passwd, 5), None);
    }

    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// S3's class at the source: a directory another user can write to, or
    /// one that is not absolute, never stays in root's PATH.
    #[test]
    fn only_directories_nobody_else_can_change_stay_in_path() {
        let uid = unsafe { libc::geteuid() };
        let temp = tempfile::tempdir().unwrap();
        let make = |name: &str, mode: u32| {
            let d = temp.path().join(name);
            fs::create_dir(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(mode)).unwrap();
            d
        };
        let good = make("good", 0o755);
        let open = make("open", 0o777);
        let sticky = make("sticky", 0o1777);
        let parent = make("parent", 0o777);
        let below = parent.join("bin");
        fs::create_dir(&below).unwrap();
        let path = std::env::join_paths([
            Path::new("."),
            Path::new(""),
            &open,
            &sticky,
            &below,
            &temp.path().join("missing"),
            &good,
            Path::new("/usr/bin"),
        ])
        .unwrap();
        let (kept, dropped) = trusted_path(&path, uid);
        let kept: Vec<PathBuf> = std::env::split_paths(&kept).collect();
        assert_eq!(kept, [good.as_path(), Path::new("/usr/bin")], "{dropped:?}");
        assert_eq!(dropped.len(), 5, "{dropped:?}");
        // Nothing left: the default, never an empty PATH (the current
        // directory to execvp).
        let (kept, _) = trusted_path(open.as_os_str(), uid);
        assert_eq!(kept, DEFAULT_PATH);
        assert_eq!(trusted_path(OsStr::new(""), uid).0, DEFAULT_PATH);
        // A directory of the caller's own is another user's to root.
        if uid != 0 {
            let other = trusted_path(good.as_os_str(), 0);
            assert_eq!(other.0, DEFAULT_PATH, "{:?}", other.1);
        }
    }
}
