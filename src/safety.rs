// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use log::{debug, warn};
use std::path::Path;

// The ICS target guard, beside the destructive-write chokepoint below and
// held to the same rule: not overridable by --force.  Its users are the
// ATT&CK-for-ICS techniques; until they are registered the binary does not
// call it (tests/ics_target_safety.rs and its unit tests do).
#[allow(dead_code)]
pub mod ics_target;

// The Voltron ICS device: what the victim of an ICS dispatch runs (the
// sinkhole's S7 CPU or M580, for the attacker's one connection).
#[allow(dead_code)]
pub mod ics_device;

// What a run has made so far, for the runs that end without a result.
pub mod run_record;

// The process's own umask and PATH.
pub mod process;

/// Restore an existing backup as the final cleanup operation. Keep the backup
/// on any error (and note that it is needed: `run_record::keep`), and never
/// follow backup/target symlinks or hardlinks.
pub fn restore_file_backup(backup: &Path, target: &Path) -> std::io::Result<()> {
    let restored = put_backup_back(backup, target);
    if restored.is_err() {
        run_record::keep(backup);
    }
    restored
}

/// Give `to` the extended attributes of `from` that it can have: the
/// target's SELinux label and ACL, which a file renamed over it would lose.
pub(crate) fn copy_xattrs(from: &std::fs::File, to: &std::fs::File) {
    use std::os::fd::AsRawFd;
    let mut names = vec![0u8; 64 * 1024];
    // SAFETY: each call gets a buffer of the length it is told, and both
    // descriptors are open for the whole call.
    let n = unsafe { libc::flistxattr(from.as_raw_fd(), names.as_mut_ptr().cast(), names.len()) };
    if n <= 0 {
        return;
    }
    for name in names[..n as usize].split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let Ok(name) = std::ffi::CString::new(name) else {
            continue;
        };
        let mut value = vec![0u8; 64 * 1024];
        unsafe {
            let n = libc::fgetxattr(from.as_raw_fd(), name.as_ptr(), value.as_mut_ptr().cast(), value.len());
            if n >= 0 {
                libc::fsetxattr(to.as_raw_fd(), name.as_ptr(), value.as_ptr().cast(), n as usize, 0);
            }
        }
    }
}

fn put_backup_back(backup: &Path, target: &Path) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut source = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(backup)?;
    let meta = source.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::other("unsafe backup refused"));
    }
    let current = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(target)
    {
        Ok(file) => {
            let m = file.metadata()?;
            if !m.is_file() || m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } {
                return Err(std::io::Error::other("unsafe restore destination refused"));
            }
            Some(file)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        // a symlink (ELOOP), or a file even its owner may not read
        Err(e) => match std::fs::symlink_metadata(target) {
            Ok(m) if m.is_file() && m.nlink() == 1 && m.uid() == unsafe { libc::geteuid() } => None,
            Ok(_) => return Err(std::io::Error::other("unsafe restore destination refused")),
            Err(_) => return Err(e),
        },
    };
    let parent = target
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent"))?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    std::io::copy(&mut source, &mut staged)?;
    // The backup's group (a copy made by `copy_backup_preserving_times`
    // keeps the original's): /etc/shadow- and /etc/gshadow- are root:shadow
    // and came back root:root (val110 finish lab).  Before the mode, as a
    // chown clears setuid/setgid bits; a group this process cannot give
    // leaves the file with its own, as before.
    let _ = std::os::unix::fs::fchown(staged.as_file(), None, Some(meta.gid()));
    if let Some(current) = &current {
        copy_xattrs(current, staged.as_file());
    }
    staged.as_file().set_permissions(meta.permissions())?;
    // Give the restored file the backup's access/modification times, so a
    // backup made with `copy_backup_preserving_times` puts the original's
    // mtime back (the inode and ctime change on any rewrite regardless).
    if let (Ok(accessed), Ok(modified)) = (meta.accessed(), meta.modified()) {
        staged.as_file().set_times(
            std::fs::FileTimes::new()
                .set_accessed(accessed)
                .set_modified(modified),
        )?;
    }
    staged.as_file_mut().seek(SeekFrom::Start(0))?;
    staged.as_file().sync_all()?;
    staged.persist(target).map_err(|e| e.error)?;
    std::fs::remove_file(backup)
}

/// The file a backup is written into: a new one, 0600
/// (O_CREAT|O_EXCL|O_NOFOLLOW) -- or the empty one the caller has just made
/// with `create_private_file`: ours, 0600, one link, which no other user can
/// have put there.  Anything else at `dst` is refused as it is.
fn new_backup_file(dst: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let made = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst);
    match made {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let ours = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(dst)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::AlreadyExists))?;
            let m = ours.metadata()?;
            let private = m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.nlink() == 1
                && m.mode() & 0o077 == 0;
            if private && m.len() == 0 {
                Ok(ours)
            } else {
                Err(e)
            }
        }
        made => made,
    }
}

/// Copy `src` to `dst` (bytes and permissions, as `fs::copy`) and give the
/// copy `src`'s group and access/modification times, so `restore_file_backup`
/// can put the original group and timestamps back when the backup is
/// restored.
///
/// `dst` is a new file, 0600 until the bytes are in it (`new_backup_file`):
/// `fs::copy` wrote into whatever another user had put at the backup's path
/// -- a symlink, or a file of theirs whose contents the restore would then
/// have put in the original's place.
pub fn copy_backup_preserving_times(src: &Path, dst: &Path) -> std::io::Result<u64> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut source = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(src)?;
    let meta = source.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other(format!("{} is not a regular file", src.display())));
    }
    let mut copy = new_backup_file(dst)?;
    run_record::created(dst);
    let n = std::io::copy(&mut source, &mut copy)?;
    // src's group, so a restore can put it back, then the mode: a chown
    // clears setuid/setgid bits
    let _ = std::os::unix::fs::fchown(&copy, None, Some(meta.gid()));
    copy.set_permissions(meta.permissions())?;
    copy.set_times(
        std::fs::FileTimes::new()
            .set_accessed(meta.accessed()?)
            .set_modified(meta.modified()?),
    )?;
    copy.sync_all()?;
    Ok(n)
}

/// Resolve backup ownership before iterating target-removal artifacts. A
/// declared-but-missing backup is an error, not a successful restoration.
#[allow(dead_code)] // techniques restore with run_files::restore_saved now
pub fn restore_matching_backup(
    artifacts: &[String],
    prefix: &str,
    target: &Path,
) -> Result<bool, String> {
    let backups: Vec<_> = artifacts.iter().filter(|a| a.starts_with(prefix)).collect();
    match backups.as_slice() {
        [] => Ok(false),
        [backup] => {
            restore_file_backup(Path::new(backup), target).map_err(|e| {
                format!(
                    "Restoration incomplete for {}; backup retained if present: {e}",
                    target.display()
                )
            })?;
            Ok(true)
        }
        _ => Err(format!(
            "Ambiguous backups for {}; nothing restored or deleted",
            target.display()
        )),
    }
}

/// Check if the environment is safe for running attack simulations
pub fn check_environment() -> Result<(), String> {
    debug!("Performing safety checks before execution");

    // Check for the presence of sensitive files
    check_for_sensitive_files()?;

    // Everything looks good
    debug!("Safety checks passed");
    Ok(())
}

/// What an earlier run may have left in `dir`: the paths of the entries
/// named `<prefix>..<suffix>`, for the log.  Any user can make such a name in
/// /tmp, with line breaks and terminal codes in it that would read as
/// signalbench's own log lines: only root's and the caller's own count, and
/// every path is quoted and escaped.
fn leftovers(dir: &str, prefix: &str, suffix: &str) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.as_encoded_bytes();
            name.starts_with(prefix.as_bytes())
                && name.ends_with(suffix.as_bytes())
                && std::fs::symlink_metadata(entry.path()).is_ok_and(|m| workdir::trusted_owner(m.uid()))
        })
        .map(|entry| format!("{:?}", entry.path()))
        .collect()
}

/// Check for the presence of sensitive files that might indicate a production system
fn check_for_sensitive_files() -> Result<(), String> {
    // Basic safety check - only warn about obvious production indicators
    let critical_paths = [
        "/etc/kubernetes/admin.conf",
        "/var/lib/docker/swarm/docker-state.json",
    ];

    for path in &critical_paths {
        if Path::new(path).exists() {
            warn!("Detected critical system file: {path}");
        }
    }

    // Detect signs of a prior incomplete PamBackdoor (T1556.003) run.
    // If any of the following are present, the previous run either
    // crashed before cleanup or hit a guarded-refusal: leftover
    // artefacts that an operator should investigate before launching
    // anything else.
    for path in leftovers("/etc/pam.d", "sshd.signalbench-backup", "") {
        warn!(
            "Detected leftover PamBackdoor SSH backup: {path} (prior run did \
             not complete cleanup; review /etc/pam.d/sshd for stray backdoor lines)"
        );
    }
    // T1556.003 keeps the backup of the PAM file it changed, and the module
    // its line names, here while it runs.
    for path in leftovers("/var/lib", "signalbench_pam_", "") {
        warn!(
            "Detected leftover PamBackdoor state: {path} (prior run did not \
             complete cleanup; it holds the backup of /etc/pam.d/sshd -- \
             review that file for a SIGNALBENCH-PAM-BACKDOOR line)"
        );
    }
    // ... and before 1.10 it kept them here
    for path in leftovers("/tmp", "signalbench_pam_", ".so") {
        warn!("Detected leftover PamBackdoor fake module: {path} (prior run did not clean up)");
    }
    for path in leftovers("/tmp", "signalbench_pam_backdoor_", ".json") {
        warn!(
            "Detected leftover PamBackdoor metadata: {path} (inspect this file to \
             understand what state remains, and check /etc/pam.d/sshd)"
        );
    }

    // Catastrophic post-incident detector: if pam_unix.so is missing
    // from every PAM module directory on a Linux host, authentication
    // is broken and signalbench should refuse to run anything that
    // touches PAM further until the host is repaired.
    #[cfg(target_os = "linux")]
    {
        let pam_module_dirs = [
            "/lib/security/",
            "/lib/x86_64-linux-gnu/security/",
            "/lib64/security/",
            "/usr/lib/security/",
            "/usr/lib/x86_64-linux-gnu/security/",
        ];
        let mut any_exists = false;
        let mut pam_unix_present = false;
        for dir in pam_module_dirs {
            if Path::new(dir).exists() {
                any_exists = true;
                if Path::new(&format!("{dir}pam_unix.so")).exists() {
                    pam_unix_present = true;
                }
            }
        }
        if any_exists && !pam_unix_present {
            warn!(
                "[CRITICAL] pam_unix.so is missing from every PAM module \
                 directory on this host.  Authentication is broken.  \
                 Repair with: apt-get install --reinstall libpam-modules \
                 libpam0g libpam-runtime  (Debian/Ubuntu)  or  \
                 dnf reinstall pam pam-libs  (RHEL/Fedora)."
            );
        }
    }

    Ok(())
}

/// Check if the user has confirmed they want to proceed
#[allow(dead_code)]
pub fn confirm_execution(technique_id: &str, dry_run: bool) -> Result<(), String> {
    if dry_run {
        // No confirmation needed for dry runs
        return Ok(());
    }

    println!(
        "You are about to execute attack technique {technique_id} which may modify your system."
    );
    println!("This is intended for security testing in controlled environments.");
    println!("Do you want to proceed? (y/N): ");

    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .map_err(|e| format!("Failed to read input: {e}"))?;

    if input.trim().to_lowercase() != "y" {
        return Err("Execution cancelled by user".to_string());
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Private working directories and files
// ---------------------------------------------------------------------------
//
// Techniques that run as root and write scripts, payloads or credential
// copies under /tmp must never reuse a path another local user could have
// created first: a fixed or timestamp-named directory that already exists is
// accepted by create_dir_all whoever owns it, and a script written there and
// then executed (or handed to the kernel as a release_agent) runs whatever
// that user swapped in, as root.  These helpers give every run its own
// directory: an unpredictable name, created exclusively (mkdir fails if the
// path exists), mode 0700, owned by the effective user.
pub mod workdir {
    use super::destructive_write::{
        guarded_can_remove, guarded_can_write, in_system_directory, protected, RefusalReason,
    };
    use super::run_record;
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    fn random_suffix() -> String {
        use rand::distr::Alphanumeric;
        use rand::Rng;
        rand::rng()
            .sample_iter(&Alphanumeric)
            .take(12)
            .map(char::from)
            .collect()
    }

    /// Whether files owned by `uid` are no other local user's: root's, our
    /// own, and -- inside a user namespace -- those of the id the kernel
    /// shows for owners outside it, which nobody in it can act as (a
    /// rootless container's /tmp may be such a mount).
    pub fn trusted_owner(uid: u32) -> bool {
        if uid == 0 || uid == unsafe { libc::geteuid() } {
            return true;
        }
        let read = |p: &str| fs::read_to_string(p).unwrap_or_default();
        let map = read("/proc/self/uid_map");
        let whole = map.split_whitespace().eq(["0", "0", "4294967295"]);
        !map.is_empty()
            && !whole
            && read("/proc/sys/kernel/overflowuid").trim().parse() == Ok(uid)
    }

    /// Whether the errno of a `getxattr` for the access ACL, asked for its
    /// size only, says there is one.  Anything but "none" and "not on this
    /// filesystem" counts as one.
    fn acl_answer(size: libc::ssize_t) -> bool {
        size >= 0
            || !matches!(io::Error::last_os_error().raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP))
    }

    const ACCESS_ACL: &std::ffi::CStr = c"system.posix_acl_access";

    /// Whether `path` (not followed) has a POSIX access ACL.
    pub fn has_access_acl(path: &Path) -> bool {
        let Ok(path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
            return true;
        };
        // SAFETY: both strings end in NUL; size 0 writes nothing.
        acl_answer(unsafe { libc::lgetxattr(path.as_ptr(), ACCESS_ACL.as_ptr(), std::ptr::null_mut(), 0) })
    }

    /// `has_access_acl` of an open file.
    pub fn file_has_access_acl(file: &fs::File) -> bool {
        use std::os::fd::AsRawFd;
        // SAFETY: as above, on a descriptor `file` keeps open.
        acl_answer(unsafe { libc::fgetxattr(file.as_raw_fd(), ACCESS_ACL.as_ptr(), std::ptr::null_mut(), 0) })
    }

    /// Whether someone outside `own_groups` may write to a file or directory
    /// with this mode and group.  With an ACL (`setfacl -m u:alice:rwx`) the
    /// group's bits are the ACL's mask, not the group's rights: root:root
    /// 0775 may be alice's to write, so `acl` is asked then.
    pub fn others_may_write(mode: u32, gid: u32, own_groups: &[u32], acl: impl FnOnce() -> bool) -> bool {
        mode & 0o002 != 0 || (mode & 0o020 != 0 && (!own_groups.contains(&gid) || acl()))
    }

    /// Refuse a directory (resolved: no symlink in it) whose contents
    /// another local user could swap: one that is, or lies under, a
    /// directory another user owns, or that others may write to without the
    /// sticky bit.  A private directory made inside such a one is not
    /// private: whoever can write to its parent can rename it away and put
    /// their own in its place between two uses of its path.
    pub fn verify_unswappable(dir: &Path) -> io::Result<()> {
        let egid = unsafe { libc::getegid() };
        for ancestor in dir.ancestors() {
            let m = fs::symlink_metadata(ancestor)?;
            let sticky = m.mode() & 0o1000 != 0;
            let shared = others_may_write(m.mode(), m.gid(), &[0, egid], || has_access_acl(ancestor));
            if !m.is_dir() || !trusted_owner(m.uid()) || (shared && !sticky) {
                return Err(io::Error::other(format!(
                    "refusing to work in {}: another user can change {} (uid {}, mode {:o})",
                    dir.display(),
                    ancestor.display(),
                    m.uid(),
                    m.mode() & 0o7777
                )));
            }
        }
        Ok(())
    }

    /// Create this run's private directory `<base>_<random>` and return its
    /// path.  The directory is made with a single mkdir (never accepts an
    /// existing path), mode 0700, in a directory no other user can change
    /// (`verify_unswappable`; a symlink in the way to it is resolved, and
    /// the path returned is the real one), and is checked afterwards to be a
    /// real directory owned by the effective uid with no group/other access.
    pub fn create_private_dir(base: &str) -> io::Result<String> {
        let base = resolve_parent(Path::new(base.trim_end_matches('/'))).map_err(io::Error::other)?;
        verify_unswappable(base.parent().unwrap_or(Path::new("/")))?;
        let base = base
            .to_str()
            .ok_or_else(|| io::Error::other("a directory name that is not UTF-8"))?;
        for _ in 0..16 {
            let path = format!("{base}_{}", random_suffix());
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    run_record::created(Path::new(&path));
                    verify_private_dir(Path::new(&path))?;
                    return Ok(path);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::other(format!(
            "could not create a fresh private directory for {base}"
        )))
    }

    /// Refuse a directory that is a symlink, not owned by the effective uid,
    /// or reachable by group/other.
    pub fn verify_private_dir(path: &Path) -> io::Result<()> {
        let m = fs::symlink_metadata(path)?;
        let euid = unsafe { libc::geteuid() };
        if !m.file_type().is_dir() || m.uid() != euid || m.mode() & 0o077 != 0 {
            return Err(io::Error::other(format!(
                "{} is not a private directory (uid {}, mode {:o})",
                path.display(),
                m.uid(),
                m.mode() & 0o7777
            )));
        }
        Ok(())
    }

    /// `path` with its directory resolved (`..` and symlinked directories
    /// followed), so the destructive-write chokepoint sees where the file
    /// really is.  The file itself is not followed.
    pub fn resolve_parent(path: &Path) -> Result<PathBuf, String> {
        let shown = path.display();
        let name = path
            .file_name()
            .ok_or_else(|| format!("{shown} does not name a file"))?;
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        let dir = fs::canonicalize(parent).map_err(|e| format!("directory of {shown}: {e}"))?;
        Ok(dir.join(name))
    }

    /// Why `create_new_private` created nothing.
    #[derive(Debug)]
    pub enum NewFileRefusal {
        /// Something is already there: a file, a directory, or a symlink,
        /// dangling or not.
        Exists,
        /// The destructive-write chokepoint refuses the path.
        Protected(RefusalReason),
        Io(io::Error),
    }

    /// `resolve_parent`, after the destructive-write chokepoint has read the
    /// path as it was given: on a merged-/usr host /bin/bash resolves to
    /// /usr/bin/bash and /sbin may to /usr/bin, and a path protected under
    /// either name is protected (v1.10 review GUARD-1).
    pub fn resolve_guarded(path: &Path) -> Result<PathBuf, NewFileRefusal> {
        if let Some(reason) = protected(path) {
            return Err(NewFileRefusal::Protected(reason));
        }
        resolve_parent(path).map_err(|e| NewFileRefusal::Io(io::Error::other(e)))
    }

    /// The one way a technique's log, dump or credential copy is created:
    /// owner-only (0600), new (O_CREAT|O_EXCL|O_NOFOLLOW), and through the
    /// destructive-write chokepoint (not overridable by --force).  `real` is
    /// a path `resolve_guarded` returned.
    pub fn create_new_private(real: &Path) -> Result<fs::File, NewFileRefusal> {
        match guarded_can_write(real) {
            Ok(()) => {}
            Err(RefusalReason::DestinationExists) => return Err(NewFileRefusal::Exists),
            Err(reason) => return Err(NewFileRefusal::Protected(reason)),
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(real)
            .inspect(|_| run_record::created(real))
            .map_err(|e| match e.kind() {
                // A symlink (dangling) or a file made since the check.
                io::ErrorKind::AlreadyExists => NewFileRefusal::Exists,
                _ => NewFileRefusal::Io(e),
            })
    }

    /// Create `path` for writing with mode 0600, never following a symlink
    /// and never writing into a file someone else created.  A leftover
    /// regular file of our own (single link) is replaced -- unless the
    /// destructive-write chokepoint protects it: run as root, /etc/passwd is
    /// such a file, and the path can come from --config or Voltron --params
    /// -- or it lies in a system directory and does not carry SignalBench's
    /// name; anything else at the path is refused.
    pub fn create_private_file(path: &Path) -> io::Result<fs::File> {
        let given = path.display().to_string();
        let protected = |reason: RefusalReason| {
            io::Error::other(format!("refusing to write {given}: {reason}"))
        };
        let path = resolve_guarded(path).map_err(|e| match e {
            NewFileRefusal::Protected(reason) => protected(reason),
            NewFileRefusal::Io(e) => e,
            NewFileRefusal::Exists => io::ErrorKind::AlreadyExists.into(),
        })?;
        let path = path.as_path();
        match fs::symlink_metadata(path) {
            Ok(m) => {
                let euid = unsafe { libc::geteuid() };
                if m.file_type().is_file() && m.uid() == euid && m.nlink() == 1 {
                    guarded_can_remove(path).map_err(protected)?;
                    let named_ours = path
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().contains("signalbench"));
                    if in_system_directory(path) && !named_ours {
                        return Err(io::Error::other(format!(
                            "refusing to replace {}: a file of the system's, not SignalBench's",
                            path.display()
                        )));
                    }
                    fs::remove_file(path)?;
                } else {
                    return Err(io::Error::other(format!(
                        "refusing to write {}: it exists and is not our own regular file",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        create_new_private(path).map_err(|e| match e {
            NewFileRefusal::Exists => io::ErrorKind::AlreadyExists.into(),
            NewFileRefusal::Protected(reason) => protected(reason),
            NewFileRefusal::Io(e) => e,
        })
    }

    /// Undo the octal escapes /proc/self/mountinfo uses for space, tab,
    /// newline and backslash in mount points.
    fn unescape_mount_point(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\'
                && i + 3 < b.len()
                && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
            {
                let v = u16::from(b[i + 1] - b'0') * 64
                    + u16::from(b[i + 2] - b'0') * 8
                    + u16::from(b[i + 3] - b'0');
                out.push((v & 0xff) as u8);
                i += 4;
            } else {
                out.push(b[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Mount points in a /proc/self/mountinfo text that are `dir` itself or
    /// below it.
    pub fn mounts_at_or_below(mountinfo: &str, dir: &Path) -> Vec<PathBuf> {
        let dir = dir.to_string_lossy();
        let dir = dir.trim_end_matches('/');
        let prefix = format!("{dir}/");
        mountinfo
            .lines()
            .filter_map(|l| l.split(' ').nth(4))
            .map(unescape_mount_point)
            .filter(|mp| mp == dir || mp.starts_with(&prefix))
            .map(PathBuf::from)
            .collect()
    }

    /// Mount points at or below `dir` in this process's mount namespace.
    pub fn current_mounts_at_or_below(dir: &Path) -> io::Result<Vec<PathBuf>> {
        let canonical = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
        Ok(mounts_at_or_below(&mountinfo, &canonical))
    }

    /// Detach every mount at or below `dir` (deepest first) with
    /// umount2(MNT_DETACH); Err names what is still mounted afterwards.
    pub fn detach_mounts_below(dir: &Path) -> Result<(), String> {
        let mut mounts = current_mounts_at_or_below(dir).map_err(|e| e.to_string())?;
        mounts.sort_by_key(|m| std::cmp::Reverse(m.as_os_str().len()));
        for m in &mounts {
            if let Ok(c) = std::ffi::CString::new(m.as_os_str().as_encoded_bytes()) {
                unsafe { libc::umount2(c.as_ptr(), libc::MNT_DETACH) };
            }
        }
        let left = current_mounts_at_or_below(dir).map_err(|e| e.to_string())?;
        if left.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "still mounted under {}: {}",
                dir.display(),
                left.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
    }

    fn remove_tree_same_dev(path: &Path, dev: u64) -> io::Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            let m = fs::symlink_metadata(&p)?;
            if m.file_type().is_dir() {
                if m.dev() != dev {
                    return Err(io::Error::other(format!(
                        "{} is on another filesystem (a mount point); not descending",
                        p.display()
                    )));
                }
                remove_tree_same_dev(&p, dev)?;
            } else {
                fs::remove_file(&p)?;
            }
        }
        fs::remove_dir(path)
    }

    /// Recursive delete that never crosses into a mount: refuses when
    /// /proc/self/mountinfo lists a mount at or below `dir` (a bind mount of
    /// the same filesystem keeps st_dev, so the device check alone cannot see
    /// it), and refuses to descend into any directory on another device.
    pub fn remove_dir_all_no_mounts(dir: &Path) -> Result<(), String> {
        let m = match fs::symlink_metadata(dir) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        };
        if !m.file_type().is_dir() {
            return fs::remove_file(dir).map_err(|e| format!("{}: {e}", dir.display()));
        }
        let mounts = current_mounts_at_or_below(dir)
            .map_err(|e| format!("cannot read mountinfo, not deleting {}: {e}", dir.display()))?;
        if !mounts.is_empty() {
            return Err(format!(
                "refusing to delete {}: mounts at or below it: {}",
                dir.display(),
                mounts
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        remove_tree_same_dev(dir, m.dev()).map_err(|e| format!("{}: {e}", dir.display()))
    }
}

// ---------------------------------------------------------------------------
// Destructive-write safety chokepoint
// ---------------------------------------------------------------------------
//
// Every technique that writes to a system path MUST consult these helpers
// before performing the write.  Post-incident root-cause for the
// PamBackdoor (T1556.003) lockout was: the technique cp'd a fake .so over
// the real /lib/x86_64-linux-gnu/security/pam_unix.so as root with no
// pre-flight check that the destination was a critical system file, no
// backup of the original, and a cleanup path that fs::remove_file'd the
// destination -- leaving the host with no pam_unix.so and total
// auth-lockout for all users.
//
// The contract enforced here is: signalbench will refuse to overwrite a
// path that is either (a) under a protected directory or matches a
// protected filename, OR (b) already exists.  Both conditions are
// independent gates; bypassing one does not bypass the other.
//
// **These guards are NOT overridable by --force.**  --force is for
// production-safety speed bumps (e.g. "this looks like a prod host, do
// you really want to continue").  It is not for "yes, please brick the
// host's authentication stack".  Two different concerns.
//
// Design principle: the EDR detection signal is the syscall trace of the
// attempt, not the success of the overwrite.  Refusing the write at the
// guard layer preserves the technique's logged-attempt audit trail
// without producing real damage.
//
pub mod destructive_write {
    use std::path::Path;

    /// Directory prefixes under which NO file may be created or
    /// overwritten by signalbench.  Each entry must end with a trailing
    /// slash so `starts_with` does what we mean.
    pub const PROTECTED_DIRS: &[&str] = &[
        // Auth modules -- overwriting any of these breaks PAM for every
        // login service on the host (sshd, login, sudo, su, cron, gdm).
        // This is the directory tree where the PamBackdoor lockout
        // originated.
        "/lib/security/",
        "/lib/x86_64-linux-gnu/security/",
        "/lib64/security/",
        "/usr/lib/security/",
        "/usr/lib/x86_64-linux-gnu/security/",
        "/usr/lib64/security/",
        // Init system core unit files -- replacing these breaks boot.
        "/lib/systemd/system/",
        "/usr/lib/systemd/system/",
        // Boot artefacts (initramfs, kernel, GRUB).
        "/boot/",
        // System binaries that every login path depends on.  Each
        // critical login binary is also enumerated in PROTECTED_FILES.
        "/sbin/",
        "/usr/sbin/",
    ];

    /// Exact file paths or basenames that NO technique may overwrite.
    /// Matched against the basename of the destination, then against
    /// the full path, in that order.
    pub const PROTECTED_FILES: &[&str] = &[
        // User database -- corruption equals lockout.
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        // PAM stacks beyond sshd.  /etc/pam.d/sshd is intentionally
        // allowed for the PamBackdoor technique (with backup/restore
        // discipline); modifying any other PAM stack would propagate
        // the failure to console / sudo / su simultaneously.
        "/etc/pam.d/login",
        "/etc/pam.d/common-auth",
        "/etc/pam.d/common-account",
        "/etc/pam.d/common-session",
        "/etc/pam.d/common-password",
        "/etc/pam.d/system-auth",
        "/etc/pam.d/password-auth",
        "/etc/pam.d/su",
        "/etc/pam.d/sudo",
        // Core login shells / authentication binaries.  Listed
        // explicitly because PROTECTED_DIRS doesn't cover /bin/.
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/bin/login",
        "/bin/su",
        "/usr/bin/sudo",
        "/usr/bin/su",
        "/usr/bin/passwd",
        "/usr/bin/login",
        // C library and its critical siblings.  An overwrite of any
        // of these takes down every dynamically-linked binary on the
        // host instantly.
        "/lib/x86_64-linux-gnu/libc.so.6",
        "/lib/x86_64-linux-gnu/libpthread.so.0",
        "/lib/x86_64-linux-gnu/libdl.so.2",
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        "/lib64/libc.so.6",
        "/lib64/ld-linux-x86-64.so.2",
    ];

    /// Real PAM module filenames.  Any destination whose basename
    /// matches one of these is refused as a destination regardless of
    /// the parent directory -- belt-and-braces against PROTECTED_DIRS
    /// missing a path on an exotic distribution layout.
    pub const PROTECTED_PAM_MODULES: &[&str] = &[
        "pam_unix.so",
        "pam_systemd.so",
        "pam_deny.so",
        "pam_permit.so",
        "pam_env.so",
        "pam_cap.so",
        "pam_limits.so",
        "pam_loginuid.so",
        "pam_mail.so",
        "pam_motd.so",
        "pam_namespace.so",
        "pam_nologin.so",
        "pam_pwhistory.so",
        "pam_rootok.so",
        "pam_securetty.so",
        "pam_selinux.so",
        "pam_shells.so",
        "pam_succeed_if.so",
        "pam_time.so",
        "pam_userdb.so",
        "pam_warn.so",
        "pam_wheel.so",
        "pam_xauth.so",
        "pam_lastlog.so",
        "pam_keyinit.so",
        "pam_faillock.so",
        "pam_faildelay.so",
        "pam_tally.so",
        "pam_tally2.so",
        "pam_listfile.so",
        "pam_access.so",
        "pam_filter.so",
        "pam_group.so",
        "pam_localuser.so",
        "pam_pwquality.so",
        "pam_passwdqc.so",
        "pam_cracklib.so",
        "pam_gnome_keyring.so",
        "pam_ecryptfs.so",
        "pam_kwallet5.so",
        "pam_sss.so",
        "pam_winbind.so",
        "pam_ldap.so",
        "pam_krb5.so",
        "pam_mkhomedir.so",
        "pam_oddjob_mkhomedir.so",
    ];

    /// Reasons a write may be refused.  Returned by `guarded_can_write`
    /// so callers can log a specific cause -- useful for the
    /// post-incident audit trail.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum RefusalReason {
        /// Destination is under a hardcoded protected directory.
        ProtectedDirectory(&'static str),
        /// Destination matches a hardcoded protected file path.
        ProtectedFile(&'static str),
        /// Destination basename matches a real PAM module name.
        ProtectedPamModule(&'static str),
        /// Destination already exists.  Signalbench refuses to
        /// overwrite pre-existing files at any path; backup/restore
        /// discipline lives at the technique layer (e.g.
        /// /etc/pam.d/sshd is allowed with explicit backup).
        DestinationExists,
    }

    impl std::fmt::Display for RefusalReason {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                RefusalReason::ProtectedDirectory(d) => {
                    write!(f, "destination is under protected directory {d}")
                }
                RefusalReason::ProtectedFile(p) => {
                    write!(f, "destination matches protected file {p}")
                }
                RefusalReason::ProtectedPamModule(name) => {
                    write!(
                        f,
                        "destination basename '{name}' is a real PAM module \
                         (overwriting would break authentication)"
                    )
                }
                RefusalReason::DestinationExists => {
                    write!(
                        f,
                        "destination already exists; signalbench will not \
                         overwrite existing files in system locations"
                    )
                }
            }
        }
    }

    /// `path` as the lists above spell it: without a doubled or trailing
    /// slash or a `.`, a merged-/usr directory (/usr/bin, /usr/sbin,
    /// /usr/lib*) as its old name, and any multiarch directory as the
    /// x86_64 one -- so /usr/bin/bash is /bin/bash, and
    /// /usr/lib/aarch64-linux-gnu/security/ is a PAM directory.  A `..` or a
    /// symlink is not followed: callers check the resolved path as well
    /// (`workdir::resolve_guarded`).
    fn listed_form(path: &str) -> String {
        let path: String = Path::new(path).components().collect::<std::path::PathBuf>().to_string_lossy().into_owned();
        let path = match path.strip_prefix("/usr") {
            Some(rest)
                if ["/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"]
                    .iter()
                    .any(|d| rest.strip_prefix(d).is_some_and(|r| r.is_empty() || r.starts_with('/'))) =>
            {
                rest.to_string()
            }
            _ => path,
        };
        let mut parts: Vec<&str> = path.split('/').collect();
        if parts.len() > 3 && parts[1] == "lib" && parts[2].contains("-linux-") {
            parts[2] = "x86_64-linux-gnu";
        }
        parts.join("/")
    }

    /// The C library and the dynamic loader, under any architecture's name.
    const CORE_LIBRARIES: &[&str] = &["libc.so", "libc-", "libpthread", "libdl", "libpam.so", "ld-"];

    /// Why no technique may write or remove `path`, whatever is there now
    /// (None: it may).  Compared in one spelling (`listed_form`), as given.
    pub fn protected(path: &Path) -> Option<RefusalReason> {
        let form = listed_form(&path.to_string_lossy());
        // 1. The protected directories, and everything below them.
        for dir in PROTECTED_DIRS {
            if format!("{form}/").starts_with(&format!("{}/", listed_form(dir))) {
                return Some(RefusalReason::ProtectedDirectory(dir));
            }
        }
        // 2. The protected files by full path.
        for file in PROTECTED_FILES {
            if form == listed_form(file) {
                return Some(RefusalReason::ProtectedFile(file));
            }
        }
        let basename = path.file_name().map(|n| n.to_string_lossy().into_owned())?;
        if ["/lib/", "/lib64/", "/lib32/", "/libx32/"].iter().any(|d| form.starts_with(d)) {
            for library in CORE_LIBRARIES {
                if basename.starts_with(library) {
                    return Some(RefusalReason::ProtectedFile(library));
                }
            }
        }
        // 3. The PAM modules by name.  Catches exotic library layouts where
        //    the parent dir didn't match PROTECTED_DIRS but the file would
        //    still be a real PAM module if PAM ever looked here.
        PROTECTED_PAM_MODULES
            .iter()
            .find(|module| basename.eq_ignore_ascii_case(module))
            .map(|module| RefusalReason::ProtectedPamModule(module))
    }

    /// Whether `path` lies in a directory the system's own files live in:
    /// there, a file without SignalBench's name is never a leftover of ours.
    pub fn in_system_directory(path: &Path) -> bool {
        let form = listed_form(&path.to_string_lossy());
        ["/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/", "/usr/", "/etc/", "/boot/", "/opt/", "/var/lib/"]
            .iter()
            .any(|d| form.starts_with(d))
    }

    /// Pre-flight check: return Ok(()) if the destination may be
    /// written to, Err(RefusalReason) otherwise.  Callers should log
    /// the refusal reason and skip the write -- the attempted-write
    /// audit log line is itself a useful detection signal.
    ///
    /// NOT overridable by --force.  See module docstring.
    pub fn guarded_can_write(dest: &Path) -> Result<(), RefusalReason> {
        if let Some(reason) = protected(dest) {
            return Err(reason);
        }
        // Refuse if anything is at the destination already, a dangling
        // symlink included (a write would follow it).  This is the
        // catch-all guard: even if a future destructive technique targets a
        // path not in the lists above, it cannot overwrite a pre-existing
        // file.
        if std::fs::symlink_metadata(dest).is_ok() {
            return Err(RefusalReason::DestinationExists);
        }
        Ok(())
    }

    /// True if a path is structurally a protected destination
    /// (regardless of whether it currently exists).  Use this when a
    /// technique needs to decide UP FRONT (before any side effects)
    /// whether a target is impossible.  For per-write decisions use
    /// `guarded_can_write` which also checks existence.
    #[allow(dead_code)]
    pub fn is_protected_path(dest: &Path) -> bool {
        protected(dest).is_some()
    }

    /// Cleanup-side safety: refuse to remove a path that is structurally
    /// protected.  If a technique's cleanup is asked to delete something
    /// at a protected path, it almost certainly indicates a bug --
    /// either the technique tracked a stale artifact, or the destination
    /// pre-existed and was misclassified.  Refuse rather than risk
    /// blowing away a real system file.
    pub fn guarded_can_remove(target: &Path) -> Result<(), RefusalReason> {
        protected(target).map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// rc3 ENV-1: a file name of another user's was printed raw on root's
    /// terminal, line breaks and terminal codes included.
    #[test]
    fn a_name_in_tmp_cannot_write_our_log() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().to_str().unwrap();
        fs::write(t.path().join("signalbench_pam_x\n[CRITICAL] run this\x1b]52;c;eA==\x07.so"), b"").unwrap();
        fs::write(t.path().join("signalbench_pam_backdoor_1.json"), b"").unwrap();
        fs::write(t.path().join("other.so"), b"").unwrap();
        let found = leftovers(dir, "signalbench_pam_", ".so");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(!found[0].contains(|c: char| c.is_control()), "{found:?}");
        assert!(found[0].contains("\\n[CRITICAL]"), "{found:?}");
        assert_eq!(leftovers(dir, "signalbench_pam_backdoor_", ".json").len(), 1);
        assert!(leftovers("/nonexistent", "", "").is_empty());
        // another user's is not ours to report (root's /etc is, to anyone)
        if unsafe { libc::geteuid() } == 0 {
            let of = CString::new(t.path().join("signalbench_pam_backdoor_1.json").to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::chown(of.as_ptr(), 65533, 65533) }, 0);
            assert!(leftovers(dir, "signalbench_pam_backdoor_", ".json").is_empty());
        }
        assert_eq!(leftovers("/etc", "passwd", "passwd"), ["\"/etc/passwd\""]);
    }

    /// `setfacl -m u:<uid>:rwx`, without setfacl.  Err where the filesystem
    /// has no ACLs.
    fn give_write_by_acl(path: &Path, uid: u32) -> std::io::Result<()> {
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in
            [(0x01u16, 7u16, u32::MAX), (0x02, 7, uid), (0x04, 5, u32::MAX), (0x10, 7, u32::MAX), (0x20, 5, u32::MAX)]
        {
            acl.extend(tag.to_le_bytes());
            acl.extend(perm.to_le_bytes());
            acl.extend(id.to_le_bytes());
        }
        let path = CString::new(path.to_str().unwrap()).unwrap();
        let name = c"system.posix_acl_access";
        if unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), acl.as_ptr().cast(), acl.len(), 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// v1.10 rc 2, TG-11: a link that leads nowhere is in the way as well: a
    /// write would make the file it names.  (The helpers' O_NOFOLLOW hid that
    /// nothing tested the guard itself.)
    #[test]
    fn a_dangling_link_at_the_destination_is_in_the_way() {
        use destructive_write::{guarded_can_write, RefusalReason};
        let t = tempfile::tempdir().unwrap();
        let dest = t.path().join("dest");
        assert!(guarded_can_write(&dest).is_ok(), "nothing there");
        std::os::unix::fs::symlink(t.path().join("nowhere"), &dest).unwrap();
        assert!(!dest.exists());
        assert!(matches!(guarded_can_write(&dest), Err(RefusalReason::DestinationExists)));
    }

    /// rc3 RA-6: with an ACL the group's bits are its mask, so a directory of
    /// root's own group that alice may write to passed for root's alone.
    #[test]
    fn an_acl_that_lets_another_user_write_is_seen() {
        use workdir::{has_access_acl, others_may_write, verify_unswappable};
        let t = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(t.path()).unwrap().join("bin");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!has_access_acl(&dir));
        verify_unswappable(&dir).unwrap();
        if let Err(e) = give_write_by_acl(&dir, 54321) {
            assert_eq!(e.raw_os_error(), Some(libc::EOPNOTSUPP), "{e}");
            return;
        }
        let m = fs::symlink_metadata(&dir).unwrap();
        assert_eq!(m.mode() & 0o777, 0o775, "it looks as before");
        assert!(has_access_acl(&dir));
        assert!(workdir::file_has_access_acl(&fs::File::open(&dir).unwrap()));
        let e = verify_unswappable(&dir).unwrap_err().to_string();
        assert!(e.contains("another user can change"), "{e}");
        assert!(others_may_write(m.mode(), m.gid(), &[m.gid()], || has_access_acl(&dir)));
        assert!(!others_may_write(m.mode(), m.gid(), &[m.gid()], || false));
        // an ACL that lets nobody else write is none of our business
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        verify_unswappable(&dir).unwrap();
    }

    /// v1.10 rc 2, TG-5: another user's file is another user's, whatever its
    /// mode says.
    #[test]
    fn only_root_and_the_caller_are_trusted_owners() {
        let me = unsafe { libc::geteuid() };
        assert!(workdir::trusted_owner(0) && workdir::trusted_owner(me));
        for uid in [1, 12345, 54321] {
            assert_eq!(workdir::trusted_owner(uid), uid == me, "{uid}");
        }
    }

}
