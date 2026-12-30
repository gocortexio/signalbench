// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whose the hive's journal and the key file may be.
//!
//! A restarted hive sends what its journal holds to the clients, which run
//! it, mostly as root; and whoever has the key can dispatch any technique to
//! every one of them.  So neither is taken from, nor made in, a place where
//! another local user could change it.

use crate::safety::workdir::{has_access_acl, resolve_parent, trusted_owner};
use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The user `sudo` was run by, whose own files and directories root may use
/// here (`sudo signalbench voltron server` in a home directory).
fn caller() -> Option<u32> {
    // SAFETY: geteuid cannot fail and takes nothing.
    let root = unsafe { libc::geteuid() } == 0;
    std::env::var("SUDO_UID").ok().filter(|_| root)?.parse().ok()
}

/// Whether one of `bits` (as "others" have them) is anyone's but the
/// owner's.  A user's own group (its number the user's) is no one else; but
/// with an ACL the group's bits are its mask, whoever it names, so `acl` is
/// asked then (as `workdir::others_may_write` does).
fn given_away(uid: u32, gid: u32, mode: u32, bits: u32, acl: impl FnOnce() -> bool) -> bool {
    mode & bits != 0 || (mode & (bits << 3) != 0 && ((gid != 0 && gid != uid) || acl()))
}

/// Who else can change something with this owner and mode, if anyone can.
fn risk(
    (uid, gid, mode): (u32, u32, u32),
    acl: impl FnOnce() -> bool,
    trusted: impl Fn(u32) -> bool,
) -> Option<String> {
    if !trusted(uid) {
        Some(format!("it belongs to uid {uid}"))
    } else if given_away(uid, gid, mode, 0o002, acl) {
        Some(format!("others may write to it (mode {:o})", mode & 0o7777))
    } else {
        None
    }
}

fn trusted_uid(uid: u32) -> bool {
    trusted_owner(uid) || caller() == Some(uid)
}

/// `risk` of a file as it is; `acl` says whether it has an ACL.
pub fn file_risk(m: &Metadata, acl: impl FnOnce() -> bool) -> Option<String> {
    risk((m.uid(), m.gid(), m.mode()), acl, trusted_uid)
}

/// Whether anyone but the file's owner may read it.
pub fn others_can_read(m: &Metadata, acl: impl FnOnce() -> bool) -> bool {
    given_away(m.uid(), m.gid(), m.mode(), 0o004, acl)
}

/// Refuse a directory (resolved) in which another user could put or replace
/// a file, or which they could swap for another at any level.  In a sticky
/// one (/tmp) others cannot replace a file, but they can add one: `may_add`
/// says whether that is no harm.
pub fn only_ours(dir: &Path, may_add: bool) -> Result<(), String> {
    for (up, level) in dir.ancestors().enumerate() {
        let m = fs::symlink_metadata(level).map_err(|e| format!("{}: {e}", level.display()))?;
        let sticky = m.mode() & 0o1000 != 0 && (up > 0 || may_add);
        let why = match file_risk(&m, || has_access_acl(level)) {
            Some(_) if sticky && trusted_uid(m.uid()) => None,
            why => why,
        };
        if let Some(why) = why {
            return Err(format!("another user can change what is in {}: {why}", level.display()));
        }
    }
    Ok(())
}

/// The journal at `path` (resolved; there or not), if nobody else can have
/// planted or changed it.  SQLite reads the files beside it as well -- a
/// `-journal` is played back into the database, a `-wal` is part of it -- so
/// they are checked too, and nobody else may be able to add one.
pub fn journal(path: &Path) -> Result<PathBuf, String> {
    let refused = |why: String| {
        format!(
            "journal {} refused: {why}, and a restarted server sends what its journal holds to the clients, to be run \
             there. Start the server in a directory only you can write to, or name a journal in one with --journal",
            path.display()
        )
    };
    let real = resolve_parent(path).map_err(&refused)?;
    only_ours(real.parent().unwrap_or(Path::new("/")), false).map_err(&refused)?;
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut file = real.clone().into_os_string();
        file.push(suffix);
        let shown = Path::new(&file).display();
        match fs::symlink_metadata(&file) {
            Ok(m) if !m.is_file() => return Err(refused(format!("{shown} is not a regular file"))),
            Ok(m) => {
                if let Some(why) = file_risk(&m, || has_access_acl(Path::new(&file))) {
                    return Err(refused(format!("another user can change {shown}: {why}")));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(refused(format!("{shown}: {e}"))),
        }
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn only_an_owner_we_trust_and_nobody_else_may_change_it() {
        let ask = |uid, gid, mode, acl| risk((uid, gid, mode), || acl, |u| u == 0 || u == 1000).is_none();
        let safe = |uid, gid, mode| ask(uid, gid, mode, false);
        assert!(safe(0, 0, 0o100644) && safe(0, 0, 0o100664));
        // The caller's own, with a user's own group.
        assert!(safe(1000, 1000, 0o100600) && safe(1000, 1000, 0o100664));
        // Another user's, whatever its mode; a shared group's; anyone's.
        assert!(!safe(1001, 1001, 0o100600));
        assert!(!safe(0, 100, 0o100664) && !safe(1000, 100, 0o100660));
        assert!(!safe(0, 0, 0o100646) && !safe(0, 0, 0o100622));
        // setfacl -m u:alice:rw: the group's bits are the ACL's mask
        assert!(!ask(0, 0, 0o100664, true) && !ask(1000, 1000, 0o100660, true));
        assert!(ask(0, 0, 0o100644, true), "an ACL that lets nobody else write");
        let read = |uid, gid, mode| given_away(uid, gid, mode, 0o004, || false);
        assert!(read(0, 0, 0o644) && read(0, 100, 0o640));
        assert!(!read(0, 0, 0o640) && !read(1000, 1000, 0o640));
    }

    #[test]
    fn a_journal_another_user_could_plant_or_change_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let dir = fs::canonicalize(root.path()).unwrap().join("d");
        fs::create_dir(&dir).unwrap();
        let set = |p: &Path, mode| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        let db = dir.join("voltron.db");
        set(&dir, 0o700);
        assert_eq!(journal(&db).unwrap(), db);
        // A directory others can add a file to, sticky or not; one that they
        // could swap a level up.
        for mode in [0o777, 0o1777] {
            set(&dir, mode);
            let e = journal(&db).unwrap_err();
            assert!(e.contains("another user can change what is in") && e.contains("--journal"), "{e}");
        }
        set(&dir, 0o777);
        fs::create_dir(dir.join("in")).unwrap();
        assert!(journal(&dir.join("in/voltron.db")).is_err());
        set(&dir, 0o1777);
        assert!(journal(&dir.join("in/voltron.db")).is_ok(), "nobody else can swap a directory in a sticky one");
        set(&dir, 0o700);
        // The files SQLite reads, each.
        for name in ["voltron.db", "voltron.db-journal", "voltron.db-wal", "voltron.db-shm"] {
            let file = dir.join(name);
            fs::write(&file, b"").unwrap();
            set(&file, 0o666);
            let e = journal(&db).unwrap_err();
            assert!(e.contains(&format!("{name}: others may write to it (mode 666)")), "{e}");
            fs::remove_file(&file).unwrap();
            std::os::unix::fs::symlink(root.path().join("elsewhere"), &file).unwrap();
            assert!(journal(&db).unwrap_err().contains("is not a regular file"), "{name}");
            fs::remove_file(&file).unwrap();
        }
    }
}
