// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The test accounts techniques create (T1136.001 Local Account Creation,
//! T1110.002 SSH Brute Force): a random password, the account locked at
//! once, a removal that is checked -- a cleanup that cannot remove the
//! account says so (val110 G-1) -- and shadow-utils' /etc/*- backups put
//! back afterwards, with the helpers T1098 uses (val110 PE-07).

use crate::utils::bounded::Command;
use crate::utils::run_files::private_run_dir;
use crate::techniques::persistence::{restore_shadow_backups, snapshot_shadow_backups};
use log::warn;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

/// A random password for a test account (val110 PKC-04): never the
/// published default, never logged.
pub fn random_account_password() -> String {
    use rand::distr::Alphanumeric;
    use rand::Rng;
    rand::rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// The password a test account gets: the one configured, else a random one
/// (val110 PKC-04: execute's fallback was the published 'password').
pub fn account_password(configured: Option<&String>) -> String {
    configured.cloned().unwrap_or_else(random_account_password)
}

/// The programs (argv prefixes) and files account handling uses; tests
/// point them at stand-ins.
pub struct AccountTools {
    pub chpasswd: Vec<String>,
    pub usermod: Vec<String>,
    pub userdel: Vec<String>,
    pub pkill: Vec<String>,
    pub passwd_file: PathBuf,
    pub home_root: PathBuf,
    pub proc_dir: PathBuf,
}

impl AccountTools {
    pub fn system() -> Self {
        AccountTools {
            chpasswd: vec!["chpasswd".into()],
            usermod: vec!["usermod".into()],
            userdel: vec!["userdel".into()],
            pkill: vec!["pkill".into()],
            passwd_file: PathBuf::from("/etc/passwd"),
            home_root: PathBuf::from("/home"),
            proc_dir: PathBuf::from("/proc"),
        }
    }
}

/// The processes below `proc_dir`: each one's directory and the uids it runs
/// under, as this host numbers them (a container's processes among them).
fn processes(proc_dir: &Path) -> Vec<(PathBuf, Vec<u32>)> {
    std::fs::read_dir(proc_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|e| {
            let status = std::fs::read_to_string(e.path().join("status")).ok()?;
            let uids = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
            Some((e.path(), uids.split_whitespace().filter_map(|u| u.parse().ok()).collect()))
        })
        .collect()
}

/// The range useradd gives people's accounts by default (UID_MIN, UID_MAX).
const ACCOUNT_UIDS: std::ops::RangeInclusive<u32> = 1000..=60000;

/// The uid for a new test account (`useradd -u`): the one after the highest
/// in use, as useradd itself would take, but never one a process runs under.
/// useradd looks at /etc/passwd only, and on a host with one user that gives
/// uid 1001 -- the one many container images run as: the container's
/// processes were then the test account's, and `pkill -u` ended them with it
/// (v1.10 rc 2, ACC-2).
pub async fn unused_uid(tools: &AccountTools) -> Result<u32, String> {
    let text = std::fs::read_to_string(&tools.passwd_file)
        .map_err(|e| format!("cannot read {}: {e}", tools.passwd_file.display()))?;
    let mut taken: BTreeSet<u32> =
        text.lines().filter_map(|l| l.split(':').nth(2)?.parse().ok()).collect();
    let next = taken.range(ACCOUNT_UIDS).next_back().map_or(*ACCOUNT_UIDS.start(), |u| u + 1);
    taken.extend(processes(&tools.proc_dir).into_iter().flat_map(|(_, uids)| uids));
    for uid in (next..=*ACCOUNT_UIDS.end()).chain(*ACCOUNT_UIDS.start()..next) {
        if taken.contains(&uid) {
            continue;
        }
        // An account of a directory service (LDAP, AD) has no line in passwd
        let known = Command::new("getent").args(["passwd", &uid.to_string()]).output().await;
        if !known.is_ok_and(|o| o.status.success()) {
            return Ok(uid);
        }
    }
    Err("no uid is free for a test account".to_string())
}

/// Whether a process outside this pid namespace -- a container's -- runs
/// under `uid`: pkill -u would end it too.
fn uid_used_by_a_container(proc_dir: &Path, uid: u32) -> bool {
    let namespace = |dir: &Path| std::fs::read_link(dir.join("ns/pid")).ok();
    let ours = namespace(&proc_dir.join("self"));
    processes(proc_dir)
        .iter()
        .any(|(dir, uids)| uids.contains(&uid) && namespace(dir).is_some_and(|ns| Some(ns) != ours))
}

/// The shadow-utils wait up to 15 s for /etc/.pwd.lock and userdel removes a
/// home: a limit well past both, so none is killed half way for being slow.
const TOOL_LIMIT: Duration = Duration::from_secs(60);

fn command(argv: &[String]) -> Command {
    let mut c = Command::whole(&argv[0]);
    c.args(&argv[1..]).limit(TOOL_LIMIT);
    c
}

/// `argv` run as `user` (runuser, from root): for work inside an account's
/// home, where that account can swap a file for a link at any moment -- as
/// root a chmod, chown or write there could be turned on any file.  A test
/// account is no exception: its uid can be one a deleted user's processes
/// still run under.
pub fn as_user(user: &str, argv: &[&str]) -> Command {
    let mut c = Command::new("runuser");
    c.args(["-u", user, "--"]).args(argv).current_dir("/");
    c
}

fn failure(what: &str, out: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    format!("{what}: {} {}", out.status, stderr.trim())
        .trim_end()
        .to_string()
}

/// Whether `name` is an account in `passwd` (the first field, exactly: a
/// grep for the name also matched other lines).
pub fn account_listed(passwd: &Path, name: &str) -> Result<bool, String> {
    let text = std::fs::read_to_string(passwd)
        .map_err(|e| format!("cannot read {}: {e}", passwd.display()))?;
    Ok(text.lines().any(|l| l.split(':').next() == Some(name)))
}

/// A name that is one word to a shell, one field in /etc/passwd and one user
/// in sudoers: the account names techniques take from their parameters (or
/// SUDO_USER) go into all three.
pub fn plain_account_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "ALL"
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
}

/// What /etc/passwd says of an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

pub fn passwd_entry(passwd: &Path, name: &str) -> Result<Option<PasswdEntry>, String> {
    let text = std::fs::read_to_string(passwd)
        .map_err(|e| format!("cannot read {}: {e}", passwd.display()))?;
    Ok(text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 || f[0] != name {
            return None;
        }
        Some(PasswdEntry {
            uid: f[2].parse().ok()?,
            gid: f[3].parse().ok()?,
            home: f[5].to_string(),
            shell: f[6].to_string(),
        })
    }))
}

/// Whether `group` lists `user` as a member in `group_file` (its fourth,
/// comma-separated field: the supplementary members usermod -aG adds).
pub fn group_lists_member(group_file: &Path, group: &str, user: &str) -> Result<bool, String> {
    let text = std::fs::read_to_string(group_file)
        .map_err(|e| format!("cannot read {}: {e}", group_file.display()))?;
    Ok(text.lines().any(|l| {
        let f: Vec<&str> = l.split(':').collect();
        f.len() >= 4 && f[0] == group && f[3].split(',').any(|m| m == user)
    }))
}

/// Give `username` its password (chpasswd, on stdin -- never on a command
/// line) and lock the account at once (usermod -L): the telemetry is the
/// same, and no password can log in as it (val110 PKC-04).  If either step
/// fails the account is removed, so it is never left with a password that
/// may log in; the Err says whether the removal worked.
pub async fn set_password_and_lock(
    tools: &AccountTools,
    username: &str,
    password: &str,
) -> Result<(), String> {
    let steps = async {
        let mut child = command(&tools.chpasswd)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("cannot run chpasswd: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin
                .write_all(format!("{username}:{password}\n").as_bytes())
                .await
                .map_err(|e| format!("chpasswd stdin: {e}"))?;
        }
        let out = tokio::time::timeout(TOOL_LIMIT, child.wait_with_output())
            .await
            .map_err(|_| format!("chpasswd: still running after {} s: killed", TOOL_LIMIT.as_secs()))?
            .map_err(|e| format!("chpasswd: {e}"))?;
        if !out.status.success() {
            return Err(failure(&format!("chpasswd for {username}"), &out));
        }
        let out = command(&tools.usermod)
            .args(["-L", username])
            .output()
            .await
            .map_err(|e| format!("cannot run usermod -L: {e}"))?;
        if !out.status.success() {
            return Err(failure(&format!("usermod -L {username}"), &out));
        }
        Ok(())
    };
    match steps.await {
        Ok(()) => Ok(()),
        // Detached, as a cleanup is: a Ctrl-C that ended a step above must
        // not end userdel too.
        Err(e) => match crate::utils::subprocess::cleanup_scope(remove_account(tools, username)).await {
            Ok(()) => Err(format!("{e}; account {username} removed")),
            Err(r) => Err(format!("{e}; removing {username} failed too: {r}")),
        },
    }
}

/// Remove a test account: its processes stopped (pkill -u; not while a
/// container's run under the same uid), `userdel -r`,
/// then checked against the passwd file, with one more try (SIGKILL to its
/// processes) if it is still there.  Err when the account or its home
/// directory is still there afterwards -- the cleanup that printed "Cleanup
/// completed successfully" over a surviving sudo-group account (val110 G-1)
/// returns this Err now.
pub async fn remove_account(tools: &AccountTools, username: &str) -> Result<(), String> {
    let mut last = String::new();
    for signal in ["-TERM", "-KILL"] {
        if !account_listed(&tools.passwd_file, username)? {
            break;
        }
        let uid = passwd_entry(&tools.passwd_file, username)?.map(|e| e.uid);
        if uid.is_some_and(|uid| uid_used_by_a_container(&tools.proc_dir, uid)) {
            warn!("pkill -u {username} not run: a container's processes run under the same uid");
        } else {
            let _ = command(&tools.pkill).args([signal, "-u", username]).output().await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        match command(&tools.userdel).args(["-r", username]).output().await {
            Ok(out) if out.status.success() => {}
            Ok(out) => last = failure(&format!("userdel -r {username}"), &out),
            Err(e) => last = format!("cannot run userdel: {e}"),
        }
    }
    let mut left = Vec::new();
    if account_listed(&tools.passwd_file, username)? {
        left.push(if last.is_empty() {
            format!("user {username} still exists after deletion attempt")
        } else {
            format!("user {username} still exists after deletion attempt ({last})")
        });
    }
    // userdel -r removes the home; one it left (exit 12) is removed here,
    // never across a mount.
    let home = tools.home_root.join(username);
    if std::fs::symlink_metadata(&home).is_ok() {
        if let Err(e) = crate::safety::workdir::remove_dir_all_no_mounts(&home) {
            left.push(format!("home directory {} still exists: {e}", home.display()));
        }
    }
    if left.is_empty() {
        Ok(())
    } else {
        Err(left.join("; "))
    }
}

/// Save shadow-utils' "-" backups before a technique's first account
/// command, in a fresh private directory with a manifest.  Returns the
/// directory; the technique lists it as `shadow_backups:<dir>`.
pub fn save_shadow_backups(files: &[&str]) -> Result<String, String> {
    let dir = private_run_dir("/tmp/signalbench_shadow_backups")
        .map_err(|e| format!("shadow-utils backup directory: {e}"))?;
    let snapshot = snapshot_shadow_backups(files, &dir);
    let manifest = Path::new(&dir).join("manifest.json");
    let written = serde_json::to_vec(&snapshot)
        .map_err(|e| e.to_string())
        .and_then(|bytes| {
            crate::safety::workdir::create_private_file(&manifest)
                .and_then(|mut f| f.write_all(&bytes))
                .map_err(|e| e.to_string())
        });
    if let Err(e) = written {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!("shadow-utils backup manifest: {e}"));
    }
    Ok(dir)
}

/// Put the backups saved in `dir` back (after the account commands are
/// done).  The directory is removed once every one is back; otherwise it is
/// kept, with what is left in it, and the Err names each failure.
pub fn put_back_shadow_backups(dir: &str) -> Result<(), String> {
    let manifest = Path::new(dir).join("manifest.json");
    let bytes = std::fs::read(&manifest)
        .map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
    let entries: Vec<(String, Option<String>)> = serde_json::from_slice(&bytes)
        .map_err(|e| format!("bad manifest {}: {e}", manifest.display()))?;
    // Only copies saved in this directory are ever restored from.
    if let Some((_, Some(copy))) = entries
        .iter()
        .find(|(_, saved)| matches!(saved, Some(c) if Path::new(c).parent() != Some(Path::new(dir))))
    {
        return Err(format!("manifest names a copy outside {dir}: {copy}"));
    }
    let errors = restore_shadow_backups(&entries);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    std::fs::remove_dir_all(dir).map_err(|e| format!("backups restored; {dir}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Stand-ins for chpasswd / usermod / userdel / pkill that log their
    /// argv (and chpasswd's stdin) and act on a fake passwd file.  Run
    /// through sh, so a script just written is never exec'd (ETXTBSY).
    struct Shims {
        dir: tempfile::TempDir,
    }

    impl Shims {
        /// `userdel_removes`: whether userdel really deletes the account;
        /// `usermod_rc`: usermod's exit status.
        fn new(userdel_removes: bool, usermod_rc: i32) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path();
            fs::create_dir(d.join("home")).unwrap();
            fs::create_dir(d.join("proc")).unwrap();
            fs::write(d.join("passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
            let log = d.join("log");
            let script = |name: &str, body: String| {
                fs::write(d.join(name), format!("echo \"{name} $*\" >> '{}'\n{body}", log.display()))
                    .unwrap();
            };
            script("chpasswd", format!("cat >> '{}'\n", d.join("chpasswd.stdin").display()));
            script("usermod", format!("exit {usermod_rc}\n"));
            script("pkill", String::new());
            script(
                "userdel",
                if userdel_removes {
                    format!(
                        "u=\"$2\"; grep -v \"^$u:\" '{p}' > '{p}.new'; mv '{p}.new' '{p}'; rm -rf '{h}/'\"$u\"\n",
                        p = d.join("passwd").display(),
                        h = d.join("home").display()
                    )
                } else {
                    "exit 0\n".to_string()
                },
            );
            Shims { dir }
        }

        fn tools(&self) -> AccountTools {
            let d = self.dir.path();
            let sh = |n: &str| vec!["sh".to_string(), d.join(n).to_string_lossy().into_owned()];
            AccountTools {
                chpasswd: sh("chpasswd"),
                usermod: sh("usermod"),
                userdel: sh("userdel"),
                pkill: sh("pkill"),
                passwd_file: d.join("passwd"),
                home_root: d.join("home"),
                proc_dir: d.join("proc"),
            }
        }

        /// A process as /proc has it, running under `uid` in pid namespace `ns`.
        fn process(&self, pid: &str, uid: u32, ns: &str) {
            let p = self.dir.path().join("proc").join(pid);
            fs::create_dir_all(p.join("ns")).unwrap();
            fs::write(p.join("status"), format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t7\t7\t7\t7\n"))
                .unwrap();
            std::os::unix::fs::symlink(format!("pid:[{ns}]"), p.join("ns/pid")).unwrap();
        }

        /// The account exists, as useradd -m leaves it.
        fn add(&self, name: &str) {
            let d = self.dir.path();
            let mut f = fs::OpenOptions::new().append(true).open(d.join("passwd")).unwrap();
            writeln!(f, "{name}:x:1000:1000::/home/{name}:/bin/bash").unwrap();
            fs::create_dir(d.join("home").join(name)).unwrap();
        }

        fn log(&self) -> String {
            fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
        }
    }

    /// val110 PKC-04 / G-2: with no password configured a test account gets
    /// a random one, never the published 'password'.
    #[test]
    fn a_test_account_gets_a_random_password_unless_one_is_given() {
        let a = account_password(None);
        let b = account_password(None);
        assert_ne!(a, "password");
        assert_eq!(a.len(), 32, "{a}");
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, b, "a fresh password every run");
        assert_eq!(account_password(Some(&"given".to_string())), "given");
    }

    /// val110 PKC-04 / G-2: the password goes in on chpasswd's stdin and the
    /// account is locked straight after; a lock that fails removes the
    /// account instead of leaving it able to log in.
    #[tokio::test]
    async fn the_account_is_locked_right_after_its_password_is_set() {
        let s = Shims::new(true, 0);
        s.add("sbtest");
        set_password_and_lock(&s.tools(), "sbtest", "Secret123").await.unwrap();
        let log = s.log();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines, ["chpasswd ", "usermod -L sbtest"], "{log}");
        assert_eq!(
            fs::read_to_string(s.dir.path().join("chpasswd.stdin")).unwrap(),
            "sbtest:Secret123\n"
        );
        assert!(account_listed(&s.tools().passwd_file, "sbtest").unwrap());

        let s = Shims::new(true, 1);
        s.add("sbtest");
        let e = set_password_and_lock(&s.tools(), "sbtest", "Secret123").await.unwrap_err();
        assert!(e.contains("usermod -L sbtest") && e.contains("removed"), "{e}");
        assert!(s.log().contains("userdel -r sbtest"), "{}", s.log());
        assert!(!account_listed(&s.tools().passwd_file, "sbtest").unwrap());
    }

    /// val110 G-1: a removal that leaves the account behind is an Err, not
    /// "Cleanup completed successfully" -- here userdel "succeeds" without
    /// removing anything (as one killed before it commits, or a stuck one).
    #[tokio::test]
    async fn a_test_account_that_survives_removal_is_an_error() {
        let s = Shims::new(false, 0);
        s.add("sbtest");
        let e = remove_account(&s.tools(), "sbtest").await.unwrap_err();
        assert!(e.contains("user sbtest still exists"), "{e}");
        // tried again with SIGKILL to its processes
        assert_eq!(s.log().matches("userdel -r sbtest").count(), 2, "{}", s.log());
        assert!(s.log().contains("pkill -KILL -u sbtest"), "{}", s.log());

        let s = Shims::new(true, 0);
        s.add("sbtest");
        s.add("sbtest2"); // a name sbtest is a prefix of stays
        remove_account(&s.tools(), "sbtest").await.unwrap();
        assert!(!account_listed(&s.tools().passwd_file, "sbtest").unwrap());
        assert!(account_listed(&s.tools().passwd_file, "sbtest2").unwrap());
        assert!(!s.dir.path().join("home/sbtest").exists());
        // nothing left: nothing to do, and success
        remove_account(&s.tools(), "sbtest").await.unwrap();
    }

    /// v1.10 rc 2, ACC-2: useradd gave the account uid 1001, a container's
    /// processes ran under it, and `pkill -u` ended them.
    #[tokio::test]
    async fn a_uid_a_process_runs_under_is_never_a_test_accounts() {
        let s = Shims::new(true, 0);
        fs::write(s.dir.path().join("passwd"), "root:x:0:0::/root:/bin/sh\nop:x:58000:58000::/home/op:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n").unwrap();
        assert_eq!(unused_uid(&s.tools()).await.unwrap(), 58001, "the one useradd takes");
        s.process("41", 58001, "4026532999");
        s.process("42", 58002, "4026531836");
        assert_eq!(unused_uid(&s.tools()).await.unwrap(), 58003);
        // at the end of the range the search starts again below
        let mut f = fs::OpenOptions::new().append(true).open(s.dir.path().join("passwd")).unwrap();
        writeln!(f, "last:x:60000:60000::/:/bin/false").unwrap();
        let uid = unused_uid(&s.tools()).await.unwrap();
        assert!((1000..58000).contains(&uid), "{uid}");
    }

    /// ... and one that comes to run under it while the account is there is
    /// not ended with it.
    #[tokio::test]
    async fn a_containers_processes_are_not_ended_with_a_test_account() {
        let s = Shims::new(true, 0);
        s.process("self", 0, "4026531836");
        s.process("41", 1000, "4026531836");
        s.add("sbtest"); // uid 1000
        remove_account(&s.tools(), "sbtest").await.unwrap();
        assert!(s.log().contains("pkill -TERM -u sbtest"), "{}", s.log());

        let s = Shims::new(true, 0);
        s.process("self", 0, "4026531836");
        s.process("42", 1000, "4026532999");
        s.add("sbtest");
        remove_account(&s.tools(), "sbtest").await.unwrap();
        assert!(!s.log().contains("pkill"), "{}", s.log());
        assert!(!account_listed(&s.tools().passwd_file, "sbtest").unwrap());
    }

    /// Every useradd of a technique is given its uid.
    #[test]
    fn every_test_account_is_made_with_an_unused_uid() {
        for (file, source) in [
            ("privilege_escalation.rs", include_str!("privilege_escalation.rs")),
            ("persistence.rs", include_str!("persistence.rs")),
            ("credential_access.rs", include_str!("credential_access.rs")),
        ] {
            let calls: Vec<&str> = source.split("Command::whole(\"useradd\")").skip(1).collect();
            assert_eq!(calls.len(), 1, "{file}");
            for call in calls {
                let args = call.split(".output()").next().unwrap().split(".status()").next().unwrap();
                assert!(args.contains("\"-u\", &uid"), "{file}: useradd{args}");
            }
        }
    }

    /// val110 G-1: T1136.001's cleanup was "Cleanup completed successfully"
    /// over a surviving sudo-group account; it is an Err now, and Ok once
    /// the account is really gone.
    #[tokio::test]
    async fn local_account_creation_cleanup_fails_while_its_account_exists() {
        use crate::techniques::privilege_escalation::local_account_cleanup;
        let user = ["user:sbtest".to_string()];
        let s = Shims::new(false, 0);
        s.add("sbtest");
        let e = local_account_cleanup(&s.tools(), &user).await.unwrap_err();
        assert!(e.contains("user sbtest still exists"), "{e}");
        let s = Shims::new(true, 0);
        s.add("sbtest");
        local_account_cleanup(&s.tools(), &user).await.unwrap();
        assert!(!account_listed(&s.tools().passwd_file, "sbtest").unwrap());
    }

    /// val110 G-1 / 9.3: T1110.002's cleanup only warned "still exists in
    /// /etc/passwd"; it is an Err now, and it puts the /etc/*- backups back.
    #[tokio::test]
    async fn ssh_brute_force_cleanup_fails_while_its_account_exists() {
        use crate::techniques::credential_access::ssh_brute_force_cleanup;
        let work = tempfile::tempdir().unwrap();
        let backup = work.path().join("group-");
        fs::write(&backup, b"root:x:0:\n").unwrap();
        let artifacts = |dir: &str| {
            let json = work.path().join("x_artifacts.json");
            fs::write(
                &json,
                serde_json::json!({"user_created": true, "test_username": "sbtest", "shadow_backups_dir": dir})
                    .to_string(),
            )
            .unwrap();
            vec![json.to_string_lossy().into_owned()]
        };
        let s = Shims::new(false, 0);
        s.add("sbtest");
        let dir = save_shadow_backups(&[backup.to_str().unwrap()]).unwrap();
        fs::write(&backup, b"root:x:0:\nsbtest:x:1000:\n").unwrap();
        let e = ssh_brute_force_cleanup(&s.tools(), &artifacts(&dir)).await.unwrap_err();
        assert!(e.contains("user sbtest still exists"), "{e}");
        assert_eq!(fs::read(&backup).unwrap(), b"root:x:0:\n", "backups put back all the same");

        let s = Shims::new(true, 0);
        s.add("sbtest");
        let dir = save_shadow_backups(&[backup.to_str().unwrap()]).unwrap();
        ssh_brute_force_cleanup(&s.tools(), &artifacts(&dir)).await.unwrap();
        assert!(!account_listed(&s.tools().passwd_file, "sbtest").unwrap());
        assert!(!Path::new(&dir).exists());
    }

    #[test]
    fn account_names_that_are_more_than_a_name_are_refused() {
        for ok in ["signalbench_test", "alice", "svc-web.1", "a@corp.example", "1000x"] {
            assert!(plain_account_name(ok), "{ok}");
        }
        for bad in ["", "ALL", "-G", "a b", "x;id", "x\nroot ALL=(ALL) NOPASSWD: ALL", "%sudo", "a:b", "../x", "a$(id)"] {
            assert!(!plain_account_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn passwd_entries_are_read_by_exact_name() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("passwd");
        fs::write(&p, "sb_a2:x:7:7::/home/a2:/bin/sh\nsb_a:x:1001:1002:c:/home/sb_a:/bin/bash\nbroken\n").unwrap();
        let e = passwd_entry(&p, "sb_a").unwrap().unwrap();
        assert_eq!((e.uid, e.gid, e.home.as_str(), e.shell.as_str()), (1001, 1002, "/home/sb_a", "/bin/bash"));
        assert_eq!(passwd_entry(&p, "sb").unwrap(), None);
    }

    #[test]
    fn group_membership_is_read_by_exact_name() {
        let d = tempfile::tempdir().unwrap();
        let g = d.path().join("group");
        fs::write(&g, "sudo:x:27:alice,sbtest2\nadm:x:4:sbtest\nsbtest:x:1000:\n").unwrap();
        assert!(group_lists_member(&g, "adm", "sbtest").unwrap());
        assert!(!group_lists_member(&g, "sudo", "sbtest").unwrap(), "sbtest2 is not sbtest");
        assert!(!group_lists_member(&g, "sbtest", "sbtest").unwrap());
    }

    /// A home directory userdel left behind is removed.
    #[tokio::test]
    async fn a_home_directory_left_behind_is_removed() {
        let s = Shims::new(true, 0);
        fs::create_dir(s.dir.path().join("home/gone")).unwrap();
        fs::write(s.dir.path().join("home/gone/f"), b"x").unwrap();
        remove_account(&s.tools(), "gone").await.unwrap();
        assert!(!s.dir.path().join("home/gone").exists());
    }

    /// val110 9.3: T1136.001 and T1110.002 left shadow-utils' /etc/*-
    /// backups holding the test account; they are put back as they were
    /// and a backup that did not exist before is removed.
    #[test]
    fn shadow_backups_are_saved_and_put_back() {
        let etc = tempfile::tempdir().unwrap();
        let passwd_ = etc.path().join("passwd-");
        let shadow_ = etc.path().join("shadow-");
        fs::write(&passwd_, b"root:x:0:0:root:/root:/bin/bash\n").unwrap();
        let files = [passwd_.to_str().unwrap(), shadow_.to_str().unwrap()];
        let dir = save_shadow_backups(&files).unwrap();
        assert!(dir.starts_with("/tmp/signalbench_shadow_backups_"), "{dir}");
        // useradd / userdel rewrite them
        fs::write(&passwd_, b"root:x:0:0:root:/root:/bin/bash\nsignalbench_test:x:1000:1000::/home/s:/bin/bash\n").unwrap();
        fs::write(&shadow_, b"signalbench_test:!x:20000::::::\n").unwrap();
        put_back_shadow_backups(&dir).unwrap();
        assert_eq!(fs::read(&passwd_).unwrap(), b"root:x:0:0:root:/root:/bin/bash\n");
        assert!(!shadow_.exists(), "a backup that did not exist before is removed");
        assert!(!Path::new(&dir).exists(), "the saved copies are gone once put back");
    }
}
