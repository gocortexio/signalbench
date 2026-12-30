// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The one place a technique builds a subprocess (val110 G-1).
//!
//! A terminal's Ctrl-C, `timeout -s INT` and `kill -INT -- -<pgid>` signal
//! signalbench's whole process group.  The signal handler then cleans up the
//! technique in flight -- but the same signal had already killed the child
//! that technique's cleanup was running: in the lab T1136.001's `userdel`
//! died before it committed, the sudo-group account stayed, and cleanup
//! still printed "Cleanup completed successfully".
//!
//! So every command a cleanup starts runs in a session of its own (setsid
//! in the child): no terminal signal and no signal sent to signalbench's
//! process group reaches it, and with no controlling terminal it can never
//! stop on terminal input.  Its stdin is /dev/null (a command that needs
//! input sets stdin again, which replaces it).  Signals are left at their
//! defaults, so a daemon a cleanup restarts does not inherit an ignored
//! SIGTERM, and its umask is the one signalbench was started with, not the
//! 077 signalbench runs under (`safety::process`).  Outside a cleanup
//! nothing changes: a Ctrl-C still stops what execute is running at once.
//!
//! [`Command`] (tokio) and [`StdCommand`] (std) carry that rule; they
//! dereference to the tokio / std command, so every builder method works as
//! before.  The registry runs every technique's cleanup inside
//! [`cleanup_scope`] (`techniques::get_all_techniques`), and techniques/
//! never builds a tokio or std command directly
//! (`no_technique_builds_a_raw_command` pins both).

use std::ffi::OsStr;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Cleanups running in this process (a count, so nesting is harmless).
static CLEANUPS: AtomicUsize = AtomicUsize::new(0);

tokio::task_local! {
    /// Set while this very task runs a cleanup.
    static OWN_CLEANUP: ();
}

/// True in a task that is running a cleanup (`cleanup_scope`), whatever else
/// this process does: a Voltron client may clean one dispatch up while
/// another still runs, and only the first one's commands go on after a
/// signal (`utils::bounded`).
pub fn own_cleanup() -> bool {
    OWN_CLEANUP.try_with(|_| ()).is_ok()
}

/// True while a technique's cleanup is running in this process: commands
/// built now are detached from signalbench's session.
pub fn in_cleanup() -> bool {
    CLEANUPS.load(Ordering::SeqCst) > 0
}

/// Marks a cleanup in progress for as long as it lives.
pub struct CleanupGuard {
    _private: (),
}

impl CleanupGuard {
    pub fn enter() -> Self {
        CLEANUPS.fetch_add(1, Ordering::SeqCst);
        CleanupGuard { _private: () }
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        CLEANUPS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Run `cleanup` with every command it builds detached (see the module
/// docs), also when the future is dropped part way (a timed-out cleanup).
pub async fn cleanup_scope<F: Future>(cleanup: F) -> F::Output {
    let _guard = CleanupGuard::enter();
    OWN_CLEANUP.scope((), cleanup).await
}

/// In the child, between fork and exec: a session of its own.  A child the
/// caller already made a process-group leader (`process_group(0)`) cannot
/// call setsid; it is out of signalbench's group already, which is enough.
fn new_session() -> std::io::Result<()> {
    crate::safety::process::restore_umask();
    // SAFETY: setsid, getpgrp and getpid are async-signal-safe.
    unsafe {
        if libc::setsid() != -1 || libc::getpgrp() == libc::getpid() {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

/// `tokio::process::Command`, detached when built during a cleanup.
#[derive(Debug)]
pub struct Command(tokio::process::Command);

impl Command {
    pub fn new<S: AsRef<OsStr>>(program: S) -> Self {
        let mut cmd = tokio::process::Command::new(program);
        if in_cleanup() {
            cmd.stdin(Stdio::null());
            // SAFETY: new_session only makes async-signal-safe calls.
            unsafe {
                cmd.pre_exec(new_session);
            }
        }
        Command(cmd)
    }
}

impl Deref for Command {
    type Target = tokio::process::Command;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Command {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// `std::process::Command`, detached when built during a cleanup.
#[derive(Debug)]
pub struct StdCommand(std::process::Command);

impl StdCommand {
    pub fn new<S: AsRef<OsStr>>(program: S) -> Self {
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(program);
        if in_cleanup() {
            cmd.stdin(Stdio::null());
            // SAFETY: new_session only makes async-signal-safe calls.
            unsafe {
                cmd.pre_exec(new_session);
            }
        }
        StdCommand(cmd)
    }
}

impl Deref for StdCommand {
    type Target = std::process::Command;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for StdCommand {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// The probe runs in a child test process (`probe_child`): a cleanup
    /// scope is process-wide, and holding one here would detach the
    /// commands of every other test running beside it.
    const PROBE_ENV: &str = "SIGNALBENCH_SUBPROCESS_PROBE";

    fn run_probe(mode: &str, dir: &Path) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        let exe = std::env::current_exe().unwrap();
        // Its own process group, so the test can signal the whole group
        // (as a terminal's Ctrl-C does) without signalling this harness.
        StdCommand::new(exe)
            .args([
                "--exact",
                "utils::subprocess::tests::probe_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROBE_ENV, mode)
            .env("SIGNALBENCH_PROBE_DIR", dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap()
    }

    fn wait_for(path: &Path, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while Instant::now() < end {
            if path.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        path.exists()
    }

    /// The probe's `PROBE <label> ...` line (the harness may print the test
    /// name in front of the first one).
    fn probe_line(text: &str, label: &str) -> String {
        let key = format!("PROBE {label}");
        text.lines()
            .find_map(|l| l.find(&key).map(|i| l[i..].to_string()))
            .unwrap_or_else(|| panic!("no {key} line in {text}"))
    }

    /// (session id, process group id) of a /proc/<pid>/stat line.
    fn sid_pgrp(stat: &str) -> (i32, i32) {
        let rest = &stat[stat.rfind(')').unwrap() + 2..];
        let f: Vec<&str> = rest.split_whitespace().collect();
        (f[3].parse().unwrap(), f[2].parse().unwrap())
    }

    /// The child half of the tests below; does nothing unless a test
    /// started it.
    #[test]
    #[ignore = "started by the subprocess tests in a child process"]
    #[allow(clippy::zombie_processes)] // the group signal ends the probe first
    fn probe_child() {
        let Ok(mode) = std::env::var(PROBE_ENV) else {
            return;
        };
        let dir = std::path::PathBuf::from(std::env::var("SIGNALBENCH_PROBE_DIR").unwrap());
        let own_sid = unsafe { libc::getsid(0) };
        match mode.as_str() {
            "session" => {
                let stat = |label: &str| {
                    let out = StdCommand::new("cat").arg("/proc/self/stat").output().unwrap();
                    let (sid, _) = sid_pgrp(&String::from_utf8_lossy(&out.stdout));
                    println!("PROBE {label} child_sid={sid} own_sid={own_sid}");
                };
                stat("outside");
                {
                    let _g = CleanupGuard::enter();
                    // stdin as a cleanup child gets it (nothing overrides it here)
                    let out = StdCommand::new("readlink").arg("/proc/self/fd/0").output().unwrap();
                    println!("PROBE stdin={}", String::from_utf8_lossy(&out.stdout).trim());
                    let out = StdCommand::new("cat").arg("/proc/self/stat").output().unwrap();
                    let (sid, pgrp) = sid_pgrp(&String::from_utf8_lossy(&out.stdout));
                    println!("PROBE inside child_sid={sid} child_pgrp={pgrp} own_sid={own_sid}");
                    // a caller's process_group(0) and the session rule together
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    let ok = rt.block_on(async {
                        Command::new("true").process_group(0).status().await.map(|s| s.success())
                    });
                    println!("PROBE grouped_spawn_ok={}", ok.unwrap_or(false));
                }
                stat("after");
            }
            "group-signal" | "group-signal-control" => {
                let _g = (mode == "group-signal").then(CleanupGuard::enter);
                let done = dir.join("done");
                let script = format!("sleep 1; echo finished > '{}'", done.display());
                let child = StdCommand::new("sh").args(["-c", &script]).spawn().unwrap();
                std::fs::write(dir.join("spawned"), child.id().to_string()).unwrap();
                // Wait to be signalled with the whole group.
                std::thread::sleep(Duration::from_secs(20));
            }
            "umask" => {
                // As main.rs starts: a command of execute's gets 077, a
                // cleanup's the umask signalbench was started with.
                unsafe { libc::umask(0o022) };
                crate::safety::process::harden();
                let made = |name: &str| {
                    let file = dir.join(name);
                    let line = format!("> '{}'", file.display());
                    StdCommand::new("sh").args(["-c", &line]).status().unwrap();
                    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&file).unwrap().permissions());
                    println!("PROBE {name}={:o}", mode & 0o777);
                };
                made("execute");
                {
                    let _g = CleanupGuard::enter();
                    made("cleanup");
                }
                std::fs::File::create(dir.join("own")).unwrap();
                let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("own")).unwrap().permissions());
                println!("PROBE own={:o}", mode & 0o777);
            }
            "registry-scope" => {
                // The registry's wrapper runs a cleanup in a cleanup scope.
                let probe = crate::techniques::detach_cleanup(Box::new(ScopeProbe));
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(probe.cleanup(&[])).unwrap();
                println!("PROBE afterwards in_cleanup={} own_sid={own_sid}", in_cleanup());
            }
            other => panic!("unknown probe mode {other}"),
        }
    }

    /// A technique whose cleanup reports what it ran under.
    struct ScopeProbe;

    impl crate::techniques::AttackTechnique for ScopeProbe {
        fn info(&self) -> crate::techniques::Technique {
            unimplemented!("probe only")
        }
        fn execute<'a>(
            &'a self,
            _config: &'a crate::config::TechniqueConfig,
            _dry_run: bool,
        ) -> crate::techniques::ExecuteFuture<'a> {
            Box::pin(async { Err("probe only".to_string()) })
        }
        fn cleanup<'a>(&'a self, _artifacts: &'a [String]) -> crate::techniques::CleanupFuture<'a> {
            Box::pin(async {
                let out = Command::new("cat")
                    .arg("/proc/self/stat")
                    .output()
                    .await
                    .map_err(|e| e.to_string())?;
                let (sid, _) = sid_pgrp(&String::from_utf8_lossy(&out.stdout));
                println!("PROBE scope in_cleanup={} child_sid={sid}", in_cleanup());
                Ok(())
            })
        }
    }

    /// val110 G-1: every technique the registry hands out runs its cleanup
    /// in a cleanup scope -- a technique registered without the wrapper
    /// would have its cleanup children killed by a Ctrl-C again.
    #[test]
    fn every_registered_cleanup_runs_detached() {
        let all = crate::techniques::get_all_techniques();
        assert!(all.len() > 70, "{} techniques", all.len());
        let bare: Vec<String> = all
            .iter()
            .filter(|t| !t.cleanup_children_detached())
            .map(|t| t.info().id)
            .collect();
        assert!(bare.is_empty(), "cleanup not detached for {bare:?}");
        // ... and the wrapper really enters the scope (in a child process).
        let dir = tempfile::tempdir().unwrap();
        let out = run_probe("registry-scope", dir.path()).wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "probe failed: {text}\n{}", String::from_utf8_lossy(&out.stderr));
        let scope = probe_line(&text, "scope");
        let after = probe_line(&text, "afterwards");
        assert!(scope.contains("in_cleanup=true"), "{scope}");
        assert!(after.contains("in_cleanup=false"), "{after}");
        let sid = |l: &str, k: &str| l.split_whitespace().find_map(|w| w.strip_prefix(k)).map(str::to_string);
        assert_ne!(sid(&scope, "child_sid="), sid(&after, "own_sid="), "{scope} / {after}");
    }

    /// val110 G-1: a command built during a cleanup runs in a session of its
    /// own with stdin /dev/null; outside a cleanup it shares signalbench's.
    #[test]
    fn a_cleanup_child_runs_in_a_session_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let out = run_probe("session", dir.path()).wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "probe failed: {text}\n{}", String::from_utf8_lossy(&out.stderr));
        let field = |line: &str, key: &str| -> String {
            line.split_whitespace()
                .find_map(|w| w.strip_prefix(&format!("{key}=")).map(str::to_string))
                .unwrap_or_else(|| panic!("{key} missing in {line:?}"))
        };
        let line = |label: &str| probe_line(&text, label);
        for label in ["outside", "after"] {
            let l = line(label);
            assert_eq!(field(&l, "child_sid"), field(&l, "own_sid"), "{label}: {l}");
        }
        let inside = line("inside");
        assert_ne!(field(&inside, "child_sid"), field(&inside, "own_sid"), "{inside}");
        assert_eq!(field(&inside, "child_sid"), field(&inside, "child_pgrp"), "a session leader: {inside}");
        assert_eq!(field(&line("stdin"), "stdin"), "/dev/null");
        assert_eq!(field(&line("grouped_spawn_ok"), "grouped_spawn_ok"), "true");
    }

    /// v1.10 review S7, S8: nothing set a umask, so T1119's archive of
    /// /etc/shadow and T1003.001's memory regions lay in /tmp 0644.  What a
    /// technique or a command it runs creates is owner-only; what a cleanup's
    /// command creates has the mode it always had.
    #[test]
    fn what_a_technique_creates_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let out = run_probe("umask", dir.path()).wait_with_output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "probe failed: {text}\n{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(probe_line(&text, "execute"), "PROBE execute=600");
        assert_eq!(probe_line(&text, "own="), "PROBE own=600");
        assert_eq!(probe_line(&text, "cleanup"), "PROBE cleanup=644");
        // main.rs sets it before it starts anything.
        let main = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs")).unwrap();
        let at = |s: &str| main.find(s).unwrap_or_else(|| panic!("{s} not in main.rs"));
        assert!(at("safety::process::harden()") < at("run_command(cli).await"));
        assert!(at("ExitSignals::install()") < at("run_command(cli).await"));
    }

    /// val110 G-1: a SIGINT to signalbench's whole process group (Ctrl-C,
    /// `timeout -s INT`) does not kill a command a cleanup is running.  The
    /// control shows the same signal kills it outside a cleanup, so the
    /// test can fail.
    #[test]
    fn a_group_sigint_spares_a_cleanup_child_and_kills_an_execute_child() {
        for (mode, survives) in [("group-signal", true), ("group-signal-control", false)] {
            let dir = tempfile::tempdir().unwrap();
            let mut probe = run_probe(mode, dir.path());
            assert!(wait_for(&dir.path().join("spawned"), Duration::from_secs(30)), "{mode}: probe never spawned its child");
            let pgid = probe.id() as i32;
            unsafe {
                libc::kill(-pgid, libc::SIGINT);
            }
            let _ = probe.wait();
            let finished = wait_for(&dir.path().join("done"), Duration::from_secs(4));
            assert_eq!(finished, survives, "{mode}: the child {} the group SIGINT", if finished { "survived" } else { "died of" });
        }
    }

    /// The process types techniques/ uses are these two: a raw tokio or std
    /// command there would not be detached during a cleanup.
    #[test]
    fn no_technique_builds_a_raw_command() {
        let raw = regex::Regex::new(r"\bprocess::(Command\b|\{[^}]*\bCommand\b)").unwrap();
        let mut offenders = Vec::new();
        // src/utils as well: it builds commands for the techniques (rc fault
        // M14).  Only this module wraps the raw ones.
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut dirs = vec![src.join("techniques"), src.join("utils")];
        let mut files = vec![src.join("utils.rs"), src.join("safety.rs")];
        let mut seen = 0;
        while let Some(d) = dirs.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|e| e == "rs") && !p.ends_with("utils/subprocess.rs") {
                    files.push(p);
                }
            }
        }
        for p in files {
            seen += 1;
            let text = std::fs::read_to_string(&p).unwrap();
            let code = text.split("#[cfg(test)]").next().unwrap_or("");
            for (n, line) in code.lines().enumerate() {
                if raw.is_match(line.split("//").next().unwrap_or("")) {
                    offenders.push(format!("{}:{}: {}", p.display(), n + 1, line.trim()));
                }
            }
        }
        assert!(seen > 20, "techniques/ not found ({seen} files)");
        assert!(offenders.is_empty(), "use crate::utils::subprocess::{{Command, StdCommand}}:\n{}", offenders.join("\n"));
    }
}
