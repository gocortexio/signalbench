// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A subprocess that always ends.
//!
//! `utils::subprocess::Command` with a time limit: `output` and `status`
//! return Err (`TimedOut`) once `limit` has passed -- a program that hangs
//! on a stale mount, a prompt or a peer that never answers no longer hangs
//! the run -- and Err (`Interrupted`) as soon as signalbench is told to
//! stop, so execute() returns and its cleanup runs.  Either way the program
//! and everything it started are stopped first: SIGTERM, then SIGKILL two
//! seconds later (strace detaches from its target on SIGTERM).  After a
//! signal no new command starts, except in a cleanup, which is never cut
//! short.
//!
//! The process tree is what it was: the same parent, session and process
//! group, no `timeout` in between.  Standard input is /dev/null unless set.
//!
//! A program that rewrites the system's own files (useradd, usermod, crontab,
//! ldconfig) is started with [`Command::whole`]: a signal between its steps
//! left /etc/group.<pid>, /etc/passwd.lock or half an account behind.

use super::subprocess::{self, own_cleanup};
use crate::safety::run_record;
use std::ffi::OsStr;
use std::io;
use std::path::Path;
use std::process::{ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Child;

/// How long a command may run unless it says otherwise (`limit`).
pub const DEFAULT_LIMIT: Duration = Duration::from_secs(120);
/// The same in a cleanup: one command that hangs must not use up all the
/// time a cleanup is waited for (a signal's handler gives up after 120 s).
pub const CLEANUP_LIMIT: Duration = Duration::from_secs(30);
/// Between SIGTERM and SIGKILL.
const GRACE: Duration = Duration::from_secs(2);
/// Most output kept of one stream; the rest is read and dropped.
const MAX_CAPTURE: usize = 32 * 1024 * 1024;

#[derive(Debug)]
pub struct Command {
    inner: subprocess::Command,
    program: String,
    limit: Option<Duration>,
    stdin_set: bool,
    whole: bool,
}

impl Command {
    pub fn new<S: AsRef<OsStr>>(program: S) -> Self {
        Command {
            program: program.as_ref().to_string_lossy().into_owned(),
            inner: subprocess::Command::new(program),
            limit: None,
            stdin_set: false,
            whole: false,
        }
    }

    /// A program that must not be cut short: not started after a signal, but
    /// once it runs no signal ends it -- it has a session of its own, so a
    /// Ctrl-C does not reach it either -- only its limit.
    pub fn whole<S: AsRef<OsStr>>(program: S) -> Self {
        // (built as a cleanup's commands are: detached)
        let _detached = subprocess::CleanupGuard::enter();
        Command { whole: true, ..Command::new(program) }
    }

    /// The longest `output` or `status` may take.
    pub fn limit(&mut self, limit: Duration) -> &mut Self {
        self.limit = Some(limit);
        self
    }

    pub fn arg<S: AsRef<OsStr>>(&mut self, arg: S) -> &mut Self {
        self.inner.arg(arg);
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.inner.args(args);
        self
    }

    pub fn env<K: AsRef<OsStr>, V: AsRef<OsStr>>(&mut self, key: K, value: V) -> &mut Self {
        self.inner.env(key, value);
        self
    }

    pub fn current_dir<P: AsRef<Path>>(&mut self, dir: P) -> &mut Self {
        self.inner.current_dir(dir);
        self
    }

    pub fn stdin<T: Into<Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.inner.stdin(cfg);
        self.stdin_set = true;
        self
    }

    pub fn stdout<T: Into<Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.inner.stdout(cfg);
        self
    }

    pub fn stderr<T: Into<Stdio>>(&mut self, cfg: T) -> &mut Self {
        self.inner.stderr(cfg);
        self
    }

    /// For `spawn`: the program is killed when its handle is dropped.
    pub fn kill_on_drop(&mut self, kill: bool) -> &mut Self {
        self.inner.kill_on_drop(kill);
        self
    }

    /// Start it and leave it to the caller (no limit: the caller tracks and
    /// stops it).
    pub fn spawn(&mut self) -> io::Result<Child> {
        self.refuse_after_a_signal()?;
        if !self.stdin_set {
            self.inner.stdin(Stdio::null());
        }
        self.inner.spawn()
    }

    /// Run it to its end, both output streams captured.
    pub async fn output(&mut self) -> io::Result<Output> {
        self.inner.stdout(Stdio::piped()).stderr(Stdio::piped());
        self.run().await
    }

    /// Run it to its end; output goes where it was set to go (this
    /// process's own, by default).
    pub async fn status(&mut self) -> io::Result<ExitStatus> {
        self.run().await.map(|o| o.status)
    }

    fn refuse_after_a_signal(&self) -> io::Result<()> {
        if !own_cleanup() && (crate::runner::interrupt::interrupted() || run_record::told_to_stop()) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                format!("{} not started (interrupted)", self.program),
            ));
        }
        Ok(())
    }

    async fn run(&mut self) -> io::Result<Output> {
        self.refuse_after_a_signal()?;
        if !self.stdin_set {
            self.inner.stdin(Stdio::null());
        }
        self.inner.kill_on_drop(true);
        let limit = self.limit.unwrap_or(if own_cleanup() { CLEANUP_LIMIT } else { DEFAULT_LIMIT });
        let mut child = self.inner.spawn()?;
        let pid = child.id();
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let stopped = tokio::select! {
            done = async {
                let (status, stdout, stderr) =
                    tokio::join!(child.wait(), capture(stdout), capture(stderr));
                status.map(|status| Output { status, stdout, stderr })
            } => return done,
            why = stop_reason(limit, &self.program, self.whole) => why,
        };
        if let Some(pid) = pid {
            stop_tree(pid).await;
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(GRACE, child.wait()).await;
        Err(stopped)
    }
}

/// Everything a stream sends, up to `MAX_CAPTURE` bytes of it kept.
async fn capture<R: AsyncRead + Unpin>(stream: Option<R>) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(mut stream) = stream else {
        return kept;
    };
    let mut chunk = vec![0u8; 16 * 1024];
    while let Ok(n) = stream.read(&mut chunk).await {
        if n == 0 {
            break;
        }
        let room = MAX_CAPTURE.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..n.min(room)]);
    }
    kept
}

/// Why a command is stopped: its time is up, or (never in a cleanup, nor one
/// that must be `whole`) signalbench got a signal.
async fn stop_reason(limit: Duration, program: &str, whole: bool) -> io::Error {
    let timed_out = || {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{program} not done within {} s (stopped)", limit.as_secs()),
        )
    };
    if whole || own_cleanup() {
        tokio::time::sleep(limit).await;
        return timed_out();
    }
    tokio::select! {
        () = tokio::time::sleep(limit) => timed_out(),
        () = crate::runner::interrupt::signalled() => {
            io::Error::new(io::ErrorKind::Interrupted, format!("{program} stopped (interrupted)"))
        }
    }
}

/// One process, told apart from a later one with the same pid by its start
/// time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Process {
    pid: i32,
    parent: i32,
    started: u64,
}

fn process(pid: i32) -> Option<Process> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // "pid (comm) state ppid ...": comm may hold spaces and parentheses.
    let fields: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    if fields.first() == Some(&"Z") {
        return None; // ended, only not reaped yet
    }
    Some(Process {
        pid,
        parent: fields.get(1)?.parse().ok()?,
        started: fields.get(19)?.parse().ok()?,
    })
}

/// `root` and everything it started, as /proc has it now.
fn tree(root: &Process) -> Vec<Process> {
    let all: Vec<Process> = std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter_map(process)
        .collect();
    let mut found = vec![*root];
    let mut at = 0;
    while at < found.len() {
        let parent = found[at];
        for p in &all {
            if p.parent == parent.pid && p.started >= parent.started && !found.contains(p) {
                found.push(*p);
            }
        }
        at += 1;
    }
    found
}

fn signal(processes: &[Process], sig: i32) {
    for p in processes {
        if process(p.pid).is_some_and(|now| now.started == p.started) {
            // SAFETY: kill takes no pointers.
            unsafe { libc::kill(p.pid, sig) };
        }
    }
}

/// Stop a process and everything it started: SIGTERM, up to `GRACE` to go,
/// then SIGKILL to what is left and to what that had started meanwhile.
async fn stop_tree(root: u32) {
    let Some(root) = i32::try_from(root).ok().and_then(process) else {
        return;
    };
    let mut known = tree(&root);
    signal(&known, libc::SIGTERM);
    let end = Instant::now() + GRACE;
    let alive = |known: &[Process]| {
        known
            .iter()
            .filter(|p| process(p.pid).is_some_and(|now| now.started == p.started))
            .copied()
            .collect::<Vec<_>>()
    };
    loop {
        let left = alive(&known);
        if left.is_empty() {
            return;
        }
        if Instant::now() >= end {
            for p in &left {
                for d in tree(p) {
                    if !known.contains(&d) {
                        known.push(d);
                    }
                }
            }
            signal(&known, libc::SIGKILL);
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_command_that_ends_gives_its_output() {
        let out = Command::new("sh")
            .args(["-c", "cat; echo out; echo err >&2; exit 3"])
            .output()
            .await
            .unwrap();
        assert_eq!(out.stdout, b"out\n", "stdin is /dev/null, so cat ends at once");
        assert_eq!(out.stderr, b"err\n");
        assert_eq!(out.status.code(), Some(3));
        assert!(Command::new("true").status().await.unwrap().success());
        assert!(Command::new("/nonexistent/tool").output().await.is_err());
    }

    /// Once the hive has aborted its run a technique starts nothing more, and
    /// what it runs is stopped; its cleanup's commands run all the same, and
    /// so do another run's beside it.
    #[tokio::test]
    async fn an_aborted_run_starts_nothing_but_its_cleanup() {
        use crate::safety::run_record::{scope, RunRecord};
        let record = std::sync::Arc::new(RunRecord::default());
        let sleeping = scope(record.clone(), async {
            Command::new("sleep").arg("60").status().await.unwrap_err().kind()
        });
        let abort = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            record.stop("aborted");
        };
        let started = Instant::now();
        assert_eq!(tokio::join!(sleeping, abort).0, io::ErrorKind::Interrupted);
        assert!(started.elapsed() < Duration::from_secs(10));
        scope(record.clone(), async {
            for e in [Command::new("true").status().await.unwrap_err(), Command::new("true").spawn().unwrap_err()] {
                assert_eq!(e.kind(), io::ErrorKind::Interrupted);
                assert!(e.to_string().contains("not started"), "{e}");
            }
            let cleaned = subprocess::cleanup_scope(async {
                assert!(own_cleanup());
                Command::new("true").status().await.unwrap().success()
            });
            assert!(cleaned.await);
            assert!(!own_cleanup());
        })
        .await;
        let (_, other) = tokio::join!(
            subprocess::cleanup_scope(tokio::time::sleep(Duration::from_millis(200))),
            async { (subprocess::in_cleanup(), own_cleanup(), Command::new("true").status().await.is_ok()) }
        );
        assert_eq!(other, (true, false, true), "another run's cleanup is not this one's");
    }

    const SIGNAL_PROBE: &str = "SIGNALBENCH_BOUNDED_SIGNAL_PROBE";

    /// The child of the test below, with the handler main.rs installs: a
    /// signal is the whole process's.
    #[tokio::test]
    #[ignore = "started by the test below in a child process"]
    async fn signalled_child() {
        use crate::runner::interrupt;
        use crate::utils::signals::{exit_on_signal, ExitSignals};
        if std::env::var_os(SIGNAL_PROBE).is_none() {
            return;
        }
        let handler = tokio::spawn(exit_on_signal(ExitSignals::install().unwrap()));
        // the run in flight: the handler waits for it before it exits
        let flight = interrupt::hold("probe").unwrap();
        assert!(Command::new("true").status().await.unwrap().success(), "before the signal");
        // SAFETY: raise takes no pointers.
        unsafe { libc::raise(libc::SIGINT) };
        // bounded: a handler that misses it would leave both processes waiting
        let seen = tokio::time::timeout(Duration::from_secs(10), interrupt::signalled()).await;
        seen.expect("the handler never saw the SIGINT");
        for e in [
            Command::new("true").status().await.unwrap_err(),
            Command::new("true").output().await.unwrap_err(),
            Command::new("true").spawn().unwrap_err(),
            Command::whole("true").status().await.unwrap_err(),
        ] {
            assert_eq!(e.kind(), io::ErrorKind::Interrupted);
            assert!(e.to_string().contains("not started"), "{e}");
        }
        let cleaned = subprocess::cleanup_scope(async { Command::new("true").status().await.unwrap().success() });
        assert!(cleaned.await, "a cleanup's commands still run");
        println!("PROBE nothing started");
        drop(flight);
        let _ = handler.await;
    }

    /// v1.10 rc 2, TG-6: the same after a Ctrl-C.  It matters most for a
    /// `whole` command, which no signal ends once it runs.
    #[test]
    fn after_a_ctrl_c_nothing_starts_but_a_cleanup() {
        let out = subprocess::StdCommand::new(std::env::current_exe().unwrap())
            .args(["--exact", "utils::bounded::tests::signalled_child", "--ignored", "--nocapture", "--test-threads=1"])
            .env(SIGNAL_PROBE, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("PROBE nothing started"), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(130), "{:?}", out.status);
    }

    /// useradd killed by the Ctrl-C between its steps left /etc/group.<pid>
    /// (and once /etc/passwd.lock): a `whole` command ends by itself.
    #[tokio::test]
    async fn a_command_that_must_be_whole_is_not_cut_short() {
        use crate::safety::run_record::{scope, RunRecord};
        let dir = tempfile::tempdir().unwrap();
        let done = dir.path().join("done");
        let script = format!("ps -o sid= -p $$ > '{0}.sid'; sleep 1; echo done > '{0}'", done.display());
        let record = std::sync::Arc::new(RunRecord::default());
        let run = scope(record.clone(), async {
            let first = Command::whole("bash").args(["-c", &script]).status().await;
            let next = Command::whole("true").status().await.unwrap_err().kind();
            (first, next)
        });
        let abort = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            record.stop("aborted");
        };
        let ((first, next), ()) = tokio::join!(run, abort);
        assert!(first.unwrap().success() && done.exists(), "it was cut short");
        assert_eq!(next, io::ErrorKind::Interrupted, "nothing new starts after the signal");
        // a session of its own: a terminal's Ctrl-C goes to signalbench's
        let sid: i32 = std::fs::read_to_string(dir.path().join("done.sid")).unwrap().trim().parse().unwrap();
        assert_ne!(sid, unsafe { libc::getsid(0) });
        // but not without an end
        let started = Instant::now();
        let e = Command::whole("sleep").arg("60").limit(Duration::from_millis(300)).status().await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    /// Nothing waits forever: a command that never ends, and a child it
    /// left holding its output, are both stopped at the limit.
    #[tokio::test]
    async fn a_command_past_its_limit_is_stopped_with_everything_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let pids = dir.path().join("pids");
        // the child ignores SIGTERM: only the SIGKILL ends it
        let script = format!(
            "(trap '' TERM; while :; do sleep 0.1; done) & echo $! > '{p}'; echo $$ >> '{p}'; wait",
            p = pids.display()
        );
        let started = Instant::now();
        let e = Command::new("bash")
            .args(["-c", &script])
            .limit(Duration::from_millis(500))
            .output()
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let text = std::fs::read_to_string(&pids).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        for pid in text.lines() {
            assert!(process(pid.parse().unwrap()).is_none(), "pid {pid} still runs");
        }
    }
}
