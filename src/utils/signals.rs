// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The signals that end signalbench: SIGINT (Ctrl-C), SIGTERM, and SIGHUP --
//! the terminal is gone, as when an SSH session drops (v1.10 review S13:
//! SIGHUP was not caught, so it ended the process where it stood, a root
//! cron job or a sudoers rule in place).  All three clean up the technique
//! in flight before the process exits.

use crate::{chain, runner, techniques};
use std::io;
use std::time::Duration;
use tokio::signal::unix::{signal, Signal, SignalKind};

/// How long the handler waits for a technique in flight to return.
const WAIT: Duration = Duration::from_secs(120);

/// The signals, caught from here on.
pub struct ExitSignals {
    interrupt: Signal,
    terminate: Signal,
    /// None under nohup, which starts its command with SIGHUP ignored: a
    /// run or a Voltron client meant to outlive its terminal does.
    hangup: Option<Signal>,
}

/// Whether SIGHUP was ignored when signalbench started (`nohup`).
fn hangup_ignored() -> bool {
    // SAFETY: only reads the current disposition into `now`.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGHUP, std::ptr::null(), &mut now) == 0
            && now.sa_sigaction == libc::SIG_IGN
    }
}

impl ExitSignals {
    /// Catch them: before anything runs, so there is no moment one of them
    /// still ends the process at once.
    pub fn install() -> io::Result<Self> {
        Ok(ExitSignals {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: if hangup_ignored() { None } else { Some(signal(SignalKind::hangup())?) },
        })
    }

    /// The first to arrive.
    async fn recv(&mut self) -> &'static str {
        let hangup = async {
            match &mut self.hangup {
                Some(s) => s.recv().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = self.interrupt.recv() => "SIGINT",
            _ = self.terminate.recv() => "SIGTERM",
            _ = hangup => "SIGHUP",
        }
    }
}

static WATCHING: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// This process runs no technique itself, it waits for one that runs
/// elsewhere (`voltron run`): what a signal's message says instead of
/// "cleaning up".
pub fn only_watching(note: &'static str) {
    let _ = WATCHING.set(note);
}

/// Wait for a signal, clean up and exit 130: the techniques in flight (wait
/// for an execute in progress to return and run its cleanup), the chain's
/// next process, which does the same, and the chain file.  Further signals
/// are caught (and ignored) while this runs.
pub async fn exit_on_signal(mut signals: ExitSignals) {
    let name = signals.recv().await;
    log::warn!("{name} received");
    match WATCHING.get() {
        Some(note) => eprintln!("Interrupted: {note}"),
        None => eprintln!("Interrupted: cleaning up the technique in flight before exit..."),
    }
    let (outcome, chain_ended) =
        tokio::join!(runner::interrupt::on_signal(WAIT), chain::stop_child(WAIT + Duration::from_secs(30)));
    if WATCHING.get().is_none() {
        eprintln!("{outcome}");
    }
    if !chain_ended {
        eprintln!("interrupted: the chain's next process is still cleaning up");
    }
    chain::cleanup_chain_file_from_env();
    techniques::validation::evidence::interrupt_active();
    std::process::exit(130); // 128 + SIGINT(2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::techniques::{get_all_techniques, Matrix};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    /// The process under test is this test binary, running `probe_child`:
    /// the handler exits the process it runs in.
    const PROBE_DIR: &str = "SIGNALBENCH_SIGNAL_PROBE_DIR";

    fn probe(dir: &Path, ignore_hangup: bool) -> Child {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "utils::signals::tests::probe_child", "--ignored", "--nocapture", "--test-threads=1"])
            .env(PROBE_DIR, dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        // SAFETY: signal(2) is async-signal-safe.
        unsafe {
            cmd.pre_exec(move || {
                libc::signal(libc::SIGHUP, if ignore_hangup { libc::SIG_IGN } else { libc::SIG_DFL });
                Ok(())
            });
        }
        cmd.spawn().unwrap()
    }

    fn wait_for(path: &Path) {
        let end = Instant::now() + Duration::from_secs(30);
        while !path.exists() {
            assert!(Instant::now() < end, "{} never appeared", path.display());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The child: installs the handler as main.rs does, has a run whose
    /// cleanup is due in five seconds' time (--delay-cleanup), and prints all
    /// the while, as a run does.
    #[test]
    #[ignore = "started by the signal tests in a child process"]
    fn probe_child() {
        let Ok(dir) = std::env::var(PROBE_DIR) else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let handler = tokio::spawn(exit_on_signal(ExitSignals::install().unwrap()));
            let shells = get_all_techniques()
                .iter()
                .map(|t| t.info())
                .find(|t| t.matrix == Matrix::Enterprise && t.id == "T1059.004.001")
                .unwrap();
            let changed = dir.join("signalbench_changed");
            std::fs::write(&changed, b"a change").unwrap();
            let flight = runner::interrupt::begin_execute("T1059.004.001", &shells).unwrap();
            flight.await_cleanup(vec![changed.to_string_lossy().into_owned()]);
            std::fs::write(dir.join("ready"), b"").unwrap();
            for n in 0..50 {
                // The terminal may be gone: neither may end the run.
                println!("line {n}");
                eprintln!("line {n}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if runner::interrupt::interrupted() {
                let _ = handler.await;
            }
            std::fs::write(dir.join("ran-to-the-end"), b"").unwrap();
        });
    }

    /// Each signal cleans up, and the exit status is 130 -- not death by the
    /// signal, which is what SIGHUP used to be.  stdout and stderr are
    /// closed first, as they are when an SSH session drops: the lines the
    /// run and the handler print then cannot be written, and std's println!
    /// panicked on that, which was a second way out without a cleanup.
    #[test]
    fn a_hangup_a_ctrl_c_and_a_termination_clean_up_with_the_terminal_gone() {
        for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
            let dir = tempfile::tempdir().unwrap();
            let mut child = probe(dir.path(), false);
            wait_for(&dir.path().join("ready"));
            drop(child.stdout.take());
            drop(child.stderr.take());
            std::thread::sleep(Duration::from_millis(400));
            unsafe { libc::kill(child.id() as i32, signal) };
            let status = child.wait().unwrap();
            assert_eq!(status.code(), Some(130), "signal {signal}: {status:?} (killed by {:?})", status.signal());
            assert!(!dir.path().join("signalbench_changed").exists(), "signal {signal}: the change stayed");
            assert!(!dir.path().join("ran-to-the-end").exists(), "signal {signal}: the run went on");
        }
    }

    /// `nohup signalbench ...` outlives its terminal, as before.
    #[test]
    fn a_hangup_ignored_at_start_stays_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = probe(dir.path(), true);
        wait_for(&dir.path().join("ready"));
        drop(child.stdout.take());
        drop(child.stderr.take());
        unsafe { libc::kill(child.id() as i32, libc::SIGHUP) };
        wait_for(&dir.path().join("ran-to-the-end"));
        let _ = child.wait();
        assert!(dir.path().join("signalbench_changed").exists(), "no signal, no handler");
    }
}
