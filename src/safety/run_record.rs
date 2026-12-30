// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a technique's run has made so far, for the runs that do not end with
//! a result: execute returned Err, panicked, was cut off by the hive or by
//! its time limit, or the signal handler gave up waiting for it (v1.10
//! safety review S14: the runner cleaned up after a result only, so a root
//! cron job or an account stayed behind an error).
//!
//! The runner polls every execute inside [`scope`].  There
//! `safety::workdir` and the log helpers note each directory and file they
//! create, and a technique notes a change that is not such a file with
//! [`register`] BEFORE it makes it, in the words its own cleanup
//! understands.  After an error the runner calls the technique's cleanup
//! with what is still there ([`RunRecord::outstanding`]).
//!
//! A backup whose restore failed is the only copy left: it is [`keep`]-ed
//! (`safety::restore_file_backup` does so itself), and then neither it nor
//! the directory it is in is handed to a cleanup that might delete it.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

tokio::task_local! {
    static RUN: Arc<RunRecord>;
}

#[derive(Debug, Default)]
struct Inner {
    /// Artifacts a technique registered, in its cleanup's words.
    registered: Vec<String>,
    /// Paths the private helpers created.
    created: Vec<PathBuf>,
    /// Backups that must not be deleted.
    kept: Vec<PathBuf>,
    /// Why the run was told to stop, once it was.
    stopped: Option<String>,
}

/// One run's record (`runner::interrupt::Flight` holds it).
#[derive(Debug, Default)]
pub struct RunRecord(Mutex<Inner>);

/// What a run that ended without a result left behind.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outstanding {
    /// For the technique's cleanup.
    pub artifacts: Vec<String>,
    /// Left alone: a backup still needed, or a directory holding one.
    pub kept: Vec<String>,
}

impl Outstanding {
    pub fn is_empty(&self) -> bool {
        self.artifacts.is_empty() && self.kept.is_empty()
    }

    /// All of it, for a message.
    pub fn everything(&self) -> String {
        let all: Vec<&str> = self.artifacts.iter().chain(&self.kept).map(String::as_str).collect();
        all.join(", ")
    }
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// Whether `text` names `path` or something in it (and not merely a longer
/// name that starts the same).
fn names(text: &str, path: &Path) -> bool {
    let path = path.to_string_lossy();
    let path = path.trim_end_matches('/');
    !path.is_empty()
        && text.match_indices(path).any(|(at, _)| {
            !text[at + path.len()..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
        })
}

/// Whether an error says it leaves a backup where it is.
fn speaks_of_a_backup(error: &str) -> bool {
    let e = error.to_lowercase();
    ["backup", "kept", "retained", "restor", "put back"].iter().any(|w| e.contains(w))
}

impl RunRecord {
    fn with<R>(&self, f: impl FnOnce(&mut Inner) -> R) -> R {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// What is still there, for the technique's cleanup: everything it
    /// registered, then each path a helper created that still exists, is not
    /// inside another one and is not named by a registered artifact.  A path
    /// that is, holds or is held by a kept backup is left out -- as is one
    /// that `error` names while speaking of a backup: a technique whose own
    /// undo failed says where the only copy is.
    pub fn outstanding(&self, error: &str) -> Outstanding {
        self.with(|r| {
            let mut out = Outstanding {
                artifacts: r.registered.clone(),
                kept: Vec::new(),
            };
            let backup_error = speaks_of_a_backup(error);
            let mut paths: Vec<&PathBuf> = r.created.iter().filter(|p| exists(p)).collect();
            paths.dedup();
            for path in &paths {
                if paths.iter().any(|other| other != path && path.starts_with(other))
                    || r.registered.iter().any(|a| names(a, path))
                {
                    continue;
                }
                let shown = path.to_string_lossy().into_owned();
                let holds_backup = r
                    .kept
                    .iter()
                    .any(|k| exists(k) && (k.starts_with(path) || path.starts_with(k)));
                if holds_backup || (backup_error && names(error, path)) {
                    out.kept.push(shown);
                } else if !out.artifacts.contains(&shown) {
                    out.artifacts.push(shown);
                }
            }
            out
        })
    }

    /// Whether `artifact` is a path one of the helpers created that exists.
    pub fn still_there(&self, artifact: &str) -> bool {
        self.with(|r| r.created.iter().any(|p| p == Path::new(artifact) && exists(p)))
    }

    /// What a result that asks for no cleanup left behind without a word: not
    /// among its `artifacts`, nor in its `message`.
    pub fn undisclosed(&self, artifacts: &[String], message: &str) -> Outstanding {
        let mut left = self.outstanding(message);
        left.artifacts.retain(|a| {
            !artifacts.iter().any(|listed| listed == a || names(listed, Path::new(a)))
                && !names(message, Path::new(a))
        });
        left
    }

    /// Tell the run to stop (the hive aborted it): `stopped` says so inside
    /// it, and the runner gives its execute a bounded time to return.
    pub fn stop(&self, reason: &str) {
        self.with(|r| {
            r.stopped.get_or_insert_with(|| reason.to_string());
        });
    }

    /// Why the run was told to stop, once it was.
    pub fn stopped(&self) -> Option<String> {
        self.with(|r| r.stopped.clone())
    }
}

/// Poll `run` with `record` as the record of this task's run.
pub async fn scope<F: Future>(record: Arc<RunRecord>, run: F) -> F::Output {
    RUN.scope(record, run).await
}

/// The record of this task's run, if it is one.
pub fn current() -> Option<Arc<RunRecord>> {
    RUN.try_with(Arc::clone).ok()
}

fn note(f: impl FnOnce(&mut Inner)) {
    // Outside a run (a cleanup, Voltron's key and journal, a unit test, a
    // task a technique spawned) there is nothing to note it in.
    let _ = RUN.try_with(|record| record.with(f));
}

/// Note a change this run is about to make, as its technique's cleanup wants
/// it ("user:<name>", a file it writes outside its private directory ...):
/// should execute not come to a result, cleanup is called with it.  Not for
/// what `create_private_dir`, `create_private_file` and the log helpers
/// make: they note it themselves.
pub fn register(artifact: impl Into<String>) {
    let artifact = artifact.into();
    note(|r| {
        if !r.registered.contains(&artifact) {
            r.registered.push(artifact);
        }
    });
}

/// What was registered has been undone (`utils::run_files::undo` says so
/// after its cleanup worked): the runner need not do it again.
pub fn undone() {
    note(|r| r.registered.clear());
}

/// Whether this run registered a change that has not been undone.
pub fn changed() -> bool {
    RUN.try_with(|record| record.with(|r| !r.registered.is_empty())).unwrap_or(false)
}

/// Note a path one of the private helpers created.
pub fn created(path: &Path) {
    note(|r| r.created.push(path.to_path_buf()));
}

/// Leave `backup` alone from now on: putting it back failed, and it is the
/// only copy.
pub fn keep(backup: &Path) {
    note(|r| r.kept.push(backup.to_path_buf()));
}

/// Whether this task's run was told to stop.
pub fn told_to_stop() -> bool {
    RUN.try_with(|record| record.stopped().is_some()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::workdir::{create_private_dir, create_private_file};
    use crate::safety::{copy_backup_preserving_times, restore_file_backup};
    use std::io::Write;

    fn record() -> Arc<RunRecord> {
        Arc::new(RunRecord::default())
    }

    #[tokio::test]
    async fn the_helpers_note_what_they_make_and_only_what_is_left_is_outstanding() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("signalbench_t");
        let log = temp.path().join("signalbench_t.log");
        let r = record();
        let dir = scope(r.clone(), async {
            register("user:sbtest");
            let gone = create_private_dir(base.to_str().unwrap()).unwrap();
            std::fs::remove_dir(&gone).unwrap();
            let dir = create_private_dir(base.to_str().unwrap()).unwrap();
            // Inside the directory: the directory stands for it.
            create_private_file(&Path::new(&dir).join("manifest.json")).unwrap();
            crate::utils::create_private_log(log.to_str().unwrap()).unwrap();
            dir
        })
        .await;
        let out = r.outstanding("some error");
        assert_eq!(out.artifacts, ["user:sbtest", dir.as_str(), log.to_str().unwrap()]);
        assert!(out.kept.is_empty());
        // Outside a run nothing is noted, and nothing breaks.
        create_private_dir(base.to_str().unwrap()).unwrap();
        register("nobody's");
        assert_eq!(r.outstanding("").artifacts.len(), 3);
    }

    #[tokio::test]
    async fn an_artifact_that_names_a_path_stands_for_it() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("signalbench_shadow_backups");
        let r = record();
        let dir = scope(r.clone(), async {
            let dir = create_private_dir(base.to_str().unwrap()).unwrap();
            register(format!("shadow_backups:{dir}"));
            dir
        })
        .await;
        assert_eq!(r.outstanding("").artifacts, [format!("shadow_backups:{dir}")]);
    }

    /// A restore that failed inside the run: the backup is the only copy,
    /// so no cleanup is given it or its directory.
    #[tokio::test]
    async fn a_backup_that_could_not_be_put_back_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("sudoers");
        std::fs::write(&original, b"root ALL=(ALL) ALL\n").unwrap();
        let base = temp.path().join("signalbench_backup");
        let r = record();
        let dir = scope(r.clone(), async {
            let dir = create_private_dir(base.to_str().unwrap()).unwrap();
            let backup = Path::new(&dir).join("sudoers");
            copy_backup_preserving_times(&original, &backup).unwrap();
            assert_eq!(r.outstanding("").artifacts, [dir.as_str()], "restorable until a restore failed");
            // the target's directory is gone: nothing can be put back
            restore_file_backup(&backup, &temp.path().join("gone/sudoers")).unwrap_err();
            dir
        })
        .await;
        let out = r.outstanding("cron failed");
        assert!(out.artifacts.is_empty(), "{out:?}");
        assert_eq!(out.kept, [dir.as_str()]);
        assert!(Path::new(&dir).join("sudoers").exists());
    }

    /// The same, for a technique that restores by its own means and says so.
    #[tokio::test]
    async fn a_path_an_error_names_as_the_backup_is_kept() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("signalbench_history");
        let r = record();
        let dir = scope(r.clone(), async {
            let dir = create_private_dir(base.to_str().unwrap()).unwrap();
            let mut f = create_private_file(&Path::new(&dir).join("bash_history")).unwrap();
            f.write_all(b"ls\n").unwrap();
            dir
        })
        .await;
        let said = format!("could not restore ~/.bash_history; the backup is {dir}/bash_history");
        assert_eq!(r.outstanding(&said).kept, [dir.as_str()]);
        // Naming the path alone, or a longer name, does not keep it.
        assert_eq!(r.outstanding(&format!("cannot write {dir}/x: no space")).artifacts, [dir.as_str()]);
        assert_eq!(r.outstanding(&format!("backup in {dir}2")).artifacts, [dir.as_str()]);
    }

    #[tokio::test]
    async fn a_run_told_to_stop_knows_it() {
        let r = record();
        scope(r.clone(), async {
            assert!(!told_to_stop());
            r.stop("Aborted by server request");
            r.stop("later");
            assert!(told_to_stop());
        })
        .await;
        assert_eq!(r.stopped().as_deref(), Some("Aborted by server request"));
        assert!(!told_to_stop(), "no other task's run is stopped");
    }
}
