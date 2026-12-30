// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The files and directories one run of a technique makes.
//!
//! SignalBench runs as root on hosts with other users, who can prepare /tmp
//! beforehand, race a run and read everything readable.  So a run keeps to
//! these rules, whatever its parameters say:
//!
//!   - its directory is made new for it (0700, an unpredictable name beside
//!     the documented default), or is one the operator names: made new at
//!     exactly that path, or, if it is there already, used only when it is
//!     the caller's own and nobody else can write to it or swap it;
//!   - every file is made new (O_CREAT|O_EXCL|O_NOFOLLOW, 0600) in a
//!     directory where nobody else can replace it: nothing is ever written
//!     into, or executed from, a file somebody else put there;
//!   - an error on the way out removes everything made so far (`RunFiles`
//!     removes on drop; `finish` hands the list over as the artifacts), and
//!     only that: a directory that was there before stays, with whatever it
//!     held.
//!
//! A technique that keeps its own list of artifacts instead of a `RunFiles`
//! makes the same things with `private_run_dir`, `private_file`,
//! `write_private` and `install_new_file`, saves what it changes with
//! `save_for_restore`, and undoes a failed run with `undo_failed_run`.
//! `remove_artifacts` is every technique's removal.

use crate::config::TechniqueConfig;
use crate::safety::run_record;
use crate::safety::workdir::{
    self, create_new_private, create_private_dir, has_access_acl, others_may_write, resolve_parent, trusted_owner,
    verify_unswappable, NewFileRefusal,
};
use crate::techniques::AttackTechnique;
use log::{info, warn};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// A parameter with something in it, trimmed.
pub fn param(config: &TechniqueConfig, key: &str) -> Option<String> {
    config
        .parameters
        .get(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn euid() -> u32 {
    // SAFETY: geteuid cannot fail and takes nothing.
    unsafe { libc::geteuid() }
}

/// Nobody but root and the caller can change what the names below `dir`
/// (canonical) mean, at any level up to / (`verify_unswappable`).
fn trusted_path_to(dir: &Path) -> Result<(), String> {
    verify_unswappable(dir).map_err(|e| e.to_string())
}

/// The canonical path of an existing directory that is the caller's (or
/// root's) and that nobody else can write to, or swap, at any level.
pub fn trusted_dir(path: &Path) -> Result<PathBuf, String> {
    let real = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m = fs::symlink_metadata(&real).map_err(|e| format!("{}: {e}", real.display()))?;
    if !m.is_dir() {
        return Err(format!("{} is not a directory", path.display()));
    }
    if !trusted_owner(m.uid()) || m.mode() & 0o022 != 0 {
        return Err(format!(
            "{} exists and is not a directory only you can write to (uid {}, mode {:o})",
            path.display(),
            m.uid(),
            m.mode() & 0o7777
        ));
    }
    trusted_path_to(&real)?;
    Ok(real)
}

/// The canonical path of a regular file only root or the caller can change
/// or replace: what a run may execute, import or restore from when it did
/// not make it itself.
pub fn trusted_file(path: &Path) -> Result<PathBuf, String> {
    let real = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let m = fs::symlink_metadata(&real).map_err(|e| format!("{}: {e}", real.display()))?;
    if !m.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if !trusted_owner(m.uid()) || m.mode() & 0o022 != 0 {
        return Err(format!(
            "another user can change {} (uid {}, mode {:o})",
            path.display(),
            m.uid(),
            m.mode() & 0o7777
        ));
    }
    trusted_path_to(real.parent().unwrap_or(Path::new("/")))?;
    Ok(real)
}

/// Whether the program at `path` may be started by that name: the file, and
/// every directory and link on the way to it (/usr/bin/vi, the
/// /etc/alternatives/vi it names, ...), are root's or the caller's, and
/// nobody else can change them.  `trusted_file` looks at where the path ends
/// now; a link there may lie in a directory whose owner points it elsewhere
/// before the program is started.
pub fn trusted_program(path: &Path) -> Result<(), String> {
    use std::path::Component;
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{shown} is not an absolute path"));
    }
    let egid = unsafe { libc::getegid() };
    // What is left of the path, its next name last
    let names = |p: &Path| -> Vec<PathBuf> {
        let named = |c: &Component| matches!(c, Component::Normal(_) | Component::ParentDir);
        p.components().rev().filter(named).map(|c| PathBuf::from(c.as_os_str())).collect()
    };
    let mut left = names(path);
    let mut at = PathBuf::from("/");
    let mut links = 0;
    loop {
        let m = fs::symlink_metadata(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        let link = m.file_type().is_symlink();
        // in a sticky directory the next name must be a trusted owner's: it is looked at next
        let sticky = m.is_dir() && m.mode() & 0o1000 != 0;
        let open = !link && !sticky && others_may_write(m.mode(), m.gid(), &[0, egid], || has_access_acl(&at));
        if !trusted_owner(m.uid()) || open {
            return Err(format!("another user can change {} (uid {}, mode {:o})", at.display(), m.uid(), m.mode() & 0o7777));
        }
        if link {
            links += 1;
            if links > 40 {
                return Err(format!("{shown}: too many links"));
            }
            let target = fs::read_link(&at).map_err(|e| format!("{}: {e}", at.display()))?;
            at.pop();
            if target.is_absolute() {
                at = PathBuf::from("/");
            }
            left.extend(names(&target));
        }
        match left.pop() {
            Some(name) if name == Path::new("..") => {
                at.pop();
            }
            Some(name) => at.push(name),
            None if link => {}
            None if m.is_file() => return Ok(()),
            None => return Err(format!("{shown} is not a regular file")),
        }
    }
}

/// Read a file of the host's as text, at most `max` bytes of it: only a
/// regular file, opened without waiting -- another user's FIFO in place of
/// ~/.netrc cannot hold the run, nor a sparse terabyte fill its memory.
/// Err for bytes that are not UTF-8, as `fs::read_to_string`; a file cut at
/// `max` is converted lossily.
pub fn read_regular(path: &Path, max: u64) -> io::Result<String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        bytes.truncate(max as usize);
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The most `read_regular` keeps of a host file searched for credentials.
pub const SEARCH_LIMIT: u64 = 8 * 1024 * 1024;

/// The first `max` characters of `text` (never a slice through one).
pub fn head(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}... (truncated)", &text[..at]),
        None => text.to_string(),
    }
}

/// A run's log.  Writing to it never fails: a full disk (any user can fill
/// /tmp) must not end a run between a change and its undoing, by an error
/// or by a panic on `unwrap`.  The first failure is warned about.
#[derive(Debug)]
pub struct RunLog {
    file: File,
    failed: bool,
}

impl RunLog {
    pub fn new(file: File) -> Self {
        RunLog { file, failed: false }
    }

    /// The log of one run (`utils::create_run_log`: new, 0600, never through
    /// a link) and its path.
    pub fn create(requested: Option<&str>, default: &str) -> Result<(String, RunLog), String> {
        let (path, file) = super::create_run_log(requested, default)?;
        Ok((path, RunLog::new(file)))
    }

    /// A log inside a run's private directory.
    pub fn in_dir(path: &str) -> Result<RunLog, String> {
        private_file(path)
            .map(RunLog::new)
            .map_err(|e| format!("Failed to create log file {path}: {e}"))
    }
}

impl Write for RunLog {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Err(e) = self.file.write_all(bytes) {
            if !self.failed {
                warn!("the run's log is incomplete: {e}");
                self.failed = true;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What a run has made so far (see the module docs).
#[derive(Debug, Default)]
pub struct RunFiles {
    files: Vec<String>,
    dirs: Vec<String>,
    /// Files `claim` made, empty, to hold their names (among `files` too).
    held: Vec<String>,
}

impl RunFiles {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the directory `real` is in is one where only root and the
    /// caller can replace an entry; a directory this run made is.
    fn nobody_else_can_change(&self, real: &Path) -> Result<(), String> {
        let dir = real.parent().unwrap_or(Path::new("/"));
        if self.dirs.iter().any(|made| dir.starts_with(made)) {
            return Ok(());
        }
        trusted_path_to(dir)
    }

    /// The run's directory.  Nothing requested (or the documented default
    /// itself): `<default>_<random>`, new and 0700.  A path requested: made
    /// new there, 0700, its parent existing; or, if it exists, refused
    /// unless it is the caller's own and not writable by others -- then it
    /// is used, and stays.
    pub fn dir(&mut self, requested: Option<&str>, default: &str) -> Result<String, String> {
        let default = default.trim_end_matches('/');
        let requested = requested
            .map(|r| r.trim_end_matches('/'))
            .filter(|r| *r != default);
        let Some(requested) = requested else {
            let dir = create_private_dir(default)
                .map_err(|e| format!("cannot create a private directory beside {default}: {e}"))?;
            info!("Working directory of this run: {dir}");
            self.dirs.push(dir.clone());
            return Ok(dir);
        };
        let path = Path::new(if requested.is_empty() { "/" } else { requested });
        if fs::symlink_metadata(path).is_ok() {
            let real = trusted_dir(path).map_err(|e| format!("directory refused: {e}"))?;
            return Ok(real.to_string_lossy().into_owned());
        }
        let real = resolve_parent(path).map_err(|e| format!("directory refused: {e}"))?;
        self.nobody_else_can_change(&real).map_err(|e| format!("directory refused: {e}"))?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&real)
            .map_err(|e| format!("cannot create {}: {e}", real.display()))?;
        run_record::created(&real);
        let dir = real.to_string_lossy().into_owned();
        self.dirs.push(dir.clone());
        Ok(dir)
    }

    /// Where a file the run (or a program it starts) is about to write
    /// goes.  Nothing requested (or the documented default itself): the
    /// default's file name in a new private directory beside it.  A path
    /// requested: exactly there, refused if anything is there already or
    /// another user could swap it.
    pub fn place(&mut self, requested: Option<&str>, default: &str) -> Result<String, String> {
        match requested.filter(|r| *r != default) {
            Some(path) => self.claim(path),
            None => {
                let p = Path::new(default);
                let base = p.with_extension("");
                let dir = self.dir(None, &base.to_string_lossy())?;
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                self.claim(&format!("{dir}/{name}"))
            }
        }
    }

    /// Record a path a program this run starts will write, having checked
    /// that nothing is there and that nobody else can put anything there.
    /// In a directory others may make files in (/tmp itself) that is only so
    /// once there is a file: an empty one of ours is made, which the program
    /// writes to, or `create` replaces.
    pub fn claim(&mut self, path: &str) -> Result<String, String> {
        let real = resolve_parent(Path::new(path)).map_err(|e| format!("file refused: {e}"))?;
        self.nobody_else_can_change(&real).map_err(|e| format!("file {path} refused: {e}"))?;
        crate::safety::destructive_write::guarded_can_write(&real)
            .map_err(|e| format!("file {path} refused: {e}"))?;
        if fs::symlink_metadata(&real).is_ok() {
            return Err(format!("file {path} refused: something is already there"));
        }
        let dir = real.parent().unwrap_or(Path::new("/"));
        let shared = |m: &fs::Metadata| others_may_write(m.mode(), m.gid(), &[0, unsafe { libc::getegid() }], || has_access_acl(dir));
        if fs::symlink_metadata(dir).is_ok_and(|m| shared(&m)) {
            drop(self.create(path)?);
            self.held.push(real.to_string_lossy().into_owned());
        }
        run_record::created(&real);
        let real = real.to_string_lossy().into_owned();
        if !self.files.contains(&real) {
            self.files.push(real.clone());
        }
        Ok(real)
    }

    /// Make a new file, 0600, for writing.
    pub fn create(&mut self, path: &str) -> Result<File, String> {
        let real = resolve_parent(Path::new(path)).map_err(|e| format!("file refused: {e}"))?;
        self.nobody_else_can_change(&real).map_err(|e| format!("file {path} refused: {e}"))?;
        if let Some(i) = self.held.iter().position(|h| Path::new(h) == real) {
            self.held.swap_remove(i);
            // whoever takes the name in between makes the next step fail
            fs::remove_file(&real).map_err(|e| format!("cannot create {path}: {e}"))?;
        }
        let file = create_new_private(&real).map_err(|e| match e {
            NewFileRefusal::Exists => format!("file {path} refused: something is already there"),
            NewFileRefusal::Protected(reason) => format!("file {path} refused: {reason}"),
            NewFileRefusal::Io(e) => format!("cannot create {path}: {e}"),
        })?;
        let real = real.to_string_lossy().into_owned();
        if !self.files.contains(&real) {
            self.files.push(real);
        }
        Ok(file)
    }

    /// Make a new file, 0600, holding `content`.
    pub fn write(&mut self, path: &str, content: &[u8]) -> Result<(), String> {
        self.create(path)?
            .write_all(content)
            .map_err(|e| format!("cannot write {path}: {e}"))
    }

    /// Make a new executable script, 0700, closed before it is run (an open
    /// writer makes execve fail with ETXTBSY).
    pub fn script(&mut self, path: &str, content: &str) -> Result<(), String> {
        let mut file = self.create(path)?;
        file.write_all(content.as_bytes())
            .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o700)))
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("cannot write {path}: {e}"))
    }

    /// The run's log (`utils::create_run_log`: 0600 and new, the requested
    /// path exactly, or the default or a name beside it) and its path.
    pub fn log(&mut self, requested: Option<&str>, default: &str) -> Result<(String, RunLog), String> {
        let (path, log) = RunLog::create(requested, default)?;
        self.files.push(path.clone());
        Ok((path, log))
    }

    /// The artifacts of a run that got to its end, for its cleanup
    /// (`remove_artifacts`): the files, then the directories.
    pub fn finish(mut self) -> Vec<String> {
        self.take()
    }

    /// From here on the run changes what is not its own, and these files
    /// say how that is put back: a run cut off before its result (a panic,
    /// the hive's abort, its time limit) gives them to the technique's
    /// cleanup instead of removing them (`safety::run_record`).
    pub fn before_a_change(&self) {
        for made in self.files.iter().chain(&self.dirs) {
            run_record::register(made);
        }
    }

    fn take(&mut self) -> Vec<String> {
        let mut all = std::mem::take(&mut self.files);
        all.append(&mut self.dirs);
        all
    }
}

impl Drop for RunFiles {
    fn drop(&mut self) {
        let made = self.take();
        // With a change still to undo they are the runner's cleanup's: a
        // backup among them may be the only copy.
        if !made.is_empty() && !run_record::changed() {
            if let Err(e) = remove_artifacts(&made) {
                warn!("Left behind by a run that did not finish: {e}");
            }
        }
    }
}

/// Remove what a run made: its files, and the directories it created with
/// everything in them -- what is still mounted in a private one detached
/// first -- never across a mount or through a symlink, and never what the
/// destructive-write chokepoint protects (`utils::remove_artifact`).  Every
/// one is tried; Err names each that is still there, so a cleanup never says
/// it is done while something is.
pub fn remove_artifacts<S: AsRef<str>>(artifacts: &[S]) -> Result<(), String> {
    let mut problems = Vec::new();
    for path in artifacts.iter().map(AsRef::as_ref) {
        let removed = match fs::symlink_metadata(path) {
            Ok(m) if m.is_dir() && m.uid() == euid() => {
                let dir = Path::new(path);
                if workdir::verify_private_dir(dir).is_ok() {
                    let _ = workdir::detach_mounts_below(dir);
                }
                workdir::remove_dir_all_no_mounts(dir).map(|()| true)
            }
            _ => super::remove_artifact(path),
        };
        match removed {
            Ok(true) => info!("Removed artifact: {path}"),
            Ok(false) => {}
            Err(e) => {
                warn!("Not removed: {e}");
                problems.push(e);
            }
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// An error after a change: undo the change with `cleanup` (in a cleanup
/// scope: its commands run even after a signal) and return the error, with
/// what could not be undone added.
pub async fn undo<F>(error: String, cleanup: F) -> String
where
    F: std::future::Future<Output = Result<(), String>>,
{
    match super::subprocess::cleanup_scope(cleanup).await {
        Ok(()) => {
            run_record::undone();
            format!("{error} (what the run had done until then was undone)")
        }
        Err(left) => format!("{error}; not everything was undone: {left}"),
    }
}

/// List `change` -- a change to the system, in the words the technique's
/// cleanup understands -- before it is made: among the run's artifacts, and
/// in its record, which is what is left of the list when the run is cut off
/// (a panic, the hive's abort, its time limit).
pub fn list_change(artifacts: &mut Vec<String>, change: impl Into<String>) {
    let change = change.into();
    run_record::register(&change);
    artifacts.push(change);
}

/// `undo` with the technique's own cleanup of what the run has made and
/// changed so far.  (The runner cleans up after an Err too, with what the
/// run record names: `safety::run_record`.)
pub async fn undo_failed_run(
    technique: &dyn AttackTechnique,
    artifacts: &[String],
    error: String,
) -> String {
    if artifacts.is_empty() {
        return error;
    }
    undo(error, technique.cleanup(artifacts)).await
}

/// A new owner-only file (`safety::workdir::create_private_file`): 0600 from
/// the start, never through a link, never into a file someone else made.
pub fn private_file<P: AsRef<Path>>(path: P) -> io::Result<File> {
    workdir::create_private_file(path.as_ref())
}

/// `private_file` with its contents.
pub fn write_private<P: AsRef<Path>, B: AsRef<[u8]>>(path: P, bytes: B) -> io::Result<()> {
    private_file(path)?.write_all(bytes.as_ref())
}

/// A new file a technique installs in a system directory (a unit, a cron
/// file): made only when nothing is there -- a file of the administrator's
/// is never replaced, so cleanup never deletes one -- and complete before it
/// gets `mode`.
pub fn install_new_file(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut file = workdir::create_new_private(path).map_err(|e| match e {
        workdir::NewFileRefusal::Exists => io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists: left as it is", path.display()),
        ),
        workdir::NewFileRefusal::Protected(reason) => io::Error::other(reason.to_string()),
        workdir::NewFileRefusal::Io(e) => e,
    })?;
    let written = file
        .write_all(contents)
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(mode)));
    if written.is_err() {
        let _ = fs::remove_file(path);
    }
    written
}

/// A run's own directory for the documented path `base`: a new 0700
/// directory `<base>_<random>` beside it (`safety::workdir::
/// create_private_dir`).  `base` itself is never used, but one an operator
/// pointed at an existing directory must be theirs alone (`trusted_dir`).
pub fn private_run_dir(base: &str) -> Result<String, String> {
    let base = base.trim_end_matches('/');
    if !Path::new(base).is_absolute() || base.is_empty() {
        return Err(format!("{base} must be an absolute path below /"));
    }
    if !base.starts_with("/tmp/signalbench") && fs::symlink_metadata(base).is_ok() {
        trusted_dir(Path::new(base)).map_err(|e| format!("directory refused: {e}"))?;
    }
    create_private_dir(base).map_err(|e| format!("cannot create a private directory for {base}: {e}"))
}

/// A file cleanup can put back exactly: a plain file of the caller's with
/// one name.  Anything else -- a link into a dotfiles tree, another user's
/// file -- `restore_file_backup` refuses, so a technique must not change it.
pub fn restorable(target: &Path) -> Result<(), String> {
    let m = fs::symlink_metadata(target).map_err(|e| format!("{}: {e}", target.display()))?;
    if m.is_file() && m.nlink() == 1 && m.uid() == unsafe { libc::geteuid() } {
        Ok(())
    } else {
        Err(format!(
            "{} is a link or another user's file: it could not be put back, so it is left alone",
            target.display()
        ))
    }
}

/// Copy `target` (its bytes, mode, group and times) into a new private
/// directory `<base>_<random>` for `restore_saved`, before it is changed.
/// Returns the copy's path.
pub fn save_for_restore(target: &Path, base: &str) -> Result<String, String> {
    restorable(target)?;
    let dir = private_run_dir(base)?;
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("saved");
    let copy = format!("{dir}/{name}");
    match crate::safety::copy_backup_preserving_times(target, Path::new(&copy)) {
        Ok(_) => Ok(copy),
        Err(e) => {
            let _ = workdir::remove_dir_all_no_mounts(Path::new(&dir));
            Err(format!("cannot save {}: {e}", target.display()))
        }
    }
}

/// Put a copy `save_for_restore` made back over `target`, then remove its
/// directory.  On an Err the copy is still where it was.
pub fn restore_saved(copy: &Path, target: &Path) -> Result<(), String> {
    let dir = copy.parent().ok_or("a saved copy with no directory")?;
    workdir::verify_private_dir(dir).map_err(|e| e.to_string())?;
    crate::safety::restore_file_backup(copy, target)
        .map_err(|e| format!("{e}; the original is kept at {}", copy.display()))?;
    workdir::remove_dir_all_no_mounts(dir)
}

/// The `sh -c` line that makes the marker file `path`, as root, in a
/// directory such as /tmp: our own leftover is replaced, anything else there
/// (a planted link, FIFO, directory or file) makes it fail at once, and
/// nothing is ever written through it.  The file is written under a name
/// nobody can have prepared and then given its own with link(2), which
/// fails for whatever is there.  (dash's `set -C` opens a FIFO that is there
/// and waits for a reader, for good; -T: ln would put it into a directory.)
/// The line's status is the marker's: `&&` may follow it.
pub fn marker_script(path: &str, text: &str) -> String {
    format!(
        "m={path}; if [ -f \"$m\" ] && [ ! -L \"$m\" ] && [ -O \"$m\" ]; then rm -f \"$m\"; fi; \
         t=$(mktemp \"$m.XXXXXX\") && echo '{text} - created at '\"$(date)\" > \"$t\" \
         && touch \"$t\" && ln -T \"$t\" \"$m\"; r=$?; rm -f \"$t\"; [ \"$r\" -eq 0 ]"
    )
}

/// `command`'s output appended to `file` in this run's private directory
/// `dir`, for a line that other processes run later (a login shell, cron).
/// It writes only while `dir` is still a directory of the user running it:
/// once /tmp is cleared -- a reboot, with --no-cleanup -- another user could
/// make `dir` again, with a link in it, and root would write through it.
/// The name is looked up once, by cd: what is checked is what is written
/// to, however fast someone swaps it.
pub fn append_if_ours(command: &str, dir: &str, file: &str) -> String {
    format!(
        "( command cd -P {dir} 2>/dev/null && [ \"$(pwd -P)\" = {dir} ] && [ -O . ] && {command} >> ./{file} ) || :"
    )
}

/// Whether `pid` still runs the program or script the run started, by its
/// command line: a pid may have been given to somebody else's process since.
pub fn still_ours(pid: u32, needle: &str) -> bool {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|c| String::from_utf8_lossy(&c).replace('\0', " ").contains(needle))
        .unwrap_or(false)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::utils::bounded::Command;
    use std::os::unix::fs::symlink;
    use std::process::Output;

    fn mode(path: &str) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn here(dir: &tempfile::TempDir, name: &str) -> String {
        dir.path().join(name).to_string_lossy().into_owned()
    }

    #[test]
    fn the_default_directory_is_new_private_and_beside_the_documented_one() {
        let t = tempfile::tempdir().unwrap();
        let default = here(&t, "signalbench_x");
        // another user made the documented path first
        fs::create_dir(&default).unwrap();
        fs::write(format!("{default}/argparse.py"), "evil").unwrap();
        let mut run = RunFiles::new();
        for requested in [None, Some(default.as_str())] {
            let dir = run.dir(requested, &default).unwrap();
            assert!(dir.starts_with(&format!("{default}_")), "{dir}");
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        }
        drop(run);
        assert!(Path::new(&default).join("argparse.py").exists());
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 1, "the run's directories go on drop");
    }

    #[test]
    fn a_directory_others_can_write_to_is_refused_and_an_own_one_is_kept() {
        let t = tempfile::tempdir().unwrap();
        let shared = here(&t, "shared");
        fs::create_dir(&shared).unwrap();
        for m in [0o777, 0o1777, 0o775] {
            fs::set_permissions(&shared, fs::Permissions::from_mode(m)).unwrap();
            let e = RunFiles::new().dir(Some(&shared), "/tmp/d").unwrap_err();
            assert!(e.contains("not a directory only you can write to"), "{m:o}: {e}");
        }
        // nor one below a directory others can write to
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        fs::create_dir(format!("{shared}/mine")).unwrap();
        for path in [format!("{shared}/mine"), format!("{shared}/new")] {
            let e = RunFiles::new().dir(Some(&path), "/tmp/d").unwrap_err();
            assert!(e.contains("another user can change"), "{e}");
        }
        // nor the default, beside a documented path in a /tmp that is not sticky
        let e = RunFiles::new().dir(None, &format!("{shared}/signalbench_x")).unwrap_err();
        assert!(e.contains("another user can change"), "{e}");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        RunFiles::new().dir(None, &format!("{shared}/signalbench_x")).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let own = here(&t, "own");
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(format!("{own}/keep"), "k").unwrap();
        let mut run = RunFiles::new();
        let dir = run.dir(Some(&own), "/tmp/d").unwrap();
        run.write(&format!("{dir}/mine"), b"m").unwrap();
        assert!(run.write(&format!("{dir}/keep"), b"x").is_err(), "an existing file is never written");
        remove_artifacts(&run.finish()).unwrap();
        assert_eq!(fs::read_to_string(format!("{own}/keep")).unwrap(), "k");
        assert!(!Path::new(&own).join("mine").exists());
        // a new path is made there, 0700, and goes again
        let fresh = here(&t, "fresh");
        let mut run = RunFiles::new();
        run.dir(Some(&fresh), "/tmp/d").unwrap();
        assert_eq!(mode(&fresh), 0o700);
        remove_artifacts(&run.finish()).unwrap();
        assert!(!Path::new(&fresh).exists());
    }

    #[test]
    fn a_planted_file_or_link_is_never_written_and_new_files_are_owner_only() {
        let t = tempfile::tempdir().unwrap();
        let victim = here(&t, "victim");
        fs::write(&victim, "v").unwrap();
        let link = here(&t, "link");
        symlink(&victim, &link).unwrap();
        let dangling = here(&t, "dangling");
        symlink(here(&t, "nowhere"), &dangling).unwrap();
        let mut run = RunFiles::new();
        for planted in [&victim, &link, &dangling] {
            assert!(run.write(planted, b"x").is_err(), "{planted}");
            assert!(run.claim(planted).is_err(), "{planted}");
            assert!(run.place(Some(planted), "/tmp/f").is_err(), "{planted}");
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "v");
        assert!(!Path::new(&here(&t, "nowhere")).exists());
        let secret = here(&t, "secret");
        run.write(&secret, b"s").unwrap();
        assert_eq!(mode(&secret), 0o600);
        let script = here(&t, "script.sh");
        run.script(&script, "#!/bin/sh\n").unwrap();
        assert_eq!(mode(&script), 0o700);
        drop(run);
        for gone in [&secret, &script] {
            assert!(!Path::new(gone).exists(), "{gone} left by a run that did not finish");
        }
        assert!(fs::symlink_metadata(&link).is_ok(), "what the run did not make stays");
    }

    /// A run cut off after it changed the system (a panic, a task dropped
    /// half way) leaves its files -- the backup may be the only copy -- for
    /// the technique's cleanup, which its record gives them to; once the
    /// change is undone they are removed as after any other error.
    #[tokio::test]
    async fn files_that_undo_a_change_outlive_a_run_cut_off() {
        use crate::safety::run_record::{scope, RunRecord};
        let t = tempfile::tempdir().unwrap();
        let base = here(&t, "signalbench_audit");
        let record = std::sync::Arc::new(RunRecord::default());
        let made = std::sync::Mutex::new(String::new());
        let run = scope(record.clone(), async {
            let mut run = RunFiles::new();
            let dir = run.dir(None, &base).unwrap();
            run.write(&format!("{dir}/backup.json"), b"rules").unwrap();
            *made.lock().unwrap() = dir;
            run.before_a_change();
            std::future::pending::<()>().await;
        });
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), run).await.is_err());
        let dir = made.lock().unwrap().clone();
        let backup = format!("{dir}/backup.json");
        assert_eq!(fs::read_to_string(&backup).unwrap(), "rules", "the only copy is gone");
        assert_eq!(record.outstanding("").artifacts, [backup, dir.clone()]);
        remove_artifacts(&[dir]).unwrap();

        // listed, undone by `undo`: the runner is given nothing again
        let record = std::sync::Arc::new(RunRecord::default());
        let e = scope(record.clone(), async {
            let mut run = RunFiles::new();
            run.dir(None, &base).unwrap();
            let mut artifacts = Vec::new();
            list_change(&mut artifacts, "user:sbtest");
            assert_eq!(artifacts, ["user:sbtest"]);
            undo("chpasswd failed".into(), async { Ok(()) }).await
        })
        .await;
        assert!(e.starts_with("chpasswd failed (what the run had done"), "{e}");
        assert!(record.outstanding(&e).is_empty());
        assert_eq!(fs::read_dir(t.path()).unwrap().count(), 0);
        // ... and what could not be undone is
        let record = std::sync::Arc::new(RunRecord::default());
        let e = scope(record.clone(), async {
            let mut artifacts = Vec::new();
            list_change(&mut artifacts, "user:sbtest");
            undo("chpasswd failed".into(), async { Err("userdel failed".into()) }).await
        })
        .await;
        assert_eq!(e, "chpasswd failed; not everything was undone: userdel failed");
        assert_eq!(record.outstanding(&e).artifacts, ["user:sbtest"]);
    }

    #[test]
    fn a_default_file_goes_into_a_private_directory_under_its_own_name() {
        let t = tempfile::tempdir().unwrap();
        let default = here(&t, "signalbench_tool.py");
        fs::write(&default, "planted").unwrap();
        let mut run = RunFiles::new();
        let path = run.place(None, &default).unwrap();
        assert!(path.ends_with("/signalbench_tool.py"), "{path}");
        let dir = Path::new(&path).parent().unwrap();
        assert!(dir.to_str().unwrap().starts_with(&here(&t, "signalbench_tool_")), "{path}");
        assert_eq!(mode(dir.to_str().unwrap()), 0o700);
        remove_artifacts(&run.finish()).unwrap();
        assert!(!dir.exists());
        assert_eq!(fs::read_to_string(&default).unwrap(), "planted");
    }

    #[test]
    fn only_files_nobody_else_can_change_are_trusted() {
        assert!(trusted_file(Path::new("/bin/true")).is_ok());
        let t = tempfile::tempdir().unwrap();
        let f = here(&t, "f");
        fs::write(&f, "f").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(trusted_file(Path::new(&f)).is_err());
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(trusted_file(Path::new(&f)).is_ok());
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_file(Path::new(&f)).is_err());
    }

    /// rc3 RA-1: a program nobody else can change now, reached by a link they
    /// can, is not one root may start by that name.
    #[test]
    fn a_program_is_trusted_only_when_every_step_to_it_is() {
        assert_eq!(trusted_program(Path::new("/bin/sh")), Ok(()));
        let t = tempfile::tempdir().unwrap();
        let (bin, open) = (t.path().join("bin"), t.path().join("open"));
        for d in [&bin, &open] {
            fs::create_dir(d).unwrap();
            fs::set_permissions(d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let ok = |p: &Path| trusted_program(p);
        fs::write(bin.join("tool"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(bin.join("tool"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("tool", bin.join("relative")).unwrap();
        symlink("../bin/../bin/relative", bin.join("dots")).unwrap();
        symlink(bin.join("tool"), open.join("next")).unwrap();
        symlink(open.join("next"), bin.join("through")).unwrap();
        symlink("loop", bin.join("loop")).unwrap();
        for name in ["tool", "relative", "dots", "through"] {
            assert_eq!(ok(&bin.join(name)), Ok(()), "{name}");
        }
        for name in ["loop", "missing", "."] {
            assert!(ok(&bin.join(name)).is_err(), "{name}");
        }
        assert!(ok(Path::new("bin/tool")).is_err());
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(trusted_file(&bin.join("through")).is_ok(), "it ends well, for now");
        let e = ok(&bin.join("through")).unwrap_err();
        assert!(e.contains("another user can change") && e.contains("open"), "{e}");
        // sticky: nobody else can replace our link
        fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(ok(&bin.join("through")), Ok(()));
        fs::set_permissions(bin.join("tool"), fs::Permissions::from_mode(0o757)).unwrap();
        assert!(ok(&bin.join("tool")).is_err());
        fs::set_permissions(bin.join("tool"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ok(&bin.join("tool")).is_err());
    }

    /// rc3 CLAIM-1: in /tmp itself a name with nothing at it was called safe,
    /// and curl then wrote root's program into another user's file.
    #[test]
    fn a_name_claimed_in_a_shared_directory_is_held() {
        let t = tempfile::tempdir().unwrap();
        fs::set_permissions(t.path(), fs::Permissions::from_mode(0o1777)).unwrap();
        let tool = here(&t, "tool");
        let mut run = RunFiles::new();
        assert_eq!(run.place(Some(&tool), "/tmp/d").unwrap(), fs::canonicalize(&tool).unwrap().to_string_lossy());
        let m = fs::symlink_metadata(&tool).unwrap();
        assert!(m.is_file() && m.len() == 0 && m.uid() == euid());
        assert_eq!(mode(&tool), 0o600);
        assert!(run.claim(&tool).is_err(), "taken");
        // the callers that go on to write it themselves still can, once
        run.write(&tool, b"mine").unwrap();
        assert_eq!((fs::read(&tool).unwrap().as_slice(), mode(&tool)), (b"mine".as_slice(), 0o600));
        assert!(run.write(&tool, b"again").is_err());
        assert_eq!(run.files.len(), 1);
        drop(run);
        assert!(!Path::new(&tool).exists());
        // in a directory of the caller's alone nothing needs holding
        let own = here(&t, "own");
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        let mut run = RunFiles::new();
        let path = run.claim(&format!("{own}/out")).unwrap();
        assert!(!Path::new(&path).exists());
    }

    #[test]
    fn a_fifo_or_an_endless_file_does_not_hold_a_search() {
        let t = tempfile::tempdir().unwrap();
        let fifo = std::ffi::CString::new(here(&t, ".netrc")).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o666) }, 0);
        assert!(read_regular(Path::new(fifo.to_str().unwrap()), 10).is_err());
        assert!(read_regular(Path::new("/dev/zero"), 10).is_err());
        let big = here(&t, "big");
        File::create(&big).unwrap().set_len(1 << 40).unwrap();
        assert_eq!(read_regular(Path::new(&big), 1000).unwrap().len(), 1000);
        fs::write(&big, "small").unwrap();
        assert_eq!(read_regular(Path::new(&big), 1000).unwrap(), "small");
    }

    #[test]
    fn a_log_on_a_full_disk_does_not_stop_a_run() {
        let mut log = RunLog::new(fs::OpenOptions::new().write(true).open("/dev/full").unwrap());
        writeln!(log, "line").unwrap();
        writeln!(log, "line").unwrap();
    }

    #[test]
    fn head_never_cuts_a_character() {
        assert_eq!(head("abc", 3), "abc");
        assert_eq!(head("\u{e9}\u{e9}\u{e9}", 2), "\u{e9}\u{e9}... (truncated)");
    }

    #[test]
    fn a_pid_is_ours_only_while_it_runs_our_program() {
        assert!(!still_ours(1, "signalbench_nothing_runs_as_this"));
        let mut c = crate::utils::subprocess::StdCommand::new("sleep").arg("31.4159").spawn().unwrap();
        // the exec may be a moment away
        let ours = (0..50).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            still_ours(c.id(), "31.4159")
        });
        assert!(ours);
        c.kill().unwrap();
        c.wait().unwrap();
        assert!(!still_ours(c.id(), "31.4159"));
    }

    #[test]
    fn a_run_directory_is_new_private_and_never_the_documented_path() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("signalbench_x");
        // someone made the documented path first, with a payload in it
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(base.join("date"), "#!/bin/sh\n").unwrap();
        let dir = private_run_dir(base.to_str().unwrap()).unwrap();
        assert!(dir.starts_with(&format!("{}_", base.display())), "{dir}");
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        // a directory given that others can write to is refused
        fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
        let e = private_run_dir(base.to_str().unwrap()).unwrap_err();
        assert!(e.contains("not a directory only you can write to"), "{e}");
        assert!(private_run_dir("relative").is_err());
        assert!(private_run_dir("/").is_err());
    }

    #[test]
    fn a_directory_whose_parents_others_can_change_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let open = temp.path().join("open");
        let mine = open.join("mine");
        fs::create_dir_all(&mine).unwrap();
        fs::set_permissions(&mine, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(trusted_dir(&mine).unwrap(), fs::canonicalize(&mine).unwrap());
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let e = trusted_dir(&mine).unwrap_err();
        assert!(e.contains("another user can change"), "{e}");
        assert!(private_run_dir(open.join("new").to_str().unwrap()).is_err());
        // sticky, as /tmp is: others cannot move `mine` aside
        fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).unwrap();
        trusted_dir(&mine).unwrap();
        assert!(trusted_dir(&open).is_err(), "but the open one is nobody's alone");
        assert!(trusted_dir(Path::new("/etc/passwd")).is_err());
    }

    #[test]
    fn run_files_are_removed_and_what_stays_is_an_error() {
        let temp = tempfile::tempdir().unwrap();
        let p = |n: &str| temp.path().join(n).to_string_lossy().into_owned();
        fs::write(p("keep"), b"keep").unwrap();
        fs::create_dir(p("dir")).unwrap();
        fs::write(p("dir/f"), b"x").unwrap();
        symlink(p("keep"), p("link")).unwrap();
        remove_artifacts(&[p("dir"), p("dir/f"), p("link"), p("never")]).unwrap();
        assert!(!Path::new(&p("dir")).exists());
        assert!(fs::symlink_metadata(p("link")).is_err());
        assert_eq!(fs::read(p("keep")).unwrap(), b"keep", "a link's target stays");
        // a protected name cannot go: the others still do, and it is an Err
        fs::write(p("pam_unix.so"), b"m").unwrap();
        fs::write(p("last"), b"x").unwrap();
        let e = remove_artifacts(&[p("pam_unix.so"), p("last")]).unwrap_err();
        assert!(e.contains("pam_unix.so"), "{e}");
        assert!(!Path::new(&p("last")).exists());
    }

    /// A technique whose cleanup removes what it is given.
    struct Undoes;

    impl AttackTechnique for Undoes {
        fn info(&self) -> crate::techniques::Technique {
            unimplemented!("a cleanup only")
        }
        fn execute<'a>(&'a self, _config: &'a TechniqueConfig, _dry_run: bool) -> crate::techniques::ExecuteFuture<'a> {
            Box::pin(async { Err("a cleanup only".to_string()) })
        }
        fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> crate::techniques::CleanupFuture<'a> {
            Box::pin(async move { remove_artifacts(artifacts) })
        }
    }

    /// v1.10 rc 2, TG-11: the runner cleans up after every error too, which
    /// hid that a technique's own undoing had stopped working.
    #[tokio::test]
    async fn a_failed_run_is_undone_by_its_own_cleanup() {
        let t = tempfile::tempdir().unwrap();
        // remove_artifacts refuses the second, a real PAM module's name
        let (made, refused) = (here(&t, "made"), here(&t, "pam_unix.so"));
        for f in [&made, &refused] {
            fs::write(f, "x").unwrap();
        }
        run_record::scope(std::sync::Arc::default(), async {
            run_record::register("a change");
            let nothing = undo_failed_run(&Undoes, &[], "why".into()).await;
            assert_eq!(nothing, "why");
            let left = undo_failed_run(&Undoes, std::slice::from_ref(&refused), "why".into()).await;
            assert!(left.starts_with("why; not everything was undone"), "{left}");
            assert!(run_record::changed(), "the runner still has it to do");
            let undone = undo_failed_run(&Undoes, std::slice::from_ref(&made), "why".into()).await;
            assert!(undone.starts_with("why (") && undone.contains("was undone"), "{undone}");
            assert!(!Path::new(&made).exists() && !run_record::changed());
        })
        .await;
    }

    #[test]
    fn a_saved_file_comes_back_exactly_and_a_failed_restore_keeps_the_copy() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("signalbench_backup");
        let base = base.to_str().unwrap();
        let target = temp.path().join(".bashrc");
        fs::write(&target, b"original").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        let copy = save_for_restore(&target, base).unwrap();
        let dir = Path::new(&copy).parent().unwrap().to_path_buf();
        assert_eq!(mode(dir.to_str().unwrap()), 0o700);
        fs::write(&target, b"changed").unwrap();
        // while the target is a link (someone swapped it), nothing is written
        let aside = temp.path().join("aside");
        fs::rename(&target, &aside).unwrap();
        symlink(&aside, &target).unwrap();
        let e = restore_saved(Path::new(&copy), &target).unwrap_err();
        assert!(e.contains("kept at") && Path::new(&copy).exists(), "{e}");
        assert_eq!(fs::read(&aside).unwrap(), b"changed");
        assert!(save_for_restore(&target, base).is_err(), "a link is not changed either");
        fs::remove_file(&target).unwrap();
        fs::rename(&aside, &target).unwrap();
        restore_saved(Path::new(&copy), &target).unwrap();
        assert_eq!((fs::read(&target).unwrap().as_slice(), mode(target.to_str().unwrap())), (b"original".as_slice(), 0o640));
        assert!(!dir.exists());
        // a copy in a directory others can enter is never restored from
        let open = temp.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(open.join(".bashrc"), b"planted").unwrap();
        assert!(restore_saved(&open.join(".bashrc"), &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"original");
    }

    #[test]
    fn a_system_file_is_installed_only_where_nothing_is() {
        let temp = tempfile::tempdir().unwrap();
        let unit = temp.path().join("x.service");
        install_new_file(&unit, b"[Unit]\n", 0o644).unwrap();
        assert_eq!((fs::read(&unit).unwrap().as_slice(), mode(unit.to_str().unwrap())), (b"[Unit]\n".as_slice(), 0o644));
        let e = install_new_file(&unit, b"other", 0o644).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert_eq!(fs::read(&unit).unwrap(), b"[Unit]\n");
        let link = temp.path().join("y.service");
        symlink(temp.path().join("nowhere"), &link).unwrap();
        assert!(install_new_file(&link, b"x", 0o644).is_err());
        assert!(!temp.path().join("nowhere").exists());
    }

    async fn sh(line: &str) -> Output {
        Command::new("sh").args(["-c", line]).output().await.unwrap()
    }

    /// Root's `touch X && echo .. > X` in /tmp wrote through a planted link.
    #[tokio::test]
    async fn a_marker_never_goes_through_a_planted_link() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("marker");
        let line = marker_script(marker.to_str().unwrap(), "SignalBench marker");
        assert!(sh(&line).await.status.success());
        assert!(fs::read_to_string(&marker).unwrap().starts_with("SignalBench marker - created at "));
        // our own leftover does not stop the next run
        assert!(sh(&line).await.status.success());
        // a link, to a file or dangling, does -- and is not followed
        for exists in [true, false] {
            let target = temp.path().join(format!("target-{exists}"));
            if exists {
                fs::write(&target, b"keep").unwrap();
            }
            fs::remove_file(&marker).unwrap();
            symlink(&target, &marker).unwrap();
            assert!(!sh(&line).await.status.success());
            assert_eq!(target.exists(), exists);
            if exists {
                assert_eq!(fs::read(&target).unwrap(), b"keep");
            }
        }
    }

    /// v1.10 rc 2, CE-2: dash's noclobber opened a planted FIFO.  With no
    /// reader root's sh hung in open(), for good where the kernel had
    /// started it; with one, the run reported a marker it never made.
    #[tokio::test]
    async fn a_marker_is_never_a_planted_fifo_or_directory() {
        let temp = tempfile::tempdir().unwrap();
        let marker = temp.path().join("marker");
        let name = std::ffi::CString::new(marker.to_str().unwrap()).unwrap();
        // (alone, and with the `&& id` T1611-SOCK adds)
        let line = marker_script(marker.to_str().unwrap(), "SignalBench marker");
        let lines = [line.clone(), format!("{line} && echo made")];
        let names = || fs::read_dir(temp.path()).unwrap().count();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o666) }, 0);
        for read in [false, true] {
            // a reader that does not wait for a writer
            let reader = read.then(|| {
                fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(&marker).unwrap()
            });
            for line in &lines {
                let out = Command::new("sh")
                    .args(["-c", line])
                    .limit(std::time::Duration::from_secs(5))
                    .output()
                    .await
                    .expect("waited for a reader of the FIFO");
                assert!(!out.status.success() && out.stdout.is_empty(), "{out:?}");
            }
            if let Some(mut reader) = reader {
                let mut got = Vec::new();
                reader.read_to_end(&mut got).unwrap();
                assert_eq!(got, b"");
            }
            assert_eq!(names(), 1, "nothing beside the FIFO");
        }
        fs::remove_file(&marker).unwrap();
        fs::create_dir(&marker).unwrap();
        assert!(!sh(&line).await.status.success());
        assert_eq!((fs::read_dir(&marker).unwrap().count(), names()), (0, 1));
        fs::remove_dir(&marker).unwrap();
        let out = sh(&lines[1]).await;
        assert!(out.status.success() && out.stdout == b"made\n", "{out:?}");
        assert_eq!(names(), 1, "only the marker is left");
    }

    /// The boot and cron lines append only while the run's directory is
    /// theirs: not after someone else made it again.
    #[tokio::test]
    async fn a_later_line_writes_only_into_our_own_directory() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("run");
        let line = append_if_ours("echo boot", dir.to_str().unwrap(), "boot.log");
        let out = sh(&line).await;
        assert!(out.status.success() && out.stderr.is_empty(), "no directory: silent, {out:?}");
        assert!(!dir.exists());
        fs::create_dir(&dir).unwrap();
        sh(&line).await;
        assert_eq!(fs::read_to_string(dir.join("boot.log")).unwrap(), "boot\n");
        // a link where the directory was
        let elsewhere = temp.path().join("elsewhere");
        fs::rename(&dir, &elsewhere).unwrap();
        symlink(&elsewhere, &dir).unwrap();
        let out = sh(&line).await;
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert_eq!(fs::read_to_string(elsewhere.join("boot.log")).unwrap(), "boot\n");
        // rc3 RA-7: the name is looked up once, so swapping it after the
        // checks changes nothing; and the caller's own directory stays
        assert_eq!(line.matches(dir.to_str().unwrap()).count(), 2, "one cd and one comparison: {line}");
        fs::remove_file(&dir).unwrap();
        fs::rename(&elsewhere, &dir).unwrap();
        let swap = append_if_ours(
            &format!("mv {0} {0}.old && ln -s /nonexistent {0}; echo boot", dir.display()),
            dir.to_str().unwrap(),
            "boot.log",
        );
        let out = sh(&format!("cd /; {swap}; pwd")).await;
        assert_eq!(String::from_utf8_lossy(&out.stdout), "/\n", "{out:?}");
        assert_eq!(fs::read_to_string(temp.path().join("run.old/boot.log")).unwrap(), "boot\nboot\n");
    }

    /// The rules above, read off the source of the technique files that
    /// follow them: nothing there makes a file or directory another way,
    /// runs python with its script's directory on the import path, or starts
    /// a command that may never end.  (Each of those was a way to root for a
    /// local user, or a run that never finished, in 1.8.8.)
    #[test]
    fn the_techniques_make_files_and_run_programs_only_this_way() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/techniques");
        let banned = regex::Regex::new(
            r#"\bFile::create\(|\bcreate_dir_all\(|\.unwrap_or\(&"/tmp/|subprocess::Command\b|"python3"\)\s*\.arg\(&|python3 \{"#,
        )
        .unwrap();
        for name in [
            "collection", "command_and_control", "command_interpreter", "credential_access",
            "defense_evasion", "discovery", "dns_recon", "dnscat_c2", "execution",
            "lateral_movement", "network", "rdp", "rfb_client", "sharepoint_exfil",
        ] {
            let source = fs::read_to_string(dir.join(format!("{name}.rs"))).unwrap();
            let code = source.split("#[cfg(test)]").next().unwrap();
            let found: Vec<&str> = banned.find_iter(code).map(|m| m.as_str()).collect();
            assert!(found.is_empty(), "{name}.rs: {found:?} -- use utils::run_files and utils::bounded");
        }
        // and the pattern does find what it is for
        for bad in [
            "File::create(&log_file)",
            "fs::create_dir_all(&work_dir)",
            ".unwrap_or(&\"/tmp/signalbench_x\".to_string())",
            "use crate::utils::subprocess::Command;",
            "Command::new(\"python3\")\n                .arg(&script_file)",
            "format!(\"python3 {script_file}\")",
        ] {
            assert!(banned.is_match(bad), "{bad}");
        }
    }

    /// v1.10 rc 2, TG-3: each technique's change that is not a file is on
    /// the run's record before it is made; a run cut off between the two
    /// would otherwise be "cleaned up" with the change left in place.
    #[test]
    fn a_change_is_on_record_before_it_is_made() {
        let evasion = include_str!("../techniques/defense_evasion.rs");
        let credentials = include_str!("../techniques/credential_access.rs");
        let c2 = include_str!("../techniques/command_and_control.rs");
        let lateral = include_str!("../techniques/lateral_movement.rs");
        let privesc = include_str!("../techniques/privilege_escalation.rs");
        let persistence = include_str!("../techniques/persistence.rs");
        // (what, source, the change, what must come before it, how near)
        for (id, source, change, record, within) in [
            ("T1070.003", evasion, "match clear_history_file(history_path,", "run.before_a_change();", 1600),
            ("T1562.002", evasion, "system.manipulate(&state, &mut manipulation_log)", "for_each(run_record::register);", 700),
            ("T1110.002", credentials, "Command::whole(\"useradd\")", "run.before_a_change();", 1000),
            ("T1556.003", credentials, "= add_pam_line(target,", "run.before_a_change();", 150),
            ("T1205", c2, "\"iptables -A INPUT", "run_record::register(format!(\"ipt_rule|", 700),
            ("T1136.001", privesc, "Command::whole(\"useradd\")", "run_record::register(format!(\"user:", 500),
            ("T1098 account", persistence, "Command::whole(\"useradd\")", "data.save(&dir)?;", 100),
            ("T1098 key", persistence, "keys.append(block.as_bytes())?;", "data.save(&dir)?;", 50),
            ("T1098 shell", persistence, ".args([\"-s\", new_shell, test_username])", "data.save(&dir)?;", 250),
            ("T1098 groups", persistence, ".args([\"-aG\", group, test_username])", "data.save(&dir)?;", 150),
        ] {
            assert_eq!(source.matches(change).count(), 1, "{id}: {change}");
            let at = source.find(change).unwrap();
            let recorded = source[..at].rfind(record).unwrap_or_else(|| panic!("{id}: {record} is gone"));
            assert!(at - recorded < within, "{id}: {} bytes from {record} to {change}", at - recorded);
        }
        // T1021.004: nothing can cut the run off between the two
        let key = lateral.split("home.add_key(&pub_key_content, &mut changes)").nth(1).unwrap();
        let until = key.split("for_each(run_record::register);").next().unwrap();
        assert!(until.len() < 200 && until.matches(".await").count() == 1, "{until}");
    }

    /// v1.10 rc 2, TG-4: programs that rewrite the system's files are run
    /// whole: a Ctrl-C in the middle left /etc/group.<pid> behind.
    #[test]
    fn programs_that_rewrite_system_files_are_never_cut_short() {
        for file in fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src/techniques")).unwrap().flatten() {
            let Ok(source) = fs::read_to_string(file.path()) else { continue };
            for program in ["useradd", "usermod", "userdel", "groupadd", "groupdel", "gpasswd", "chpasswd", "chage", "ldconfig"] {
                let cut = format!("Command::new({program:?})");
                assert!(!source.contains(&cut), "{}: {cut}", file.path().display());
            }
        }
    }

}
