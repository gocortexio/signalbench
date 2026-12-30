// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SignalBench - Chain Execution Mode
// Implements file-based TTP chaining so each technique runs as a child process
// of the previous one, building a genuine parent/child process tree.

use crate::safety::workdir::{create_private_dir, create_private_file, verify_private_dir};
use crate::techniques::{get_technique_in, Matrix, MatrixSelection, Technique};
use log::{info, warn};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

/// Environment variable that stores the path to the chain session file.
/// Child processes read this to locate the shared chain state.
pub const CHAIN_FILE_ENV: &str = "SIGNALBENCH_CHAIN_FILE";

/// Prefix of a chain-file entry naming an ATT&CK-for-ICS technique.
const ICS_ENTRY_PREFIX: &str = "ics:";

/// The chain-file entry for a technique of `registry`, by which its child
/// finds that technique and no other: its ID, or its name when another
/// technique of its matrix has the same ID (T1016 and T1059 in Enterprise),
/// which an ID alone would leave to the first registered.  An ICS technique's
/// is prefixed "ics:", so its child is started with `--matrix ics` and an ICS
/// ID or name an Enterprise technique also has still reaches the ICS one.
pub fn chain_entry(info: &Technique, registry: &[Technique]) -> String {
    let reference = if !shares_id(info, registry) {
        info.id.clone()
    } else if info.name.contains('_') {
        // A lookup reads '_' as ' ', and so finds such a name only when all
        // its spaces are '_' (`find_technique_index`).
        info.name.replace(' ', "_")
    } else {
        info.name.clone()
    };
    format!("{}{reference}", entry_prefix(info.matrix))
}

/// The technique as the list of a chain's techniques names it: its ID, with
/// its name when another technique of its matrix has the same ID.
pub fn chain_label(info: &Technique, registry: &[Technique]) -> String {
    let prefix = entry_prefix(info.matrix);
    if shares_id(info, registry) {
        format!("{prefix}{} ({})", info.id, info.name)
    } else {
        format!("{prefix}{}", info.id)
    }
}

fn entry_prefix(matrix: Matrix) -> &'static str {
    match matrix {
        Matrix::Enterprise => "",
        Matrix::Ics => ICS_ENTRY_PREFIX,
    }
}

/// Whether more than one technique of `info`'s matrix has its ID (compared
/// as a lookup does, whatever the case).
fn shares_id(info: &Technique, registry: &[Technique]) -> bool {
    registry.iter().filter(|t| t.matrix == info.matrix && t.id.eq_ignore_ascii_case(&info.id)).count() > 1
}

/// (matrix the entry names, the ID or name to look up): Some(Ics) for an
/// "ics:" entry, None for anything else (looked up as before 1.10).
pub fn parse_chain_entry(entry: &str) -> (Option<MatrixSelection>, &str) {
    match entry.strip_prefix(ICS_ENTRY_PREFIX) {
        Some(id) => (Some(MatrixSelection::Ics), id),
        None => (None, entry),
    }
}

/// The chain file's name in its private directory.
const CHAIN_FILE_NAME: &str = "chain.txt";
/// The record beside it of the techniques that failed (`record_failure`).
const FAILURES_FILE_NAME: &str = "failed.txt";
/// The copy beside it of a configuration given as a pipe (`keep_config`).
const CONFIG_FILE_NAME: &str = "config.json";
/// The private directory's base name (`<temp_dir>/signalbench_chain_<random>`).
const CHAIN_DIR_BASE: &str = "signalbench_chain";
/// Most bytes of a chain file read.
const MAX_CHAIN_FILE: u64 = 1 << 20;

/// The name the process of a chain entry has in `ps`: its technique's ID,
/// dots replaced by dashes (e.g. T1003-001), whether the entry is the ID or
/// a name.
fn process_alias(entry: &str) -> String {
    let (matrix, reference) = parse_chain_entry(entry);
    get_technique_in(reference, matrix.unwrap_or(MatrixSelection::All))
        .map_or_else(|| reference.to_string(), |t| t.info().id)
        .replace('.', "-")
}

/// Write a list of entries (`chain_entry`), one a line, to a new
/// session-scoped chain file,
/// `<temp_dir>/signalbench_chain_<random>/chain.txt` (directory 0700, file
/// 0600), and export `SIGNALBENCH_CHAIN_FILE` into the current process's
/// environment so child processes inherit it.
///
/// The directory is what makes it safe as root: the file used to lie in
/// /tmp itself, 0644, and each pop wrote its successor to a sibling name
/// anyone could read off the first one and plant beforehand.
pub fn write_chain_file(entries: &[String]) -> Result<PathBuf, String> {
    let base = env::temp_dir().join(CHAIN_DIR_BASE);
    let dir = create_private_dir(&base.to_string_lossy())
        .map_err(|e| format!("Failed to create the chain file's directory: {e}"))?;
    let path = Path::new(&dir).join(CHAIN_FILE_NAME);
    if let Err(e) = write_entries(&path, entries) {
        delete_chain_file(&path);
        return Err(e);
    }

    // Export into current process so inherited child environment picks it up.
    env::set_var(CHAIN_FILE_ENV, &path);

    info!("[CHAIN] Chain file created: {:?} ({} entries)", path, entries.len());
    Ok(path)
}

fn write_entries(path: &Path, entries: &[String]) -> Result<(), String> {
    let mut file =
        create_private_file(path).map_err(|e| format!("Failed to create chain file {path:?}: {e}"))?;
    for entry in entries {
        writeln!(file, "{entry}").map_err(|e| format!("Failed to write chain file {path:?}: {e}"))?;
    }
    Ok(())
}

/// The chain file's directory, if `chain_file` is one `write_chain_file`
/// made: its two names, and a directory that is ours alone.  The path comes
/// from the environment, which decides neither what is read as a chain nor
/// what is deleted.
fn chain_dir(chain_file: &Path) -> Result<&Path, String> {
    let refused = |why: String| format!("Chain file {chain_file:?} refused: {why}");
    let dir = chain_file.parent().unwrap_or(Path::new(""));
    let named = |p: Option<&std::ffi::OsStr>| p.map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if named(chain_file.file_name()) != CHAIN_FILE_NAME
        || !named(dir.file_name()).starts_with(&format!("{CHAIN_DIR_BASE}_"))
    {
        return Err(refused("not a file signalbench made for a chain".into()));
    }
    verify_private_dir(dir).map_err(|e| refused(e.to_string()))?;
    Ok(dir)
}

/// The entries of the chain file; none when it (or its directory) is gone.
fn read_entries(chain_file: &Path) -> Result<Vec<String>, String> {
    read_lines(chain_file, chain_file)
}

/// The lines of `file`, the chain file or the record beside it; none when it
/// is not there.
fn read_lines(chain_file: &Path, file: &Path) -> Result<Vec<String>, String> {
    use std::os::unix::fs::OpenOptionsExt;
    if fs::symlink_metadata(file).is_err() {
        return Ok(Vec::new());
    }
    chain_dir(chain_file)?;
    let mut content = String::new();
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(file)
        .and_then(|f| f.take(MAX_CHAIN_FILE).read_to_string(&mut content))
        .map_err(|e| format!("Failed to read chain file: {e}"))?;
    Ok(content.lines().filter(|l| !l.is_empty()).map(str::to_string).collect())
}

/// Give `file` these lines atomically (write to .tmp then rename).
fn replace_lines(file: &Path, lines: &[String]) -> Result<(), String> {
    let tmp_path = file.with_extension("tmp");
    write_entries(&tmp_path, lines)?;
    fs::rename(&tmp_path, file).map_err(|e| format!("Failed to atomically update chain file: {e}"))
}

fn failures_file(chain_file: &Path) -> PathBuf {
    chain_file.with_file_name(FAILURES_FILE_NAME)
}

/// Record beside the chain file that a technique of the chain failed or was
/// partial.  Its process then goes on with the chain and exits 0: to the
/// process that waits for it any other exit code is a crash, which ends the
/// chain.  The first process reports what is recorded once all have run.
pub fn record_failure(chain_file: &Path, technique: &str, state: &str) -> Result<(), String> {
    chain_dir(chain_file)?;
    let mut failures = recorded_failures(chain_file)?;
    failures.push(format!("{technique} {state}"));
    replace_lines(&failures_file(chain_file), &failures)
}

/// What `record_failure` recorded, in the order the techniques ran.
pub fn recorded_failures(chain_file: &Path) -> Result<Vec<String>, String> {
    read_lines(chain_file, &failures_file(chain_file))
}

fn config_copy(chain_file: &Path) -> PathBuf {
    chain_file.with_file_name(CONFIG_FILE_NAME)
}

/// Keep a configuration read from a pipe beside the chain file, for every
/// process of the chain to read.  It is deleted with the chain file.
pub fn keep_config(chain_file: &Path, content: &str) -> Result<PathBuf, String> {
    chain_dir(chain_file)?;
    let copy = config_copy(chain_file);
    create_private_file(&copy)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .map_err(|e| format!("Failed to keep the configuration for the chain in {copy:?}: {e}"))?;
    Ok(copy)
}

/// Read and atomically remove the first entry from the chain file.
/// Returns `None` when the file is empty or missing.
pub fn pop_chain_entry(chain_file: &Path) -> Result<Option<String>, String> {
    let mut entries = read_entries(chain_file)?;
    if entries.is_empty() {
        return Ok(None);
    }
    let first = entries.remove(0);
    replace_lines(chain_file, &entries)?;
    Ok(Some(first))
}

/// Peek at all remaining entries in the chain file without modifying it.
/// Errors are logged as warnings and an empty list is returned so the chain
/// can continue rather than silently masking I/O failures.
pub fn peek_chain_entries(chain_file: &Path) -> Vec<String> {
    read_entries(chain_file).unwrap_or_else(|e| {
        warn!("[CHAIN] {e}");
        Vec::new()
    })
}

/// Called by the last process in a chain: delete the chain file and its
/// directory, unless a failure is recorded there, which the first process
/// has yet to report.  It deletes them then.  The copy of a configuration,
/// which can hold secrets, goes now: no process needs it any more, and the
/// first one may have been killed.
pub fn finish_chain_file(chain_file: &Path) {
    if fs::symlink_metadata(failures_file(chain_file)).is_err() {
        delete_chain_file(chain_file);
    } else if chain_dir(chain_file).is_ok() {
        let _ = fs::remove_file(config_copy(chain_file));
    }
}

/// Delete the chain file, what is beside it (the record of failures, the
/// copy of a configuration) and their directory.  Ignores errors if they are
/// already gone.
pub fn delete_chain_file(chain_file: &Path) {
    let dir = match chain_dir(chain_file) {
        Ok(dir) => dir,
        Err(e) => {
            if chain_file.exists() {
                warn!("[CHAIN] not deleted: {e}");
            }
            return;
        }
    };
    for file in [failures_file(chain_file), config_copy(chain_file), chain_file.to_path_buf()] {
        let _ = fs::remove_file(file.with_extension("tmp"));
        let _ = fs::remove_file(file);
    }
    match fs::remove_dir(dir) {
        Ok(()) => info!("[CHAIN] Chain file deleted: {:?}", chain_file),
        Err(e) => warn!("[CHAIN] Failed to delete chain file {:?}: {e}", chain_file),
    }
}

/// If `SIGNALBENCH_CHAIN_FILE` env var is set, delete that file.
/// Used by the signal handler to clean up on Ctrl+C, SIGTERM and SIGHUP.
pub fn cleanup_chain_file_from_env() {
    if let Ok(path) = env::var(CHAIN_FILE_ENV) {
        let p = Path::new(&path);
        delete_chain_file(p);
    }
}

/// The chain child this process is waiting for (0: none).
static CHILD: AtomicI32 = AtomicI32::new(0);

/// Pass a signal on to the rest of the chain: the child in progress cleans
/// up its own technique and passes it on in turn.  A Ctrl-C reaches the
/// whole process group by itself, but `kill <pid>` only this process: the
/// chain then went on without it.  Waits, at most `limit`, for the child to
/// end; false if it still runs.
pub async fn stop_child(limit: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    let mut told = 0;
    loop {
        let child = CHILD.load(Ordering::SeqCst);
        if child <= 0 {
            return true;
        }
        if told != child {
            // SAFETY: `spawn_with_argv0` clears CHILD before it reaps the
            // child, so this pid is still the child's.
            unsafe { libc::kill(child, libc::SIGTERM) };
            told = child;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// signalbench's own executable, for the next process of the chain -- if
/// the path still leads to the file this process runs.
fn own_executable() -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt;
    let exe = env::current_exe()
        .map_err(|e| format!("Failed to determine current executable path: {e}"))?;
    #[cfg(target_os = "linux")]
    {
        let id = |p: &Path| fs::metadata(p).map(|m| (m.dev(), m.ino()));
        let running = id(Path::new("/proc/self/exe")).map_err(|e| format!("/proc/self/exe: {e}"))?;
        if id(&exe).ok() != Some(running) {
            return Err(format!(
                "{} is not the signalbench that is running (replaced or deleted): the chain stops here",
                exe.display()
            ));
        }
    }
    Ok(exe)
}

/// Spawn the next `signalbench` child process.
///
/// * Pops the next entry from the chain file.
/// * Sets `argv[0]` to its technique's ID with dots replaced by dashes (Unix only; no-op on Windows).
/// * Explicitly propagates `SIGNALBENCH_CHAIN_FILE` into the child environment.
/// * Inherits all relevant parent flags.
/// * Blocks (waits) until the child exits.
/// * If the child exits non-zero, cleans up the chain file and returns an error.
///   A technique that failed is not such a case (`record_failure`).
///
/// Returns `Ok(())` when there are no more entries (chain finished cleanly).
pub fn spawn_next_chain_child(
    chain_file: &Path,
    dry_run: bool,
    no_cleanup: bool,
    config: Option<&std::path::Path>,
    force: bool,
    debug: bool,
    delay_cleanup: u64,
) -> Result<(), String> {
    let next_id = match pop_chain_entry(chain_file)? {
        Some(id) => id,
        None => {
            // No more entries — this process was the last in the chain.
            finish_chain_file(chain_file);
            return Ok(());
        }
    };

    info!("[CHAIN] Spawning child for technique: {next_id}");
    let (next_matrix, next_ref) = parse_chain_entry(&next_id);

    let child_name = process_alias(&next_id);

    // Determine the binary path (our own executable).
    let exe = own_executable()?;

    // Build the argument list for the child process.
    // Child will execute:  <alias> run <id or name> [flags] --chain
    let mut args: Vec<String> = vec![
        child_name.clone(), // argv[0] -- the TTP alias
        "run".to_string(),
        next_ref.to_string(),
    ];
    if let Some(matrix) = next_matrix {
        args.push("--matrix".to_string());
        args.push(matrix.as_str().to_string());
    }

    if dry_run {
        args.push("--dry-run".to_string());
    }
    if no_cleanup {
        args.push("--no-cleanup".to_string());
    }
    if force {
        args.push("--force".to_string());
    }
    if debug {
        args.push("--debug".to_string());
    }
    if delay_cleanup > 0 {
        args.push("--delay-cleanup".to_string());
        args.push(delay_cleanup.to_string());
    }
    if let Some(cfg) = config {
        args.push("--config".to_string());
        args.push(cfg.to_string_lossy().to_string());
    }
    args.push("--chain".to_string());

    // Spawn the child.  Explicitly set SIGNALBENCH_CHAIN_FILE on the child's
    // environment in addition to inheriting it, so the handoff is unambiguous
    // even if the parent's environment has been modified since the file was created.
    let status = spawn_with_argv0(&exe, &args, &child_name, chain_file)
        .map_err(|e| format!("Failed to spawn chain child '{next_id}': {e}"))?;

    if !status.success() {
        let code = status.code().unwrap_or(-1);
        warn!("[CHAIN] Child process '{next_id}' exited with code {code} -- aborting chain");
        delete_chain_file(chain_file);
        return Err(format!(
            "Chain aborted: child '{next_id}' exited with non-zero code {code}"
        ));
    }

    Ok(())
}

/// Rename the current process so it appears under the TTP ID in `ps`/`pstree`.
///
/// On Linux: uses `prctl(PR_SET_NAME)` (16-char limit including NUL).
/// On macOS: uses `pthread_setname_np()` to set the main thread name.
/// On Windows: no-op (process hollowing would be required — deferred per spec).
pub fn rename_current_process(ttp_id: &str) {
    // Replace dots with dashes: T1003.001 → T1003-001
    let alias = ttp_id.replace('.', "-");
    // prctl(PR_SET_NAME) on Linux enforces a 15-char + NUL limit.
    let trimmed: &str = if alias.len() > 15 { &alias[..15] } else { &alias };

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        if let Ok(name) = CString::new(trimmed.as_bytes()) {
            unsafe {
                libc::prctl(libc::PR_SET_NAME, name.as_ptr() as libc::c_ulong, 0, 0, 0);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        if let Ok(name) = CString::new(trimmed.as_bytes()) {
            unsafe {
                // macOS pthread_setname_np sets the name of the calling thread.
                libc::pthread_setname_np(name.as_ptr());
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = trimmed;
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Platform-specific process spawning with argv[0] manipulation
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(unix)]
fn spawn_with_argv0(
    exe: &Path,
    args: &[String],
    argv0: &str,
    chain_file: &Path,
) -> io::Result<std::process::ExitStatus> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(exe);
    // Skip args[0] (our alias) — real arguments start at index 1.
    cmd.args(&args[1..]);
    // Override argv[0] so `ps` shows the TTP ID for this child.
    cmd.arg0(argv0);
    // Explicitly set the chain file env var so the child can locate it even
    // if the inherited environment was modified after write_chain_file() ran.
    cmd.env(CHAIN_FILE_ENV, chain_file);
    // The umask signalbench was started with: the child sets its own.
    // SAFETY: restore_umask only calls umask(2), which is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            crate::safety::process::restore_umask();
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    CHILD.store(child.id() as i32, Ordering::SeqCst);
    // Wait without reaping, forget the pid, then reap: the signal handler
    // never signals a pid that is no longer the child's.
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        while libc::waitid(libc::P_PID, child.id(), &mut info, libc::WEXITED | libc::WNOWAIT) == -1
            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
        {}
    }
    CHILD.store(0, Ordering::SeqCst);
    child.wait()
}

#[cfg(not(unix))]
fn spawn_with_argv0(
    exe: &Path,
    args: &[String],
    _argv0: &str,
    chain_file: &Path,
) -> io::Result<std::process::ExitStatus> {
    // Windows: argv[0] manipulation is not supported; spawn normally.
    // Chain execution still works — only process renaming is a no-op.
    let mut cmd = std::process::Command::new(exe);
    cmd.args(&args[1..]);
    cmd.env(CHAIN_FILE_ENV, chain_file);
    cmd.status()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::techniques::find_technique_index;

    fn registry() -> Vec<Technique> {
        crate::techniques::get_all_techniques().iter().map(|t| t.info()).collect()
    }

    /// The index in `infos` of the technique a chain's process runs for `entry`.
    fn reached(entry: &str, infos: &[Technique]) -> Option<usize> {
        let (matrix, reference) = parse_chain_entry(entry);
        find_technique_index(infos, reference, matrix.unwrap_or(MatrixSelection::All))
    }

    #[test]
    fn an_entry_is_the_id_or_the_name_where_the_id_is_shared() {
        let infos = registry();
        let entry = |name: &str| {
            let info = infos.iter().find(|t| t.name == name).unwrap_or_else(|| panic!("no technique '{name}'"));
            (chain_entry(info, &infos), chain_label(info, &infos))
        };
        let same = |s: &str| (s.to_string(), s.to_string());
        assert_eq!(entry("System Information Discovery"), same("T1082"));
        for (id, names) in [
            ("T1016", ["System Network Configuration Discovery", "DNS reconnaissance or enumeration via DNSRecon"]),
            ("T1059", ["Advanced Command and Scripting Interpreter", "Possible C2 via dnscat2"]),
        ] {
            for name in names {
                assert_eq!(entry(name), (name.to_string(), format!("{id} ({name})")));
            }
        }
        let s7 = infos.iter().find(|t| t.id == "T0888-S7").unwrap();
        assert_eq!((chain_entry(s7, &infos), chain_label(s7, &infos)), same("ics:T0888-S7"));
        assert_eq!(parse_chain_entry("T1082"), (None, "T1082"));
        assert_eq!(parse_chain_entry("System Information Discovery"), (None, "System Information Discovery"));
        assert_eq!(parse_chain_entry("ics:T0802"), (Some(MatrixSelection::Ics), "T0802"));
        assert_eq!(parse_chain_entry("ics:Point & Tag"), (Some(MatrixSelection::Ics), "Point & Tag"));
    }

    /// 1.11.0: `category discovery --chain` ran System Network Configuration
    /// Discovery twice and DNSRecon, the other T1016, never.
    #[test]
    fn every_technique_is_reached_by_its_entry_and_its_process_named_by_its_id() {
        let infos = registry();
        let mut labels = std::collections::BTreeSet::new();
        for (n, info) in infos.iter().enumerate() {
            let entry = chain_entry(info, &infos);
            assert_eq!(reached(&entry, &infos), Some(n), "{} '{}': entry '{entry}'", info.id, info.name);
            assert_eq!(entry.lines().collect::<Vec<_>>(), [entry.as_str()], "one line of the chain file");
            assert_eq!(process_alias(&entry), info.id.replace('.', "-"), "{entry}");
            assert!(labels.insert(chain_label(info, &infos)), "{} '{}' is listed twice", info.id, info.name);
        }
    }

    /// Neither matrix has these today: an ICS ID held twice, an ID both
    /// matrices hold twice, and such techniques with '_' in their names.
    #[test]
    fn a_shared_id_is_told_apart_in_either_matrix() {
        let mut infos = registry();
        let like = |matrix, id: &str, name: &str| {
            let mut info = infos[0].clone();
            (info.matrix, info.id, info.name) = (matrix, id.into(), name.into());
            info
        };
        let added = [
            like(Matrix::Ics, "T0888-S7", "Another S7 Identification"),
            like(Matrix::Ics, "t0888-s7", "A Third (szl_read) One"),
            like(Matrix::Ics, "T1016", "System Network Configuration Discovery"),
            like(Matrix::Ics, "T1016", "ICS Names"),
            like(Matrix::Enterprise, "T1082", "Information by io_uring calls"),
        ];
        infos.extend(added);
        for (n, info) in infos.iter().enumerate() {
            let entry = chain_entry(info, &infos);
            assert_eq!(reached(&entry, &infos), Some(n), "{} '{}': entry '{entry}'", info.id, info.name);
        }
    }

    /// The chain file lay in /tmp itself, 0644, its successor's name
    /// readable off it: another user could plant `<name>.tmp`, a symlink or
    /// a file of theirs, and root wrote through it.
    #[test]
    fn the_chain_file_is_private_and_pops_in_order() {
        use std::os::unix::fs::MetadataExt;
        let entries = ["T1082", "ics:T0888-S7", "DNS reconnaissance or enumeration via DNSRecon"].map(String::from);
        let path = write_chain_file(&entries).unwrap();
        env::remove_var(CHAIN_FILE_ENV);
        let dir = path.parent().unwrap().to_path_buf();
        assert_eq!(fs::symlink_metadata(&dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(pop_chain_entry(&path).unwrap().as_deref(), Some("T1082"));
        assert_eq!(fs::symlink_metadata(&path).unwrap().mode() & 0o7777, 0o600);
        assert_eq!(peek_chain_entries(&path), entries[1..]);
        assert_eq!(pop_chain_entry(&path).unwrap().as_deref(), Some("ics:T0888-S7"));
        assert_eq!(pop_chain_entry(&path).unwrap().as_ref(), Some(&entries[2]), "a name's spaces are kept");
        assert_eq!(pop_chain_entry(&path).unwrap(), None);
        delete_chain_file(&path);
        assert!(!dir.exists(), "the directory goes with the file");
        assert_eq!(pop_chain_entry(&path).unwrap(), None);
    }

    /// Without the record a chain exits 0 whatever failed in it.  The last
    /// process leaves it for the first to report.
    #[test]
    fn a_recorded_failure_stays_until_the_first_process_deletes_it() {
        use std::os::unix::fs::MetadataExt;
        let new_chain = || {
            let path = write_chain_file(&[]).unwrap();
            env::remove_var(CHAIN_FILE_ENV);
            let dir = path.parent().unwrap().to_path_buf();
            (path, dir)
        };
        let (path, dir) = new_chain();
        assert_eq!(recorded_failures(&path), Ok(vec![]));
        finish_chain_file(&path);
        assert!(!dir.exists(), "nothing failed: the last process deletes it all");
        assert!(record_failure(&path, "T1098", "FAILED").is_err(), "nowhere to record it");

        let (path, dir) = new_chain();
        record_failure(&path, "T1098", "FAILED").unwrap();
        record_failure(&path, "T1016 (System Network Configuration Discovery)", "PARTIAL").unwrap();
        let copy = keep_config(&path, "{}").unwrap();
        assert_eq!(fs::symlink_metadata(failures_file(&path)).unwrap().mode() & 0o7777, 0o600);
        finish_chain_file(&path);
        assert!(!copy.exists(), "no process reads the configuration any more");
        let recorded = ["T1098 FAILED", "T1016 (System Network Configuration Discovery) PARTIAL"].map(String::from);
        assert_eq!(recorded_failures(&path).unwrap(), recorded);
        delete_chain_file(&path);
        assert!(!dir.exists(), "the record goes with the chain file");
    }

    #[test]
    fn a_piped_configuration_is_kept_private_and_goes_with_the_chain_file() {
        use std::os::unix::fs::MetadataExt;
        let path = write_chain_file(&["T1082".to_string()]).unwrap();
        env::remove_var(CHAIN_FILE_ENV);
        let copy = keep_config(&path, r#"{"techniques": {}, "global": {}}"#).unwrap();
        assert_eq!(fs::symlink_metadata(&copy).unwrap().mode() & 0o7777, 0o600);
        assert!(crate::config::load_config(Some(&copy)).is_ok());
        finish_chain_file(&path);
        assert!(!path.parent().unwrap().exists(), "nothing is left");
        assert!(keep_config(&path, "{}").is_err(), "nowhere to keep it");
    }

    /// A process that ends any other way than with 0 still ends the chain.
    /// The child here is this test binary, which refuses `--dry-run` as an
    /// option it does not know.
    #[test]
    fn a_crash_aborts_the_chain_whatever_failed_before_it() {
        let path = write_chain_file(&["T1082", "T1049"].map(String::from)).unwrap();
        env::remove_var(CHAIN_FILE_ENV);
        record_failure(&path, "T1098", "FAILED").unwrap();
        let e = spawn_next_chain_child(&path, true, false, None, false, false, 0).unwrap_err();
        assert!(e.starts_with("Chain aborted: child 'T1082' exited with non-zero code"), "{e}");
        assert!(!path.parent().unwrap().exists(), "nothing is left");
    }

    const REPLACED_DIR: &str = "SIGNALBENCH_REPLACED_TEST_DIR";

    /// The child of the test below.  Its own executable goes, and another
    /// program takes the name /proc/self/exe then gives.
    #[test]
    #[ignore = "started by the test below in a child process"]
    fn replaced_child() {
        let Ok(dir) = env::var(REPLACED_DIR) else {
            return;
        };
        let exe = env::current_exe().unwrap();
        assert_eq!(exe.file_name().unwrap(), "probe", "not the test binary's own name");
        assert_eq!(own_executable().as_ref(), Ok(&exe));
        fs::remove_file(&exe).unwrap();
        fs::rename(Path::new(&dir).join("planted"), format!("{} (deleted)", exe.display())).unwrap();
        let chain = write_chain_file(&["T1082".to_string()]).unwrap();
        let next = spawn_next_chain_child(&chain, true, false, None, false, false, 0);
        delete_chain_file(&chain);
        println!("PROBE {}", next.unwrap_err());
    }

    /// v1.10 rc 2, TG-9: a chain does not go on, as root, with a program that
    /// took signalbench's place while it ran.
    #[test]
    fn a_chain_stops_when_its_executable_was_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let own = env::current_exe().unwrap();
        // a second name for the test binary, beside it: a copy just written
        // may still be busy when it is started
        let temp = tempfile::tempdir_in(own.parent().unwrap()).unwrap();
        let (exe, planted, ran) = (temp.path().join("probe"), temp.path().join("planted"), temp.path().join("ran"));
        fs::hard_link(&own, &exe).unwrap();
        fs::write(&planted, format!("#!/bin/sh\necho planted > '{}'\n", ran.display())).unwrap();
        fs::set_permissions(&planted, fs::Permissions::from_mode(0o755)).unwrap();
        let out = std::process::Command::new(&exe)
            .args(["--exact", "chain::tests::replaced_child", "--ignored", "--nocapture", "--test-threads=1"])
            .env(REPLACED_DIR, temp.path())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(!ran.exists(), "the chain went on with what took its place: {text}");
        assert!(
            out.status.success() && text.contains("the chain stops here"),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The path comes from the environment: a file that is no chain file of
    /// ours is neither read as one nor deleted, nor one in a directory
    /// others can write to.
    #[test]
    fn a_chain_file_somewhere_else_is_refused_and_not_deleted() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let notes = temp.path().join("notes.txt");
        fs::write(&notes, "T1082\n").unwrap();
        let open_dir = temp.path().join("signalbench_chain_x");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let planted = open_dir.join(CHAIN_FILE_NAME);
        fs::write(&planted, "T1082\n").unwrap();
        for file in [&notes, &planted] {
            assert!(pop_chain_entry(file).unwrap_err().contains("refused"), "{file:?}");
            assert!(peek_chain_entries(file).is_empty());
            delete_chain_file(file);
            assert!(file.exists(), "{file:?}");
        }
    }
}
