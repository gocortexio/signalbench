// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::chain;
use crate::cli::is_valid_category_in;
use crate::config::{get_technique_config, load_config, piped_config, SimulatorConfig};
use crate::logger::printable;
use crate::techniques::validation::{evidence::State, result_state};
use crate::techniques::{
    get_all_techniques, get_technique_by_id_or_name, get_technique_in, in_category, AttackTechnique,
    Matrix, MatrixSelection, SimulationResult, Technique,
};
use crate::safety::run_record::{self, RunRecord};
use colored::*;
use futures::FutureExt;
use log::{error, info, warn};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

/// What a SIGINT/SIGTERM/SIGHUP must clean up (val110 PKC-03).  The signal handler
/// used to exit(130) at once, so an interrupted run left everything in
/// place: privileged accounts, sudoers files, cron beacons, bind mounts.
/// Every run (`run`, `category`, `suite`, a chain's hop, and each dispatch a
/// Voltron client runs -- several at once, and in both roles) registers
/// itself here as a `Flight`; the handler waits for an execute in progress
/// to return, runs a technique's cleanup itself if nothing else is about to,
/// and only then exits.  After the signal nothing new starts
/// (`begin_execute` gives no Flight).  A second signal is ignored while that
/// cleanup runs (tokio keeps the handler installed).
///
/// A run whose artifacts nobody will ever return -- its execute never comes
/// back, or its task was dropped half way -- is cleaned up with what its
/// `RunRecord` says it made (v1.10 review S14).
pub mod interrupt {
    use crate::safety::run_record::{self, RunRecord};
    use crate::techniques::{Matrix, Technique};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Phase {
        /// execute() is running; its artifacts are not known yet.
        Executing,
        /// execute() returned; cleanup of these artifacts is due.
        AwaitingCleanup(Vec<String>),
        /// someone has taken the artifacts and is cleaning up.
        Cleaning,
        /// the runner's cleanup returned this (val110 G-1: a handler that
        /// waited for it reports a failure instead of "nothing outstanding").
        Done(Result<(), String>),
    }

    #[derive(Debug, Clone)]
    struct Active {
        token: u64,
        /// The id or name the run was asked for, for the operator's line.
        label: String,
        /// The registered technique (matrix, ID, name), for its cleanup: a
        /// lookup by ID or name alone finds the Enterprise technique first
        /// ("Automated Collection" names one in each matrix).
        technique: Option<(Matrix, String, String)>,
        phase: Phase,
        /// What it has made so far.
        record: Arc<RunRecord>,
        /// --no-cleanup: what it made stays.
        leave: bool,
    }

    /// The runs a signal has to see to, and whether one has arrived.
    pub struct Registry {
        interrupted: AtomicBool,
        next: AtomicU64,
        active: Mutex<Vec<Active>>,
    }

    /// This process's runs.
    static RUNS: Registry = Registry::new();

    impl Registry {
        pub(super) const fn new() -> Self {
            Registry {
                interrupted: AtomicBool::new(false),
                next: AtomicU64::new(1),
                active: Mutex::new(Vec::new()),
            }
        }

        fn with<R>(&self, f: impl FnOnce(&mut Vec<Active>) -> R) -> R {
            let mut g = self.active.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut g)
        }

        pub fn interrupted(&self) -> bool {
            self.interrupted.load(Ordering::SeqCst)
        }

        /// Register a run, or None once a signal has arrived.  Decided under
        /// the lock the handler takes to raise the flag: a run is either
        /// refused or waited for, never started unseen.
        pub fn begin(&'static self, label: &str, technique: Option<&Technique>) -> Option<Flight> {
            self.with(|runs| {
                if self.interrupted() {
                    return None;
                }
                // Outcomes of earlier runs are no longer any signal's.
                runs.retain(|a| !matches!(a.phase, Phase::Done(_)));
                let token = self.next.fetch_add(1, Ordering::SeqCst);
                // A Voltron dispatch comes with a record the hive's abort
                // reaches; any other run gets its own.
                let record = run_record::current().unwrap_or_default();
                runs.push(Active {
                    token,
                    label: label.to_string(),
                    technique: technique.map(|t| (t.matrix, t.id.clone(), t.name.clone())),
                    phase: Phase::Executing,
                    record: record.clone(),
                    leave: false,
                });
                Some(Flight { registry: self, token, record })
            })
        }

        fn set(&self, token: u64, phase: Phase) {
            self.with(|runs| {
                if let Some(a) = runs.iter_mut().find(|a| a.token == token) {
                    a.phase = phase;
                }
            });
        }

        fn remove(&self, token: u64) {
            self.with(|runs| runs.retain(|a| a.token != token));
        }

        /// Take a due cleanup (of `token`, or of any run); only one caller
        /// ever gets a run's artifacts.
        fn take(&self, token: Option<u64>) -> Option<(Active, Vec<String>)> {
            self.with(|runs| {
                let a = runs.iter_mut().find(|a| {
                    token.is_none_or(|t| t == a.token) && matches!(a.phase, Phase::AwaitingCleanup(_))
                })?;
                match std::mem::replace(&mut a.phase, Phase::Cleaning) {
                    Phase::AwaitingCleanup(artifacts) => Some((a.clone(), artifacts)),
                    _ => None,
                }
            })
        }

        /// Take the runs still executing whose record says something is left
        /// to undo (of `token`, or all): their execute will not return.
        fn abandon(&self, token: Option<u64>, error: &str) -> Vec<(Active, run_record::Outstanding)> {
            self.with(|runs| {
                runs.iter_mut()
                    .filter(|a| token.is_none_or(|t| t == a.token))
                    .filter(|a| a.phase == Phase::Executing && a.technique.is_some() && !a.leave)
                    .filter_map(|a| {
                        let left = a.record.outstanding(error);
                        if left.is_empty() {
                            return None;
                        }
                        a.phase = Phase::Cleaning;
                        Some((a.clone(), left))
                    })
                    .collect()
            })
        }

        /// The signal handler's work: wait (up to `wait`) for every run in
        /// flight, and run each cleanup that is due and nobody else has
        /// taken.  Returns the operator's lines.
        pub async fn on_signal(&self, wait: Duration) -> String {
            self.with(|_| self.interrupted.store(true, Ordering::SeqCst));
            let deadline = Instant::now() + wait;
            // The runs this handler waited for: only their outcomes are its.
            let mut waited: Vec<u64> = Vec::new();
            let mut lines: Vec<String> = Vec::new();
            loop {
                while let Some((run, artifacts)) = self.take(None) {
                    let left = deadline.saturating_duration_since(Instant::now());
                    lines.push(clean(&run, &artifacts, left.max(Duration::from_secs(30))).await);
                    self.remove(run.token);
                }
                let mut busy: Vec<String> = Vec::new();
                self.with(|runs| {
                    runs.retain(|a| match &a.phase {
                        Phase::Done(outcome) => {
                            if waited.contains(&a.token) {
                                lines.push(match outcome {
                                    Ok(()) => format!("interrupted: {} cleaned up", a.label),
                                    Err(e) => {
                                        format!("interrupted: {} cleanup incomplete: {e}", a.label)
                                    }
                                });
                            }
                            false
                        }
                        // execute still running (the runner cleans up as soon
                        // as it returns), the runner already cleaning, or a
                        // cleanup due since the loop above looked.
                        _ => {
                            waited.push(a.token);
                            busy.push(a.label.clone());
                            true
                        }
                    });
                });
                if busy.is_empty() {
                    break;
                }
                if Instant::now() >= deadline {
                    lines.push(format!("interrupted: gave up waiting for {}", busy.join(", ")));
                    for (run, left) in self.abandon(None, "") {
                        lines.push(clean_left(&run, &left, Duration::from_secs(30)).await);
                        self.remove(run.token);
                    }
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if lines.is_empty() {
                lines.push("interrupted: no technique cleanup outstanding".to_string());
            }
            lines.join("\n")
        }

        #[cfg(test)]
        pub fn runs(&self) -> usize {
            self.with(|runs| runs.len())
        }
    }

    /// The cleanup of a run nobody else took, for the handler's line.
    async fn clean(run: &Active, artifacts: &[String], limit: Duration) -> String {
        let label = &run.label;
        let technique = run
            .technique
            .as_ref()
            .and_then(|(matrix, id, name)| crate::techniques::get_registered(*matrix, id, name));
        let Some(technique) = technique else {
            return format!("interrupted: {label} not found for cleanup");
        };
        match tokio::time::timeout(limit, technique.cleanup(artifacts)).await {
            Ok(Ok(())) => format!("interrupted: {label} cleaned up"),
            Ok(Err(e)) => format!("interrupted: {label} cleanup incomplete: {e}"),
            Err(_) => format!("interrupted: {label} cleanup timed out"),
        }
    }

    /// The cleanup of a run whose execute never came to a result, with what
    /// its record says is left.
    async fn clean_left(run: &Active, left: &run_record::Outstanding, limit: Duration) -> String {
        let mut line = if left.artifacts.is_empty() {
            format!("interrupted: {} left something behind", run.label)
        } else {
            let line = clean(run, &left.artifacts, limit).await;
            // A cleanup may not know a path nobody ever listed.
            let mut still = run.record.outstanding("").artifacts;
            still.retain(|a| run.record.still_there(a));
            if still.is_empty() {
                line
            } else {
                format!("{line}; still there, to remove by hand: {}", still.join(", "))
            }
        };
        if !left.kept.is_empty() {
            line.push_str(&format!("; kept, a backup not put back: {}", left.kept.join(", ")));
        }
        line
    }

    /// One registered run.  Dropped while its execute is running (its task
    /// was dropped: a hive's abort it did not heed), what its record says it
    /// made is cleaned up by a task of its own, which the handler waits for;
    /// dropped during its cleanup it is no longer waited for; a due cleanup
    /// and an outcome stay for the handler.
    pub struct Flight {
        registry: &'static Registry,
        token: u64,
        record: Arc<RunRecord>,
    }

    impl Flight {
        /// What this run has made so far.
        pub fn record(&self) -> Arc<RunRecord> {
            self.record.clone()
        }

        /// The operator wants what this run makes left in place.
        pub fn leave_artifacts(&self) {
            self.registry.with(|runs| {
                if let Some(a) = runs.iter_mut().find(|a| a.token == self.token) {
                    a.leave = true;
                }
            });
        }

        /// execute() returned; cleanup of these artifacts is due.
        pub fn await_cleanup(&self, artifacts: Vec<String>) {
            self.registry.set(self.token, Phase::AwaitingCleanup(artifacts));
        }

        /// There is nothing to clean up.
        pub fn clear(&self) {
            self.registry.remove(self.token);
        }

        /// Take the artifacts for cleanup; None when the handler has them.
        pub fn take_for_cleanup(&self) -> Option<Vec<String>> {
            self.registry.take(Some(self.token)).map(|(_, artifacts)| artifacts)
        }

        /// The runner's own cleanup returned `outcome`.
        pub fn cleanup_done(&self, outcome: Result<(), String>) {
            self.registry.set(self.token, Phase::Done(outcome));
        }
    }

    impl Drop for Flight {
        fn drop(&mut self) {
            let token = self.token;
            let registry = self.registry;
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                if let Some((run, left)) = registry.abandon(Some(token), "").pop() {
                    log::warn!("{} was cut off: cleaning up what it had made", run.label);
                    runtime.spawn(async move {
                        let line = clean_left(&run, &left, Duration::from_secs(120)).await;
                        log::warn!("{line}");
                        registry.remove(token);
                    });
                    return;
                }
            }
            self.registry.with(|runs| {
                runs.retain(|a| {
                    a.token != token || matches!(a.phase, Phase::AwaitingCleanup(_) | Phase::Done(_))
                })
            });
        }
    }

    /// True once a SIGINT, SIGTERM or SIGHUP has arrived.
    pub fn interrupted() -> bool {
        RUNS.interrupted()
    }

    /// Register a run of `technique`, asked for as `label`; None after a
    /// signal: it must not start.
    pub fn begin_execute(label: &str, technique: &Technique) -> Option<Flight> {
        RUNS.begin(label, Some(technique))
    }

    /// Have the handler wait, before the process exits, for something that
    /// is not itself a technique's run (a Voltron client's result on its way
    /// to the hive), until the Flight is dropped.
    pub fn hold(label: &str) -> Option<Flight> {
        RUNS.begin(label, None)
    }

    /// The signal handler's work on this process's runs.
    pub async fn on_signal(wait: Duration) -> String {
        RUNS.on_signal(wait).await
    }

    /// Returns when a signal has arrived, or when the hive has aborted the
    /// dispatch this task runs.
    pub async fn signalled() {
        while !stopping() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Whether `signalled` would return at once.
    pub fn stopping() -> bool {
        interrupted() || run_record::told_to_stop()
    }

    /// Sleep for `d`, returning early (true) if a signal arrives.
    pub async fn sleep_unless_interrupted(d: Duration) -> bool {
        let _ = tokio::time::timeout(d, signalled()).await;
        interrupted()
    }
}

#[derive(Default)]
struct ExecutionSummary {
    executed: u32,
    staged: u32,
    planned: u32,
    skipped: u32,
    partial: u32,
    failed: u32,
    cleanup_failed: u32,
}

impl ExecutionSummary {
    fn add(&mut self, state: State) {
        match state {
            State::Executed => self.executed += 1,
            State::StagedOnly => self.staged += 1,
            State::Planned => self.planned += 1,
            State::Unavailable | State::Unsupported => self.skipped += 1,
            State::Partial => self.partial += 1,
            _ => self.failed += 1,
        }
    }

    fn print(&self) {
        println!(
            "Execution completed: {} (legacy results remain self-reported)",
            self.executed
        );
        println!("Staged only: {}", self.staged);
        println!("Planned only: {}", self.planned);
        println!("Skipped / unavailable / unsupported: {}", self.skipped);
        println!("Partial: {}", self.partial);
        println!("Failed: {}", self.failed);
        println!("Cleanup failures: {}", self.cleanup_failed);
        println!("Cortex telemetry: unverified here. Cortex alerts: unverified here.");
    }

    fn has_failures(&self) -> bool {
        self.failed + self.partial + self.cleanup_failed > 0
    }
}

/// Execution options shared by `run_technique` and `run_categories`.
/// Grouping these into a struct keeps function argument counts within clippy limits.
pub struct RunOptions {
    pub dry_run: bool,
    pub no_cleanup: bool,
    pub config_path: Option<std::path::PathBuf>,
    pub force: bool,
    pub debug: bool,
    pub delay_cleanup: u64,
    pub step_delay: u64,
    pub chain: bool,
    /// The ATT&CK matrix a lookup (`run`) or a category (`category`) selects
    /// from; `run` and `suite` use All, which looks Enterprise up first.
    pub matrix: MatrixSelection,
}

/// One matrix's part of `list` (and `voltron list`): its categories in
/// sorted order, each with its techniques in registry order.
pub struct ListSection {
    pub matrix: Matrix,
    pub categories: Vec<(String, Vec<Technique>)>,
}

/// The sections `list` prints for `selection`: Enterprise then ICS, each
/// grouped by lower-cased category exactly as `list` grouped before 1.10.
/// Voltron-only techniques are left out unless `include_voltron_only`
/// (`voltron list`).  A selected matrix with no techniques is still a
/// section, with no categories.
pub fn list_sections(
    infos: &[Technique],
    selection: MatrixSelection,
    include_voltron_only: bool,
) -> Vec<ListSection> {
    Matrix::ALL
        .iter()
        .filter(|m| selection.includes(**m))
        .map(|&matrix| {
            let mut by_category: BTreeMap<String, Vec<Technique>> = BTreeMap::new();
            for info in infos {
                if info.matrix != matrix || (info.voltron_only && !include_voltron_only) {
                    continue;
                }
                by_category
                    .entry(info.category.to_lowercase().replace(' ', "_"))
                    .or_default()
                    .push(info.clone());
            }
            ListSection {
                matrix,
                categories: by_category.into_iter().collect(),
            }
        })
        .collect()
}

/// The line `list` prints for a technique (grep-friendly; unchanged since 1.8).
pub fn list_line(info: &Technique, suffix: &str) -> String {
    format!(
        "  {} | {}{} | Platforms: {}",
        info.id.yellow(),
        info.name,
        suffix,
        info.platforms.join(", ")
    )
}

/// The header line `list` and `voltron list` print above each category's
/// techniques (grep-friendly; Enterprise's unchanged since 1.8).  The name in
/// it is the one `category` takes for them: both matrices have a COLLECTION,
/// so ICS's is ICS-COLLECTION.
pub fn category_header(matrix: Matrix, category: &str) -> String {
    let prefix = match matrix {
        Matrix::Enterprise => "",
        Matrix::Ics => crate::cli::ICS_CATEGORY_PREFIX,
    };
    format!("CATEGORY: {}", format!("{prefix}{category}").to_uppercase())
}

/// What `category` runs: the categories (ALL_CAPS expanded to every category of
/// the selected matrix) and, for each, the registry indices of its techniques
/// within that matrix (ICS for an `ics-` name), in registry order.  Every
/// matrix-dependent choice `run_category` makes is made here, so tests can pin
/// it.
pub(crate) struct CategoryPlan {
    pub all_caps: bool,
    pub categories: Vec<(String, Vec<usize>)>,
}

pub(crate) fn plan_category_run(
    categories: &[String],
    matrix: MatrixSelection,
    infos: &[Technique],
) -> Result<CategoryPlan, String> {
    use crate::cli::{categories_for, split_category, ALL_CAPS_CATEGORY};
    let all_caps = categories.len() == 1 && categories[0].to_uppercase() == ALL_CAPS_CATEGORY;
    // ALL_CAPS: every category of the selected matrix (Enterprise by default,
    // the same list ALL_CAPS has always run).
    let effective: Vec<String> = if all_caps {
        categories_for(matrix).iter().map(|s| s.to_string()).collect()
    } else {
        categories.to_vec()
    };
    // Every name is checked before anything runs.
    let mut categories = Vec::new();
    for name in effective {
        let (category, matrix) = split_category(&name, matrix);
        if !is_valid_category_in(&category, matrix) {
            return Err(invalid_category(&name, matrix));
        }
        let indices = infos
            .iter()
            .enumerate()
            .filter(|(_, info)| in_category(info, &category, matrix))
            .map(|(n, _)| n)
            .collect();
        categories.push((name, indices));
    }
    Ok(CategoryPlan { all_caps, categories })
}

/// What `category --chain` runs of `plan`, in its order, and what it leaves
/// out: the Voltron-only techniques, as a plain category run does.
fn chain_selection<'a>(plan: &CategoryPlan, infos: &'a [Technique]) -> (Vec<&'a Technique>, Vec<&'a Technique>) {
    plan.categories
        .iter()
        .flat_map(|(_, indices)| indices.iter().map(move |&n| &infos[n]))
        .partition(|info| !info.voltron_only)
}

/// The registered techniques at `indices` (a `CategoryPlan` entry), in order.
fn techniques_at(indices: &[usize]) -> Vec<Box<dyn AttackTechnique>> {
    get_all_techniques()
        .into_iter()
        .enumerate()
        .filter(|(n, _)| indices.contains(n))
        .map(|(_, t)| t)
        .collect()
}

/// The line a matrix with no techniques in this build prints under its heading.
pub const NO_TECHNIQUES_YET: &str = "  (no techniques from this matrix in this build yet)";

/// List all available MITRE ATT&CK techniques
/// Developed by Simon Sigre for GoCortex.io
pub fn list_techniques(selection: MatrixSelection) -> Result<(), String> {
    println!(
        "\n{}",
        format!(
            "SIGNALBENCH v{} - Endpoint Telemetry Generator",
            env!("CARGO_PKG_VERSION")
        )
        .bold()
        .green()
    );
    println!(
        "{}",
        "Developed by GoCortex.io | https://gocortex.io".italic()
    );
    println!(
        "\n{}",
        "Available MITRE ATT&CK Techniques".bold().underline()
    );

    // Voltron-only techniques are left out (`signalbench voltron list` shows
    // them).
    let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
    for section in list_sections(&infos, selection, false) {
        println!("\n{}", section.matrix.heading().bold().cyan());
        if section.categories.is_empty() {
            println!("{NO_TECHNIQUES_YET}");
        }
        // Print techniques by category (grep-friendly format)
        for (category, techniques) in &section.categories {
            println!(
                "\n{}",
                category_header(section.matrix, category).bold().green()
            );
            for info in techniques {
                println!("{}", list_line(info, ""));
            }
        }
    }

    println!("\n{}", "Suites (signalbench suite <suite_name>):".bold());
    for suite in crate::suites::get_all_suites() {
        println!("  {}: {} techniques", suite.name, suite.technique_ids.len());
    }

    println!("\n{}", "Usage:".bold());
    println!("  signalbench list [--matrix enterprise|ics|all]");
    println!("  signalbench run <technique_id_or_name> [technique2 ...] [--dry-run] [--force] [--debug] [--config <config_file>] [--matrix enterprise|ics|all]");
    println!("  signalbench category <category1> [category2] ... [--dry-run] [--force] [--debug] [--config <config_file>] [--matrix enterprise|ics|all]");
    println!("  signalbench category ALL_CAPS  [--dry-run] [--matrix enterprise|ics|all]   # Run ALL techniques with FORCE mode");
    println!("  signalbench suite <suite_name>  [--dry-run] [--force] [--step-delay N]");
    println!("\n{}", "Flags:".bold());
    println!("  -d, --debug          Enable debug logging (verbose output to stderr)");
    println!(
        "  -f, --force          Bypass pre-checks, attempt all operations for maximum telemetry"
    );
    println!("      --step-delay N   Seconds between techniques in a batch (default 5)");
    println!("      --matrix M       ATT&CK matrix: category and ALL_CAPS default to enterprise; run looks up Enterprise first");
    println!("\n{}", "Note:".bold());
    println!(
        "  For techniques with the same MITRE ATT&CK ID, use the exact technique name in quotes"
    );
    println!(
        "  Category names shared by both matrices (discovery, collection ...) select ATT&CK Enterprise unless --matrix says otherwise;"
    );
    println!(
        "  ics-<tactic> (ics-discovery, ics-collection ...) always selects ATT&CK for ICS"
    );
    println!(
        "\n{}",
        "Visit https://gocortex.io for documentation and support".italic()
    );

    Ok(())
}

/// Pre-flight dependency gate.
///
/// Returns `Some(detail)` when the technique declares `required_tools()` that
/// are missing from this host and `force` is not set — the caller should then
/// report the technique as not run (UNAVAILABLE) rather than executing it.
/// Returns `None` when the technique can run (deps present, none declared, or
/// `--force` is in effect, which deliberately bypasses pre-checks).
async fn missing_required_tools(
    technique: &dyn crate::techniques::AttackTechnique,
    force: bool,
    dry_run: bool,
) -> Option<String> {
    // `--force` deliberately bypasses pre-checks; `--dry-run` never invokes the
    // tool, so it should still show the technique's plan rather than skip.
    if force || dry_run {
        return None;
    }
    let required = technique.required_tools();
    if required.is_empty() {
        return None;
    }
    let missing = crate::utils::missing_tools(&required).await;
    if missing.is_empty() {
        return None;
    }
    Some(
        missing
            .iter()
            .map(|bin| format!("{bin} (install {})", crate::utils::tool_package(bin)))
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// What a technique run for a Voltron dispatch came to: whether it counts as
/// done (EXECUTED, STAGED ONLY, PLANNED -- not one that never ran for a
/// missing tool), whether it is [PARTIAL], and its result's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOutcome {
    pub ok: bool,
    pub partial: bool,
    pub message: String,
}

/// Whether a run's cleanup is to be made now: the result asks for it and
/// neither the operator, a dry run nor the configuration says otherwise.
fn cleanup_due(
    result: &crate::techniques::SimulationResult,
    no_cleanup: bool,
    dry_run: bool,
    config: &crate::config::TechniqueConfig,
) -> bool {
    result.cleanup_required && !no_cleanup && !dry_run && config.cleanup_after.unwrap_or(true)
}

/// The longest a technique's execute may take, unless its configuration's
/// timeout_seconds asks for longer: a run that hangs (a tool waiting for a
/// process to end, a peer that says nothing) is given up on and cleaned up
/// (v1.10 review S16).
const MAX_EXECUTE: Duration = Duration::from_secs(3600);
/// The longest a cleanup may take.
const MAX_CLEANUP: Duration = Duration::from_secs(600);
/// How long an execute the hive aborted may take to return.
const STOP_GRACE: Duration = Duration::from_secs(120);

/// The longest a dispatch the hive aborted takes to end, its cleanup included.
pub const MAX_STOP: Duration = Duration::from_secs(STOP_GRACE.as_secs() + MAX_CLEANUP.as_secs() + 30);

/// The message a panic carried.
fn panic_text(panic: Box<dyn std::any::Any + Send>) -> String {
    let said = panic
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| panic.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    format!("panicked: {said}")
}

/// `technique`'s execute, which ends: a panic is an Err, and one that does
/// not return within its limit -- or, once the hive has aborted it, within
/// STOP_GRACE -- is dropped, an Err as well.
async fn bounded_execute(
    technique: &dyn AttackTechnique,
    config: &crate::config::TechniqueConfig,
    dry_run: bool,
    record: &RunRecord,
    limit: Duration,
    grace: Duration,
) -> Result<SimulationResult, String> {
    let stopped = async {
        loop {
            if let Some(reason) = record.stopped() {
                return reason;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let run = std::panic::AssertUnwindSafe(technique.execute(config, dry_run)).catch_unwind();
    tokio::pin!(run);
    let returned = tokio::select! {
        biased;
        returned = &mut run => returned,
        reason = stopped => match tokio::time::timeout(grace, &mut run).await {
            Ok(returned) => returned,
            Err(_) => return Err(format!("{reason}; it had not ended {} s later and was given up on", grace.as_secs())),
        },
        () = tokio::time::sleep(limit) => {
            return Err(format!("it had not ended after {} s and was given up on", limit.as_secs()));
        }
    };
    returned.unwrap_or_else(|panic| Err(panic_text(panic)))
}

/// `technique`'s cleanup, which ends: a panic or no answer within
/// MAX_CLEANUP is an Err.
async fn bounded_cleanup(technique: &dyn AttackTechnique, artifacts: &[String]) -> Result<(), String> {
    let run = std::panic::AssertUnwindSafe(technique.cleanup(artifacts)).catch_unwind();
    match tokio::time::timeout(MAX_CLEANUP, run).await {
        Ok(Ok(cleaned)) => cleaned,
        Ok(Err(panic)) => Err(panic_text(panic)),
        Err(_) => Err(format!("timed out after {} s", MAX_CLEANUP.as_secs())),
    }
}

/// What an execute came to.
struct Ran {
    /// Its result; its cleanup, if one is due, is the caller's.
    result: Result<SimulationResult, String>,
    /// Set when what an execute without a result had made could not all be
    /// undone.
    cleanup_failure: Option<String>,
}

/// Run `technique`'s execute as `flight`, on every path into a state the
/// signal handler and the caller agree on: a result whose cleanup is due is
/// awaiting it (`Flight::await_cleanup`); after an Err (a panic, a run given
/// up on) what the run had made is cleaned up here, by the technique's own
/// cleanup, and the error says how that went; and so is what a result that
/// asks for no cleanup neither listed nor mentioned.  `wanted` is false
/// under --no-cleanup or cleanup_after false: everything stays, and an error
/// lists it.
async fn execute_in_flight(
    technique: &dyn AttackTechnique,
    config: &crate::config::TechniqueConfig,
    dry_run: bool,
    wanted: bool,
    flight: &interrupt::Flight,
) -> Ran {
    if !wanted {
        flight.leave_artifacts();
    }
    let record = flight.record();
    let limit = MAX_EXECUTE.max(Duration::from_secs(config.timeout_seconds.unwrap_or(0)));
    let ran = run_record::scope(
        record.clone(),
        bounded_execute(technique, config, dry_run, &record, limit, STOP_GRACE),
    )
    .await;
    let left = match &ran {
        Ok(result) if result.cleanup_required && wanted && !dry_run => {
            flight.await_cleanup(result.artifacts.clone());
            return Ran { result: ran, cleanup_failure: None };
        }
        Ok(result) => record.undisclosed(&result.artifacts, &result.message),
        Err(e) => record.outstanding(e),
    };
    if left.is_empty() {
        flight.clear();
        return Ran { result: ran, cleanup_failure: None };
    }
    let everything = left.everything();
    if !wanted || dry_run {
        flight.clear();
        let note = format!("left in place, as no cleanup was asked for: {everything}");
        info!("{note}");
        return Ran { result: ran.map_err(|e| format!("{e}; {note}")), cleanup_failure: None };
    }
    // Through the registry, so a signal now finds it like any due cleanup.
    let mut failure = None;
    if left.artifacts.is_empty() {
        flight.clear();
    } else {
        flight.await_cleanup(left.artifacts.clone());
        if let Some(artifacts) = flight.take_for_cleanup() {
            // A cleanup may not know a path nobody ever listed: Ok only if
            // it is gone.
            let cleaned = bounded_cleanup(technique, &artifacts).await.and_then(|()| {
                let still: Vec<String> =
                    record.outstanding("").artifacts.into_iter().filter(|a| record.still_there(a)).collect();
                if still.is_empty() {
                    Ok(())
                } else {
                    Err(format!("still there: {}", still.join(", ")))
                }
            });
            failure = cleaned.as_ref().err().cloned();
            flight.cleanup_done(cleaned);
        }
    }
    if !left.kept.is_empty() {
        let kept = format!("a backup that could not be put back is kept: {}", left.kept.join(", "));
        failure = Some(failure.map_or(kept.clone(), |f| format!("{f}; {kept}")));
    }
    let note = match &failure {
        None => format!("cleaned up what it had made ({everything})"),
        Some(f) => format!("cleanup of what it had made ({everything}) incomplete: {f}"),
    };
    warn!("{}: {note}", technique.info().id);
    Ran { result: ran.map_err(|e| format!("{e}; {note}")), cleanup_failure: failure }
}

/// Generate telemetry for a specific technique with custom parameters (for Voltron mode).
/// `voltron_peer` is the peer address of the authenticated dispatch, if it named one
/// (the ICS target guard's only non-sinkhole destination); `voltron_device` the device a
/// victim's dispatch asks for (the attacker it serves); neither ever from `custom_params`.
pub async fn run_technique_with_params(
    technique_id: &str,
    custom_params: std::collections::HashMap<String, String>,
    voltron_peer: Option<crate::safety::ics_target::VoltronPeer>,
    voltron_device: Option<crate::safety::ics_device::VoltronDevice>,
    dry_run: bool,
    no_cleanup: bool,
) -> Result<DispatchOutcome, String> {
    // Find the technique
    let Some(technique) = get_technique_by_id_or_name(technique_id) else {
        return Err(format!("Technique '{technique_id}' not found"));
    };
    run_dispatched(technique.as_ref(), technique_id, custom_params, voltron_peer, voltron_device, dry_run, no_cleanup).await
}

/// `run_technique_with_params`, of `technique`, dispatched as `technique_id`.
async fn run_dispatched(
    technique: &dyn AttackTechnique,
    technique_id: &str,
    custom_params: std::collections::HashMap<String, String>,
    voltron_peer: Option<crate::safety::ics_target::VoltronPeer>,
    voltron_device: Option<crate::safety::ics_device::VoltronDevice>,
    dry_run: bool,
    no_cleanup: bool,
) -> Result<DispatchOutcome, String> {
    use crate::config::TechniqueConfig;

    let technique_info = technique.info();

    // Build technique config with custom parameters
    // Check for force parameter in custom_params
    let force = custom_params
        .get("force")
        .map(|v| v == "true")
        .unwrap_or(false);
    let technique_config = TechniqueConfig {
        parameters: custom_params,
        timeout_seconds: Some(300), // Default 5 minutes
        cleanup_after: Some(!no_cleanup),
        force,
        voltron_peer,
        voltron_device,
    };

    // Pre-flight: without a hard dependency it is not run, and the hive is
    // told so (UNAVAILABLE at `run`), never that it succeeded.
    if let Some(detail) = missing_required_tools(technique, force, dry_run).await {
        warn!("Technique '{technique_id}' not run -- dependency missing: {detail}");
        return Ok(DispatchOutcome {
            ok: false,
            partial: false,
            message: format!("[{}] not run: dependency missing: {detail}", State::Unavailable.label()),
        });
    }

    // Execute the technique, registered with the signal handler: a Ctrl-C at
    // the Voltron client waits for it and its cleanup, as at `run`.
    let Some(flight) = interrupt::begin_execute(technique_id, &technique_info) else {
        return Err(format!("{technique_id}: not started (interrupted)"));
    };
    let ran = execute_in_flight(technique, &technique_config, dry_run, !no_cleanup, &flight).await;
    let result = ran.result.map_err(|e| format!("Failed to execute technique: {e}"))?;

    // Cleanup if necessary (taken from the interrupt registry: if a signal's
    // handler already took the artifacts, it is running this cleanup)
    if cleanup_due(&result, no_cleanup, dry_run, &technique_config) {
        if let Some(artifacts) = flight.take_for_cleanup() {
            let cleaned = bounded_cleanup(technique, &artifacts).await;
            flight.cleanup_done(cleaned.clone());
            cleaned.map_err(|e| format!("Cleanup incomplete: {e}"))?;
        }
    }
    if let Some(e) = ran.cleanup_failure {
        return Err(format!("Cleanup incomplete: {e}"));
    }

    // A message quotes what a server or a file said: no control character of
    // it reaches the terminal, here and below.
    println!("{}", printable(&result.message));
    println!("Cortex telemetry and alerts are not verified by execution success.");
    let state = result_state(&result, dry_run);
    Ok(DispatchOutcome {
        ok: matches!(state, State::Executed | State::StagedOnly | State::Planned),
        partial: state == State::Partial,
        message: result.message,
    })
}

/// The states after which a run exits 1, chained or not.
fn unsuccessful(state: State) -> bool {
    matches!(state, State::Failed | State::Partial | State::Interrupted)
}

/// Generate telemetry for a specific technique
pub async fn run_technique(technique_id: &str, opts: RunOptions) -> Result<(), String> {
    // One of a chain's several: its failure is in the chain's record, which
    // the first process reports (`start_chain`).
    let recorded = opts.chain && std::env::var(chain::CHAIN_FILE_ENV).is_ok();
    let state = run_technique_outcome(technique_id, opts).await?;
    if unsuccessful(state) && !recorded {
        return Err(format!("{technique_id}: {}", state.label()));
    }
    Ok(())
}

/// The configuration of a run, and whether it is a dry run: asked for with
/// --dry-run or with the file's `"global": {"dry_run": true}`.
fn configured(config_path: Option<&Path>, dry_run: bool) -> Result<(SimulatorConfig, bool), String> {
    let config = load_config(config_path)?;
    let dry_run = dry_run || config.global.dry_run == Some(true);
    Ok((config, dry_run))
}

/// Start a process chain of `entries`: write its file and run the first in
/// this process, which starts the rest.  `opts.matrix` is where an entry
/// that names no matrix is looked up.  An error, naming them, when all have
/// run and some failed or were partial, as for a run without a chain.
async fn start_chain(entries: &[String], mut opts: RunOptions) -> Result<(), String> {
    let piped = piped_config(opts.config_path.as_deref())?;
    let chain_file =
        chain::write_chain_file(entries).map_err(|e| format!("Failed to initialise chain file: {e}"))?;
    let kept = match piped {
        Some(content) => chain::keep_config(&chain_file, &content).map(|copy| opts.config_path = Some(copy)),
        None => Ok(()),
    };
    let first = kept
        .and_then(|()| chain::pop_chain_entry(&chain_file))
        .and_then(|first| first.ok_or_else(|| "Chain file was empty immediately after writing".to_string()));
    let ran = match first {
        Ok(first) => {
            let (matrix, reference) = chain::parse_chain_entry(&first);
            let matrix = matrix.unwrap_or(opts.matrix);
            run_technique(reference, RunOptions { matrix, chain: true, ..opts }).await
        }
        Err(e) => Err(e),
    };
    let failures = chain::recorded_failures(&chain_file);
    if chain_file.exists() {
        // The last process deletes it, but leaves a record of failures to
        // this one; a first one that fails before it starts the next (a
        // configuration refused) is the last.
        chain::delete_chain_file(&chain_file);
    }
    ran?;
    let failures = failures?;
    if failures.is_empty() {
        return Ok(());
    }
    Err(format!(
        "chain finished with {} of its {} techniques failed or partial: {}",
        failures.len(),
        entries.len(),
        failures.join(", ")
    ))
}

async fn run_technique_outcome(technique_id: &str, opts: RunOptions) -> Result<State, String> {
    let loaded = configured(opts.config_path.as_deref(), opts.dry_run)?;
    run_configured(technique_id, opts, &loaded).await
}

/// `run_technique_outcome` with what `configured` gave: a batch loads its
/// configuration once, as a pipe has nothing to say a second time.
async fn run_configured(
    technique_id: &str,
    opts: RunOptions,
    (config, dry_run): &(SimulatorConfig, bool),
) -> Result<State, String> {
    let dry_run = *dry_run;
    let RunOptions {
        dry_run: _,
        no_cleanup,
        config_path,
        force,
        debug,
        delay_cleanup,
        step_delay: _,
        chain,
        matrix,
    } = opts;

    // Find the technique (Enterprise first unless --matrix narrows it)
    let technique = match get_technique_in(technique_id, matrix) {
        Some(t) => t,
        None => return Err(not_found(technique_id, matrix)),
    };

    let technique_info = technique.info();

    // In chain mode, rename the current process to the MITRE ID (dots→dashes)
    // so it appears correctly in `ps`/`pstree` for this hop, regardless of whether
    // we were invoked by ID or by name.
    if chain {
        chain::rename_current_process(&technique_info.id);
    }

    // Print technique information
    println!("\n{}", "Generating Technique Telemetry".bold().underline());
    println!("{}: {}", "Technique ID".bold(), technique_info.id.yellow());
    println!("{}: {}", "Name".bold(), technique_info.name);
    println!("{}: {}", "Category".bold(), technique_info.category);
    println!("{}: {}", "Description".bold(), technique_info.description);

    if dry_run {
        println!("\n{}", "[DRY RUN MODE]".bold().blue());
    }

    if force {
        println!(
            "{}",
            "[FORCE MODE] Bypassing pre-checks - maximum telemetry"
                .yellow()
                .bold()
        );
    }

    // Get technique-specific configuration with force flag
    let mut technique_config = get_technique_config(&technique_info.id, config);
    technique_config.force = force;
    if no_cleanup {
        technique_config.cleanup_after = Some(false);
    }

    // Execute the technique
    println!("\n{}", "Executing...".bold());

    // In chain mode a technique-level failure (Err from execute, or result.success == false)
    // is non-fatal: log a warning, record it (chain::record_failure) and continue the chain.
    // A true crash (non-zero child exit) is handled separately in spawn_next_chain_child and
    // does abort the chain.
    // Pre-flight: a missing hard dependency is reported as SKIPPED (naming the
    // package) rather than a misleading FAILED. In chain mode we still fall
    // through to spawn the next child so the chain is not broken.
    let mut flight = None;
    let mut cleanup_failure = None;
    let mut state = State::Unavailable;
    let result =
        if let Some(detail) = missing_required_tools(technique.as_ref(), force, dry_run).await {
            println!("\n{}", "Execution Skipped".bold().yellow());
            println!("{} Dependency missing: {}", "[SKIP]".yellow(), detail);
            if chain {
                warn!(
                    "[CHAIN] Technique '{}' skipped (missing dependency) -- continuing chain",
                    technique_id
                );
            }
            None
        } else {
            let Some(run) = interrupt::begin_execute(technique_id, &technique_info) else {
                return Err(format!("{technique_id}: not started (interrupted)"));
            };
            let wanted = !no_cleanup && technique_config.cleanup_after.unwrap_or(true);
            let ran = execute_in_flight(technique.as_ref(), &technique_config, dry_run, wanted, &run).await;
            cleanup_failure = ran.cleanup_failure;
            flight = Some(run);
            match ran.result {
                Ok(result) => {
                    // Print result
                    state = result_state(&result, dry_run);
                    println!("\nExecution status: {}", state.label());
                    println!("Cortex telemetry and alerts remain unverified by this command.");
                    if chain && unsuccessful(state) {
                        warn!(
                            "[CHAIN] Technique '{}' reported failure -- continuing chain",
                            technique_id
                        );
                    }
                    println!("{}", printable(&result.message));
                    if !result.artifacts.is_empty() {
                        println!("\n{}", "Created Artifacts:".bold());
                        for artifact in &result.artifacts {
                            println!("  - {}", printable(artifact));
                        }
                    }
                    Some(result)
                }
                Err(e) => {
                    error!("Failed to execute technique: {e}");
                    if chain {
                        warn!(
                            "[CHAIN] Technique '{}' errored -- continuing chain",
                            technique_id
                        );
                        state = State::Failed;
                        None
                    } else {
                        return Err(format!("Failed to execute technique: {e}"));
                    }
                }
            }
        };

    // Cleanup if necessary (only when we have a result)
    if let Some(ref result) = result {
        if no_cleanup {
            println!(
                "\n{}",
                "Skipping cleanup (--no-cleanup flag set)".yellow().bold()
            );
            if !result.artifacts.is_empty() {
                println!("{}", "Artifacts preserved for debugging:".yellow());
                for artifact in &result.artifacts {
                    println!("  - {}", printable(artifact));
                }
            }
        } else if cleanup_due(result, no_cleanup, dry_run, &technique_config) {
            if delay_cleanup > 0 && !interrupt::interrupted() {
                println!(
                    "{}",
                    format!(
                        "Waiting {}s before cleanup (detection window)...",
                        delay_cleanup
                    )
                    .yellow()
                );
                if interrupt::sleep_unless_interrupted(std::time::Duration::from_secs(delay_cleanup))
                    .await
                {
                    println!("{}", "Interrupted: cleaning up now".yellow());
                }
            }
            // Take the artifacts from the interrupt registry: if a signal's
            // handler already took them, it is running this cleanup.
            let flight = flight.as_ref();
            if let Some((run, artifacts)) = flight.and_then(|f| f.take_for_cleanup().map(|a| (f, a))) {
                println!("\n{}", "Cleaning up...".bold());
                let cleaned = bounded_cleanup(technique.as_ref(), &artifacts).await;
                if let Err(e) = &cleaned {
                    warn!("Cleanup failed: {e}");
                    println!("{}: {}", "Cleanup Warning".yellow().bold(), printable(e));
                    cleanup_failure = Some(e.clone());
                } else {
                    println!("{}", "Cleanup completed successfully".green());
                }
                // After the report: a handler waiting for this cleanup
                // exits as soon as it sees the outcome.
                run.cleanup_done(cleaned);
            }
        } else if result.cleanup_required && !technique_config.cleanup_after.unwrap_or(true) {
            println!(
                "\n{}",
                "Artifacts left on system (cleanup_after = false)"
                    .yellow()
                    .bold()
            );
        }
    }

    // ── Chain mode: spawn the next child in the chain ────────────────────────
    // (never after a signal: the handler is cleaning up and about to exit)
    let mut unrecorded = None;
    if chain && !interrupt::interrupted() {
        if let Ok(chain_file_str) = std::env::var(chain::CHAIN_FILE_ENV) {
            let chain_file = std::path::Path::new(&chain_file_str).to_path_buf();

            if unsuccessful(state) {
                let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
                let label = chain::chain_label(&technique_info, &infos);
                if let Err(e) = chain::record_failure(&chain_file, &label, state.label()) {
                    warn!("[CHAIN] {e}");
                    unrecorded = Some(e);
                }
            }

            // Check if there are more entries; if empty, delete and we're done.
            let remaining = chain::peek_chain_entries(&chain_file);

            if remaining.is_empty() {
                info!("[CHAIN] Last technique in chain finished");
                chain::finish_chain_file(&chain_file);
            } else {
                // Attempt to spawn next child; skip unknown techniques.
                let mut skipped = 0;
                loop {
                    let peek = chain::peek_chain_entries(&chain_file);
                    if peek.is_empty() {
                        chain::finish_chain_file(&chain_file);
                        break;
                    }
                    // Validate the next entry exists as a technique before popping.
                    let next_id = &peek[0];
                    let (next_matrix, next_ref) = chain::parse_chain_entry(next_id);
                    if get_technique_in(next_ref, next_matrix.unwrap_or(MatrixSelection::All))
                        .is_none()
                    {
                        warn!("[CHAIN] Unknown technique '{}' -- skipping", next_id);
                        // Pop and discard.
                        let _ = chain::pop_chain_entry(&chain_file);
                        skipped += 1;
                        if skipped > 500 {
                            // Safety valve to prevent infinite loop.
                            warn!(
                                "[CHAIN] Too many consecutive unknown techniques -- aborting chain"
                            );
                            chain::finish_chain_file(&chain_file);
                            break;
                        }
                        continue;
                    }
                    // Valid technique — spawn the child.
                    if let Err(e) = chain::spawn_next_chain_child(
                        &chain_file,
                        dry_run,
                        no_cleanup,
                        config_path.as_deref(),
                        force,
                        debug,
                        delay_cleanup,
                    ) {
                        return Err(e);
                    }
                    break;
                }
            }
        } else {
            info!("[CHAIN] Chain of one -- process renamed, no child spawned");
        }
    }

    if let Some(e) = cleanup_failure {
        return Err(format!(
            "Cleanup incomplete; inspect remaining artifacts: {e}"
        ));
    }
    if let Some(e) = unrecorded {
        // The first process cannot know of it: the exit code says it.
        return Err(format!("{technique_id}: {} ({e})", state.label()));
    }
    Ok(state)
}

/// Why `category` and ALL_CAPS leave a Voltron-only technique out.
fn not_in_category_runs(id: &str) -> String {
    let voltron = format!("`signalbench voltron run -t {id} -a <attacker> -v <victim>`");
    if crate::techniques::ics::peer_only(id) {
        return format!("not part of category runs: it runs against a peer only, {voltron}");
    }
    format!("not part of category runs: `signalbench run {id}` runs it against the sinkhole, {voltron} against a peer")
}

/// Say that a category run, chained or not, leaves this technique out.
fn say_left_out(info: &Technique) {
    let why = not_in_category_runs(&info.id);
    println!("\n{} {} | {} - {why}", "[SKIP]".yellow(), info.id.yellow(), info.name);
    warn!("[SKIP] {} | {} {why}", info.id, info.name);
}

/// "not found", naming the matrix when the lookup was narrowed to one.
fn not_found(technique: &str, matrix: MatrixSelection) -> String {
    match matrix {
        MatrixSelection::All => format!("Technique '{technique}' not found"),
        _ => format!(
            "Technique '{technique}' not found in MITRE ATT&CK {}",
            matrix.as_str()
        ),
    }
}

/// "invalid category", pointing at --matrix when the name belongs to the
/// other matrix (an ICS tactic such as "evasion" under the Enterprise default).
fn invalid_category(category: &str, matrix: MatrixSelection) -> String {
    let other = match matrix {
        MatrixSelection::Enterprise => Some(MatrixSelection::Ics),
        MatrixSelection::Ics => Some(MatrixSelection::Enterprise),
        MatrixSelection::All => None,
    };
    let hint = match other {
        Some(other) if is_valid_category_in(category, other) => format!(
            " '{category}' is a MITRE ATT&CK {} category, not {}: {}add --matrix {} (or --matrix all) to select it.",
            other.as_str(),
            matrix.as_str(),
            if other == MatrixSelection::Ics {
                format!("call it {}{category}, or ", crate::cli::ICS_CATEGORY_PREFIX)
            } else {
                String::new()
            },
            other.as_str()
        ),
        _ => String::new(),
    };
    format!(
        "Invalid category: {category}.{hint} Use 'signalbench list' to see available categories."
    )
}

/// Look up a suite by name and execute its technique list via `run_techniques`.
pub async fn run_suite(suite_name: &str, opts: RunOptions) -> Result<(), String> {
    let suite = match crate::suites::get_suite_by_name(suite_name) {
        Some(s) => s,
        None => {
            let names: Vec<&str> = crate::suites::get_all_suites().iter().map(|s| s.name).collect();
            return Err(format!("Suite '{suite_name}' not found. The suites: {}", names.join(", ")));
        }
    };

    println!("\n{}", format!("[SUITE] {}", suite.name).bold().cyan());
    println!("{}", suite.description.italic());
    println!(
        "{}",
        format!(
            "[SUITE] {} techniques in sequence:",
            suite.technique_ids.len()
        )
        .dimmed()
    );
    for id in suite.technique_ids {
        println!("  -> {}", id.yellow());
    }

    let technique_ids: Vec<String> = suite.technique_ids.iter().map(|s| s.to_string()).collect();
    run_techniques(&technique_ids, opts).await
}

/// Generate telemetry for one or more explicitly specified techniques.
/// A single technique delegates directly to `run_technique` (identical behaviour to before).
/// Multiple techniques run in sequence, or build a process chain in chain mode
/// (mirroring the pattern used by `run_categories`).
pub async fn run_techniques(techniques: &[String], opts: RunOptions) -> Result<(), String> {
    if techniques.is_empty() {
        return Err("No techniques specified".to_string());
    }

    // Single technique: delegate directly — identical to the old single-argument behaviour.
    if techniques.len() == 1 {
        return run_technique(&techniques[0], opts).await;
    }

    let RunOptions {
        dry_run,
        no_cleanup,
        config_path,
        force,
        debug,
        delay_cleanup,
        step_delay,
        chain,
        matrix,
    } = opts;

    // Validate all IDs up front so the user gets a clear error before anything runs.
    let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
    let mut chain_entries: Vec<String> = Vec::with_capacity(techniques.len());
    for id in techniques {
        match get_technique_in(id, matrix) {
            // An Enterprise technique keeps the name or ID it was given, as
            // before 1.10; an ICS one is qualified so its child looks it up
            // in ICS (chain::chain_entry).
            Some(t) if t.info().matrix == Matrix::Ics => {
                chain_entries.push(chain::chain_entry(&t.info(), &infos))
            }
            Some(_) => chain_entries.push(id.clone()),
            None => return Err(not_found(id, matrix)),
        }
    }

    // ── Chain mode ────────────────────────────────────────────────────────────
    if chain {
        let all_ids: Vec<String> = chain_entries;

        println!(
            "\n{}",
            format!(
                "[CHAIN] Building process chain with {} techniques",
                all_ids.len()
            )
            .bold()
            .cyan()
        );
        for id in &all_ids {
            println!("  -> {}", id.yellow());
        }

        return start_chain(
            &all_ids,
            RunOptions {
                dry_run,
                no_cleanup,
                config_path,
                force,
                debug,
                delay_cleanup,
                step_delay,
                chain,
                matrix,
            },
        )
        .await;
    }

    // ── Sequential (no chain) ─────────────────────────────────────────────────
    let loaded = configured(config_path.as_deref(), dry_run)?;

    println!(
        "\n{}",
        format!(
            "[RUN] Executing {} techniques: {}",
            techniques.len(),
            techniques.join(", ")
        )
        .bold()
        .cyan()
    );

    if step_delay > 0 {
        println!(
            "{}",
            format!("[STEP] {}s delay between techniques", step_delay).yellow()
        );
    }

    let mut summary = ExecutionSummary::default();

    for (idx, technique_id) in techniques.iter().enumerate() {
        match run_configured(
            technique_id,
            RunOptions {
                dry_run,
                no_cleanup,
                config_path: config_path.clone(),
                force,
                debug,
                delay_cleanup,
                step_delay,
                chain: false,
                matrix,
            },
            &loaded,
        )
        .await
        {
            Ok(state) => summary.add(state),
            Err(e) => {
                summary.add(State::Failed);
                error!("Technique {technique_id} failed: {e}");
                println!("{}: {}", "Failed".red().bold(), printable(&e));
            }
        }
        // Apply step delay between techniques, not after the last one.
        if step_delay > 0 && idx + 1 < techniques.len() {
            println!(
                "{}",
                format!("[STEP] Waiting {}s before next technique...", step_delay).dimmed()
            );
            tokio::time::sleep(std::time::Duration::from_secs(step_delay)).await;
        }
    }

    println!("\n{}", "Run Summary".bold().underline());
    println!("Techniques: {}", techniques.len());
    summary.print();
    if summary.has_failures() {
        Err("Batch contains failed or partial executions; see summary".into())
    } else {
        Ok(())
    }
}

/// Generate telemetry for all techniques in multiple specified categories
/// Developed by Simon Sigre for GoCortex.io
pub async fn run_categories(categories: &[String], opts: RunOptions) -> Result<(), String> {
    let RunOptions {
        dry_run,
        no_cleanup,
        config_path,
        force,
        debug,
        delay_cleanup,
        step_delay,
        chain,
        matrix,
    } = opts;

    println!(
        "\n{}",
        format!(
            "SIGNALBENCH v{} - Endpoint Telemetry Generator",
            env!("CARGO_PKG_VERSION")
        )
        .bold()
        .green()
    );
    println!(
        "{}",
        "Developed by GoCortex.io | https://gocortex.io".italic()
    );

    if categories.is_empty() {
        return Err("No categories specified".to_string());
    }

    // Which categories and techniques run (ALL_CAPS expanded, every category
    // validated against the selected matrix) -- decided in one place.
    let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
    let plan = plan_category_run(categories, matrix, &infos)?;

    // Check for ALL_CAPS meta-category (MF DOOM tribute)
    let (effective_force, effective_delay, effective_step_delay) =
        if plan.all_caps {
            // MF DOOM tribute
            println!("\n{}", "=".repeat(60).cyan());
            println!(
                "{}",
                "  ALL CAPS - MITRE ATT&CK FULL SPECTRUM EXECUTION"
                    .bold()
                    .cyan()
            );
            println!("{}", "=".repeat(60).cyan());
            println!();
            println!(
                "  {}",
                "JUST REMEMBER ALL CAPS WHEN YOU SPELL THE MAN NAME".italic()
            );
            println!("  {}", "-- MF DOOM (1971-2020)".italic());
            println!();
            println!("{}", "=".repeat(60).cyan());
            println!();
            println!(
                "{}",
                "[ALL_CAPS] Running ALL techniques across ALL categories with FORCE mode"
                    .yellow()
                    .bold()
            );
            println!(
                "{}",
                "[ALL_CAPS] Force mode does not override containment or write-safety gates"
                    .yellow()
            );
            println!();

            // ALL_CAPS uses 5s delay by default if not specified
            let delay = if delay_cleanup == 0 { 5 } else { delay_cleanup };
            let sdel = if step_delay == 0 { 5 } else { step_delay };
            (true, delay, sdel)
        } else {
            (force, delay_cleanup, step_delay)
        };
    if matrix != MatrixSelection::Enterprise {
        println!(
            "{}",
            format!("[MATRIX] Selecting from MITRE ATT&CK: {}", matrix.as_str()).cyan()
        );
    }

    if effective_force {
        println!(
            "{}",
            "[FORCE MODE] Bypassing all pre-checks - maximum telemetry generation"
                .yellow()
                .bold()
        );
    }

    if effective_delay > 0 {
        println!(
            "{}",
            format!(
                "[DELAY] {}s pause before cleanup (detection window)",
                effective_delay
            )
            .yellow()
        );
    }

    if effective_step_delay > 0 {
        println!(
            "{}",
            format!("[STEP] {}s delay between techniques", effective_step_delay).yellow()
        );
    }

    // ── Chain mode: build flat ordered list, write chain file, delegate ────────
    if chain {
        // Expand all categories into a flat ordered list of techniques.
        let (selected, left_out) = chain_selection(&plan, &infos);
        for info in &left_out {
            say_left_out(info);
        }
        if selected.is_empty() {
            return Err(if left_out.is_empty() {
                "No techniques found for the specified categories"
            } else {
                "No process chain: the specified categories have no techniques but the skipped ones"
            }
            .to_string());
        }
        // The entry each process looks its technique up by: a name where
        // techniques share a MITRE ID, so that each of them runs.
        let entries: Vec<String> = selected.iter().map(|info| chain::chain_entry(info, &infos)).collect();

        println!(
            "\n{}",
            format!(
                "[CHAIN] Building process chain with {} techniques",
                entries.len()
            )
            .bold()
            .cyan()
        );
        for info in &selected {
            println!("  -> {}", chain::chain_label(info, &infos).yellow());
        }

        // ALL entries go into the chain file up front (the first included);
        // each generation pops its own entry before executing.  An
        // unqualified entry is an Enterprise technique's, looked up as every
        // chain child looks it up (Enterprise first); an "ics:" one is looked
        // up in ICS.
        return start_chain(
            &entries,
            RunOptions {
                dry_run,
                no_cleanup,
                config_path,
                force: effective_force,
                debug,
                delay_cleanup: effective_delay,
                step_delay: effective_step_delay,
                chain,
                matrix: MatrixSelection::All,
            },
        )
        .await;
    }

    let (config, dry_run) = configured(config_path.as_deref(), dry_run)?;

    let mut total_summary = ExecutionSummary::default();
    let mut total_techniques = 0;

    // Process each category
    for (category, indices) in &plan.categories {
        if interrupt::interrupted() {
            break;
        }
        println!(
            "\n{}",
            format!("Processing Category: {}", category.to_uppercase())
                .bold()
                .cyan()
        );
        println!("{}", "=".repeat(50));

        // The techniques of this category within the selected matrix
        let techniques = techniques_at(indices);

        if techniques.is_empty() {
            println!(
                "{}: No techniques found for category {}",
                "Warning".yellow().bold(),
                category
            );
            continue;
        }

        let mut summary = ExecutionSummary::default();
        let mut first_executed = true;

        // Execute each technique in the category
        for technique in &techniques {
            // After a signal the handler is cleaning up and about to exit:
            // start nothing new.
            if interrupt::interrupted() {
                break;
            }
            let info = technique.info();

            // Counted for every technique in the category, including ones
            // skipped below, so the category and overall summaries add up to
            // techniques.len().
            total_techniques += 1;

            // Voltron-only techniques are named to be run (`run` and
            // `voltron run` take them; the sinkhole or a peer is the target).
            if info.voltron_only {
                summary.add(State::Unsupported);
                total_summary.add(State::Unsupported);
                say_left_out(&info);
                continue;
            }

            // Apply step delay between techniques (not before the first one executed).
            if !first_executed && effective_step_delay > 0 {
                println!(
                    "{}",
                    format!(
                        "[STEP] Waiting {}s before next technique...",
                        effective_step_delay
                    )
                    .dimmed()
                );
                tokio::time::sleep(std::time::Duration::from_secs(effective_step_delay)).await;
            }
            first_executed = false;

            println!(
                "\n{} {}",
                "Executing:".bold(),
                format!("{} | {}", info.id.yellow(), info.name).bold()
            );
            if dry_run {
                println!(
                    "{}",
                    "(DRY RUN MODE - No actual execution)".yellow().italic()
                );
            }

            // Get technique-specific config with force flag
            let mut technique_config = get_technique_config(&info.id, &config);
            technique_config.force = effective_force;
            if no_cleanup {
                technique_config.cleanup_after = Some(false);
            }

            // Pre-flight: skip (don't fail) when a declared hard dependency is absent.
            if let Some(detail) =
                missing_required_tools(technique.as_ref(), effective_force, dry_run).await
            {
                summary.add(State::Unavailable);
                total_summary.add(State::Unavailable);
                println!(
                    "{}: {} - dependency missing: {}",
                    "Skipped".yellow().bold(),
                    info.name,
                    detail
                );
                continue;
            }

            // Execute the technique, registered with the signal handler so a
            // Ctrl-C cleans it up (val110 PKC-03; named to the operator by
            // its name, as IDs repeat).
            let Some(flight) = interrupt::begin_execute(&info.name, &info) else {
                break;
            };
            let wanted = !no_cleanup && technique_config.cleanup_after.unwrap_or(true);
            let ran = execute_in_flight(technique.as_ref(), &technique_config, dry_run, wanted, &flight).await;
            if ran.cleanup_failure.is_some() {
                summary.cleanup_failed += 1;
                total_summary.cleanup_failed += 1;
            }
            match ran.result {
                Ok(result) => {
                    let state = result_state(&result, dry_run);
                    summary.add(state);
                    total_summary.add(state);
                    println!("{}: {} -- {}", state.label(), info.name, printable(&result.message));

                    // Print artifacts if any
                    if !result.artifacts.is_empty() {
                        println!("Artifacts created:");
                        for artifact in &result.artifacts {
                            println!("  - {}", printable(artifact));
                        }
                    }

                    // Cleanup if necessary
                    if no_cleanup {
                        if !result.artifacts.is_empty() {
                            println!("{}", "Skipping cleanup (--no-cleanup flag set)".yellow());
                        }
                    } else if cleanup_due(&result, no_cleanup, dry_run, &technique_config) {
                        if effective_delay > 0 && !interrupt::interrupted() {
                            println!(
                                "{}",
                                format!("Waiting {}s before cleanup...", effective_delay).dimmed()
                            );
                            interrupt::sleep_unless_interrupted(std::time::Duration::from_secs(
                                effective_delay,
                            ))
                            .await;
                        }
                        // If a signal's handler already took the artifacts,
                        // it is running this cleanup.
                        if let Some(artifacts) = flight.take_for_cleanup() {
                            println!("{}", "Cleaning up...".bold());
                            let cleaned = bounded_cleanup(technique.as_ref(), &artifacts).await;
                            if let Err(e) = &cleaned {
                                warn!("Cleanup failed: {e}");
                                println!("{}: {}", "Cleanup Warning".yellow().bold(), printable(e));
                                summary.cleanup_failed += 1;
                                total_summary.cleanup_failed += 1;
                            }
                            flight.cleanup_done(cleaned);
                        }
                    }
                }
                Err(e) => {
                    summary.add(State::Failed);
                    total_summary.add(State::Failed);
                    error!("Technique {} failed: {e}", info.id);
                    println!("{}: {} - {}", "Failed".red().bold(), info.name, printable(&e));
                }
            }
        }

        // Print category summary
        println!(
            "\n{}",
            format!("Category {} Summary", category.to_uppercase())
                .bold()
                .underline()
        );
        println!("Techniques: {}", techniques.len());
        summary.print();
    }

    // Print overall summary
    println!("\n{}", "Overall Execution Summary".bold().underline());
    println!("Categories Processed: {}", plan.categories.len());
    println!("Total Techniques: {total_techniques}");
    total_summary.print();
    if effective_force {
        println!(
            "{}",
            "[FORCE MODE] Prerequisite bypass is not proof of successful execution or an alert"
                .yellow()
        );
    }

    if total_summary.has_failures() {
        Err(
            "Categories contain failed, partial or incompletely cleaned executions; see summary"
                .into(),
        )
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod interrupt_tests {
    use super::interrupt::Registry;
    use crate::techniques::{get_all_techniques, Matrix, Technique};
    use std::time::Duration;

    /// A registry of its own: the process's is shared with every other test,
    /// and a signal in it stops the Voltron flow tests' devices.
    fn registry() -> &'static Registry {
        Box::leak(Box::new(Registry::new()))
    }

    fn registered(matrix: Matrix, id: &str) -> Technique {
        get_all_techniques()
            .iter()
            .map(|t| t.info())
            .find(|t| t.matrix == matrix && t.id == id)
            .unwrap()
    }

    /// val110 PKC-03: SIGINT exited without cleaning up.  The handler's path
    /// must run the interrupted technique's own cleanup on its artifacts, and
    /// the artifacts can be taken for cleanup exactly once.
    #[tokio::test]
    async fn a_signal_runs_the_cleanup_of_the_technique_in_flight() {
        let runs = registry();
        let dir = tempfile::tempdir().unwrap();
        let leftover = dir.path().join("signalbench_backdoor");
        std::fs::write(&leftover, b"x").unwrap();
        // T1059.004.001's cleanup removes its artifact files.
        let shells = registered(Matrix::Enterprise, "T1059.004.001");
        let flight = runs.begin("T1059.004.001", Some(&shells)).unwrap();
        assert!(flight.take_for_cleanup().is_none(), "nothing to take while executing");
        flight.await_cleanup(vec![leftover.to_string_lossy().into_owned()]);
        let msg = runs.on_signal(Duration::from_secs(5)).await;
        assert_eq!(msg, "interrupted: T1059.004.001 cleaned up");
        assert!(!leftover.exists(), "interrupt left the artifact behind");
        assert_eq!(runs.runs(), 0);
        assert!(flight.take_for_cleanup().is_none(), "the handler took them");
        // After the signal nothing starts.
        assert!(runs.interrupted());
        assert!(runs.begin("T1059.004.001", Some(&shells)).is_none());

        // The artifacts can be taken exactly once (runner or handler, never both).
        let runs = registry();
        let flight = runs.begin("X", None).unwrap();
        flight.await_cleanup(vec!["a".to_string()]);
        assert_eq!(flight.take_for_cleanup(), Some(vec!["a".to_string()]));
        assert_eq!(flight.take_for_cleanup(), None);

        // val110 G-1: a handler that waited for the runner's own cleanup
        // reports the cleanup's failure, never "no technique cleanup
        // outstanding" (the account stayed while that line printed).
        let runs = registry();
        let flight = runs.begin("T1136.001", None).unwrap();
        flight.await_cleanup(vec!["user:signalbench_test".to_string()]);
        flight.take_for_cleanup().unwrap(); // the runner is cleaning
        let handler = tokio::spawn(runs.on_signal(Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!handler.is_finished(), "the handler waits for the runner's cleanup");
        flight.cleanup_done(Err("User signalbench_test still exists".to_string()));
        drop(flight); // the run is over; its outcome stays for the handler
        let msg = handler.await.unwrap();
        assert_eq!(
            msg,
            "interrupted: T1136.001 cleanup incomplete: User signalbench_test still exists"
        );

        // An outcome left by an earlier technique is not this signal's.
        let runs = registry();
        let flight = runs.begin("T1098", None).unwrap();
        flight.cleanup_done(Err("earlier".to_string()));
        assert_eq!(
            runs.on_signal(Duration::from_secs(1)).await,
            "interrupted: no technique cleanup outstanding"
        );
    }

    /// A Voltron client runs several dispatches at once: the handler waits
    /// for each, cleans up what is due, and a run whose task the hive
    /// aborted is not waited for.
    #[tokio::test]
    async fn a_signal_waits_for_every_run_in_flight() {
        let runs = registry();
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("flow.log");
        std::fs::write(&log, b"x").unwrap();
        let first = runs.begin("T0888-S7", None).unwrap();
        let second = runs.begin("T1021.005", Some(&registered(Matrix::Enterprise, "T1021.005"))).unwrap();
        let aborted = runs.begin("T0868-S7", None).unwrap();
        second.await_cleanup(vec![log.to_string_lossy().into_owned()]);
        drop(aborted);
        assert_eq!(runs.runs(), 2, "an aborted run stays registered");
        let handler = tokio::spawn(runs.on_signal(Duration::from_secs(20)));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!log.exists(), "the due cleanup did not run");
        assert!(!handler.is_finished(), "the handler did not wait for the run still executing");
        first.await_cleanup(vec![]);
        first.take_for_cleanup().unwrap();
        first.cleanup_done(Ok(()));
        assert_eq!(
            handler.await.unwrap(),
            "interrupted: T1021.005 cleaned up\ninterrupted: T0888-S7 cleaned up"
        );
        // One that never ends is given up on, by name.
        let runs = registry();
        let _stuck = runs.begin("T0801-S7", None).unwrap();
        assert_eq!(
            runs.on_signal(Duration::from_millis(200)).await,
            "interrupted: gave up waiting for T0801-S7"
        );
    }

    /// The handler's cleanup is the very technique's that ran, whatever its
    /// name or ID means to a lookup: an ICS technique's, and an Enterprise
    /// one whose name no lookup finds ("... (memfd_create)": a query's '_'
    /// reads as a space).
    #[tokio::test]
    async fn the_handler_cleans_up_the_very_technique_that_ran() {
        for (matrix, id) in [(Matrix::Ics, "T0845-S7"), (Matrix::Enterprise, "T1620")] {
            let runs = registry();
            let t = registered(matrix, id);
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("signalbench_t.log");
            std::fs::write(&log, b"x").unwrap();
            // By name, as a category run registers it.
            let flight = runs.begin(&t.name, Some(&t)).unwrap();
            flight.await_cleanup(vec![log.to_string_lossy().into_owned()]);
            let msg = runs.on_signal(Duration::from_secs(5)).await;
            assert_eq!(msg, format!("interrupted: {} cleaned up", t.name));
        }
        // Every registered technique is found again exactly.
        for t in get_all_techniques() {
            let want = t.info();
            let got = crate::techniques::get_registered(want.matrix, &want.id, &want.name).unwrap().info();
            assert_eq!((got.matrix, got.id, got.name), (want.matrix, want.id, want.name));
        }
    }
}

/// v1.10 review S14: a technique that returned an error after changing the
/// system was never cleaned up -- T1053.003's root cron job stayed when
/// `crontab` failed, T1098's account when a `grep` was killed.
#[cfg(test)]
mod undo_tests {
    use super::*;
    use crate::config::TechniqueConfig;
    use crate::safety::workdir::{create_private_dir, create_private_file};
    use crate::techniques::{CleanupFuture, ExecuteFuture};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq)]
    enum How {
        Err,
        Panic,
        Hang,
        /// Ok, no cleanup asked for, and what it made not mentioned.
        OkSilent,
        /// The same, the file it made among its artifacts.
        OkListed,
    }

    /// Changes something (a file outside its directory, as a cron.d entry
    /// is, registered first), makes a private directory, then ends as told.
    struct Changes {
        how: How,
        root: PathBuf,
        cleanup_fails: bool,
        /// Its cleanup does not know the private directory.
        overlooks_the_dir: bool,
        cleaned: Mutex<Vec<Vec<String>>>,
    }

    impl Changes {
        fn new(how: How, root: &Path) -> Self {
            Changes { how, root: root.into(), cleanup_fails: false, overlooks_the_dir: false, cleaned: Mutex::new(Vec::new()) }
        }
        fn job(&self) -> PathBuf {
            self.root.join("99-signalbench-test")
        }
        fn dirs(&self) -> Vec<PathBuf> {
            std::fs::read_dir(&self.root)
                .unwrap()
                .map(|e| e.unwrap().path())
                .filter(|p| p.is_dir())
                .collect()
        }
    }

    impl AttackTechnique for Changes {
        fn info(&self) -> Technique {
            let mut info = get_all_techniques()[0].info();
            info.id = "T-TEST".into();
            info
        }
        fn execute<'a>(&'a self, _config: &'a TechniqueConfig, _dry_run: bool) -> ExecuteFuture<'a> {
            Box::pin(async move {
                let job = self.job();
                run_record::register(format!("cron:{}", job.display()));
                std::fs::write(&job, "* * * * * root id\n").unwrap();
                let dir = create_private_dir(self.root.join("signalbench_t").to_str().unwrap()).unwrap();
                create_private_file(&Path::new(&dir).join("creds")).unwrap();
                let ok = |artifacts: Vec<String>| {
                    Ok(SimulationResult {
                        technique_id: "T-TEST".into(),
                        success: false,
                        message: "nothing to do here".into(),
                        artifacts,
                        cleanup_required: false,
                    })
                };
                match self.how {
                    How::Err => Err("crontab failed".into()),
                    How::Panic => panic!("index out of bounds"),
                    How::Hang => std::future::pending().await,
                    How::OkSilent => ok(vec![]),
                    How::OkListed => ok(vec![format!("cron:{}", job.display()), dir]),
                }
            })
        }
        fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
            Box::pin(async move {
                self.cleaned.lock().unwrap().push(artifacts.to_vec());
                if self.cleanup_fails {
                    return Err("the disk is full".into());
                }
                for a in artifacts {
                    let path = Path::new(a.strip_prefix("cron:").unwrap_or(a));
                    if path.is_dir() && self.overlooks_the_dir {
                        continue;
                    }
                    let _ = if path.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) };
                }
                Ok(())
            })
        }
    }

    /// Needs a tool no host has; its execute must never be reached.
    struct NeedsATool;

    impl AttackTechnique for NeedsATool {
        fn info(&self) -> Technique {
            Technique { id: "T-TOOL".into(), ..get_all_techniques()[0].info() }
        }
        fn required_tools(&self) -> Vec<&'static str> {
            vec!["signalbench-no-such-tool"]
        }
        fn execute<'a>(&'a self, _config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
            Box::pin(async move {
                assert!(dry_run, "executed without its tool");
                Err("planned".to_string())
            })
        }
        fn cleanup<'a>(&'a self, _artifacts: &'a [String]) -> CleanupFuture<'a> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn a_dispatch_whose_tool_is_missing_did_not_succeed() {
        let outcome = run_dispatched(&NeedsATool, "T-TOOL", Default::default(), None, None, false, false).await.unwrap();
        assert!(!outcome.ok && !outcome.partial, "{outcome:?}");
        assert!(outcome.message.starts_with("[UNAVAILABLE] not run: dependency missing: signalbench-no-such-tool (install "), "{outcome:?}");
    }

    #[test]
    fn a_technique_left_out_of_category_runs_says_how_to_run_it() {
        for info in get_all_techniques().iter().map(|t| t.info()).filter(|i| i.voltron_only) {
            let why = not_in_category_runs(&info.id);
            // TriStation goes to no sinkhole.
            let sinkhole = !crate::techniques::ics::peer_only(&info.id);
            assert_eq!(why.contains(&format!("`signalbench run {}`", info.id)), sinkhole, "{why}");
            assert!(why.contains(&format!("`signalbench voltron run -t {} ", info.id)) && !why.contains("requires"), "{why}");
        }
    }

    /// rc fault M13: a dry run cleans nothing up (T1021.005's would have
    /// removed the log an earlier run had kept), nor does --no-cleanup,
    /// cleanup_after false, or a result that asks for none.
    #[test]
    fn a_cleanup_is_due_only_after_a_real_run_that_asks_for_it() {
        let due = |required: bool, no_cleanup: bool, dry_run: bool, after: Option<bool>| {
            let result = SimulationResult {
                technique_id: "T-TEST".into(),
                success: true,
                message: String::new(),
                artifacts: vec!["/tmp/signalbench_t.log".into()],
                cleanup_required: required,
            };
            let config = TechniqueConfig { cleanup_after: after, ..TechniqueConfig::default() };
            cleanup_due(&result, no_cleanup, dry_run, &config)
        };
        assert!(due(true, false, false, None) && due(true, false, false, Some(true)));
        assert!(!due(true, false, true, None), "a dry run");
        assert!(!due(true, true, false, None), "--no-cleanup");
        assert!(!due(true, false, false, Some(false)), "cleanup_after false");
        assert!(!due(false, false, false, None), "nothing asked for");
    }

    fn flight(technique: &Changes) -> interrupt::Flight {
        Box::leak(Box::new(interrupt::Registry::new())).begin("T-TEST", Some(&technique.info())).unwrap()
    }

    async fn run(technique: &Changes, wanted: bool) -> Ran {
        execute_in_flight(technique, &TechniqueConfig::default(), false, wanted, &flight(technique)).await
    }

    #[tokio::test]
    async fn an_error_or_a_panic_after_a_change_is_cleaned_up() {
        for (how, said) in [(How::Err, "crontab failed; cleaned up"), (How::Panic, "panicked: index out of bounds; cleaned up")] {
            let temp = tempfile::tempdir().unwrap();
            let t = Changes::new(how, temp.path());
            let ran = run(&t, true).await;
            let e = ran.result.unwrap_err();
            assert!(e.starts_with(said), "{e}");
            assert!(ran.cleanup_failure.is_none());
            assert!(!t.job().exists(), "the cron job stayed: {e}");
            assert!(t.dirs().is_empty(), "the private directory stayed: {e}");
            let cleaned = t.cleaned.lock().unwrap().clone();
            assert_eq!(cleaned.len(), 1, "cleaned up once");
            assert_eq!(cleaned[0][0], format!("cron:{}", t.job().display()));
        }
    }

    #[tokio::test]
    async fn a_result_that_asks_for_no_cleanup_does_not_hide_what_it_left() {
        let temp = tempfile::tempdir().unwrap();
        let t = Changes::new(How::OkSilent, temp.path());
        assert!(run(&t, true).await.result.is_ok());
        assert!(!t.job().exists() && t.dirs().is_empty());
        // What it lists it left on purpose.
        let temp = tempfile::tempdir().unwrap();
        let t = Changes::new(How::OkListed, temp.path());
        assert!(run(&t, true).await.result.is_ok());
        assert!(t.job().exists() && t.dirs().len() == 1);
        assert!(t.cleaned.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_cleanup_after_an_error_is_reported() {
        let temp = tempfile::tempdir().unwrap();
        let mut t = Changes::new(How::Err, temp.path());
        t.cleanup_fails = true;
        let ran = run(&t, true).await;
        assert_eq!(ran.cleanup_failure.as_deref(), Some("the disk is full"));
        let e = ran.result.unwrap_err();
        assert!(e.contains("incomplete: the disk is full") && e.contains("99-signalbench-test"), "{e}");
        // An Ok from a cleanup that passed over something is not believed.
        let temp = tempfile::tempdir().unwrap();
        let mut t = Changes::new(How::Err, temp.path());
        t.overlooks_the_dir = true;
        let ran = run(&t, true).await;
        assert!(ran.cleanup_failure.unwrap().starts_with("still there: "));
        assert!(!t.job().exists() && t.dirs().len() == 1);
    }

    #[tokio::test]
    async fn no_cleanup_leaves_it_and_says_where() {
        let temp = tempfile::tempdir().unwrap();
        let t = Changes::new(How::Err, temp.path());
        let e = run(&t, false).await.result.unwrap_err();
        assert!(e.contains("left in place") && e.contains("99-signalbench-test"), "{e}");
        assert!(t.job().exists() && t.cleaned.lock().unwrap().is_empty());
    }

    /// S16: an execute that never returns (strace -p on PID 1) held the run
    /// for ever.  Given up on at its limit, or once the hive has aborted it
    /// and its grace is over, it is cleaned up like any error.
    #[tokio::test]
    async fn an_execute_that_never_returns_is_given_up_on() {
        let temp = tempfile::tempdir().unwrap();
        let t = Changes::new(How::Hang, temp.path());
        let short = Duration::from_millis(200);
        let long = Duration::from_secs(60);
        let config = TechniqueConfig::default();
        let record = RunRecord::default();
        let started = std::time::Instant::now();
        let e = bounded_execute(&t, &config, false, &record, short, long).await.unwrap_err();
        assert!(e.contains("had not ended after"), "{e}");
        let _ = std::fs::remove_file(t.job());
        record.stop("Aborted by server request");
        let e = bounded_execute(&t, &config, false, &record, long, short).await.unwrap_err();
        assert!(e.starts_with("Aborted by server request; "), "{e}");
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
        const { assert!(MAX_EXECUTE.as_secs() <= 3600 && STOP_GRACE.as_secs() <= 120) };
    }

    /// A run cut off where it stands: its task dropped (an abort it did not
    /// heed), or still executing when the signal handler gives up.  What
    /// its record names is cleaned up, by the registered technique's own
    /// cleanup.
    #[tokio::test]
    async fn a_run_cut_off_half_way_is_cleaned_up_with_what_it_had_made() {
        let shells = get_all_techniques()
            .iter()
            .map(|t| t.info())
            .find(|t| t.matrix == Matrix::Enterprise && t.id == "T1059.004.001")
            .unwrap();
        for dropped in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let made = temp.path().join("signalbench_shell");
            let runs: &'static interrupt::Registry = Box::leak(Box::new(interrupt::Registry::new()));
            let flight = runs.begin("T1059.004.001", Some(&shells)).unwrap();
            let (file, record) = (made.clone(), flight.record());
            let task = tokio::spawn(async move {
                let _flight = flight;
                run_record::scope(record, async move {
                    create_private_file(&file).unwrap();
                    std::future::pending::<()>().await
                })
                .await
            });
            while !made.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if dropped {
                task.abort();
                let _ = task.await;
                for _ in 0..200 {
                    if runs.runs() == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } else {
                let said = runs.on_signal(Duration::from_millis(200)).await;
                assert_eq!(
                    said,
                    "interrupted: gave up waiting for T1059.004.001\ninterrupted: T1059.004.001 cleaned up"
                );
            }
            assert!(!made.exists(), "dropped={dropped}: what it had made stayed");
            assert_eq!(runs.runs(), 0);
        }
    }
}

#[cfg(test)]
mod reporting_tests {
    use super::*;

    /// rc3 CFG-2: `"global": {"dry_run": true}` was read and never looked at:
    /// the techniques ran for real, without a word.
    #[tokio::test]
    async fn a_dry_run_in_the_configuration_is_one() {
        let t = tempfile::tempdir().unwrap();
        let (site, file) = (t.path().join("site"), t.path().join("config.json"));
        std::fs::create_dir(&site).unwrap();
        for (global, state, made) in [("true", State::Planned, 0), ("false", State::Executed, 1)] {
            std::fs::write(
                &file,
                format!(
                    "{{\"techniques\": {{\"T1505.003\": {{\"parameters\": {{\"web_root\": {site:?}}}}}}}, \
                      \"global\": {{\"dry_run\": {global}}}}}"
                ),
            )
            .unwrap();
            let opts = RunOptions {
                dry_run: false,
                no_cleanup: true,
                config_path: Some(file.clone()),
                force: false,
                debug: false,
                delay_cleanup: 0,
                step_delay: 0,
                chain: false,
                matrix: MatrixSelection::Enterprise,
            };
            assert_eq!(run_technique_outcome("T1505.003", opts).await, Ok(state));
            assert_eq!(std::fs::read_dir(&site).unwrap().count(), made, "dry_run {global}");
        }
        assert!(configured(Some(&file), true).unwrap().1, "--dry-run is never undone by the file");
        assert!(!configured(None, false).unwrap().1);
    }

    #[test]
    fn only_executed_states_increment_execution_count() {
        let mut summary = ExecutionSummary::default();
        for state in [
            State::Executed,
            State::StagedOnly,
            State::Planned,
            State::Unavailable,
            State::Unsupported,
            State::Partial,
            State::Failed,
        ] {
            summary.add(state);
        }
        assert_eq!(summary.executed, 1);
        assert_eq!(summary.staged, 1);
        assert_eq!(summary.planned, 1);
        assert_eq!(summary.skipped, 2);
        assert_eq!(summary.partial, 1);
        assert_eq!(summary.failed, 1);
        assert!(summary.has_failures());
    }

    #[test]
    fn cleanup_failures_are_not_silently_successful() {
        let summary = ExecutionSummary {
            cleanup_failed: 1,
            ..Default::default()
        };
        assert!(summary.has_failures());
    }
}

#[cfg(test)]
mod list_tests {
    use super::*;
    use crate::techniques::get_all_techniques;

    fn registry() -> Vec<Technique> {
        get_all_techniques().iter().map(|t| t.info()).collect()
    }

    #[test]
    fn list_sections_are_enterprise_then_ics_and_keep_the_old_grouping() {
        let infos = registry();
        let sections = list_sections(&infos, MatrixSelection::All, false);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].matrix, Matrix::Enterprise);
        assert_eq!(sections[1].matrix, Matrix::Ics);
        // The ICS section: batch 2's techniques by tactic, registry order inside.
        let ics: Vec<(String, Vec<String>)> = sections[1]
            .categories
            .iter()
            .map(|(c, ts)| (c.clone(), ts.iter().map(|t| t.id.clone()).collect()))
            .collect();
        let tactics: Vec<&str> = ics.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(
            tactics,
            ["collection", "discovery", "execution", "impair_process_control", "inhibit_response_function", "lateral_movement"]
        );
        assert_eq!(ics[1].1, ["T0888-S7", "T0888-MODBUS", "T0888-WEB", "T0846-MODBUS"]);
        assert_eq!(ics[2].1, ["T0858-S7", "T0858-MODBUS", "T0858-CYBERAV3NGERS", "T0858-POLAND"]);
        assert_eq!(ics[5].1, ["T0843.003-S7", "T1694.001-SEL"]);
        let infos: Vec<Technique> = infos.into_iter().filter(|t| t.matrix == Matrix::Enterprise).collect();
        // Same grouping as before 1.10: lower-cased category, sorted, registry
        // order inside, voltron-only left out.
        let mut expected: Vec<(String, Vec<String>)> = Vec::new();
        let mut keys: Vec<String> = infos.iter().filter(|t| !t.voltron_only).map(|t| t.category.to_lowercase()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let ids = infos
                .iter()
                .filter(|t| !t.voltron_only && t.category.to_lowercase() == key)
                .map(|t| t.id.clone())
                .collect();
            expected.push((key, ids));
        }
        let got: Vec<(String, Vec<String>)> = sections[0]
            .categories
            .iter()
            .map(|(c, ts)| (c.clone(), ts.iter().map(|t| t.id.clone()).collect()))
            .collect();
        assert_eq!(got, expected);
        let listed: usize = sections[0].categories.iter().map(|(_, ts)| ts.len()).sum();
        assert_eq!(listed, infos.iter().filter(|t| !t.voltron_only).count());
    }

    #[test]
    fn list_matrix_flag_selects_sections() {
        let infos = registry();
        let only = |sel| -> Vec<Matrix> { list_sections(&infos, sel, false).iter().map(|s| s.matrix).collect() };
        assert_eq!(only(MatrixSelection::Enterprise), vec![Matrix::Enterprise]);
        assert_eq!(only(MatrixSelection::Ics), vec![Matrix::Ics]);
        // The Enterprise registry and one ICS technique: the ICS section holds it alone.
        let mut with_ics: Vec<Technique> = infos.iter().filter(|t| t.matrix == Matrix::Enterprise).cloned().collect();
        let mut t = infos[0].clone();
        t.matrix = Matrix::Ics;
        t.id = "T0802".into();
        t.category = "collection".into();
        with_ics.push(t);
        let ics = list_sections(&with_ics, MatrixSelection::Ics, false);
        assert_eq!(ics[0].categories.len(), 1);
        assert_eq!(ics[0].categories[0].1[0].id, "T0802");
        let ent = list_sections(&with_ics, MatrixSelection::Enterprise, false);
        assert!(ent[0].categories.iter().all(|(_, ts)| ts.iter().all(|t| t.id != "T0802")));
        // voltron list keeps the voltron-only techniques.
        let voltron: usize = list_sections(&infos, MatrixSelection::All, true)
            .iter()
            .flat_map(|s| s.categories.iter())
            .map(|(_, ts)| ts.len())
            .sum();
        assert_eq!(voltron, infos.len());
    }

    #[test]
    fn list_line_format_is_unchanged() {
        colored::control::set_override(false);
        let infos = registry();
        let t1082 = infos.iter().find(|t| t.id == "T1082").unwrap();
        assert_eq!(
            list_line(t1082, ""),
            "  T1082 | System Information Discovery | Platforms: Linux"
        );
        let proto = infos.iter().find(|t| t.id == "T1021.005-PROTO").unwrap();
        assert_eq!(
            list_line(proto, " [VOLTRON-ONLY]"),
            "  T1021.005-PROTO | VNC Protocol Lateral Movement [VOLTRON-ONLY] | Platforms: Linux"
        );
        colored::control::unset_override();
    }

    #[test]
    fn an_ics_tactic_under_the_enterprise_default_points_at_the_matrix_flag() {
        let msg = invalid_category("evasion", MatrixSelection::Enterprise);
        assert!(msg.contains("call it ics-evasion, or add --matrix ics"), "{msg}");
        let msg = invalid_category("software", MatrixSelection::Ics);
        assert!(msg.contains("add --matrix enterprise"), "{msg}");
        let msg = invalid_category("nonsense", MatrixSelection::All);
        assert!(!msg.contains("--matrix"), "{msg}");
        assert_eq!(not_found("T0802", MatrixSelection::All), "Technique 'T0802' not found");
        assert!(not_found("T0802", MatrixSelection::Enterprise).ends_with("in MITRE ATT&CK enterprise"));
    }
}

#[cfg(test)]
mod category_plan_tests {
    use super::*;
    use crate::cli::categories_for;

    fn ics(id: &str, name: &str, category: &str) -> Technique {
        Technique {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category: category.into(),
            parameters: vec![],
            detection: String::new(),
            cleanup_support: false,
            platforms: vec!["Linux".into()],
            permissions: vec!["user".into()],
            voltron_only: false,
            matrix: Matrix::Ics,
        }
    }

    /// The Enterprise registry plus two ICS techniques: one in a tactic both
    /// matrices have (discovery) and one in an ICS-only tactic (evasion).
    fn infos() -> (Vec<Technique>, usize, usize) {
        // The Enterprise registry, so these two are the only ICS techniques.
        let mut infos: Vec<Technique> = get_all_techniques()
            .iter()
            .map(|t| t.info())
            .filter(|t| t.matrix == Matrix::Enterprise)
            .collect();
        infos.push(ics("T0846", "Remote System Discovery", "discovery"));
        let discovery = infos.len() - 1;
        infos.push(ics("T0858", "Change Operating Mode", "evasion"));
        let evasion = infos.len() - 1;
        (infos, discovery, evasion)
    }

    fn cats(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    fn all_indices(plan: &CategoryPlan) -> Vec<usize> {
        plan.categories.iter().flat_map(|(_, i)| i.clone()).collect()
    }

    #[test]
    fn a_category_selects_only_the_chosen_matrix() {
        let (infos, ics_discovery, _) = infos();
        let enterprise = plan_category_run(&cats(&["discovery"]), MatrixSelection::Enterprise, &infos).unwrap();
        let expected: Vec<usize> = infos
            .iter()
            .enumerate()
            .filter(|(_, t)| t.matrix == Matrix::Enterprise && t.category.to_lowercase() == "discovery")
            .map(|(n, _)| n)
            .collect();
        assert!(!expected.is_empty());
        assert_eq!(enterprise.categories, vec![("discovery".to_string(), expected.clone())]);
        assert!(!enterprise.all_caps);

        let all = plan_category_run(&cats(&["discovery"]), MatrixSelection::All, &infos).unwrap();
        let mut with_ics = expected;
        with_ics.push(ics_discovery);
        assert_eq!(all.categories[0].1, with_ics);

        let ics_only = plan_category_run(&cats(&["discovery"]), MatrixSelection::Ics, &infos).unwrap();
        assert_eq!(ics_only.categories[0].1, vec![ics_discovery]);
    }

    #[test]
    fn all_caps_runs_every_category_of_the_chosen_matrix_and_no_other() {
        let (infos, ics_discovery, ics_evasion) = infos();
        let plan = plan_category_run(&cats(&["ALL_CAPS"]), MatrixSelection::Enterprise, &infos).unwrap();
        assert!(plan.all_caps);
        let names: Vec<&str> = plan.categories.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(names, categories_for(MatrixSelection::Enterprise));
        let picked = all_indices(&plan);
        assert!(!picked.contains(&ics_discovery) && !picked.contains(&ics_evasion));
        assert!(picked.iter().all(|&n| infos[n].matrix == Matrix::Enterprise));

        let plan = plan_category_run(&cats(&["all_caps"]), MatrixSelection::Ics, &infos).unwrap();
        let names: Vec<&str> = plan.categories.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(names, categories_for(MatrixSelection::Ics));
        let mut picked = all_indices(&plan);
        picked.sort();
        assert_eq!(picked, vec![ics_discovery, ics_evasion]);
    }

    /// Up to 1.11.0 a chain of categories ran the Voltron-only techniques a
    /// plain run of them skips.
    #[test]
    fn a_chain_of_categories_leaves_out_the_voltron_only_techniques_and_nothing_else() {
        let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
        for matrix in [MatrixSelection::Enterprise, MatrixSelection::Ics, MatrixSelection::All] {
            let plan = plan_category_run(&cats(&["ALL_CAPS"]), matrix, &infos).unwrap();
            let ids = |voltron_only: bool| -> Vec<&str> {
                let planned = all_indices(&plan).into_iter().map(|n| &infos[n]);
                planned.filter(|t| t.voltron_only == voltron_only).map(|t| t.id.as_str()).collect()
            };
            let (selected, left_out) = chain_selection(&plan, &infos);
            assert_eq!(selected.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ids(false));
            assert_eq!(left_out.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ids(true));
            assert!(!selected.is_empty() && !left_out.is_empty(), "{}", matrix.as_str());
        }
        // With nothing else in the category, nothing is left to chain.
        let only = infos.iter().position(|t| t.voltron_only).unwrap();
        let plan = CategoryPlan { all_caps: false, categories: vec![("alone".into(), vec![only])] };
        let (selected, left_out) = chain_selection(&plan, &infos);
        assert!(selected.is_empty() && left_out.len() == 1);
    }

    #[test]
    fn an_ics_only_tactic_needs_the_ics_matrix() {
        let (infos, _, ics_evasion) = infos();
        let err = plan_category_run(&cats(&["evasion"]), MatrixSelection::Enterprise, &infos)
            .err()
            .expect("evasion is not an Enterprise category");
        assert!(err.contains("--matrix ics"), "{err}");
        let plan = plan_category_run(&cats(&["evasion"]), MatrixSelection::Ics, &infos).unwrap();
        assert_eq!(plan.categories[0].1, vec![ics_evasion]);
    }

    #[test]
    fn an_ics_name_selects_the_ics_tactic_alone_and_leaves_the_plain_name_to_enterprise() {
        let (infos, ics_discovery, ics_evasion) = infos();
        let plan = |names: &[&str], matrix| plan_category_run(&cats(names), matrix, &infos);
        for matrix in [MatrixSelection::Enterprise, MatrixSelection::Ics, MatrixSelection::All] {
            let one = plan(&["ICS-DISCOVERY"], matrix).unwrap();
            assert_eq!(one.categories, vec![("ICS-DISCOVERY".to_string(), vec![ics_discovery])]);
            assert_eq!(all_indices(&plan(&["ics-evasion"], matrix).unwrap()), vec![ics_evasion]);
        }
        // Beside an Enterprise name each keeps its own matrix, in the order given.
        let enterprise = all_indices(&plan(&["discovery"], MatrixSelection::Enterprise).unwrap());
        assert!(!enterprise.contains(&ics_discovery));
        let both = plan(&["discovery", "ics-discovery"], MatrixSelection::Enterprise).unwrap();
        assert_eq!(both.categories[0].1, enterprise);
        assert_eq!(both.categories[1].1, vec![ics_discovery]);
        // Not an ICS tactic: refused, and not with a --matrix hint that would not help.
        for name in ["ics-software", "ics-", "ics-nonsense"] {
            let err = plan(&["discovery", name], MatrixSelection::Enterprise).err().expect(name);
            assert!(err.starts_with(&format!("Invalid category: {name}.")) && !err.contains("--matrix"), "{err}");
        }
    }

    #[test]
    fn the_name_in_every_list_header_runs_what_is_listed_under_it() {
        let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
        let mut names = std::collections::HashSet::new();
        for section in list_sections(&infos, MatrixSelection::All, true) {
            for (category, listed) in &section.categories {
                let header = category_header(section.matrix, category);
                let name = header.strip_prefix("CATEGORY: ").unwrap();
                assert!(names.insert(name.to_string()), "two headers say {name}");
                let plan = plan_category_run(&cats(&[name]), MatrixSelection::Enterprise, &infos).unwrap();
                let run: Vec<(Matrix, &str)> =
                    all_indices(&plan).iter().map(|&n| (infos[n].matrix, infos[n].id.as_str())).collect();
                let listed: Vec<(Matrix, &str)> = listed.iter().map(|t| (t.matrix, t.id.as_str())).collect();
                assert_eq!(run, listed, "{name}");
            }
        }
    }

    #[test]
    fn category_header_format_is_unchanged_for_enterprise() {
        assert_eq!(category_header(Matrix::Enterprise, "discovery"), "CATEGORY: DISCOVERY");
        assert_eq!(category_header(Matrix::Enterprise, "Command_And_Control"), "CATEGORY: COMMAND_AND_CONTROL");
        assert_eq!(category_header(Matrix::Ics, "discovery"), "CATEGORY: ICS-DISCOVERY");
    }
}
