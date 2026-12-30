// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - Impact Techniques
// Impact techniques for the MITRE ATT&CK framework
//
// This module implements techniques for disrupting system availability and integrity
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

use crate::config::TechniqueConfig;
use crate::safety::destructive_write::guarded_can_write;
use crate::techniques::bpfdoor::OwnThreadName;
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::runner::interrupt::sleep_unless_interrupted;
use crate::utils::bounded::Command;
use crate::utils::run_files::{
    private_run_dir, remove_artifacts, undo_failed_run, write_private, RunLog,
};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use async_trait::async_trait;
use log::{info, warn};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Set the current OS thread's comm field via prctl(PR_SET_NAME). The argument
/// must be a NUL-terminated string of at most 15 visible characters; longer
/// values are truncated by the kernel. Used to make CPU stress threads appear
/// in /proc/<pid>/task/<tid>/comm as recognised cryptominer names, since XDR
/// rules for resource hijacking key on the comm field rather than CPU usage
/// alone.
fn set_thread_name(name: &str) {
    let trimmed = if name.len() > 15 { &name[..15] } else { name };
    if let Ok(cname) = CString::new(trimmed) {
        unsafe {
            libc::prctl(libc::PR_SET_NAME, cname.as_ptr());
        }
    }
}

/// The blocks, in MB, T1496 allocates for `memory_mb`: of 100, and the rest.
fn memory_chunks(memory_mb: usize) -> Vec<usize> {
    let mut chunks = vec![100; memory_mb / 100];
    let rest = memory_mb % 100;
    if rest > 0 {
        chunks.push(rest);
    }
    chunks
}

/// `memory_mb`, or half of what is available if that is less: the pages are
/// really used, and a small host must not start killing processes for them.
/// Available is what /proc/meminfo (its text) says, and what is `left` (in
/// kB) of a limit on this process's cgroup: a container killed for its
/// memory would leave the run's files behind.
fn memory_that_fits(memory_mb: usize, meminfo: &str, left: Option<usize>) -> usize {
    let available = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:")?.split_whitespace().next()?.parse::<usize>().ok());
    available.into_iter().chain(left).fold(memory_mb, |mb, kb| mb.min(kb / 1024 / 2))
}

/// What the limits on this process's memory cgroup and those above it leave
/// free, in kB; None without a limit.  `cgroups` is /proc/self/cgroup's text,
/// `root` where the hierarchies are mounted.  (In a container that sees the
/// host's path but not its directories, the root's own files are its limit.)
fn cgroup_memory_left(cgroups: &str, root: &Path) -> Option<usize> {
    let mut least: Option<usize> = None;
    for line in cgroups.lines() {
        let mut parts = line.splitn(3, ':').skip(1);
        let (Some(controllers), Some(path)) = (parts.next(), parts.next()) else { continue };
        let (base, max, used) = if controllers.is_empty() {
            (root.to_path_buf(), "memory.max", "memory.current")
        } else if controllers.split(',').any(|c| c == "memory") {
            (root.join("memory"), "memory.limit_in_bytes", "memory.usage_in_bytes")
        } else {
            continue;
        };
        for level in Path::new(path).ancestors() {
            let dir = base.join(level.strip_prefix("/").unwrap_or(level));
            let bytes = |name: &str| fs::read_to_string(dir.join(name)).ok()?.trim().parse::<u64>().ok();
            if let (Some(max), Some(used)) = (bytes(max), bytes(used)) {
                let left = (max.saturating_sub(used) / 1024) as usize;
                least = Some(least.map_or(left, |l| l.min(left)));
            }
        }
    }
    least
}

pub struct ResourceHijacking {}

#[async_trait]
impl AttackTechnique for ResourceHijacking {
    fn info(&self) -> Technique {
        Technique {
            id: "T1496".to_string(),
            name: "Resource Hijacking".to_string(),
            description: "Simulates cryptocurrency mining and resource abuse by spawning controlled CPU stress processes performing SHA256 hashing loops, allocating large memory blocks (100MB chunks), and rapid disk I/O operations in /tmp/. Limited to 30 seconds maximum duration with safety limits. Monitors and logs resource usage during stress, demonstrates resource hijacking patterns detectable by EDR systems. FULLY REVERSIBLE with guaranteed process termination, memory cleanup, and temporary file removal.".to_string(),
            category: "impact".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "duration_seconds".to_string(),
                    description: "Duration of resource stress in seconds (max 30)".to_string(),
                    required: false,
                    default: Some("10".to_string()),
                },
                TechniqueParameter {
                    name: "cpu_threads".to_string(),
                    description: "Number of CPU stress threads (max 4)".to_string(),
                    required: false,
                    default: Some("2".to_string()),
                },
                TechniqueParameter {
                    name: "memory_mb".to_string(),
                    description: "Memory to allocate in MB (max 500)".to_string(),
                    required: false,
                    default: Some("100".to_string()),
                },
                TechniqueParameter {
                    name: "disk_io_files".to_string(),
                    description: "Number of temp files for disk I/O stress (max 100)".to_string(),
                    required: false,
                    default: Some("20".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save resource hijacking log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_resource_hijacking.log".to_string()),
                },
            ],
            detection: "Monitor for sustained high CPU usage from unexpected processes, unusual memory allocation patterns, rapid file creation/deletion cycles in /tmp/, processes performing cryptographic hashing operations, suspicious resource consumption spikes, and process names resembling crypto miners. Watch for sudden system resource exhaustion.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let duration_seconds = config
                .parameters
                .get("duration_seconds")
                .unwrap_or(&"10".to_string())
                .parse::<u64>()
                .unwrap_or(10)
                .min(30);

            let cpu_threads = config
                .parameters
                .get("cpu_threads")
                .unwrap_or(&"2".to_string())
                .parse::<usize>()
                .unwrap_or(2)
                .min(4);

            let memory_mb = config
                .parameters
                .get("memory_mb")
                .unwrap_or(&"100".to_string())
                .parse::<usize>()
                .unwrap_or(100)
                .min(500);

            let disk_io_files = config
                .parameters
                .get("disk_io_files")
                .unwrap_or(&"20".to_string())
                .parse::<usize>()
                .unwrap_or(20)
                .min(100);

            let requested_log = config.parameters.get("log_file").cloned();
            let default_log = "/tmp/signalbench_resource_hijacking.log";

            let session_id = Uuid::new_v4().to_string().replace("-", "");
            let temp_base = "/tmp/signalbench_io_stress";

            if dry_run {
                info!("[DRY RUN] Would perform resource hijacking simulation:");
                info!("[DRY RUN]   Duration: {duration_seconds}s (max 30s)");
                info!("[DRY RUN]   CPU threads: {cpu_threads} (SHA256 hashing)");
                info!("[DRY RUN]   Memory: {memory_mb}MB (max 500MB)");
                info!("[DRY RUN]   Disk I/O: {disk_io_files} files");
                info!("[DRY RUN]   Temp directory: {temp_base}_<random>");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message:
                        "DRY RUN: Would simulate cryptocurrency mining with CPU/memory/disk stress"
                            .to_string(),
                    artifacts: vec![
                        temp_base.to_string(),
                        requested_log.unwrap_or_else(|| default_log.to_string()),
                    ],
                    cleanup_required: false,
                });
            }

            info!("Starting resource hijacking simulation (Session: {session_id})...");
            info!("Duration: {duration_seconds}s, CPU threads: {cpu_threads}, Memory: {memory_mb}MB, Disk I/O: {disk_io_files} files");

            let (log_file, mut log) = RunLog::create(requested_log.as_deref(), default_log)?;
            let mut artifacts = vec![log_file];

            writeln!(log, "=== SignalBench Resource Hijacking Simulation ===").unwrap();
            writeln!(log, "Session ID: {session_id}").unwrap();
            writeln!(log, "Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(log, "Duration: {duration_seconds}s").unwrap();
            writeln!(log, "CPU threads: {cpu_threads}").unwrap();
            writeln!(log, "Memory allocation: {memory_mb}MB").unwrap();
            writeln!(log, "Disk I/O files: {disk_io_files}").unwrap();
            writeln!(log).unwrap();

            // Create temp directory for disk I/O stress
            let temp_dir = match private_run_dir(temp_base) {
                Ok(dir) => dir,
                Err(e) => return Err(undo_failed_run(self, &artifacts, e).await),
            };
            artifacts.push(temp_dir.clone());

            let start_time = std::time::Instant::now();
            // The stress ends with this run however it ends: set when dropped
            let stress = StopOnDrop(Arc::new(AtomicBool::new(false)));
            let stop_flag = Arc::clone(&stress.0);

            // Phase 1: CPU Stress - SHA256 hashing (simulates crypto mining)
            // Each stress thread renames itself to a recognised cryptominer
            // process name via prctl(PR_SET_NAME). XDR rules for resource
            // hijacking key on the comm field showing names like xmrig or
            // kdevtmpfsi rather than on raw CPU load alone. Using OS threads
            // (not tokio tasks) is deliberate: tokio worker threads are shared
            // across the runtime so renaming them would disturb other tasks.
            const MINER_NAMES: &[&str] = &["xmrig", "kdevtmpfsi", "kinsing", "t-rex"];
            info!(
                "Phase 1: Starting CPU stress with {cpu_threads} SHA256 hashing threads (names: {})...",
                MINER_NAMES.join(", ")
            );
            writeln!(log, "=== Phase 1: CPU Stress (SHA256 Hashing) ===").unwrap();
            writeln!(log, "Thread names: {}", MINER_NAMES.join(", ")).unwrap();

            // Rename the main process as well so /proc/<pid>/comm and ps aux
            // both show a miner name during the stress window.
            // Put back when dropped: the run may resume on another thread, or
            // be given up on.
            let own_name = OwnThreadName::remember();
            set_thread_name(MINER_NAMES[0]);

            let total_hashes_atomic = Arc::new(AtomicU64::new(0));
            let mut cpu_handles = Vec::new();
            for thread_id in 0..cpu_threads {
                let stop_flag_clone = Arc::clone(&stop_flag);
                let total_clone = Arc::clone(&total_hashes_atomic);
                let miner_name = MINER_NAMES[thread_id % MINER_NAMES.len()].to_string();
                let handle = std::thread::Builder::new()
                    .name(miner_name.clone())
                    .spawn(move || {
                        set_thread_name(&miner_name);
                        let mut hasher = Sha256::new();
                        let mut counter = 0u64;
                        let data = b"resource hijacking telemetry stress buffer";
                        while !stop_flag_clone.load(Ordering::Relaxed) {
                            hasher.update(data);
                            hasher.update(counter.to_le_bytes());
                            let _hash = hasher.finalize_reset();
                            counter = counter.wrapping_add(1);
                        }
                        total_clone.fetch_add(counter, Ordering::Relaxed);
                        counter
                    });
                let handle = match handle {
                    Ok(handle) => handle,
                    Err(e) => {
                        warn!("Failed to spawn stress thread {thread_id}: {e}");
                        break;
                    }
                };
                cpu_handles.push(handle);
                info!(
                    "Started CPU stress thread {thread_id} (comm={})",
                    MINER_NAMES[thread_id % MINER_NAMES.len()]
                );
                writeln!(
                    log,
                    "Started CPU stress thread {thread_id} (comm={})",
                    MINER_NAMES[thread_id % MINER_NAMES.len()]
                )
                .unwrap();
            }

            // Phase 2: Memory Stress - Allocate memory blocks
            info!("Phase 2: Allocating {memory_mb}MB of memory...");
            writeln!(log, "\n=== Phase 2: Memory Stress ===").unwrap();
            writeln!(log, "Allocating {memory_mb}MB in chunks of up to 100MB...").unwrap();

            let asked_mb = memory_mb;
            let text = |path: &str| fs::read_to_string(path).unwrap_or_default();
            let left = cgroup_memory_left(&text("/proc/self/cgroup"), Path::new("/sys/fs/cgroup"));
            let memory_mb = memory_that_fits(memory_mb, &text("/proc/meminfo"), left);
            if memory_mb < asked_mb {
                warn!("Only {memory_mb}MB of {asked_mb}MB: half of the memory available");
                writeln!(log, "Only {memory_mb}MB: half of the memory available").unwrap();
            }
            let mut memory_blocks: Vec<Vec<u8>> = Vec::new();
            for (chunk_id, chunk_mb) in memory_chunks(memory_mb).into_iter().enumerate() {
                // Not zeroes, which stay untouched pages: written to, the
                // memory is the process's (its RSS shows it).
                memory_blocks.push(std::hint::black_box(vec![0xA5u8; chunk_mb * 1024 * 1024]));
                info!("Allocated memory chunk {chunk_id} ({chunk_mb}MB)");
                writeln!(log, "Allocated memory chunk {chunk_id} ({chunk_mb}MB)").unwrap();
            }
            let memory_mb = memory_blocks.iter().map(Vec::len).sum::<usize>() / (1024 * 1024);

            // Phase 3: Disk I/O Stress
            info!("Phase 3: Starting disk I/O stress with {disk_io_files} files...");
            writeln!(log, "\n=== Phase 3: Disk I/O Stress ===").unwrap();

            let mut io_file_paths = Vec::new();
            for file_id in 0..disk_io_files {
                let file_path = format!("{temp_dir}/stress_file_{file_id}.tmp");
                let data = vec![0xAA; 1024 * 1024]; // 1MB per file

                match write_private(&file_path, &data) {
                    Ok(_) => {
                        io_file_paths.push(file_path.clone());
                        if file_id % 10 == 0 {
                            info!(
                                "Created I/O stress file {} of {}",
                                file_id + 1,
                                disk_io_files
                            );
                        }
                    }
                    Err(e) => {
                        warn!("Failed to create stress file {file_id}: {e}");
                    }
                }
            }

            writeln!(log, "Created {} I/O stress files", io_file_paths.len()).unwrap();

            // Monitor and wait for duration
            info!("Resource stress active for {duration_seconds} seconds...");
            writeln!(log, "\n=== Monitoring Resource Usage ===").unwrap();

            let monitor_interval = (duration_seconds / 5).max(1);
            for i in 0..duration_seconds {
                if sleep_unless_interrupted(Duration::from_secs(1)).await {
                    warn!("Interrupted: ending the resource stress early");
                    break;
                }

                if i % monitor_interval == 0 {
                    let elapsed = start_time.elapsed().as_secs();
                    info!("Resource stress ongoing... ({elapsed}s / {duration_seconds}s)");
                    writeln!(log, "Timestamp +{elapsed}s: Resource stress active").unwrap();
                }
            }

            // Stop CPU stress threads
            info!("Stopping CPU stress threads...");
            writeln!(log, "\n=== Stopping Resource Stress ===").unwrap();
            drop(stress);

            for (thread_id, handle) in cpu_handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(hashes) => {
                        info!("CPU thread {thread_id} completed {hashes} hash operations");
                        writeln!(
                            log,
                            "CPU thread {thread_id} completed {hashes} hash operations"
                        )
                        .unwrap();
                    }
                    Err(_) => {
                        warn!("CPU thread {thread_id} panicked");
                        writeln!(log, "CPU thread {thread_id} panicked").unwrap();
                    }
                }
            }

            let total_hashes = total_hashes_atomic.load(Ordering::Relaxed);
            info!("Total SHA256 hash operations: {total_hashes}");
            writeln!(log, "Total SHA256 hash operations: {total_hashes}").unwrap();

            // Restore the main process name so subsequent techniques and the
            // CLI summary do not run under a miner name.
            drop(own_name);

            // Release memory
            info!("Releasing {memory_mb}MB of allocated memory...");
            writeln!(log, "Releasing {memory_mb}MB of allocated memory...").unwrap();
            drop(memory_blocks);

            // Delete I/O stress files
            info!("Cleaning up {} I/O stress files...", io_file_paths.len());
            writeln!(
                log,
                "Cleaning up {} I/O stress files...",
                io_file_paths.len()
            )
            .unwrap();

            for file_path in &io_file_paths {
                let _ = fs::remove_file(file_path);
            }

            let total_duration = start_time.elapsed();
            writeln!(log, "\n=== Summary ===").unwrap();
            writeln!(log, "Total duration: {:.2}s", total_duration.as_secs_f64()).unwrap();
            writeln!(log, "CPU threads: {cpu_threads}").unwrap();
            writeln!(log, "Total hashes: {total_hashes}").unwrap();
            writeln!(log, "Peak memory: {memory_mb}MB").unwrap();
            writeln!(log, "I/O files created: {}", io_file_paths.len()).unwrap();

            info!("Resource hijacking simulation completed successfully");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "Resource hijacking simulation completed: {} CPU threads, {}MB memory, {} I/O files, {} hash operations over {:.1}s",
                    cpu_threads,
                    memory_mb,
                    io_file_paths.len(),
                    total_hashes,
                    total_duration.as_secs_f64()
                ),
                artifacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Starting cleanup of resource hijacking artifacts...");
            remove_artifacts(artifacts)?;
            info!("Resource hijacking cleanup completed");
            Ok(())
        })
    }
}

/// Ends T1496's stress threads when dropped: an error or a dropped run left
/// them hashing for as long as the process lived.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

// =============================================================================
// T1486-RANSOM: Data Encrypted for Impact -- Safe Ransomware Simulation
// =============================================================================
// The run itself is validation::ransomware: synthetic files in a private
// session workspace, encrypted and renamed to .locked.  Here are the
// technique's registry entry and the victim file catalog it uses.
// =============================================================================

// =============================================================================
// Victim file catalog and content generators for T1486-RANSOM
//
// 150 files across 5 subdirs (30 per subdir).  Each file gets 8–12 KB of
// realistic generated content so that:
//   • entropy-based EDR sensors (which skip writes < ~4 KB) sample every file
//   • total rename-event count crosses the density threshold (≥ 100) that
//     most behavioral rules require before scoring a burst as ransomware
// =============================================================================

/// Catalog: (subdir, filename).  30 entries × 5 subdirs = 150 total.
pub(super) static VICTIM_FILE_NAMES: &[(&str, &str)] = &[
    // ── Documents/ ────────────────────────────────────────────────────────
    ("Documents", "quarterly_report_Q1_2025.csv"),
    ("Documents", "quarterly_report_Q2_2025.csv"),
    ("Documents", "quarterly_report_Q3_2025.csv"),
    ("Documents", "quarterly_report_Q4_2025.csv"),
    ("Documents", "quarterly_report_Q1_2024.csv"),
    ("Documents", "annual_report_2024.txt"),
    ("Documents", "annual_report_2023.txt"),
    ("Documents", "employee_records.txt"),
    ("Documents", "employee_directory.csv"),
    ("Documents", "contracts_summary.txt"),
    ("Documents", "vendor_contracts.csv"),
    ("Documents", "nda_registry.csv"),
    ("Documents", "executive_summary.txt"),
    ("Documents", "board_meeting_minutes_Q1.txt"),
    ("Documents", "board_meeting_minutes_Q4.txt"),
    ("Documents", "strategic_plan_2025.txt"),
    ("Documents", "project_proposal_atlas.txt"),
    ("Documents", "project_proposal_phoenix.txt"),
    ("Documents", "meeting_notes_january.txt"),
    ("Documents", "meeting_notes_february.txt"),
    ("Documents", "meeting_notes_march.txt"),
    ("Documents", "office_policies.txt"),
    ("Documents", "code_of_conduct.txt"),
    ("Documents", "data_retention_policy.txt"),
    ("Documents", "customer_presentation_2025.txt"),
    ("Documents", "investor_deck_notes.txt"),
    ("Documents", "acquisition_target_analysis.txt"),
    ("Documents", "risk_register.csv"),
    ("Documents", "legal_hold_notice.txt"),
    ("Documents", "ip_asset_register.csv"),
    // ── Finance/ ──────────────────────────────────────────────────────────
    ("Finance", "financial_summary.txt"),
    ("Finance", "income_statement_2024.csv"),
    ("Finance", "balance_sheet_2024.csv"),
    ("Finance", "customer_list.csv"),
    ("Finance", "vendor_list.csv"),
    ("Finance", "purchase_orders.csv"),
    ("Finance", "vpn_user_list.csv"),
    ("Finance", "accounts_payable.csv"),
    ("Finance", "accounts_receivable.csv"),
    ("Finance", "budget_2025.csv"),
    ("Finance", "expense_report_q1.csv"),
    ("Finance", "expense_report_q2.csv"),
    ("Finance", "payroll_data.csv"),
    ("Finance", "commission_report.csv"),
    ("Finance", "tax_records_2024.txt"),
    ("Finance", "invoice_archive.csv"),
    ("Finance", "bank_reconciliation.txt"),
    ("Finance", "audit_trail.csv"),
    ("Finance", "credit_card_transactions.csv"),
    ("Finance", "wire_transfer_log.csv"),
    ("Finance", "quarterly_tax_estimate.txt"),
    ("Finance", "vat_returns.csv"),
    ("Finance", "capital_expenditure.csv"),
    ("Finance", "insurance_policies.txt"),
    ("Finance", "loan_agreements.txt"),
    ("Finance", "lease_agreements.txt"),
    ("Finance", "forex_exposure_report.csv"),
    ("Finance", "subscription_revenue.csv"),
    ("Finance", "backup_manifest.txt"),
    ("Finance", "financial_projections_2026.csv"),
    // ── HR/ ───────────────────────────────────────────────────────────────
    ("HR", "security_policy.txt"),
    ("HR", "acceptable_use_policy.txt"),
    ("HR", "incident_response_plan.txt"),
    ("HR", "incident_report_2025.txt"),
    ("HR", "incident_report_2024.txt"),
    ("HR", "employee_handbook.txt"),
    ("HR", "onboarding_checklist.txt"),
    ("HR", "offboarding_checklist.txt"),
    ("HR", "org_chart.txt"),
    ("HR", "headcount_report.csv"),
    ("HR", "salary_bands.csv"),
    ("HR", "performance_reviews_q4.csv"),
    ("HR", "performance_reviews_q3.csv"),
    ("HR", "interview_notes.txt"),
    ("HR", "job_descriptions.csv"),
    ("HR", "open_reqs.csv"),
    ("HR", "training_records.csv"),
    ("HR", "certification_tracking.csv"),
    ("HR", "benefits_enrollment.csv"),
    ("HR", "leave_tracker.csv"),
    ("HR", "exit_interviews.txt"),
    ("HR", "disciplinary_records.txt"),
    ("HR", "remote_access_policy.txt"),
    ("HR", "background_checks.csv"),
    ("HR", "contractor_registry.csv"),
    ("HR", "vendor_nda_tracker.csv"),
    ("HR", "project_timeline.txt"),
    ("HR", "team_capacity_plan.csv"),
    ("HR", "monitoring_config.txt"),
    ("HR", "access_review_2025.csv"),
    // ── Engineering/ ──────────────────────────────────────────────────────
    ("Engineering", "server_inventory.txt"),
    ("Engineering", "network_diagram.txt"),
    ("Engineering", "architecture_overview.txt"),
    ("Engineering", "ssh_hosts.txt"),
    ("Engineering", "api_config.txt"),
    ("Engineering", "firewall_rules.csv"),
    ("Engineering", "dns_records.csv"),
    ("Engineering", "ssl_cert_inventory.csv"),
    ("Engineering", "load_balancer_config.txt"),
    ("Engineering", "kubernetes_config.txt"),
    ("Engineering", "docker_compose_prod.txt"),
    ("Engineering", "deployment_runbook.txt"),
    ("Engineering", "incident_runbook.txt"),
    ("Engineering", "change_log.txt"),
    ("Engineering", "patch_schedule.csv"),
    ("Engineering", "monitoring_alerts.csv"),
    ("Engineering", "pagerduty_config.txt"),
    ("Engineering", "grafana_dashboards.txt"),
    ("Engineering", "cicd_pipeline_config.txt"),
    ("Engineering", "terraform_state_notes.txt"),
    ("Engineering", "security_scan_results.csv"),
    ("Engineering", "penetration_test_report.txt"),
    ("Engineering", "cloud_cost_report.csv"),
    ("Engineering", "capacity_planning.csv"),
    ("Engineering", "sla_metrics.csv"),
    ("Engineering", "api_rate_limits.csv"),
    ("Engineering", "data_flow_diagram.txt"),
    ("Engineering", "microservices_registry.csv"),
    ("Engineering", "secrets_audit.csv"),
    ("Engineering", "vpn_gateway_config.txt"),
    // ── Backups/ ──────────────────────────────────────────────────────────
    ("Backups", "database_backup.sql"),
    ("Backups", "schema_backup.sql"),
    ("Backups", "users_backup.sql"),
    ("Backups", "config_backup.txt"),
    ("Backups", "app_config_backup.txt"),
    ("Backups", "nginx_config_backup.txt"),
    ("Backups", "dr_runbook.txt"),
    ("Backups", "dr_playbook.txt"),
    ("Backups", "recovery_procedures.txt"),
    ("Backups", "backup_manifest_2024_q1.txt"),
    ("Backups", "backup_manifest_2024_q2.txt"),
    ("Backups", "backup_manifest_2024_q3.txt"),
    ("Backups", "backup_manifest_2024_q4.txt"),
    ("Backups", "audit_logs_2024.log"),
    ("Backups", "system_logs_2025.log"),
    ("Backups", "application_logs_2025.log"),
    ("Backups", "security_logs_2025.log"),
    ("Backups", "cron_jobs_export.txt"),
    ("Backups", "ssh_keys_backup.txt"),
    ("Backups", "ssl_certs_backup.txt"),
    ("Backups", "environment_config.txt"),
    ("Backups", "network_config_backup.txt"),
    ("Backups", "firewall_backup.txt"),
    ("Backups", "mysql_dump_2025.sql"),
    ("Backups", "postgres_dump_2025.sql"),
    ("Backups", "mongodb_export_2025.txt"),
    ("Backups", "elasticsearch_snapshot.txt"),
    ("Backups", "redis_snapshot.txt"),
    ("Backups", "archive_2024_annual.txt"),
    ("Backups", "backup_verification_report.txt"),
];

/// Dispatch to the appropriate content generator based on file extension.
pub(super) fn generate_victim_content(filename: &str, idx: usize) -> String {
    let ext = filename.rsplit('.').next().unwrap_or("txt");
    match ext {
        "csv" => gen_victim_csv(filename, idx),
        "sql" => gen_victim_sql(filename, idx),
        "log" => gen_victim_log(idx),
        _ => gen_victim_txt(filename, idx),
    }
}

/// Generate a realistic CSV file (~10–12 KB).
///
/// Detects file type from the name and emits a matching schema:
/// financial ledger, user/employee roster, or asset inventory.
fn gen_victim_csv(name: &str, seed: usize) -> String {
    let is_financial = name.contains("revenue") || name.contains("financial")
        || name.contains("expense") || name.contains("invoice")
        || name.contains("payroll") || name.contains("budget")
        || name.contains("income") || name.contains("balance")
        || name.contains("forex") || name.contains("subscription")
        || name.contains("commission") || name.contains("capital")
        || name.contains("tax") || name.contains("vat")
        || name.contains("wire") || name.contains("credit")
        || name.contains("reconcil") || name.contains("audit")
        || name.contains("accounts") || name.contains("purchase")
        || name.contains("loan") || name.contains("lease");
    let is_users = name.contains("user") || name.contains("employee")
        || name.contains("customer") || name.contains("vendor")
        || name.contains("headcount") || name.contains("salary")
        || name.contains("performance") || name.contains("training")
        || name.contains("certification") || name.contains("benefits")
        || name.contains("leave") || name.contains("contractor")
        || name.contains("open_req") || name.contains("background")
        || name.contains("directory") || name.contains("nda")
        || name.contains("job_desc") || name.contains("access_review");

    let cats = [
        "Revenue", "Expense", "Payroll", "Operations", "Marketing",
        "Infrastructure", "Security", "Compliance", "Legal", "R&D",
    ];
    let depts = [
        "Engineering", "Finance", "HR", "Sales", "Operations",
        "Marketing", "Legal", "IT", "Security", "Product",
    ];
    let stats = ["Active", "Pending", "Cleared", "On-Hold", "Approved", "Review", "Complete", "Archived"];
    let regions = ["US-EAST", "US-WEST", "EU-WEST", "EU-CENTRAL", "APAC", "LATAM", "MEA", "CANADA", "ANZ", "INDIA"];

    let mut out = String::with_capacity(12_000);

    if is_financial {
        out.push_str("Date,Category,Description,Amount,Currency,Account,Region,Status,Reference,ApprovedBy\n");
        let descs = [
            "Software License", "Cloud Services", "Contractor Payment", "Travel & Expenses",
            "Hardware Purchase", "SaaS Subscription", "Professional Services", "Maintenance",
            "Consulting Retainer", "Training & Certification", "Audit Fee", "Insurance Premium",
        ];
        for i in 0..230 {
            let month = (i % 12) + 1;
            let day = (i % 28) + 1;
            let amount = 1_000.0_f64 + (seed as f64 * 317.3) + (i as f64 * 83.7);
            out.push_str(&format!(
                "2025-{month:02}-{day:02},{},{},\"{amount:.2}\",USD,ACC-{:05},{},{},REF-{:08},{}\n",
                cats[i % cats.len()],
                descs[i % descs.len()],
                10_000 + seed * 13 + i,
                regions[i % regions.len()],
                stats[i % stats.len()],
                seed * 1_000_000 + i * 1_000 + 1,
                depts[i % depts.len()],
            ));
        }
    } else if is_users {
        out.push_str("ID,FirstName,LastName,Email,Department,Role,Location,StartDate,Status,AccessLevel\n");
        let firsts = [
            "Alice", "Bob", "Carol", "David", "Emma", "Frank", "Grace", "Henry",
            "Iris", "Jack", "Karen", "Liam", "Maya", "Noah", "Olivia", "Peter",
            "Quinn", "Rachel", "Sam", "Tanya", "Uma", "Victor", "Wendy", "Xavier",
        ];
        let lasts = [
            "Smith", "Jones", "Williams", "Brown", "Davis", "Miller", "Wilson", "Moore",
            "Taylor", "Anderson", "Thomas", "Jackson", "White", "Harris", "Martin", "Garcia",
            "Martinez", "Robinson", "Clark", "Lewis", "Walker", "Hall", "Allen", "Young",
        ];
        let roles = ["Engineer", "Manager", "Director", "Analyst", "Specialist", "Consultant"];
        let locs = ["NYC", "LON", "SYD", "SFO", "AMS", "SGP", "TOR", "BER", "DXB", "MUM"];
        for i in 0..210 {
            let fi = (seed * 7 + i) % firsts.len();
            let li = (seed * 11 + i) % lasts.len();
            let year = 2018 + (i % 7);
            let month = (i % 12) + 1;
            let day = (i % 28) + 1;
            out.push_str(&format!(
                "{:04},{},{},{}.{}@corp.local,{},{},{},{year}-{month:02}-{day:02},{},L{}\n",
                1_000 + seed * 200 + i,
                firsts[fi], lasts[li],
                firsts[fi].to_lowercase(),
                lasts[li].to_lowercase(),
                depts[i % depts.len()],
                roles[i % roles.len()],
                locs[i % locs.len()],
                stats[i % 2],
                (i % 4) + 1,
            ));
        }
    } else {
        // Generic asset / infrastructure inventory
        out.push_str("AssetID,Hostname,IPAddress,OS,Role,Environment,Owner,SLA,LastPatched,Status\n");
        let oses = [
            "Ubuntu 22.04 LTS", "RHEL 9.3", "Debian 12", "CentOS Stream 9",
            "Alpine 3.19", "Oracle Linux 9", "Rocky Linux 9", "Fedora 39",
        ];
        let aroles = [
            "Web Server", "Database", "Cache", "Message Queue", "Load Balancer",
            "Monitoring", "CI/CD Agent", "Bastion", "Storage", "Proxy",
        ];
        let envs = ["production", "staging", "development", "dr", "testing", "sandbox"];
        for i in 0..200 {
            let oct3 = (seed * 17 + i) % 254 + 1;
            let oct4 = i % 254 + 1;
            let month = (i % 12) + 1;
            let day = (i % 28) + 1;
            out.push_str(&format!(
                "ASSET-{:05},host-{:03}.corp.local,10.{}.{}.{},\"{}\",{},{},{},{},2025-{month:02}-{day:02},{}\n",
                seed * 200 + i,
                seed * 10 + i,
                seed % 10 + 1,
                oct3,
                oct4,
                oses[i % oses.len()],
                aroles[i % aroles.len()],
                envs[i % envs.len()],
                depts[i % depts.len()],
                ["99.9%", "99.5%", "99.0%", "95.0%"][i % 4],
                stats[i % stats.len()],
            ));
        }
    }
    out
}

/// Generate a realistic SQL dump (~12–14 KB).
fn gen_victim_sql(name: &str, seed: usize) -> String {
    let is_users = name.contains("users") || name.contains("schema");
    let mut out = String::with_capacity(14_000);

    out.push_str(&format!(
        "-- Backup dump: {name} | Generated: 2025-03-01 03:{:02}:00 UTC\n\
         -- Host: prod-db-01.corp.local | Database: corp_production\n\
         -- Classification: CONFIDENTIAL -- Authorized personnel only\n\n\
         SET FOREIGN_KEY_CHECKS=0;\n\
         SET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n\n",
        seed % 60
    ));

    if is_users {
        out.push_str(
            "CREATE TABLE IF NOT EXISTS `users` (\n\
               `id` int NOT NULL AUTO_INCREMENT,\n\
               `username` varchar(64) NOT NULL,\n\
               `email` varchar(128) NOT NULL,\n\
               `password_hash` varchar(128) NOT NULL,\n\
               `role` enum('admin','operator','analyst','readonly') DEFAULT 'readonly',\n\
               `created_at` timestamp DEFAULT CURRENT_TIMESTAMP,\n\
               `last_login` timestamp NULL,\n\
               `is_active` tinyint(1) DEFAULT '1',\n\
               `mfa_enabled` tinyint(1) DEFAULT '0',\n\
               `failed_logins` int DEFAULT '0',\n\
               PRIMARY KEY (`id`),\n\
               UNIQUE KEY `uk_username` (`username`),\n\
               UNIQUE KEY `uk_email` (`email`)\n\
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n",
        );
        out.push_str("INSERT INTO `users` VALUES\n");
        let unames = [
            "admin", "jsmith", "mwilson", "rbrown", "kdavis", "ltaylor",
            "emoore", "aanderson", "pthomas", "djackson", "lwhite", "bharris",
            "cmartin", "fgarcia", "wmartinez", "srobinson", "hclark", "nlewis",
        ];
        for i in 0..145 {
            let n = unames[i % unames.len()];
            let month = (i % 12) + 1;
            let day = (i % 28) + 1;
            let sep = if i < 144 { "," } else { ";" };
            out.push_str(&format!(
                "({}, '{}_{i:03}', '{n}_{i}@corp.local', \
                 '$2b$12$ExampleHashNotRealXXXXXXXXXXXXXXXXXXXXXXXXXXXXX{:02}', \
                 '{}', '2024-{month:02}-{day:02}', '2025-{month:02}-{day:02}', 1, {}, 0){sep}\n",
                1_000 + seed * 150 + i,
                n,
                (seed * 7 + i) % 100,
                ["admin", "operator", "analyst", "readonly"][i % 4],
                i % 2,
            ));
        }
    } else {
        out.push_str(
            "CREATE TABLE IF NOT EXISTS `audit_events` (\n\
               `id` bigint NOT NULL AUTO_INCREMENT,\n\
               `event_type` varchar(64) NOT NULL,\n\
               `actor` varchar(128) NOT NULL,\n\
               `resource` varchar(256),\n\
               `action` varchar(64),\n\
               `result` enum('success','failure','partial') DEFAULT 'success',\n\
               `ip_address` varchar(45),\n\
               `user_agent` varchar(256),\n\
               `created_at` timestamp DEFAULT CURRENT_TIMESTAMP,\n\
               `metadata` json,\n\
               PRIMARY KEY (`id`),\n\
               KEY `idx_actor` (`actor`),\n\
               KEY `idx_created` (`created_at`)\n\
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n\n",
        );
        out.push_str("INSERT INTO `audit_events` VALUES\n");
        let actors = [
            "jsmith@corp.local", "admin@corp.local", "mwilson@corp.local",
            "rbrown@corp.local", "system", "scheduler", "api-gateway", "monitor",
        ];
        let actions = ["LOGIN", "LOGOUT", "READ", "UPDATE", "DELETE", "CREATE", "EXPORT", "IMPORT"];
        let resources = [
            "/api/v2/users", "/api/v2/reports", "/admin/settings",
            "/api/v2/data/export", "/auth/token", "/api/v2/config",
        ];
        for i in 0..145 {
            let month = (i % 12) + 1;
            let day = (i % 28) + 1;
            let hour = i % 24;
            let sep = if i < 144 { "," } else { ";" };
            out.push_str(&format!(
                "({}, '{}', '{}', '{}', '{}', '{}', '10.{}.{}.{}', \
                 'corp-agent/{seed}', '2025-{month:02}-{day:02} {hour:02}:00:00', \
                 '{{\"session\":\"{:08x}\"}}'){sep}\n",
                seed * 1_000 + i,
                ["AUTH", "DATA_ACCESS", "ADMIN", "SYSTEM"][i % 4],
                actors[i % actors.len()],
                resources[i % resources.len()],
                actions[i % actions.len()],
                ["success", "success", "success", "failure"][i % 4],
                seed % 10 + 1,
                (seed * 17 + i) % 254 + 1,
                i % 254 + 1,
                seed * 0x1000 + i,
            ));
        }
    }

    out.push_str(&format!(
        "\nSET FOREIGN_KEY_CHECKS=1;\n\
         -- Dump complete. Rows exported: 145. CRC32: {:08X}\n",
        (seed.wrapping_mul(0xDEAD_BEEF)).wrapping_add(0xCAFE_BABE) & 0xFFFF_FFFF
    ));
    out
}

/// Generate realistic application log content (~10–12 KB).
fn gen_victim_log(seed: usize) -> String {
    let mut out = String::with_capacity(12_000);
    let levels = ["INFO", "INFO", "INFO", "WARN", "INFO", "DEBUG", "INFO", "ERROR", "INFO", "INFO"];
    let svcs = [
        "web-api", "auth-svc", "db-proxy", "cache-mgr",
        "queue-worker", "scheduler", "audit-svc", "monitor",
        "rate-limiter", "session-mgr",
    ];
    let msgs = [
        "Request completed successfully",
        "User authentication succeeded",
        "Database connection pool healthy: 24/100 active",
        "Cache hit ratio: 94.3% (last 5 min)",
        "Message queue depth: 47 pending",
        "Scheduled backup job initiated",
        "Health check passed: all dependencies UP",
        "Rate limit threshold approaching for client",
        "Configuration reload completed without errors",
        "TLS certificate valid for 89 days",
        "Metrics batch exported to Prometheus endpoint",
        "Audit event persisted to database",
        "Session token refreshed for authenticated user",
        "API key validation successful",
        "Outbound webhook delivered: HTTP 200 OK",
        "Garbage collection completed: 142 MB freed",
        "Inbound connection accepted from 10.0.1.55",
        "Replica lag: 12ms (within SLA threshold)",
        "Cron job completed: duration=2.34s exit=0",
        "Feature flag evaluated: rollout=85%",
    ];

    out.push_str(&format!(
        "# Application log | node: prod-app-{seed:02}.corp.local | PID: {}\n\
         # Rotation: daily | Encoding: UTF-8 | Format: ISO8601 UTC\n\
         # Log level: INFO | Handler: structured-json\n\n",
        10_000 + seed * 37
    ));

    for i in 0..260 {
        let hour = i * 24 / 260;
        let min = (i * 17 / 4) % 60;
        let sec = (i * 3 + seed) % 60;
        let ms = (seed * 137 + i * 71) % 1_000;
        out.push_str(&format!(
            "[2025-03-01T{hour:02}:{min:02}:{sec:02}.{ms:03}Z] {} [{}] [req-{:08x}] {}\n",
            levels[i % levels.len()],
            svcs[i % svcs.len()],
            seed * 0x1_0000 + i * 0x100,
            msgs[i % msgs.len()],
        ));
    }
    out
}

/// Generate realistic text-document content (~10–12 KB).
fn gen_victim_txt(name: &str, seed: usize) -> String {
    let title = name
        .trim_end_matches(".txt")
        .replace(['_', '-'], " ")
        .to_uppercase();

    let mut out = String::with_capacity(12_000);

    out.push_str(&format!(
        "# {title}\n\
         Classification: CONFIDENTIAL\n\
         Document ID: DOC-{:06}-{seed:04}\n\
         Version: {}.{}\n\
         Created: 2025-01-15 | Last Reviewed: 2025-03-01 | Next Review: 2025-09-01\n\
         Author: Corporate Planning Office | Distribution: Authorized Personnel Only\n\n",
        seed * 7 + 1_001,
        1 + seed % 5,
        seed % 10
    ));
    out.push_str(&"─".repeat(72));
    out.push_str("\n\n");

    let sections: &[(&str, &str)] = &[
        ("Overview",
         "This document contains confidential corporate information. \
          Distribution is restricted to authorized personnel only. \
          Unauthorized disclosure, copying, or distribution of this document or \
          the information contained herein is strictly prohibited and may result in \
          disciplinary action or legal proceedings. This document is classified as \
          CONFIDENTIAL under the Corporate Information Security Policy v3.2 and \
          the Data Classification Framework approved by the Board of Directors."),
        ("Executive Summary",
         "All operational metrics remain within acceptable parameters for the current \
          fiscal period. Key performance indicators show year-over-year improvement \
          across core business units. Strategic initiatives are progressing according \
          to plan with minimal variance. The risk posture has been assessed and all \
          identified risks are being actively managed by the responsible owners. \
          Stakeholder engagement scores are at an all-time high of 87 out of 100."),
        ("Current Status",
         "Q1 2025 performance exceeds projections by 12% across primary revenue streams. \
          Infrastructure reliability maintained at 99.97% uptime against the 99.9% SLA. \
          Security posture assessed as LOW RISK following the latest third-party penetration \
          test conducted by CyberAudit Partners in February 2025. All critical and high \
          vulnerabilities from the previous assessment cycle have been fully remediated. \
          ISO 27001 and SOC 2 Type II compliance audits are on schedule for Q2 completion."),
        ("Key Risks and Mitigations",
         "RISK-001 [HIGH]: Supply chain dependency on three critical vendors -- \
            Mitigation: Dual-source agreements under negotiation; completion Q2 2025.\n\
          RISK-002 [MEDIUM]: EU regulatory changes may impact data processing agreements \
            by Q3 -- Mitigation: Legal review in progress; DPA amendments drafted.\n\
          RISK-003 [MEDIUM]: Engineering talent retention requires targeted investment \
            -- Mitigation: Revised compensation bands approved by Board March 2025.\n\
          RISK-004 [LOW]: Cloud cost growth rate of 23% YoY exceeds approved budget by 8% \
            -- Mitigation: FinOps controls and automated rightsizing deployed.\n\
          RISK-005 [LOW]: Legacy system migration running 6 weeks behind schedule \
            -- Mitigation: Additional contractor resource allocated; timeline revised."),
        ("Actions Required",
         "1. Finance: Complete vendor risk reassessment by 2025-04-30. Owner: CFO.\n\
          2. Legal: Review updated GDPR guidance and amend EU DPAs. Owner: GC. Due: 2025-03-31.\n\
          3. HR: Finalize revised Engineering compensation bands. Owner: CHRO. Due: 2025-03-31.\n\
          4. Engineering: Implement cloud spending controls and alert thresholds. Owner: CTO.\n\
          5. Security: Complete pen-test remediation sign-off. Owner: CISO. Due: 2025-04-15.\n\
          6. Operations: Update migration project plan with revised timeline. Owner: COO."),
        ("Appendix",
         "Supporting data, financial models, and detailed risk assessments are available in the \
          secure document repository (SharePoint: Corp/Restricted/Planning/2025). Access requires \
          Level-3 clearance or above and must be requested via the Access Management Portal. \
          All supporting documents are subject to the same confidentiality requirements. \
          Retention period: 7 years from the date of creation per the Records Retention Policy \
          and applicable regulatory obligations."),
    ];

    for (section, content) in sections {
        out.push_str(&format!("## {section}\n\n{content}\n\n"));
        out.push_str(&format!(
            "Ref: CORP-{:04}-{seed:04} | Modified: 2025-03-01T{:02}:{:02}:00Z\n\n",
            seed * 100 + 1,
            seed % 24,
            seed % 60
        ));
    }

    // Tabular section to reach target file size
    out.push_str("## Action Item Tracker\n\n");
    out.push_str("ItemID,Category,Priority,Owner,DueDate,Status,LastUpdated,Notes\n");
    let depts = ["Engineering", "Finance", "HR", "Operations", "Legal", "Security", "Product"];
    let stts = ["Open", "In Progress", "Complete", "Deferred", "Blocked", "Under Review"];
    for i in 0..90 {
        let month = (i % 12) + 1;
        let day = (i % 28) + 1;
        out.push_str(&format!(
            "ITEM-{:04},{},{},{}-owner@corp.local,2025-{month:02}-{day:02},{},2025-03-01,Tracked\n",
            seed * 100 + i,
            depts[i % depts.len()],
            ["P1", "P2", "P3", "P4"][i % 4],
            depts[i % depts.len()].to_lowercase(),
            stts[i % stts.len()],
        ));
    }
    out
}

pub struct RansomwareSimulation {}

#[async_trait]
impl AttackTechnique for RansomwareSimulation {
    fn info(&self) -> Technique {
        Technique {
            id: "T1486-RANSOM".to_string(),
            name: "Data Encrypted for Impact - Safe Ransomware Simulation".to_string(),
            description: "High-fidelity ransomware simulation (LockBit/ALPHV/Cl0p TTP class) confined to a session-owned /tmp/signalbench-ransom-<session>/ directory. Phase 0: walks /proc/*/cmdline for backup/DB process names (eBPF-visible openat burst). Phase 0b: service-kill signals — real service names written to structured log (SIEM string-match); subprocess exec uses session-unique synthetic unit names (signalbench-sim-<service>-<session>) so no real service can ever be stopped; execve(systemctl) fires for eBPF/auditd sensors. Phase 1: up to 150 victim files (8–12 KB each, generated at runtime) across a 5-subdir tree (Documents/, Finance/, HR/, Engineering/, Backups/) — large files cross entropy-sensor thresholds; 150 renames clears density-rule minimums. Phase 2: ChaCha20-Poly1305 encrypt → in-place write → fs::rename() to <file>.locked — the rename() syscall across 5 dirs. Sequential by default; set concurrent=true to spawn one Tokio task per subdir (5 simultaneous tasks) matching real ransomware thread-pool behaviour and triggering EDR concurrent-rename-density rules. Phase 3: ransom note in every subdirectory. Phase 4: LVM enumeration (vgdisplay, lvdisplay); lvremove subprocess uses session-UUID-embedded path making VG collision impossible; vssadmin + wmic for SIEM string-match. Phase 5: ESXi kill patterns. guarded_can_write preflight. Fully reversible.".to_string(),
            category: "impact".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "victim_file_count".to_string(),
                    description: "Number of benign victim files to create and encrypt (max 150, default 150)".to_string(),
                    required: false,
                    default: Some("150".to_string()),
                },
                TechniqueParameter {
                    name: "concurrent".to_string(),
                    description: "When true, encrypts files in parallel using one Tokio task per subdirectory (5 tasks simultaneously), matching real ransomware thread-pool behaviour. EDR rate-based rules that key on concurrent rename density or overlapping inotify timestamps across directories will fire. Default false preserves sequential mode for backward compatibility.".to_string(),
                    required: false,
                    default: Some("false".to_string()),
                },
            ],
            detection: "Cross-directory rename burst to .locked extension (inotify IN_MOVED_FROM/IN_MOVED_TO, rename() syscall); HOW_TO_RESTORE_YOUR_FILES.TXT creation in multiple directories; /proc/*/cmdline openat burst; systemctl stop for backup/DB services; vgdisplay/lvdisplay/lvremove process execution; vssadmin/wmic/esxcli/vim-cmd process execution attempts.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    /// Never reached: the registry runs T1486-RANSOM through
    /// `validation::wrap`, which works in a descriptor-relative private
    /// workspace on the catalog above.  The path-based run that stood here
    /// was removed in 1.10.0.
    fn execute<'a>(&'a self, _config: &'a TechniqueConfig, _dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async {
            Err("T1486-RANSOM runs only through the validation adapter".to_string())
        })
    }

    fn cleanup<'a>(&'a self, _artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

// =============================================================================
// T1490 - Inhibit System Recovery
// =============================================================================
// Covers the backup-inhibition phase that real ransomware operators run
// immediately after killing EDR (T1562.001) and before encrypting (T1486).
//
// Signal fidelity design (v1.8.10; journal and crontab phases corrected in
// v1.10.0, val110 IE-2/IE-3):
//   Phase 1 -- Journal wipe: journalctl --rotate and journalctl
//              --vacuum-time=1s, both with --directory=<session-scratch>/journal.
//              --vacuum-time honours --directory and stays in the empty session
//              dir.  --rotate does NOT: it is a request to the running
//              systemd-journald (as are --flush, --sync and
//              --relinquish-var) and ignores --directory, so run for real it
//              rotates the system journal.  The rotate subprocess therefore
//              carries one option journalctl rejects while parsing its
//              arguments, before it sends anything to journald: the execve
//              with --rotate in argv still fires for eBPF/auditd, and the real
//              journal is not rotated.  Exec fails with ENOENT where
//              journalctl is not installed.
//   Phase 2 -- Crontab removal: read-only `crontab -l` (output not logged),
//              then `crontab -r -u signalbench-sim-<session_id>`, a synthetic
//              user no account can have.  The real crontab is never saved,
//              removed or restored.
//   Phase 3 -- Backup service disable: same two-layer strategy as T1486 Phase 0b.
//              Real service names in log (SIEM string-match); subprocess uses
//              session-unique synthetic unit names so no real service is touched.
//              execve(systemctl) fires regardless for eBPF/auditd.
//   Phase 4 -- LVM snapshot removal: vgdisplay/lvdisplay (read-only enumeration);
//              lvremove + vgremove with session-UUID-embedded paths (provably
//              nonexistent); realistic commands in log for SIEM coverage.
//   Phase 5 -- Marker file: writes backup_deleted.log inside session scratch dir
//              as a realistic T1490 artifact that file-integrity monitors detect.
//
// guarded_can_write safety preflight on the scratch root.
// Single artifact: scratch dir (no restore needed: no real state is changed).
// =============================================================================

/// journalctl options that are requests to the running systemd-journald and
/// ignore --directory: run for real, any of them changes the system journal.
/// (Pinned by tests/destructive_write_safety.rs.)
#[allow(dead_code)]
pub const JOURNALD_REQUEST_OPTIONS: &[&str] = &[
    "--rotate",
    "--flush",
    "--sync",
    "--relinquish-var",
    "--smart-relinquish-var",
];

/// Added to every T1490 journalctl subprocess that names a journald request:
/// journalctl rejects the unknown option while parsing its arguments and
/// exits before it contacts journald.
pub const JOURNALCTL_REJECTED_OPTION: &str = "--signalbench-synthetic-no-op";

/// The T1490 Phase 1 journalctl subprocesses: (SIEM log text, argv).
pub fn t1490_journal_commands(synthetic_journal_dir: &str) -> Vec<(&'static str, Vec<String>)> {
    vec![
        (
            "journalctl --rotate",
            vec![
                "--directory".to_string(),
                synthetic_journal_dir.to_string(),
                "--rotate".to_string(),
                JOURNALCTL_REJECTED_OPTION.to_string(),
            ],
        ),
        (
            "journalctl --vacuum-time=1s",
            vec![
                "--directory".to_string(),
                synthetic_journal_dir.to_string(),
                "--vacuum-time=1s".to_string(),
            ],
        ),
    ]
}

pub struct InhibitRecovery {}

#[async_trait]
impl AttackTechnique for InhibitRecovery {
    fn info(&self) -> Technique {
        Technique {
            id: "T1490".to_string(),
            name: "Inhibit System Recovery".to_string(),
            description: "Simulates the backup-inhibition phase real ransomware operators run between EDR kill (T1562.001) and file encryption (T1486). All five phases use the same two-layer safety strategy: realistic commands in the session log (SIEM string-match), subprocesses use provably-harmless synthetic targets so no real system state is ever modified. Phase 1: journalctl --rotate + --vacuum-time=1s, both with --directory=<session-scratch>/journal (empty session-owned dir). --vacuum-time stays in that dir; --rotate is a request to the running systemd-journald that ignores --directory, so its subprocess carries an extra option journalctl rejects while parsing arguments, before it contacts journald: execve(journalctl ... --rotate) fires for eBPF/auditd and the real journal is not rotated. Phase 2: crontab -l (read-only scan; execve signal); crontab -r -u signalbench-sim-<session_id> (synthetic nonexistent user; real crontab unaffected); execve(crontab) fires for eBPF/auditd. Phase 3: systemctl disable for rsync/bacula-fd/veeam-agent/veeam-transport/duplicati — subprocess uses session-unique synthetic unit names; execve(systemctl) fires. Phase 4: vgdisplay/lvdisplay (read-only); lvremove + vgremove with session-UUID-embedded paths (provably nonexistent VG/LV). Phase 5: backup_deleted.log marker in session scratch dir. guarded_can_write preflight. Cleanup: remove_dir_all on scratch dir (no restore needed; no real state was modified).".to_string(),
            category: "impact".to_string(),
            parameters: vec![],
            detection: "journalctl --vacuum-time subprocess; crontab -r subprocess; systemctl disable for backup/rsync/bacula service names; vgdisplay/lvdisplay/lvremove/vgremove process execution; backup_deleted.log file creation in /tmp session directory.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, _config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let session_id = Uuid::new_v4().to_string().replace("-", "");
            let scratch_dir = format!("/tmp/signalbench-t1490-{session_id}");

            if dry_run {
                info!(
                    "[DRY RUN] T1490: Would simulate backup inhibition in {scratch_dir}"
                );
                info!("[DRY RUN]   Phase 1: journalctl --rotate + --vacuum-time=1s (synthetic --directory)");
                info!("[DRY RUN]   Phase 2: crontab -l (read-only scan) + crontab -r (synthetic -u target)");
                info!("[DRY RUN]   Phase 3: systemctl disable rsync/bacula-fd (synthetic unit names)");
                info!("[DRY RUN]   Phase 4: vgdisplay, lvdisplay, lvremove, vgremove (session-UUID paths)");
                info!("[DRY RUN]   Phase 5: backup_deleted.log marker");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!(
                        "DRY RUN: Would emit journal wipe, crontab removal, service disable, \
                         LVM deletion, and marker file signals in {scratch_dir}"
                    ),
                    artifacts: vec![scratch_dir],
                    cleanup_required: false,
                });
            }

            // ------------------------------------------------------------------
            // Safety pre-flight: guarded_can_write on the scratch root.
            // ------------------------------------------------------------------
            if let Err(reason) = guarded_can_write(Path::new(&scratch_dir)) {
                return Err(format!(
                    "T1490: guarded_can_write refused scratch dir {scratch_dir}: {reason}"
                ));
            }

            info!("T1490: starting backup inhibition simulation (session: {session_id})");
            info!("Scratch directory: {scratch_dir}");

            // 0700 from the start, new, and ours
            let scratch_dir = private_run_dir(&scratch_dir)?;
            let artifacts: Vec<String> = vec![scratch_dir.clone()];
            let log_path = format!("{scratch_dir}/signalbench_t1490.log");
            let mut log = match RunLog::in_dir(&log_path) {
                Ok(log) => log,
                Err(e) => return Err(undo_failed_run(self, &artifacts, e).await),
            };

            writeln!(log, "=== SignalBench T1490 Inhibit System Recovery ===").unwrap();
            writeln!(log, "Session: {session_id}").unwrap();
            writeln!(log, "Scratch dir: {scratch_dir}").unwrap();
            writeln!(log).unwrap();

            // ==================================================================
            // Phase 1: Journal log wipe behavioral signals
            //
            // Real ransomware wipes system journals to hinder forensics:
            // journalctl --rotate archives the active journal files and
            // journalctl --vacuum-time=1s then deletes the archives.
            //
            // Signal strategy mirrors T1486 Phase 0b (service-kill) and
            // Phase 4 (LVM deletion):
            //   Log layer: realistic commands written verbatim to the session
            //     log for SIEM string-match rules.
            //   Subprocess layer: both commands get
            //     --directory=<session-scratch>/journal, an empty
            //     session-owned subdirectory.  --vacuum-time honours it.
            //     --rotate does not: it asks the running systemd-journald to
            //     rotate (varlink, or SIGUSR2 on older systemd) and ignores
            //     --directory, so it would rotate the real journal (lab,
            //     systemd 257: a new system@...journal archive in
            //     /var/log/journal and journald's post-rotate vacuum).  The
            //     rotate subprocess carries JOURNALCTL_REJECTED_OPTION, which
            //     journalctl rejects while parsing its arguments, before it
            //     sends anything to journald.  execve(journalctl) with
            //     --rotate in argv fires either way and is captured by
            //     eBPF/auditd.
            // ==================================================================
            writeln!(log, "=== Phase 1: Journal Wipe Behavioral Signals ===").unwrap();
            info!("T1490 Phase 1: Emitting journal wipe signals (synthetic --directory target)...");

            // Create the empty synthetic journal directory that subprocesses
            // will target.  Lives inside the session scratch dir.
            let synthetic_journal_dir = format!("{scratch_dir}/journal");
            let _ = fs::create_dir(&synthetic_journal_dir);

            let journal_signal_cmds = t1490_journal_commands(&synthetic_journal_dir);
            for (signal_cmd, args) in &journal_signal_cmds {
                // Log the realistic, SIEM-matchable command.
                writeln!(log, "SIGNAL (log): {signal_cmd}").unwrap();
                info!("  Journal wipe signal: {signal_cmd}");

                let synthetic_cmd = format!("journalctl {}", args.join(" "));
                writeln!(log, "ATTEMPT (synthetic): {synthetic_cmd}").unwrap();
                match Command::new("journalctl").args(args).output().await {
                    Ok(out) => {
                        let status = out.status;
                        writeln!(
                            log,
                            "  Result: exited {status} -- execve fired; journal wipe signal generated \
                             (real journal not rotated or vacuumed)"
                        )
                        .unwrap();
                        info!("  {synthetic_cmd} exited {status}");
                    }
                    Err(e) => {
                        writeln!(
                            log,
                            "  Result: exec failed ({e}) -- not installed; log signal emitted"
                        )
                        .unwrap();
                        info!("  journalctl: exec failed ({e}) -- log pattern emitted");
                    }
                }
            }
            writeln!(log).unwrap();

            // ==================================================================
            // Phase 2: Crontab removal behavioral signals
            //
            // Real ransomware removes scheduled backup jobs from crontab to
            // prevent automated recovery.
            //
            // Signal strategy mirrors Phase 1 (journalctl), Phase 3 (service
            // disable), and Phase 4 (LVM deletion) -- the same two-layer
            // approach used throughout T1490 and T1486:
            //
            //   Log layer: `crontab -r` written verbatim to the session log.
            //     SIEM string-match rules that ingest structured logs see the
            //     realistic command and fire.
            //   Subprocess layer: `crontab -r -u signalbench-sim-<session_id>`
            //     targets a user whose name embeds the 32-char session UUID.
            //     No real user account can have this name; the subprocess fails
            //     with "crontab: user unknown" (or EPERM on non-root hosts that
            //     cannot -u), but execve(crontab) fires regardless and is
            //     captured by eBPF/auditd.
            //
            // The real user's crontab is NEVER read, written, or deleted.
            // This eliminates all backup/restore complexity, the --no-cleanup
            // risk, and any ambiguity between "no crontab" and "permission
            // error" from crontab -l.
            //
            // An informational read-only `crontab -l` is run first so the
            // sensor sees both a list and a remove execve in the same session;
            // only the PID and exit status are logged (no crontab content).
            // ==================================================================
            writeln!(log, "=== Phase 2: Crontab Removal Behavioral Signals ===").unwrap();
            info!("T1490 Phase 2: Emitting crontab removal signals (synthetic -u target)...");

            // Informational read-only crontab scan (safe; fires execve).
            writeln!(log, "SCAN (read-only): crontab -l").unwrap();
            match Command::new("crontab").args(["-l"]).output().await {
                Ok(out) => {
                    writeln!(
                        log,
                        "  crontab -l exited {} -- scan complete (content not logged; \
                         real crontab untouched)",
                        out.status
                    )
                    .unwrap();
                    info!("  crontab -l exited {} (read-only scan)", out.status);
                }
                Err(e) => {
                    writeln!(
                        log,
                        "  crontab -l exec failed ({e}) -- not installed; scan signal emitted"
                    )
                    .unwrap();
                    info!("  crontab -l: exec failed ({e}) -- scan pattern emitted");
                }
            }

            // Log the realistic removal command for SIEM string-match coverage.
            writeln!(log, "SIGNAL (log): crontab -r").unwrap();
            info!("  Crontab removal signal: crontab -r");

            // Subprocess: session-UUID synthetic user -- cannot match any real account.
            // On most hosts: fails with "crontab: user unknown" (EPERM or EINVAL).
            // execve(crontab) fires either way.
            let synthetic_crontab_user = format!("signalbench-sim-{session_id}");
            let synthetic_crontab_cmd = format!("crontab -r -u {synthetic_crontab_user}");
            writeln!(
                log,
                "ATTEMPT (synthetic user): {synthetic_crontab_cmd}"
            )
            .unwrap();
            match Command::new("crontab")
                .args(["-r", "-u", &synthetic_crontab_user])
                .output()
            .await
            {
                Ok(out) => {
                    let status = out.status;
                    writeln!(
                        log,
                        "  Result: exited {status} -- user not found as expected; \
                         execve signal generated (real crontab unaffected)"
                    )
                    .unwrap();
                    info!("  crontab -r -u {synthetic_crontab_user}: exited {status}");
                }
                Err(e) => {
                    writeln!(
                        log,
                        "  Result: exec failed ({e}) -- not installed; log signal emitted"
                    )
                    .unwrap();
                    info!("  crontab: exec failed ({e}) -- log pattern emitted");
                }
            }
            writeln!(log).unwrap();

            // ==================================================================
            // Phase 3: Backup service disable
            //
            // Real ransomware disables backup daemons so they cannot restart
            // after reboot and cannot resume backup jobs.
            //
            // Signal strategy mirrors T1486 Phase 0b:
            //   Log layer: real service names written to session log for SIEM
            //   string-match rules ("systemctl disable rsync" etc.).
            //   Subprocess layer: session-unique synthetic unit names so no
            //   real service can be disabled.  execve(systemctl) fires for
            //   eBPF/auditd regardless of the unit name.
            // ==================================================================
            let services_to_disable: &[&str] = &[
                "rsync",
                "bacula-fd",
                "veeam-agent",
                "veeam-transport",
                "duplicati",
            ];
            writeln!(log, "=== Phase 3: Backup Service Disable ===").unwrap();
            info!("T1490 Phase 3: Emitting backup service disable signals...");

            for service in services_to_disable {
                writeln!(log, "SIGNAL (log): systemctl disable {service}").unwrap();
                info!("  Service disable signal: systemctl disable {service}");

                let synthetic_unit =
                    format!("signalbench-sim-{service}-{session_id}");
                writeln!(
                    log,
                    "ATTEMPT (synthetic unit): systemctl disable {synthetic_unit}"
                )
                .unwrap();
                match Command::new("systemctl")
                    .args(["disable", &synthetic_unit])
                    .output()
                .await
                {
                    Ok(out) => {
                        let status = out.status;
                        writeln!(
                            log,
                            "  Result: exited {status} -- unit not found as expected; execve signal generated"
                        )
                        .unwrap();
                        info!("  systemctl disable {synthetic_unit}: exited {status}");
                    }
                    Err(e) => {
                        writeln!(
                            log,
                            "  Result: exec failed ({e}) -- systemctl not installed; log signal emitted"
                        )
                        .unwrap();
                        info!("  systemctl: exec failed ({e}) -- log pattern emitted");
                    }
                }
            }
            writeln!(log).unwrap();

            // ==================================================================
            // Phase 4: LVM snapshot removal
            //
            // Sub-phase A -- LVM enumeration (read-only, safe; fires execve):
            //   vgdisplay, lvdisplay
            // Sub-phase B -- lvremove + vgremove with session-UUID-embedded paths.
            //   The VG/LV name embeds our 32-char session UUID, making collision
            //   with any real VG impossible.  Fails with "Volume group not found"
            //   or ENOENT; execve() is the sensor signal either way.
            //   Realistic commands logged for SIEM string-match coverage.
            // ==================================================================
            writeln!(log, "=== Phase 4: LVM Snapshot Removal ===").unwrap();
            info!("T1490 Phase 4: Emitting LVM snapshot deletion signals...");

            // Sub-phase A: LVM enumeration.
            let lvm_enum_cmds: &[(&str, &[&str])] = &[
                ("vgdisplay", &[]),
                ("lvdisplay", &[]),
            ];
            for (cmd, args) in lvm_enum_cmds {
                let full_cmd = if args.is_empty() {
                    cmd.to_string()
                } else {
                    format!("{cmd} {}", args.join(" "))
                };
                writeln!(log, "ATTEMPT (LVM enum): {full_cmd}").unwrap();
                info!("  LVM enumeration: {full_cmd}");
                match Command::new(cmd).args(*args).output().await {
                    Ok(out) => {
                        let status = out.status;
                        writeln!(
                            log,
                            "  Result: exited {status} -- execve fired; LVM signal generated"
                        )
                        .unwrap();
                        info!("  {cmd} exited {status}");
                    }
                    Err(e) => {
                        writeln!(
                            log,
                            "  Result: exec failed ({e}) -- not installed; pattern emitted"
                        )
                        .unwrap();
                        info!("  {cmd}: exec failed ({e}) -- pattern emitted");
                    }
                }
            }

            // Sub-phase B: lvremove with session-UUID-embedded path.
            let lv_path = format!("/dev/sbsim-NOSUCHVG-{session_id}/sbsim-backup-snap");
            writeln!(log, "SIGNAL (log): lvremove --force /dev/vg0/backup-snap").unwrap();
            info!("  LVM delete signal: lvremove --force /dev/vg0/backup-snap");
            writeln!(
                log,
                "ATTEMPT (synthetic path): lvremove --force {lv_path}"
            )
            .unwrap();
            match Command::new("lvremove")
                .args(["--force", &lv_path])
                .output()
            .await
            {
                Ok(out) => {
                    let status = out.status;
                    writeln!(
                        log,
                        "  Result: exited {status} -- VG not found as expected; execve signal generated"
                    )
                    .unwrap();
                    info!("  lvremove exited {status}");
                }
                Err(e) => {
                    writeln!(
                        log,
                        "  Result: exec failed ({e}) -- not installed; log signal emitted"
                    )
                    .unwrap();
                    info!("  lvremove: exec failed ({e}) -- log pattern emitted");
                }
            }

            // vgremove with session-UUID-embedded VG name.
            let vg_name = format!("sbsim-NOSUCHVG-{session_id}");
            writeln!(log, "SIGNAL (log): vgremove --force vg_backup").unwrap();
            info!("  VG delete signal: vgremove --force vg_backup");
            writeln!(
                log,
                "ATTEMPT (synthetic VG): vgremove --force {vg_name}"
            )
            .unwrap();
            match Command::new("vgremove")
                .args(["--force", &vg_name])
                .output()
            .await
            {
                Ok(out) => {
                    let status = out.status;
                    writeln!(
                        log,
                        "  Result: exited {status} -- VG not found as expected; execve signal generated"
                    )
                    .unwrap();
                    info!("  vgremove exited {status}");
                }
                Err(e) => {
                    writeln!(
                        log,
                        "  Result: exec failed ({e}) -- not installed; log signal emitted"
                    )
                    .unwrap();
                    info!("  vgremove: exec failed ({e}) -- log pattern emitted");
                }
            }
            writeln!(log).unwrap();

            // ==================================================================
            // Phase 5: Marker file
            //
            // Writes a backup_deleted.log marker inside the session scratch dir.
            // Real ransomware leaves similar breadcrumbs; file-integrity monitors
            // and SIEM rules that watch /tmp for new log files detect this.
            // ==================================================================
            writeln!(log, "=== Phase 5: Marker File ===").unwrap();
            info!("T1490 Phase 5: Writing backup_deleted.log marker...");

            let marker_path = format!("{scratch_dir}/backup_deleted.log");
            let marker_content = format!(
                "backup inhibition complete\n\
                 session: {session_id}\n\
                 journal: rotate + vacuum signals (synthetic --directory; real journal untouched)\n\
                 crontab: removal signal emitted (synthetic -u target; real crontab unaffected)\n\
                 services: disabled (rsync bacula-fd veeam-agent; synthetic unit names)\n\
                 lvm_snapshots: removed (synthetic VG/LV paths)\n\
                 timestamp: signalbench-t1490\n\
                 -----\n\
                 THIS IS A SIGNALBENCH SIMULATION - NO REAL BACKUPS WERE AFFECTED\n\
                 Cleanup runs automatically (pass --no-cleanup to retain artefacts)\n"
            );
            match write_private(&marker_path, marker_content.as_bytes()) {
                Ok(_) => {
                    writeln!(log, "WRITTEN: {marker_path}").unwrap();
                    info!("  Marker file written: {marker_path}");
                }
                Err(e) => {
                    writeln!(log, "FAILED: marker write error: {e}").unwrap();
                    warn!("  Failed to write marker file: {e}");
                }
            }
            writeln!(log).unwrap();

            // ==================================================================
            // Summary
            // ==================================================================
            writeln!(log, "=== Simulation Summary ===").unwrap();
            writeln!(log, "Journal wipe signals: {} (synthetic --directory; rotate rejected before reaching journald)", journal_signal_cmds.len()).unwrap();
            writeln!(log, "Crontab removal signal: emitted (synthetic -u; real crontab unaffected)").unwrap();
            writeln!(log, "Service disable signals: {} (synthetic unit names)", services_to_disable.len()).unwrap();
            writeln!(log, "LVM signals: lvremove + vgremove (synthetic paths)").unwrap();
            writeln!(log, "Marker file: {marker_path}").unwrap();

            info!(
                "T1490: simulation complete -- journal/crontab/service/LVM signals emitted \
                 (all via two-layer strategy; no real system state modified)"
            );

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "T1490 backup inhibition complete: journal wipe + crontab removal + \
                     {} service disable + LVM signals emitted \
                     (all via two-layer strategy; no real system state modified)",
                    services_to_disable.len()
                ),
                artifacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("T1490: starting cleanup...");

            // T1490 uses synthetic targets for all phases (journal --directory,
            // crontab -u, systemctl synthetic units, LVM synthetic paths).
            // No real system state was modified; cleanup only removes the
            // session scratch directory.
            remove_artifacts(artifacts)?;
            info!("T1490: cleanup complete");
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// rc3 RA-2: the last block was `memory_mb % 100` MB: the default of 100
    /// allocated nothing and was reported as 100.
    #[test]
    fn the_blocks_add_up_to_the_memory_asked_for() {
        assert_eq!(memory_chunks(0), Vec::<usize>::new());
        assert_eq!(memory_chunks(50), [50]);
        assert_eq!(memory_chunks(100), [100]);
        assert_eq!(memory_chunks(250), [100, 100, 50]);
        assert_eq!(memory_chunks(500), [100; 5]);
        let meminfo = "MemTotal: 1000000 kB\nMemAvailable:     409600 kB\nBuffers: 1 kB\n";
        assert_eq!(memory_that_fits(100, meminfo, None), 100);
        assert_eq!(memory_that_fits(500, meminfo, None), 200);
        assert_eq!(memory_that_fits(500, "", None), 500);
        assert_eq!(memory_that_fits(500, meminfo, Some(100 * 1024)), 50);
        assert_eq!(memory_that_fits(500, meminfo, Some(1 << 40)), 200);
    }

    /// A container's limit is in its cgroup, not in /proc/meminfo.
    #[test]
    fn a_containers_memory_limit_is_seen() {
        let t = tempfile::tempdir().unwrap();
        let write = |dir: &str, name: &str, text: &str| {
            fs::create_dir_all(t.path().join(dir)).unwrap();
            fs::write(t.path().join(dir).join(name), text).unwrap();
        };
        assert_eq!(cgroup_memory_left("0::/\n", t.path()), None);
        // v2: a unit with no limit of its own below a slice with one
        write("s/u", "memory.max", "max\n");
        write("s/u", "memory.current", "1048576\n");
        assert_eq!(cgroup_memory_left("0::/s/u\n", t.path()), None);
        write("s", "memory.max", "134217728\n");
        write("s", "memory.current", "33554432\n");
        assert_eq!(cgroup_memory_left("0::/s/u\n", t.path()), Some(96 * 1024));
        // v1, in a container that cannot see the path it is given
        write("memory", "memory.limit_in_bytes", "67108864\n");
        write("memory", "memory.usage_in_bytes", "0\n");
        assert_eq!(cgroup_memory_left("5:cpu:/docker/x\n4:memory:/docker/x\n", t.path()), Some(64 * 1024));
    }

    /// ... and a run that was given up on, or that ended on another thread
    /// than it began on, left a thread of the process named xmrig.
    #[tokio::test]
    async fn the_memory_is_used_and_the_thread_name_comes_back_however_the_run_ends() {
        use crate::safety::run_record::{scope, RunRecord};
        let name = || fs::read_to_string("/proc/thread-self/comm").unwrap();
        let rss_mb = || {
            let statm = fs::read_to_string("/proc/self/statm").unwrap();
            statm.split_whitespace().nth(1).unwrap().parse::<usize>().unwrap() * 4096 / (1024 * 1024)
        };
        let before = name();
        let t = tempfile::tempdir().unwrap();
        let mut config = TechniqueConfig::default();
        let log = t.path().join("log");
        for (k, v) in [
            ("duration_seconds", "30"),
            ("cpu_threads", "1"),
            ("disk_io_files", "0"),
            ("memory_mb", "150"),
            ("log_file", log.to_str().unwrap()),
        ] {
            config.parameters.insert(k.into(), v.into());
        }
        let record = Arc::new(RunRecord::default());
        let technique = ResourceHijacking {};
        let run = scope(record.clone(), technique.execute(&config, false));
        let seen = async {
            tokio::time::sleep(Duration::from_millis(700)).await;
            (name(), rss_mb())
        };
        let (during, used) = tokio::select! {
            _ = run => panic!("30 s are not over"),
            seen = seen => seen,
        };
        assert_eq!(during.trim(), "xmrig");
        assert_eq!(name(), before);
        let said = fs::read_to_string(&log).unwrap();
        if !said.contains("half of the memory available") {
            assert!(used >= 150, "{used} MB resident");
        }
        remove_artifacts(&record.outstanding("").artifacts).unwrap();
    }
}
