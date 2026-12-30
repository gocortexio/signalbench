// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - Collection Techniques
// Collection techniques for the MITRE ATT&CK framework
//
// This module implements techniques for gathering data from target systems
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

use crate::config::TechniqueConfig;
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use async_trait::async_trait;
use log::{info, warn};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use crate::utils::bounded::Command;
use crate::utils::run_files::{param, remove_artifacts, RunFiles};
use uuid::Uuid;

/// The run's directory: private, as the archive holds /etc/shadow and
/// root's SSH keys when root runs it (rc safety S7: it was 0644 in /tmp).
const DEFAULT_DIR: &str = "/tmp/signalbench_collection";
const DEFAULT_REPORT: &str = "/tmp/signalbench_collection_report.json";

/// The T1119 archive goes beside the staging directory, not inside it
/// (val110 PE-08: tar read its own growing output, warned "file changed as
/// we read it" and exited 1 on every run).  Both are in the run's private
/// directory.
pub fn t1119_archive_path(staging_dir: &str) -> String {
    format!("{}.tar.gz", staging_dir.trim_end_matches('/'))
}

/// Copy one file into the staging directory: only a regular file (another
/// user's FIFO or device in /tmp is not opened for reading), at most
/// `max` bytes of it, into a new 0600 file.
fn stage_file(run: &mut RunFiles, from: &Path, to: &str, max: u64) -> Result<u64, String> {
    use std::io::Read;
    let source = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(from)
        .map_err(|e| e.to_string())?;
    if !source.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".to_string());
    }
    let mut staged = run.create(to)?;
    std::io::copy(&mut source.take(max), &mut staged).map_err(|e| e.to_string())
}

/// Archive the staging directory (`tar czf`, as an attacker would) into a
/// file made 0600 before tar writes to it.
async fn archive_staging(run: &mut RunFiles, staging_dir: &str) -> Result<String, String> {
    let archive = t1119_archive_path(staging_dir);
    drop(run.create(&archive)?);
    let out = Command::new("tar")
        .args(["czf", &archive, "-C", staging_dir, "."])
        .output()
        .await
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(archive)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub struct AutomatedCollection {}

#[async_trait]
impl AttackTechnique for AutomatedCollection {
    fn info(&self) -> Technique {
        Technique {
            id: "T1119".to_string(),
            name: "Automated Collection".to_string(),
            description: "Lists $HOME, $HOME/.ssh, /tmp, /var/log, /opt, /etc and /root/.ssh (not their subdirectories) for sensitive files matching patterns like *.key, *.pem, *.conf, *.db, *.sql, *secret*, *password*, *.env. Creates staging directory in a private (0700) /tmp/signalbench_collection_<random>/, copies up to max_files matching files, archives them there with tar czf (owner-only), records their metadata (sizes, timestamps, permissions), and generates a JSON collection report. FULLY REVERSIBLE with complete cleanup of staging directory and archives.".to_string(),
            category: "collection".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "max_files".to_string(),
                    description: "Maximum number of files to collect (default: 50)".to_string(),
                    required: false,
                    default: Some("50".to_string()),
                },
                TechniqueParameter {
                    name: "max_file_size".to_string(),
                    description: "Maximum file size in bytes to collect (default: 1048576 = 1MB)".to_string(),
                    required: false,
                    default: Some("1048576".to_string()),
                },
                TechniqueParameter {
                    name: "output_report".to_string(),
                    description: "Path to save collection report JSON. Default: signalbench_collection_report.json in the run's private directory. A path you name is refused if anything is there".to_string(),
                    required: false,
                    default: Some(DEFAULT_REPORT.to_string()),
                },
            ],
            detection: "Monitor for one process listing several directories and reading many files in them, access to sensitive configuration files, tar/archive creation with suspicious patterns, mass file copying operations, metadata extraction from system files, and creation of staging directories in /tmp. Watch for processes reading multiple .key, .pem, .env, and configuration files.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let max_files = config
                .parameters
                .get("max_files")
                .unwrap_or(&"50".to_string())
                .parse::<usize>()
                .unwrap_or(50);

            let max_file_size = config
                .parameters
                .get("max_file_size")
                .unwrap_or(&"1048576".to_string())
                .parse::<u64>()
                .unwrap_or(1048576);

            let requested_report = param(config, "output_report").filter(|r| r != DEFAULT_REPORT);

            let session_id = Uuid::new_v4().to_string().replace("-", "");

            let search_dirs = vec![
                format!(
                    "{}/",
                    std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string())
                ),
                format!(
                    "{}/.ssh/",
                    std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string())
                ),
                "/tmp/".to_string(),
                "/var/log/".to_string(),
                "/opt/".to_string(),
                "/etc/".to_string(),
                "/root/.ssh/".to_string(),
            ];

            let target_patterns = vec![
                "*.key",
                "*.pem",
                "*.conf",
                "*.db",
                "*.sql",
                "*secret*",
                "*password*",
                "*.env",
                "*.cfg",
                "*.config",
                "*.ini",
                "*.yaml",
                "*.yml",
                "*.json",
                "*id_rsa*",
                "*id_ed25519*",
                "*authorized_keys*",
                "*known_hosts*",
                "*shadow*",
                "*passwd*",
                "*sudoers*",
            ];

            if dry_run {
                info!("[DRY RUN] Would perform automated file collection:");
                info!("[DRY RUN]   Search directories: {}", search_dirs.join(", "));
                info!(
                    "[DRY RUN]   Target patterns: {}",
                    target_patterns.join(", ")
                );
                info!("[DRY RUN]   Max files: {max_files}, Max size: {max_file_size} bytes");
                let staging_dir = format!("{DEFAULT_DIR}_<random>/signalbench_collection_{session_id}");
                let archive_path = t1119_archive_path(&staging_dir);
                let output_report = requested_report.unwrap_or_else(|| {
                    format!("{DEFAULT_DIR}_<random>/signalbench_collection_report.json")
                });
                info!("[DRY RUN]   Staging: {staging_dir}");
                info!("[DRY RUN]   Archive: {archive_path}");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would collect sensitive files, create archive, and generate metadata report".to_string(),
                    artifacts: vec![staging_dir, archive_path, output_report],
                    cleanup_required: false,
                });
            }

            info!("Starting automated collection (Session: {session_id})...");
            let mut run = RunFiles::new();
            let run_dir = run.dir(None, DEFAULT_DIR)?;
            let staging_dir = run.dir(
                Some(&format!("{run_dir}/signalbench_collection_{session_id}")),
                DEFAULT_DIR,
            )?;
            let output_report = requested_report
                .unwrap_or_else(|| format!("{run_dir}/signalbench_collection_report.json"));
            info!("Created staging directory: {staging_dir}");

            let mut collected_files = Vec::new();
            let mut collection_metadata = Vec::new();
            let mut total_size = 0u64;

            // Phase 1: File Discovery and Collection
            info!("Phase 1: Discovering and collecting files...");

            for search_dir in &search_dirs {
                if !Path::new(search_dir).exists() {
                    warn!("Directory does not exist or not accessible: {search_dir}");
                    continue;
                }

                info!("Searching directory: {search_dir}");

                if let Ok(entries) = fs::read_dir(search_dir) {
                    for entry in entries.flatten() {
                        if collected_files.len() >= max_files {
                            info!("Reached maximum file limit ({max_files})");
                            break;
                        }

                        let path = entry.path();

                        // Skip if not a file
                        if !path.is_file() {
                            continue;
                        }

                        // Get file metadata
                        let metadata = match fs::metadata(&path) {
                            Ok(m) => m,
                            Err(_) => continue,
                        };

                        // Skip if file is too large
                        if metadata.len() > max_file_size {
                            continue;
                        }

                        // Check if file matches any pattern
                        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

                        let mut matches = false;
                        for pattern in &target_patterns {
                            let pattern_str = pattern.replace("*", "");
                            if pattern.starts_with('*') && pattern.ends_with('*') {
                                if file_name.contains(&pattern_str) {
                                    matches = true;
                                    break;
                                }
                            } else if pattern.starts_with('*') {
                                if file_name.ends_with(&pattern_str) {
                                    matches = true;
                                    break;
                                }
                            } else if pattern.ends_with('*') && file_name.starts_with(&pattern_str)
                            {
                                matches = true;
                                break;
                            }
                        }

                        if !matches {
                            continue;
                        }

                        // Collect file metadata
                        let modified = metadata
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);

                        let permissions = format!("{:o}", metadata.permissions().mode() & 0o777);

                        // Copy file to staging directory (0600; a second
                        // file of the same name keeps both)
                        let mut dest_path = format!("{staging_dir}/{file_name}");
                        if Path::new(&dest_path).exists() {
                            dest_path = format!("{staging_dir}/{}_{file_name}", collected_files.len());
                        }
                        if stage_file(&mut run, &path, &dest_path, max_file_size).is_ok() {
                            info!("Collected: {} ({} bytes)", crate::logger::one_line(&path.to_string_lossy()), metadata.len());

                            collection_metadata.push(serde_json::json!({
                                "original_path": path.to_string_lossy(),
                                "file_name": file_name,
                                "size_bytes": metadata.len(),
                                "modified_timestamp": modified,
                                "permissions": permissions,
                                "copied_to": dest_path,
                            }));

                            collected_files.push(dest_path);
                            total_size += metadata.len();
                        }
                    }
                }

                if collected_files.len() >= max_files {
                    break;
                }
            }

            info!(
                "Collected {} files ({} bytes total)",
                collected_files.len(),
                total_size
            );

            // Phase 2: Create tar archive
            info!("Phase 2: Creating tar.gz archive...");

            let mut archive_status = "no files to archive".to_string();
            if !collected_files.is_empty() {
                match archive_staging(&mut run, &staging_dir).await {
                    Ok(archive) => {
                        info!("Archive created successfully: {archive}");
                        if let Ok(archive_metadata) = fs::metadata(&archive) {
                            info!("Archive size: {} bytes", archive_metadata.len());
                        }
                        archive_status = format!("archive {archive} created");
                    }
                    Err(e) => {
                        warn!("tar command failed: {e}");
                        archive_status = format!("archive step failed: {e}");
                    }
                }
            }

            // Phase 3: Generate comprehensive collection report
            info!("Phase 3: Generating collection report...");

            let report = serde_json::json!({
                "technique_id": "T1119",
                "technique_name": "Automated Collection",
                "session_id": session_id,
                "timestamp": chrono::Local::now().to_rfc3339(),
                "collection_summary": {
                    "total_files_collected": collected_files.len(),
                    "total_size_bytes": total_size,
                    "max_files_limit": max_files,
                    "max_file_size_limit": max_file_size,
                    "search_directories": search_dirs,
                    "target_patterns": target_patterns,
                },
                "staging_directory": staging_dir,
                "archive_path": t1119_archive_path(&staging_dir),
                "collected_files": collection_metadata,
            });

            let mut report_file = run.create(&output_report)?;

            report_file
                .write_all(
                    serde_json::to_string_pretty(&report)
                        .unwrap_or_else(|_| "{}".to_string())
                        .as_bytes(),
                )
                .map_err(|e| format!("Failed to write report: {e}"))?;

            info!("Collection report saved to: {output_report}");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "Successfully collected {} files ({} bytes) into staging directory; {}. Report generated.",
                    collected_files.len(),
                    total_size,
                    archive_status
                ),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Starting cleanup of automated collection artifacts...");
            remove_artifacts(artifacts)?;
            info!("Automated collection cleanup completed");
            Ok(())
        })
    }
}

#[cfg(test)]
mod val110_tests {
    use super::*;

    #[test]
    fn the_archive_is_outside_the_tree_it_archives_and_tar_succeeds() {
        let temp = tempfile::tempdir().unwrap();
        let staging = temp.path().join("signalbench_collection_x");
        fs::create_dir(&staging).unwrap();
        fs::write(staging.join("id_rsa"), vec![b'k'; 200_000]).unwrap();
        let staging = staging.to_str().unwrap();
        let archive = t1119_archive_path(staging);
        assert!(!archive.starts_with(&format!("{staging}/")), "{archive}");
        let out = crate::utils::subprocess::StdCommand::new("tar")
            .args(["czf", &archive, "-C", staging, "."])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    }

    /// The description, here and in the JSON and TECHNIQUES.md copied to the
    /// public repository, claimed a recursive search of every home.
    #[test]
    fn the_description_is_what_the_technique_does() {
        let json: serde_json::Value =
            serde_json::from_str(include_str!("../../docs/attack-scenarios.json")).unwrap();
        let entry = json["scenarios"].as_array().unwrap().iter().find(|e| e["techniqueId"] == "T1119").unwrap();
        let docs = include_str!("../../docs/TECHNIQUES.md");
        let section = docs.split("### T1119 - ").nth(1).unwrap().split("\n## ").next().unwrap();
        let description = AutomatedCollection {}.info().description;
        for said in [description.as_str(), entry["fullDescription"].as_str().unwrap(), section] {
            for wrong in ["ecursive", "/home/", "ALL matching", "owners", "MD5"] {
                assert!(!said.contains(wrong), "{wrong}: {said}");
            }
            for place in ["$HOME", "/.ssh", "/tmp", "/var/log", "/opt", "/etc", "/root/.ssh"] {
                assert!(said.contains(place), "{place}: {said}");
            }
        }
        assert!(!entry["description"].as_str().unwrap().contains("ecursive"));
    }

    /// rc safety S7: the archive of /etc/shadow and root's keys was 0644 in
    /// /tmp.  Its directory, the copies and the archive are owner-only from
    /// the moment they exist.
    #[tokio::test]
    async fn the_staged_copies_and_the_archive_are_owner_only() {
        let temp = tempfile::tempdir().unwrap();
        let shadow = temp.path().join("shadow");
        fs::write(&shadow, "root:$6$hash:1::::::\n").unwrap();
        fs::set_permissions(&shadow, fs::Permissions::from_mode(0o644)).unwrap();
        let mut run = RunFiles::new();
        let dir = run.dir(None, temp.path().join("signalbench_collection").to_str().unwrap()).unwrap();
        let staging = run.dir(Some(&format!("{dir}/staging")), "/tmp/x").unwrap();
        stage_file(&mut run, &shadow, &format!("{staging}/shadow"), 1000).unwrap();
        let archive = archive_staging(&mut run, &staging).await.unwrap();
        let mode = |p: &str| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&staging)), (0o700, 0o700));
        assert_eq!((mode(&format!("{staging}/shadow")), mode(&archive)), (0o600, 0o600));
        assert!(archive.starts_with(&format!("{dir}/")), "{archive}");
        // a FIFO another user left in /tmp does not hold the run
        let fifo = temp.path().join("x.key");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o666) }, 0);
        assert!(stage_file(&mut run, &fifo, &format!("{staging}/x.key"), 1000).is_err());
    }
}
