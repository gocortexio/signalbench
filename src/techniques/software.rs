// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SOFTWARE category: Simulations of known malware families from MITRE ATT&CK
// EXPERIMENTAL: These implementations represent research-grade malware behaviour simulations
// designed to match YARA signatures and documented techniques for security analytics research

use crate::config::TechniqueConfig;
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::utils::bounded::Command;
use crate::utils::run_files::{
    private_file, private_run_dir, remove_artifacts, undo_failed_run, write_private,
};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use async_trait::async_trait;
use log::info;
use std::time::Duration;

// Embed the compiled pacemaker helper binary
static PACEMAKER_BINARY: &[u8] = include_bytes!("../../embedded_binaries/pacemaker_helper");

pub struct S1109Pacemaker;

#[async_trait]
impl AttackTechnique for S1109Pacemaker {
    fn info(&self) -> Technique {
        Technique {
            id: "S1109".to_string(),
            name: "PACEMAKER".to_string(),
            description: "Deploys PACEMAKER credential stealer simulation that matches YARA signatures and creates credential harvesting artifacts. This benign simulation mimics the memory-reading credential stealer used in APT attacks against Pulse Secure VPN appliances.".to_string(),
            category: "software".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "timeout".to_string(),
                    description: "Timeout in seconds for memread simulation".to_string(),
                    required: false,
                    default: Some("3".to_string()),
                },
                TechniqueParameter {
                    name: "memory_size".to_string(),
                    description: "Memory read size in MB".to_string(),
                    required: false,
                    default: Some("16".to_string()),
                },
                TechniqueParameter {
                    name: "scan_interval".to_string(),
                    description: "Memory scan interval in seconds".to_string(),
                    required: false,
                    default: Some("2".to_string()),
                },
            ],
            detection: "YARA signatures (FE_APT_Trojan_Linux_PACEMAKER), credential file creation in /tmp/ds*.statementcounters, suspicious process execution patterns".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let work_base = "/tmp/signalbench_sim-pacemaker";

            let timeout = config
                .parameters
                .get("timeout")
                .unwrap_or(&"3".to_string())
                .clone();

            let memory_size = config
                .parameters
                .get("memory_size")
                .unwrap_or(&"16".to_string())
                .clone();

            let scan_interval = config
                .parameters
                .get("scan_interval")
                .unwrap_or(&"2".to_string())
                .clone();

            let cred_files = PACEMAKER_CRED_FILES;

            if dry_run {
                let binary_path = format!("{work_base}_<random>/signalbench_sim-pacemaker");
                let launcher_path = format!("{work_base}_<random>/signalbench_sim-pacemaker-launcher.sh");
                let message = format!(
                    "[DRY RUN] Would perform the following actions:\n\
                    1. Extract embedded PACEMAKER binary ({} bytes) to: {}\n\
                    2. Make binary executable (chmod +x)\n\
                    3. Create launcher script: {}\n\
                    4. Execute: {} -t {} -m {} -s {}\n\
                    5. Create credential files:\n   - {}\n   - {}\n   - {}\n\
                    \nNote: This simulation contains YARA signatures matching FE_APT_Trojan_Linux_PACEMAKER",
                    PACEMAKER_BINARY.len(),
                    binary_path, launcher_path,
                    binary_path, timeout, memory_size, scan_interval,
                    cred_files[0], cred_files[1], cred_files[2]
                );

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message,
                    artifacts: vec![
                        binary_path,
                        launcher_path,
                        cred_files[0].to_string(),
                        cred_files[1].to_string(),
                        cred_files[2].to_string(),
                    ],
                    cleanup_required: false,
                });
            }

            let mut artifacts = Vec::new();
            let run = [timeout.as_str(), memory_size.as_str(), scan_interval.as_str()];
            let (binary_path, launcher_path) = match deploy(work_base, &cred_files, run, &mut artifacts).await {
                Ok(paths) => paths,
                Err(e) => return Err(undo_failed_run(self, &artifacts, e).await),
            };

            // Verify credential files were created (the helper filled the
            // empty ones deploy made)
            let created_files: Vec<&str> = cred_files
                .into_iter()
                .filter(|f| std::fs::metadata(f).is_ok_and(|m| m.len() > 0))
                .collect();

            info!("PACEMAKER simulation completed successfully");

            let message = format!(
                "Successfully deployed PACEMAKER simulation\n\
                \nCreated artifacts:\n  - {} (ELF binary with YARA signatures)\n  - {} (launcher script)\n  - {} credential file(s)\n\
                \nBehaviour simulated:\n  - Memory credential scraping (memread -t {} -m {} -s {})\n  - Credential exfiltration to /tmp/signalbench_sim_ds*.statementcounters files\n\
                \nYARA detection:\n  - Matches FE_APT_Trojan_Linux_PACEMAKER rule\n  - Contains signature strings: /proc/%%d/mem, /proc/%%s/maps, etc.\n  - Contains credential format: Name:%%s || Pwd:%%s || AuthNum:%%s",
                binary_path, launcher_path, created_files.len(),
                timeout, memory_size, scan_interval
            );

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message,
                artifacts,
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Cleaning up PACEMAKER simulation artifacts");

            remove_artifacts(artifacts)
        })
    }
}

/// Where the helper writes its simulated credential files: paths compiled
/// into it (helpers/pacemaker), opened with a plain create.
const PACEMAKER_CRED_FILES: [&str; 3] = [
    "/tmp/signalbench_sim_dsactiveuser.statementcounters",
    "/tmp/signalbench_sim_dsstartssh.statementcounters",
    "/tmp/signalbench_sim_dsserver-check.statementcounters",
];

/// Make the credential files the helper will open, empty and 0600: a link
/// or file someone else left at one of those fixed paths would have the
/// helper, run as root, write over whatever it names.  When one is there the
/// helper is not run.  Once made they are ours: /tmp is sticky.
fn claim_cred_files(files: &[&str], artifacts: &mut Vec<String>) -> Result<(), String> {
    for file in files {
        private_file(file).map_err(|e| {
            format!("PACEMAKER not run: its credential file path is taken: {e}")
        })?;
        artifacts.push(file.to_string());
    }
    Ok(())
}

/// Unpack the helper and its launcher into a private directory and run it
/// with `[timeout, memory, interval]`.  Returns the two paths.
async fn deploy(
    work_base: &str,
    cred_files: &[&str],
    [timeout, memory_size, scan_interval]: [&str; 3],
    artifacts: &mut Vec<String>,
) -> Result<(String, String), String> {
    use std::os::unix::fs::PermissionsExt;
    // The helper sleeps for `timeout` seconds; not longer than this.
    let seconds: u64 = timeout
        .parse()
        .ok()
        .filter(|s| *s <= 300)
        .ok_or("timeout must be a whole number of seconds, at most 300")?;
    claim_cred_files(cred_files, artifacts)?;

    info!("Extracting embedded PACEMAKER simulation binary ({} bytes)", PACEMAKER_BINARY.len());
    let dir = private_run_dir(work_base)?;
    artifacts.push(dir.clone());
    let binary_path = format!("{dir}/signalbench_sim-pacemaker");
    let launcher_path = format!("{dir}/signalbench_sim-pacemaker-launcher.sh");
    let executable = |path: &str, bytes: &[u8]| {
        write_private(path, bytes)
            .and_then(|()| std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)))
            .map_err(|e| format!("Failed to create {path}: {e}"))
    };
    executable(&binary_path, PACEMAKER_BINARY)?;

    // Read the binary via cat to trigger content/bytecode scanning before execution
    match Command::new("cat").arg(&binary_path).output().await {
        Ok(out) => info!("PACEMAKER binary cat: ok ({} bytes read)", out.stdout.len()),
        Err(e) => info!("PACEMAKER binary cat failed: {e}"),
    }

    info!("Creating PACEMAKER launcher script");
    let launcher_script = format!(
        "#!/bin/bash\n\
        # SignalBench simulation of PACEMAKER launcher\n\
        # Based on Mandiant report: SHA256 4c5555955b2e6dc55f52b0c1a3326f3d07b325b112060329c503b294208960ec\n\
        {binary_path} -t $1 -m 16 -s 2 &\n"
    );
    executable(&launcher_path, launcher_script.as_bytes())?;

    info!("Executing PACEMAKER simulation (timeout: {timeout}s, memory: {memory_size}MB, interval: {scan_interval}s)");
    // Execute the binary with parameters matching Mandiant report
    let output = Command::new(&binary_path)
        .args(["-t", timeout, "-m", memory_size, "-s", scan_interval])
        .limit(Duration::from_secs(seconds + 30))
        .output()
        .await
        .map_err(|e| format!("Failed to execute PACEMAKER binary: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "PACEMAKER execution failed with exit code: {}",
            output.status.code().unwrap_or(-1)
        ));
    }
    Ok((binary_path, launcher_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    /// The helper opens its three fixed /tmp paths with a plain create: a
    /// link planted at one had root write over its target.
    #[test]
    fn the_credential_files_are_ours_before_the_helper_runs() {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n).to_string_lossy().into_owned();
        let (a, b) = (p("a.statementcounters"), p("b.statementcounters"));
        let mut artifacts = vec![];
        claim_cred_files(&[&a, &b], &mut artifacts).unwrap();
        assert_eq!(artifacts, [a.clone(), b.clone()]);
        assert_eq!(std::fs::metadata(&a).unwrap().mode() & 0o777, 0o600);
        // a planted link: refused, its target untouched, and what was
        // claimed before it is in the artifacts for the undo
        std::fs::write(p("target"), b"keep").unwrap();
        std::fs::remove_file(&b).unwrap();
        symlink(p("target"), &b).unwrap();
        let mut artifacts = vec![];
        let e = claim_cred_files(&[&a, &b], &mut artifacts).unwrap_err();
        assert!(e.contains("not run") && artifacts == [a], "{e}");
        assert_eq!(std::fs::read(p("target")).unwrap(), b"keep");
        assert_eq!(PACEMAKER_CRED_FILES.len(), 3);
        let helper = include_str!("../../helpers/pacemaker/src/main.rs");
        for f in PACEMAKER_CRED_FILES {
            assert!(helper.contains(f), "{f} is not the helper's path");
        }
    }
}
