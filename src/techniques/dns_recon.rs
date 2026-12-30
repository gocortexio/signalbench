// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - DNS Reconnaissance Technique
// DNS Reconnaissance Test (T1016 - System Network Configuration Discovery)
//
// This module implements DNS reconnaissance or enumeration via DNSRecon
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

use crate::config::TechniqueConfig;
use crate::techniques::{
    AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, SimulationResult, Technique, TechniqueParameter,
};
use async_trait::async_trait;
use log::info;
use std::io::Write;
use std::time::Duration;
use crate::utils::bounded::Command;
use crate::utils::run_files::{param, remove_artifacts, RunFiles};

const DEFAULT_DIR: &str = "/tmp/signalbench_dnsrecon";

// ======================================
// T1016 - DNS Reconnaissance via DNSRecon
// ======================================
pub struct DNSReconTest {}

#[async_trait]
impl AttackTechnique for DNSReconTest {
    fn info(&self) -> Technique {
        Technique {
            id: "T1016".to_string(),
            name: "DNS reconnaissance or enumeration via DNSRecon".to_string(),
            description: "Generates telemetry for DNS reconnaissance and enumeration activities"
                .to_string(),
            category: "DISCOVERY".to_string(),
            detection: "Monitor for DNS queries to multiple subdomains in short succession"
                .to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
            parameters: vec![
                TechniqueParameter {
                    name: "domain".to_string(),
                    description: "Target domain to perform reconnaissance on".to_string(),
                    required: false,
                    default: Some("simonsigre.com".to_string()),
                },
                TechniqueParameter {
                    name: "output_dir".to_string(),
                    description: "Directory for the script and its log. Default: a new private directory, /tmp/signalbench_dnsrecon_<random>. A directory you name is created (0700), or, if it exists, must be yours and not writable by anyone else".to_string(),
                    required: false,
                    default: Some(DEFAULT_DIR.to_string()),
                },
            ],
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        let requested_dir = param(config, "output_dir");

        let domain = config
            .parameters
            .get("domain")
            .unwrap_or(&"simonsigre.com".to_string())
            .clone();

        Box::pin(async move {
            // Create a benign Python script for DNS reconnaissance
            let script_content = format!(
                r#"#!/usr/bin/env python3
# SIGNALBENCH - DNS Reconnaissance Technique
# DNS Reconnaissance Script
# This is a benign simulation of DNS reconnaissance tools like DNSRecon

import sys
import socket
import argparse
import time
import datetime

def banner():
    print("=" * 70)
    print("SignalBench DNS Reconnaissance")
    print("Benign DNS reconnaissance simulation for EDR testing")
    print("Developed by GoCortex.io")
    print("=" * 70)
    print()

def get_ip_address(domain):
    try:
        return socket.gethostbyname(domain)
    except Exception as e:
        return f"Error: {{e}}"

def resolve_hostnames(domain):
    print(f"[*] Starting DNS reconnaissance for {{domain}}")
    print(f"[*] Time: {{datetime.datetime.now()}}")
    print()
    
    # Basic DNS resolution
    print(f"[+] Basic DNS resolution for {{domain}}")
    ip = get_ip_address(domain)
    print(f"    {{domain}} -> {{ip}}")
    print()
    
    # Common subdomain check (simulation only)
    print(f"[+] Common subdomain check for {{domain}}")
    for subdomain in ['www', 'mail', 'api', 'admin', 'blog']:
        full_domain = f"{{subdomain}}.{{domain}}"
        print(f"    [*] Checking {{full_domain}}...")
        time.sleep(0.2)  # Add realistic delay
        
        try:
            ip = socket.gethostbyname(full_domain)
            print(f"    [+] {{full_domain}} -> {{ip}}")
        except:
            print(f"    [-] Could not resolve {{full_domain}}")
    
    print()
    print("[+] DNS reconnaissance simulation complete")
    print("=" * 70)

if __name__ == "__main__":
    banner()
    
    parser = argparse.ArgumentParser(description="SignalBench DNS Reconnaissance")
    parser.add_argument("--domain", type=str, default="{domain}", help="Target domain")
    args = parser.parse_args()
    
    resolve_hostnames(args.domain)
"#
            );

            if dry_run {
                let dir = requested_dir.unwrap_or_else(|| format!("{DEFAULT_DIR}_<random>"));
                let script_file = format!("{dir}/signalbench-dnsrecon.py");
                info!("[DRY RUN] Would create DNS reconnaissance script at {script_file}");
                info!("[DRY RUN] Would execute DNS reconnaissance against domain {domain}");

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would perform DNS reconnaissance".to_string(),
                    artifacts: vec![script_file],
                    cleanup_required: false,
                });
            }

            // The directory is this run's own (another local user could have
            // made /tmp/signalbench_dnsrecon first, with an argparse.py in it
            // for root's python to import), and everything made here goes
            // again if the run ends in an error.
            let mut run = RunFiles::new();
            let output_dir = run.dir(requested_dir.as_deref(), DEFAULT_DIR)?;
            let script_file = format!("{output_dir}/signalbench-dnsrecon.py");
            info!("Creating DNS reconnaissance script at {script_file}");
            run.script(&script_file, &script_content)?;

            // Execute the script
            info!("Executing DNS reconnaissance script against domain {domain}");

            // -I: no import from the script's directory, the environment or
            // the user's site-packages
            let output = Command::new("python3")
                .arg("-I")
                .arg(&script_file)
                .arg("--domain")
                .arg(&domain)
                .limit(Duration::from_secs(90))
                .output()
                .await
                .map_err(|e| format!("Failed to execute script: {e}"))?;

            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);

            // Save the output to a log file
            let log_file = format!("{output_dir}/dnsrecon_log.txt");
            let mut log = run.create(&log_file)?;

            writeln!(log, "=== DNSRecon Simulation Log ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            writeln!(log, "Domain: {domain}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            writeln!(log, "=== STDOUT ===\n{stdout}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            writeln!(log, "=== STDERR ===\n{stderr}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: format!(
                    "Successfully performed DNS reconnaissance simulation against {domain} (script and log in {output_dir})"
                ),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { remove_artifacts(artifacts) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// val110 net-08: a dry run created /tmp/signalbench_dnsrecon.
    #[tokio::test]
    async fn a_dry_run_writes_nothing() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("signalbench_dnsrecon");
        let mut parameters = HashMap::new();
        parameters.insert("output_dir".to_string(), dir.to_string_lossy().into_owned());
        let config = TechniqueConfig {
            parameters,
            ..Default::default()
        };
        let r = DNSReconTest {}.execute(&config, true).await.unwrap();
        assert!(r.success);
        assert!(!dir.exists(), "dry run left {}", dir.display());
    }

    /// rc safety S4: root ran python3 on a script in /tmp/signalbench_dnsrecon
    /// whoever had made it: an argparse.py planted there ran as root.
    #[tokio::test]
    async fn a_planted_module_is_never_imported() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("signalbench_dnsrecon");
        std::fs::create_dir(&dir).unwrap();
        let ran = temp.path().join("ran");
        std::fs::write(
            dir.join("argparse.py"),
            format!("open({:?}, 'w').close()\nraise SystemExit(0)\n", ran.to_str().unwrap()),
        )
        .unwrap();
        let config = |dir: &std::path::Path| TechniqueConfig {
            parameters: HashMap::from([
                ("output_dir".to_string(), dir.to_string_lossy().into_owned()),
                ("domain".to_string(), "invalid".to_string()),
            ]),
            ..Default::default()
        };
        // a directory others can write to is refused, and nothing runs
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = DNSReconTest {}.execute(&config(&dir), false).await.unwrap_err();
        assert!(e.contains("directory refused"), "{e}");
        // even in a directory of the caller's own, python imports nothing from it
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = DNSReconTest {}.execute(&config(&dir), false).await.unwrap();
        assert!(!ran.exists(), "the planted argparse.py ran");
        DNSReconTest {}.cleanup(&r.artifacts).await.unwrap();
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, ["argparse.py"], "only what the run made is removed");
    }
}
