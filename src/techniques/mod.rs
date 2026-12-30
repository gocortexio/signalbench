// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SIGNALBENCH - Technique Modules
// Techniques module configuration
//
// This module organises attack techniques according to the MITRE ATT&CK framework
// Developed by Simon Sigre (simon@gocortex.io)
// Part of the GoCortex.io platform for security testing and validation

pub mod accounts;
pub mod bpfdoor;
pub mod collection;
pub mod command_and_control;
pub mod command_interpreter;
pub mod container_escape;
pub mod credential_access;
pub mod defense_evasion;
pub mod discovery;
pub mod dns_recon;
pub mod dnscat_c2;
pub mod execution;
pub mod gtfobins;
pub mod ics;
pub mod impact;
pub mod kernel_exploits;
pub mod lateral_movement;
pub mod malware_check_ins;
pub mod network;
pub mod persistence;
pub mod persistence_system_process;
pub mod privilege_escalation;
pub mod protocol_lateral_movement;
pub mod rdp;
pub mod rfb_client;
pub mod sharepoint_exfil;
pub mod software;
pub mod validation;

use crate::config::TechniqueConfig;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// The MITRE ATT&CK matrix a technique belongs to.
///
/// Stated by every technique, never inferred from its ID: ATT&CK for ICS
/// numbers most of its techniques T08xx but also has T1691-T1695 and T1701,
/// and its tactic names (collection, discovery, privilege_escalation ...)
/// overlap Enterprise's.  Serialised lowercase ("enterprise" | "ics"); a
/// `Technique` from a peer that predates the field reads as Enterprise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Matrix {
    #[default]
    Enterprise,
    Ics,
}

impl Matrix {
    /// Both matrices, in the order `list` prints them.
    pub const ALL: [Matrix; 2] = [Matrix::Enterprise, Matrix::Ics];

    pub fn as_str(self) -> &'static str {
        match self {
            Matrix::Enterprise => "enterprise",
            Matrix::Ics => "ics",
        }
    }

    /// The section heading `list` and `voltron list` print for this matrix.
    pub fn heading(self) -> &'static str {
        match self {
            Matrix::Enterprise => "MITRE ATT&CK ENTERPRISE",
            Matrix::Ics => "MITRE ATT&CK FOR ICS",
        }
    }
}

impl fmt::Display for Matrix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which matrix (or both) a command asks for: `--matrix enterprise|ics|all`.
///
/// Defaults differ by command so that every selection made before 1.10.0 is
/// unchanged: `category` (and ALL_CAPS) default to Enterprise; `list` to All;
/// `run` to All, which looks Enterprise up first (see `find_technique_index`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MatrixSelection {
    Enterprise,
    Ics,
    All,
}

impl MatrixSelection {
    pub fn includes(self, matrix: Matrix) -> bool {
        match self {
            MatrixSelection::Enterprise => matrix == Matrix::Enterprise,
            MatrixSelection::Ics => matrix == Matrix::Ics,
            MatrixSelection::All => true,
        }
    }

    /// The matrices a lookup searches, in order: Enterprise always first.
    pub fn search_order(self) -> &'static [Matrix] {
        match self {
            MatrixSelection::Enterprise => &[Matrix::Enterprise],
            MatrixSelection::Ics => &[Matrix::Ics],
            MatrixSelection::All => &Matrix::ALL,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MatrixSelection::Enterprise => "enterprise",
            MatrixSelection::Ics => "ics",
            MatrixSelection::All => "all",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Technique {
    pub id: String,                          // MITRE ATT&CK ID (e.g., T1547.001)
    pub name: String,                        // Human-readable name
    pub description: String,                 // Brief description
    pub category: String,                    // Attack category
    pub parameters: Vec<TechniqueParameter>, // Parameters needed for this technique
    pub detection: String,                   // How this technique can be detected
    pub cleanup_support: bool,               // Whether this technique supports cleanup
    pub platforms: Vec<String>,              // Supported platforms (e.g., ["Linux"])
    pub permissions: Vec<String>,            // Required permissions (e.g., ["root"])
    #[serde(default)]
    pub voltron_only: bool, // Whether this technique can only run in Voltron mode
    #[serde(default)]
    pub matrix: Matrix, // ATT&CK matrix: Enterprise or ICS (absent = Enterprise)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechniqueParameter {
    pub name: String,            // Parameter name
    pub description: String,     // Parameter description
    pub required: bool,          // Whether this parameter is required
    pub default: Option<String>, // Default value, if any
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    pub technique_id: String,
    pub success: bool,
    pub message: String,
    pub artifacts: Vec<String>,
    pub cleanup_required: bool,
}

impl fmt::Display for Technique {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}| {}", self.id, self.name)
    }
}

// Define a type alias for our async function return types to make the code cleaner
pub type ExecuteFuture<'a> =
    Pin<Box<dyn Future<Output = Result<SimulationResult, String>> + Send + 'a>>;
pub type CleanupFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

#[async_trait]
pub trait AttackTechnique: Send + Sync {
    /// Returns the technique information
    fn info(&self) -> Technique;

    /// External binaries without which this technique produces essentially no
    /// signal AND for which it has no native/shell fallback.
    ///
    /// Only HARD, all-or-nothing dependencies belong here (e.g. `gcc` for a
    /// compile-and-run exploit). The runner pre-checks these and reports the
    /// technique as SKIPPED — naming the missing package — instead of a
    /// misleading FAILED, unless `--force` is set. Techniques that degrade
    /// per-section, or that fall back to a native/shell implementation, must
    /// NOT list their tools here.
    fn required_tools(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Executes the technique with the given configuration.
    ///
    /// An Err after a change undoes the change first.  Should it not (or
    /// should the run be cut off), the runner calls `cleanup` with what
    /// `safety::run_record` noted: every directory and file the private
    /// helpers made, and what execute itself noted with
    /// `run_record::register`.
    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a>;

    /// Cleans up any artifacts created by the technique.  After a run with
    /// no result it may be given only part of what a result would list, and
    /// something undone already: neither is an error.
    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a>;

    /// True when `cleanup` runs in `utils::subprocess::cleanup_scope`, so
    /// the commands it starts survive a Ctrl-C aimed at signalbench (val110
    /// G-1).  Only the registry's wrapper says so; every registered
    /// technique has it (`every_registered_cleanup_runs_detached`).
    #[allow(dead_code)] // read by that test
    fn cleanup_children_detached(&self) -> bool {
        false
    }
}

/// The registry's wrapper round every technique: its cleanup runs in a
/// cleanup scope, so a group SIGINT (a terminal's Ctrl-C, `timeout -s INT`)
/// that lands while it runs `userdel`, `crontab`, `umount` ... does not kill
/// that child (val110 G-1).  Everything else is the technique's own.
struct DetachedCleanup(Box<dyn AttackTechnique>);

#[async_trait]
impl AttackTechnique for DetachedCleanup {
    fn info(&self) -> Technique {
        self.0.info()
    }

    fn required_tools(&self) -> Vec<&'static str> {
        self.0.required_tools()
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        self.0.execute(config, dry_run)
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(crate::utils::subprocess::cleanup_scope(
            self.0.cleanup(artifacts),
        ))
    }

    fn cleanup_children_detached(&self) -> bool {
        true
    }
}

/// Wrap a technique for the registry (see `DetachedCleanup`).
pub fn detach_cleanup(technique: Box<dyn AttackTechnique>) -> Box<dyn AttackTechnique> {
    Box::new(DetachedCleanup(technique))
}

/// Every technique the simulator offers: the Enterprise techniques, then the
/// ATT&CK-for-ICS techniques of `ics::techniques()` -- the only place an ICS
/// technique can be registered (tests/ics_target_safety.rs pins the split).
/// Both lists go through `detach_cleanup` here, so no technique of either
/// matrix can be handed out without it.
pub fn get_all_techniques() -> Vec<Box<dyn AttackTechnique>> {
    let mut techniques = enterprise_techniques();
    techniques.extend(ics::techniques());
    techniques.into_iter().map(detach_cleanup).collect()
}

/// The MITRE ATT&CK Enterprise techniques, in registry order, each through
/// `validation::wrap` (which selects by ID, so it is applied to this list only).
pub fn enterprise_techniques() -> Vec<Box<dyn AttackTechnique>> {
    let techniques: Vec<Box<dyn AttackTechnique>> = vec![
        // Persistence techniques
        Box::new(persistence::StartupFolder {}),
        Box::new(persistence::CronJob {}),
        Box::new(persistence::WebShellDeployment {}),
        Box::new(persistence::AccountManipulation {}),
        // Privilege escalation techniques
        Box::new(privilege_escalation::SudoersModification {}),
        Box::new(privilege_escalation::SuidBinary {}),
        Box::new(privilege_escalation::LocalAccountCreation {}),
        Box::new(privilege_escalation::PrivilegeEscalationExploit {}),
        Box::new(privilege_escalation::SudoUnsignedIntegerEscalation {}),
        Box::new(gtfobins::GtfobinsProbe {}),
        Box::new(gtfobins::LolbinAbuseExecution {}),
        Box::new(kernel_exploits::NftablesExploit {}),
        Box::new(kernel_exploits::PosixCpuTimerRace {}),
        Box::new(kernel_exploits::Ext4XattrUnderflow {}),
        Box::new(kernel_exploits::CopyFail {}),
        // Container escape techniques (T1611)
        Box::new(container_escape::DockerSocketEscape {}),
        Box::new(container_escape::PrivilegedContainerEscape {}),
        Box::new(container_escape::SensitiveMountEscape {}),
        Box::new(container_escape::CgroupReleaseAgentEscape {}),
        Box::new(container_escape::KernelModuleEscape {}),
        Box::new(container_escape::ContainerReconnaissance {}),
        Box::new(container_escape::HostPidNamespaceEscape {}),
        Box::new(container_escape::SuidPrivilegeEscape {}),
        Box::new(container_escape::AdvancedContainerBreakout {}),
        Box::new(container_escape::RuntimeCveCheck {}),
        Box::new(container_escape::NamespaceEscapeDetection {}),
        Box::new(container_escape::RunCMaskedPathEscape {}),
        Box::new(container_escape::RunCConsoleEscape {}),
        Box::new(container_escape::RunCProcfsEscape {}),
        // Defense evasion techniques
        Box::new(defense_evasion::DisableAuditLogs {}),
        Box::new(defense_evasion::ClearBashHistory {}),
        Box::new(defense_evasion::ModifyEnvironmentVariable {}),
        Box::new(defense_evasion::MasqueradingAsCrond {}),
        Box::new(defense_evasion::FileDeletion {}),
        Box::new(defense_evasion::ProcessMasquerading {}),
        Box::new(defense_evasion::SelfDeletingBinary {}),
        Box::new(defense_evasion::DisableSecurityTools {}),
        Box::new(defense_evasion::ReflectiveCodeLoading {}),
        Box::new(defense_evasion::IoUringEvasion {}),
        // Credential access techniques
        Box::new(credential_access::MemoryDumping {}),
        Box::new(credential_access::KeyloggerSimulation {}),
        Box::new(credential_access::CredentialsInFiles {}),
        Box::new(credential_access::ProcFilesystemCredentialDumping {}),
        Box::new(credential_access::SSHBruteForce {}),
        Box::new(credential_access::EtcPasswdShadow {}),
        Box::new(credential_access::PamBackdoor {}),
        // Discovery techniques
        Box::new(discovery::SystemInformationDiscovery {}),
        Box::new(discovery::NetworkDiscovery {}),
        Box::new(discovery::NetworkConnectionsDiscovery {}),
        Box::new(network::NetworkScanCommon {}),
        Box::new(network::NetworkScanHighValue {}),
        // Lateral movement techniques
        Box::new(lateral_movement::SshLateralMovement {}),
        Box::new(lateral_movement::VncLateralMovement {}),
        Box::new(protocol_lateral_movement::VncProtoLateralMovement {}),
        Box::new(protocol_lateral_movement::SshProtoLateralMovement {}),
        Box::new(rdp::RdpLateralMovement {}),
        // Execution techniques
        Box::new(execution::CommandLineInterface {}),
        Box::new(execution::ScriptExecution {}),
        Box::new(execution::UncommonRemoteShellCommands {}),
        // Exfiltration techniques
        Box::new(network::ExfiltrationOverAlternativeProtocol {}),
        Box::new(sharepoint_exfil::SharePointExfil {}),
        // Command and Control techniques
        Box::new(network::NonApplicationLayerProtocol {}),
        Box::new(command_and_control::IngressToolTransfer {}),
        Box::new(command_and_control::TrafficSignaling {}),
        Box::new(command_and_control::SuspiciousGitHubToolTransfer {}),
        Box::new(command_and_control::SuspiciousDomainsHttp {}),
        Box::new(command_and_control::SuspiciousDomainsStratum {}),
        Box::new(command_and_control::SuspiciousDomainsAsyncRat {}),
        Box::new(command_and_control::SuspiciousDomainsDns {}),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::HAVEX)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::STUXNET)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::BLACKENERGY)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::TELEBOTS)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::DRAGONFLY)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::VPNFILTER)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::VOLTTYPHOON)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::KAPEKA)),
        Box::new(malware_check_ins::MalwareCheckIn(&malware_check_ins::HADES)),
        Box::new(command_and_control::SuspiciousDomainsSoftEther {}),
        // Advanced Command Interpreter
        Box::new(command_interpreter::AdvancedCommandExecution {}),
        // System Process Persistence
        Box::new(persistence_system_process::CreateOrModifySystemProcess {}),
        // DNS reconnaissance via DNSRecon
        Box::new(dns_recon::DNSReconTest {}),
        // Possible C2 via dnscat2
        Box::new(dnscat_c2::DnscatC2Test {}),
        // Software simulations
        Box::new(software::S1109Pacemaker {}),
        Box::new(bpfdoor::S1161BpfDoor {}),
        // Collection techniques
        Box::new(collection::AutomatedCollection {}),
        // Impact techniques
        Box::new(impact::ResourceHijacking {}),
        Box::new(impact::InhibitRecovery {}),
        Box::new(impact::RansomwareSimulation {}),
    ];
    // Then those whose traffic a controller would obey, which go through the
    // ICS target guard: defined and fenced with the ICS ones.
    techniques.into_iter().map(validation::wrap).chain(ics::guarded_enterprise()).collect()
}

/// Index of the technique `query` names in `infos`, searching the matrices
/// `selection` asks for in order (Enterprise first) and, within each matrix,
/// by the two rules SignalBench has always used:
///
///   1. an exact name, case-insensitive, with '_' read as ' ';
///   2. an exact ID, case-insensitive, or the name slugified (' ' -> '_').
///
/// Because the Enterprise registry is searched first by exactly those rules,
/// adding ICS techniques can never change what an existing selection resolves
/// to: an ICS technique whose name or ID an Enterprise technique also has
/// ("Automated Collection", "Exploitation for Privilege Escalation") is
/// reached only with `--matrix ics`.  Duplicate IDs inside one matrix (T1016,
/// T1059 in Enterprise) resolve to the first registered, as before.
pub fn find_technique_index(
    infos: &[Technique],
    query: &str,
    selection: MatrixSelection,
) -> Option<usize> {
    let wanted = query.to_lowercase();
    let wanted_name = wanted.replace('_', " ");
    for &matrix in selection.search_order() {
        let by_name = infos
            .iter()
            .position(|t| t.matrix == matrix && t.name.to_lowercase() == wanted_name);
        if by_name.is_some() {
            return by_name;
        }
        let by_id = infos.iter().position(|t| {
            t.matrix == matrix
                && (t.id.to_lowercase() == wanted || t.name.to_lowercase().replace(' ', "_") == wanted)
        });
        if by_id.is_some() {
            return by_id;
        }
    }
    None
}

/// The technique `query` names, Enterprise first (see `find_technique_index`).
pub fn get_technique_by_id_or_name(id_or_name: &str) -> Option<Box<dyn AttackTechnique>> {
    get_technique_in(id_or_name, MatrixSelection::All)
}

/// The technique `query` names within the matrices `selection` asks for.
pub fn get_technique_in(
    id_or_name: &str,
    selection: MatrixSelection,
) -> Option<Box<dyn AttackTechnique>> {
    let techniques = get_all_techniques();
    let infos: Vec<Technique> = techniques.iter().map(|t| t.info()).collect();
    let index = find_technique_index(&infos, id_or_name, selection)?;
    techniques.into_iter().nth(index)
}

/// The registered technique with exactly this matrix, ID and name: the one a
/// run already resolved, never another matrix's with the same ID or name.
pub fn get_registered(matrix: Matrix, id: &str, name: &str) -> Option<Box<dyn AttackTechnique>> {
    get_all_techniques().into_iter().find(|t| {
        let info = t.info();
        info.matrix == matrix && info.id == id && info.name == name
    })
}

/// Whether a technique's category is `category` within `selection` (the
/// category compared case-insensitively, as `category` always has).
pub fn in_category(info: &Technique, category: &str, selection: MatrixSelection) -> bool {
    selection.includes(info.matrix) && info.category.to_lowercase() == category.to_lowercase()
}

// Sinkhole resolution shared helper
// Resolves sinkhole.signalbench.sigre.xyz via the system resolver (honours /etc/hosts).
// Falls back to SINKHOLE_IP_FALLBACK when DNS is unavailable.
pub const SINKHOLE_LOOKUP_DOMAIN: &str = "sinkhole.signalbench.sigre.xyz";
pub const SINKHOLE_IP_FALLBACK: &str = "198.135.184.22";

pub async fn resolve_sinkhole_ip() -> String {
    use tokio::net::lookup_host;
    match lookup_host(format!("{}:80", SINKHOLE_LOOKUP_DOMAIN)).await {
        Ok(mut addrs) => {
            if let Some(addr) = addrs.find(|a| a.is_ipv4()) {
                return addr.ip().to_string();
            }
            SINKHOLE_IP_FALLBACK.to_string()
        }
        Err(_) => SINKHOLE_IP_FALLBACK.to_string(),
    }
}

/// The addresses `host` (a name or an address) has here.
async fn addresses_of(host: &str) -> Vec<std::net::IpAddr> {
    let lookup = tokio::net::lookup_host((host, 0));
    match tokio::time::timeout(std::time::Duration::from_secs(10), lookup).await {
        Ok(Ok(found)) => found.map(|a| a.ip().to_canonical()).collect(),
        _ => Vec::new(),
    }
}

/// The zones the sinkhole's names are in; the first's lead to the second's.
const SINKHOLE_ZONES: [&str; 2] = ["signalbench.sigre.xyz", "signalbench.gocortex.io"];

/// The sinkhole's own address.  Known here for one thing: where DNS is dead,
/// or a firewall answers the names with another address, it is still refused.
const SINKHOLE_OWN_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::new(13, 236, 153, 60);

/// Every address known to be the sinkhole's.  Its name is looked up at most
/// once a minute: a scan asks for each of its hosts, and where DNS is dead
/// each lookup takes seconds.
async fn sinkhole_addresses() -> Vec<std::net::IpAddr> {
    type Seen = Option<(std::time::Instant, Vec<std::net::IpAddr>)>;
    static SEEN: tokio::sync::Mutex<Seen> = tokio::sync::Mutex::const_new(None);
    let mut seen = SEEN.lock().await;
    if let Some((when, found)) = &*seen {
        if when.elapsed() < std::time::Duration::from_secs(60) {
            return found.clone();
        }
    }
    let mut found = addresses_of(SINKHOLE_LOOKUP_DOMAIN).await;
    found.push(SINKHOLE_OWN_IP.into());
    found.extend(SINKHOLE_IP_FALLBACK.parse::<std::net::IpAddr>());
    *seen = Some((std::time::Instant::now(), found.clone()));
    found
}

/// Whether `host` is the sinkhole: one of its names, or any name or address
/// that leads where its own does.
pub async fn is_the_sinkhole(host: &str) -> bool {
    let name = host.trim().trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if SINKHOLE_ZONES.iter().any(|z| name.strip_suffix(z).is_some_and(|sub| sub.is_empty() || sub.ends_with('.'))) {
        return true;
    }
    // This host itself, whatever a lab's /etc/hosts calls it, is not.
    let mut found = addresses_of(&name).await;
    found.retain(|a| !a.is_loopback());
    if found.is_empty() {
        return false;
    }
    let sinkhole = sinkhole_addresses().await;
    found.iter().any(|a| sinkhole.contains(a))
}

/// Port 22 of the sinkhole is its host's own SSH server, not a service for
/// tests: no technique goes there, whatever its parameters say.
pub async fn refuse_sinkhole_ssh(host: &str, port: u16) -> Result<(), String> {
    if port == 22 && is_the_sinkhole(host).await {
        return Err(format!(
            "{host}:22 refused: port 22 of the sinkhole is its host's own SSH server, not a test service; nothing was sent"
        ));
    }
    Ok(())
}

/// `refuse_sinkhole_ssh` for a URL a technique downloads from.  One whose host
/// or port cannot be read is refused: curl expands `{22}` and `[22-22]`.
pub async fn refuse_sinkhole_ssh_url(url: &str) -> Result<(), String> {
    let with_scheme = if url.contains("://") { url.to_string() } else { format!("http://{url}") };
    let unclear = || format!("{url:?} refused: no host and port can be read from it; nothing was sent");
    let parsed = reqwest::Url::parse(&with_scheme).map_err(|_| unclear())?;
    if parsed.host_str().is_some_and(|host| host.contains(['{', '}'])) {
        return Err(unclear());
    }
    let ssh = ["sftp", "scp"].contains(&parsed.scheme());
    match (parsed.host_str(), parsed.port().or(ssh.then_some(22))) {
        (Some(host), Some(port)) => refuse_sinkhole_ssh(host, port).await,
        _ => Ok(()),
    }
}

#[cfg(test)]
mod sinkhole_ssh_tests {
    use super::*;

    /// Port 22 of the sinkhole is the real server's own SSH: refused by its
    /// names, by its address, and in a URL; any other host or port is not.
    #[tokio::test]
    async fn port_22_of_the_sinkhole_is_refused_and_nothing_else() {
        for host in [
            "sinkhole.signalbench.sigre.xyz",
            "S7.SignalBench.sigre.xyz.",
            "signalbench.sigre.xyz",
            "sinkhole.signalbench.gocortex.io",
            "signalbench.gocortex.io",
            SINKHOLE_IP_FALLBACK,
            " 198.135.184.22 ",
            // its own address, in each form a lookup takes, whatever its
            // names lead to here (nothing, on a host without DNS)
            "13.236.153.60",
            "233609532",
            "::ffff:13.236.153.60",
        ] {
            let e = refuse_sinkhole_ssh(host, 22).await.unwrap_err();
            assert!(e.contains("nothing was sent"), "{host}: {e}");
            assert_eq!(refuse_sinkhole_ssh(host, 2222).await, Ok(()), "{host}");
        }
        for host in
            ["localhost", "127.0.0.1", "192.0.2.7", "notsignalbench.sigre.xyz.invalid", "xsignalbench.gocortex.io", "::1"]
        {
            assert_eq!(refuse_sinkhole_ssh(host, 22).await, Ok(()), "{host}");
        }
        for url in [
            "http://sinkhole.signalbench.sigre.xyz:22/x",
            "sinkhole.signalbench.sigre.xyz:22/x",
            "http://u:p@198.135.184.22:22",
            "sftp://sinkhole.signalbench.sigre.xyz/x",
            "http://13.236.153.60:22/x",
            // what curl would expand
            "http://sinkhole.signalbench.sigre.xyz:{22}/x",
            "http://sinkhole.signalbench.sigre.xyz:[22-22]/x",
            "http://{sinkhole.signalbench.sigre.xyz}:22/x",
            "http://{127.0.0.1/x,sinkhole.signalbench.sigre.xyz:22/x}",
            "{http://127.0.0.1/x,http://sinkhole.signalbench.sigre.xyz:22/x}",
        ] {
            assert!(refuse_sinkhole_ssh_url(url).await.is_err(), "{url}");
        }
        for url in ["https://sinkhole.signalbench.sigre.xyz/x", "http://127.0.0.1:22/x", "file:///x", "127.0.0.1:8000/{a}"] {
            assert_eq!(refuse_sinkhole_ssh_url(url).await, Ok(()), "{url}");
        }
    }

    /// Every technique that takes a host and a port, with the sinkhole and
    /// 22: refused, in a dry run too, so before anything is made or sent.
    #[tokio::test]
    async fn no_technique_can_be_given_port_22_of_the_sinkhole() {
        let sinkhole = SINKHOLE_LOOKUP_DOMAIN;
        let url = format!("http://{sinkhole}:22/x");
        for (id, params) in [
            ("T1110.002", vec![("target_host", sinkhole)]),
            ("T1110.002", vec![("target_host", SINKHOLE_IP_FALLBACK), ("target_port", "022")]),
            ("T1110.002", vec![("target_host", "13.236.153.60")]),
            ("T1095", vec![("target", "13.236.153.60"), ("port", "22")]),
            ("T1095", vec![("target", sinkhole), ("port", "22")]),
            ("T1205", vec![("knock_ports", "1337,22")]),
            ("T1021.005", vec![("vnc_port", "22")]),
            ("T1021.001", vec![("target_port", "22")]),
            ("T1048", vec![("protocol", "http"), ("target", url.as_str())]),
            ("T1105", vec![("url", url.as_str())]),
            ("Advanced Command and Scripting Interpreter", vec![("download_url", url.as_str())]),
            ("Possible C2 via dnscat2", vec![("download_url", url.as_str())]),
        ] {
            let technique = get_technique_by_id_or_name(id).unwrap();
            let config = crate::config::TechniqueConfig {
                parameters: params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                ..Default::default()
            };
            let e = technique.execute(&config, true).await.map(|r| r.message).expect_err(id);
            assert!(e.contains("port 22 of the sinkhole"), "{id}: {e}");
        }
    }
}

#[cfg(test)]
mod matrix_tests {
    use super::*;

    /// Registry rules for the ICS matrix: (matrix, id) and names unique within
    /// ICS, and every technique's category one its matrix has.  Enterprise keeps
    /// its historical duplicate IDs (T1016, T1059), resolved first-registered.
    fn check_registry(infos: &[Technique]) -> Result<(), String> {
        let mut ics_ids = std::collections::HashSet::new();
        let mut ics_names = std::collections::HashSet::new();
        for info in infos {
            let category = info.category.to_lowercase();
            let valid = match info.matrix {
                Matrix::Enterprise => crate::cli::is_valid_category_in(&category, MatrixSelection::Enterprise),
                Matrix::Ics => crate::cli::is_valid_category_in(&category, MatrixSelection::Ics),
            };
            if !valid {
                return Err(format!(
                    "{} '{}': category '{}' is not a MITRE ATT&CK {} category",
                    info.id, info.name, info.category, info.matrix
                ));
            }
            if info.matrix == Matrix::Ics {
                if !ics_ids.insert(info.id.to_lowercase()) {
                    return Err(format!("ICS ID {} is registered twice", info.id));
                }
                if !ics_names.insert(info.name.to_lowercase()) {
                    return Err(format!("ICS name '{}' is registered twice", info.name));
                }
            }
        }
        Ok(())
    }

    fn registry() -> Vec<Technique> {
        get_all_techniques().iter().map(|t| t.info()).collect()
    }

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

    /// The real registry plus ICS techniques that collide with it by name
    /// (T0802, T0890: real ATT&CK for ICS names equal to Enterprise ones), by
    /// slug, and -- hypothetically, IDs are never inferred -- by ID.
    fn with_colliding_ics() -> Vec<Technique> {
        let mut infos = registry();
        infos.push(ics("T0802", "Automated Collection", "collection"));
        infos.push(ics("T0890", "Exploitation for Privilege Escalation", "privilege_escalation"));
        infos.push(ics("T0846", "Remote System Discovery", "discovery"));
        infos.push(ics("T1119", "Collection From Historian", "collection"));
        infos.push(ics("T1691", "System Network Configuration Discovery", "discovery"));
        infos
    }

    #[test]
    fn a_technique_without_a_matrix_field_reads_as_enterprise() {
        let json = r#"{"id":"T1082","name":"System Information Discovery","description":"d",
            "category":"discovery","parameters":[],"detection":"d","cleanup_support":true,
            "platforms":["Linux"],"permissions":["user"]}"#;
        let old_peer: Technique = serde_json::from_str(json).unwrap();
        assert_eq!(old_peer.matrix, Matrix::Enterprise);
        assert!(!old_peer.voltron_only);
        let ics_json = json.replacen('{', r#"{"matrix":"ics","#, 1);
        assert_eq!(serde_json::from_str::<Technique>(&ics_json).unwrap().matrix, Matrix::Ics);
        let out = serde_json::to_value(&old_peer).unwrap();
        assert_eq!(out["matrix"], "enterprise");
        assert!(serde_json::from_str::<Matrix>(r#""mobile""#).is_err());
    }

    #[test]
    fn every_registered_technique_states_a_valid_matrix_and_category() {
        let infos = registry();
        check_registry(&infos).unwrap();
        // Batch 2: the first ATT&CK for ICS techniques, S7comm and Modbus TCP.
        let ics: Vec<&Technique> = infos.iter().filter(|t| t.matrix == Matrix::Ics).collect();
        assert_eq!(ics.len(), 37);
        for id in ["T0888-S7", "T0888-MODBUS", "T0868-S7", "T0836-MODBUS", "T1692.001-S7", "T0843.003-S7"] {
            assert!(ics.iter().any(|t| t.id == id), "{id} is not registered");
        }
        // Every ICS ID resolves to its own technique with no --matrix, and no
        // Enterprise selection reaches one.
        for t in &ics {
            let found = find_technique_index(&infos, &t.id, MatrixSelection::All).map(|i| infos[i].name.clone());
            assert_eq!(found.as_deref(), Some(t.name.as_str()));
            assert_eq!(find_technique_index(&infos, &t.id, MatrixSelection::Enterprise), None);
            assert!(!in_category(t, &t.category, MatrixSelection::Enterprise));
        }
    }

    #[test]
    fn check_registry_refuses_ambiguous_ics_entries() {
        let mut infos = with_colliding_ics();
        check_registry(&infos).unwrap();
        infos.push(ics("t0802", "Another Name", "collection"));
        let err = check_registry(&infos).unwrap_err();
        assert!(err.contains("ICS ID t0802 is registered twice"), "{err}");
        let mut infos = with_colliding_ics();
        infos.push(ics("T0899", "automated collection", "collection"));
        assert!(check_registry(&infos).unwrap_err().contains("twice"));
        let mut infos = with_colliding_ics();
        infos.push(ics("T0898", "Wrong Tactic", "defense_evasion"));
        assert!(check_registry(&infos).unwrap_err().contains("not a MITRE ATT&CK ics category"));
    }

    #[test]
    fn adding_ics_techniques_changes_no_existing_selection() {
        let before = registry();
        let after = with_colliding_ics();
        for info in before.iter().filter(|t| t.matrix == Matrix::Enterprise) {
            let slug = info.name.to_lowercase().replace(' ', "_");
            for query in [
                info.id.clone(),
                info.id.to_lowercase(),
                info.name.clone(),
                info.name.to_uppercase(),
                slug.clone(),
                slug.to_uppercase(),
            ] {
                // Some queries never resolved (a name holding '_', such as
                // "Reflective Code Loading (memfd_create)", is read with the
                // '_' as ' '); whatever each did before, it does now.
                let was = find_technique_index(&before, &query, MatrixSelection::All);
                if query == info.id {
                    assert!(was.is_some(), "{query} no longer resolves");
                }
                assert_eq!(was, find_technique_index(&after, &query, MatrixSelection::All), "{query}");
                assert_eq!(was, find_technique_index(&after, &query, MatrixSelection::Enterprise), "{query}");
            }
        }
        for category in crate::cli::get_available_categories() {
            let pick = |infos: &[Technique]| -> Vec<String> {
                infos
                    .iter()
                    .filter(|t| in_category(t, category, MatrixSelection::Enterprise))
                    .map(|t| format!("{}|{}", t.id, t.name))
                    .collect()
            };
            assert_eq!(pick(&before), pick(&after), "category {category}");
        }
    }

    #[test]
    fn a_shared_name_or_id_reaches_ics_only_when_ics_is_asked_for() {
        let infos = with_colliding_ics();
        let id_of = |q: &str, sel| find_technique_index(&infos, q, sel).map(|i| (infos[i].id.clone(), infos[i].matrix));
        let ent = Matrix::Enterprise;
        let ics_m = Matrix::Ics;
        use MatrixSelection::{All, Enterprise, Ics};
        assert_eq!(id_of("Automated Collection", All), Some(("T1119".into(), ent)));
        assert_eq!(id_of("automated_collection", All), Some(("T1119".into(), ent)));
        assert_eq!(id_of("Automated Collection", Ics), Some(("T0802".into(), ics_m)));
        assert_eq!(id_of("automated_collection", Ics), Some(("T0802".into(), ics_m)));
        assert_eq!(id_of("Exploitation for Privilege Escalation", All), Some(("T1068".into(), ent)));
        assert_eq!(id_of("Exploitation for Privilege Escalation", Ics), Some(("T0890".into(), ics_m)));
        // An ID only ICS has is reached by ID with no --matrix, never with enterprise.
        assert_eq!(id_of("T0802", All), Some(("T0802".into(), ics_m)));
        assert_eq!(id_of("t0846", All), Some(("T0846".into(), ics_m)));
        assert_eq!(id_of("T0802", Enterprise), None);
        // An ID both matrices have resolves to Enterprise unless ICS is asked for.
        assert_eq!(id_of("T1119", All), Some(("T1119".into(), ent)));
        assert_eq!(id_of("T1119", Ics).map(|(_, m)| m), Some(ics_m));
        assert_eq!(infos[find_technique_index(&infos, "T1119", Ics).unwrap()].name, "Collection From Historian");
        // ICS's own name that is an Enterprise name, and an ICS T16xx/T17xx ID.
        assert_eq!(id_of("System Network Configuration Discovery", All).map(|(_, m)| m), Some(ent));
        assert_eq!(id_of("T1691", All), Some(("T1691".into(), ics_m)));
        assert_eq!(id_of("T9999", All), None);
    }

    #[test]
    fn categories_select_within_the_matrix_asked_for() {
        let infos = with_colliding_ics();
        let ids = |category: &str, sel| -> Vec<String> {
            infos.iter().filter(|t| in_category(t, category, sel)).map(|t| t.id.clone()).collect()
        };
        assert!(!ids("collection", MatrixSelection::Enterprise).contains(&"T0802".to_string()));
        // ICS collection: the registry's own ICS collection techniques, then the two added.
        let mut want: Vec<String> = registry()
            .iter()
            .filter(|t| t.matrix == Matrix::Ics && t.category == "collection")
            .map(|t| t.id.clone())
            .collect();
        want.extend(["T0802".to_string(), "T1119".to_string()]);
        assert_eq!(ids("collection", MatrixSelection::Ics), want);
        let all = ids("discovery", MatrixSelection::All);
        assert!(all.contains(&"T0846".to_string()) && all.contains(&"T1082".to_string()));
        assert!(ids("Discovery", MatrixSelection::Ics).contains(&"T0846".to_string()));
        assert!(MatrixSelection::All.search_order() == [Matrix::Enterprise, Matrix::Ics]);
    }
}
