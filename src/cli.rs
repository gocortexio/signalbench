// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SignalBench - Endpoint Telemetry Generator
// CLI command interface by Simon Sigre (GoCortex.io)

use crate::techniques::MatrixSelection;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "signalbench",
    about = "SignalBench - Endpoint Telemetry Generator from GoCortex.io",
    author = "Simon Sigre <info@gocortex.io>",
    version,
    long_about = "Endpoint telemetry generator for security analytics, research, and training using MITRE ATT&CK techniques. Many modern security products are simulation-aware and may not generate alerts for research tools by design. Developed by GoCortex.io (https://gocortex.io)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// Enable debug logging (verbose output to stderr, replaces RUST_LOG=debug)
    #[arg(long, short = 'd', global = true, default_value_t = false)]
    pub debug: bool,

    /// Force execution of all technique operations regardless of pre-check results.
    /// Security products detect the ATTEMPT, not the success - bypassing guards
    /// generates maximum telemetry even when prerequisites are missing.
    #[arg(long, short = 'f', global = true, default_value_t = false)]
    pub force: bool,

    /// Hidden flag - do not change!
    #[arg(long = "nedry", hide = true)]
    pub nedry: bool,

    /// Delay in seconds before cleanup (detection window for security tools)
    #[arg(long, global = true, default_value_t = 0)]
    pub delay_cleanup: u64,

    /// Delay in seconds between techniques when running multiple (gives detection
    /// engines a clean inter-event gap; default 5, use 0 to disable)
    #[arg(long, global = true, default_value_t = 5)]
    pub step_delay: u64,
}

#[derive(Subcommand)]
pub enum Commands {
    /// List all available MITRE ATT&CK techniques, Enterprise then ICS
    List {
        /// Which ATT&CK matrix to list: enterprise, ics or all
        #[arg(long, value_enum, default_value_t = MatrixSelection::All)]
        matrix: MatrixSelection,
    },

    /// Generate telemetry for one or more specified techniques
    Run {
        /// One or more MITRE ATT&CK technique IDs or names (e.g., T1082 T1016 T1049)
        #[arg(num_args = 1.., required = true)]
        techniques: Vec<String>,

        /// Perform a dry run without executing any operations
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Skip cleanup after technique execution (preserve artifacts for debugging)
        #[arg(long, default_value_t = false)]
        no_cleanup: bool,

        /// Optional path to a config file for technique parameters
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Chain execution mode: each TTP runs as a child process of the previous one,
        /// building a realistic parent/child process tree (local execution only)
        #[arg(long, default_value_t = false)]
        chain: bool,

        /// Look techniques up in this ATT&CK matrix only (default: Enterprise first, then ICS)
        #[arg(long, value_enum, default_value_t = MatrixSelection::All)]
        matrix: MatrixSelection,
    },

    /// Generate telemetry for all techniques in specified categories
    Category {
        /// The MITRE ATT&CK categories (e.g., persistence, privilege_escalation, discovery);
        /// ics-<tactic> is an ATT&CK for ICS one (ics-discovery, ics-collection)
        categories: Vec<String>,

        /// The ATT&CK matrix the categories (and ALL_CAPS) select from: enterprise, ics or all
        /// (an ics- name is ICS's whatever this says)
        #[arg(long, value_enum, default_value_t = MatrixSelection::Enterprise)]
        matrix: MatrixSelection,

        /// Perform a dry run without executing any operations
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Skip cleanup after technique execution (preserve artifacts for debugging)
        #[arg(long, default_value_t = false)]
        no_cleanup: bool,

        /// Optional path to a config file for technique parameters
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Chain execution mode: each TTP runs as a child process of the previous one,
        /// building a realistic parent/child process tree (local execution only)
        #[arg(long, default_value_t = false)]
        chain: bool,
    },

    /// Run a named suite of techniques in order (e.g. c2-framework-profiling)
    Suite {
        /// Suite name (e.g. c2-framework-profiling, network-port-scan)
        name: String,

        /// Perform a dry run without executing any operations
        #[arg(long, default_value_t = false)]
        dry_run: bool,

        /// Skip cleanup after technique execution
        #[arg(long, default_value_t = false)]
        no_cleanup: bool,

        /// Optional path to a config file for technique parameters
        #[arg(short, long)]
        config: Option<PathBuf>,

        /// Chain execution mode: each TTP runs as a child process of the previous one
        #[arg(long, default_value_t = false)]
        chain: bool,
    },

    /// Voltron Mode - Multi-host MITRE ATT&CK simulation with peer-to-peer hive architecture
    #[command(subcommand)]
    Voltron(VoltronCommands),
}

#[derive(Subcommand)]
pub enum VoltronCommands {
    /// Generate pre-shared key for Voltron encryption
    Keygen {
        /// Output path for the key file (default: voltron.key)
        #[arg(short, long, default_value = "voltron.key")]
        output: PathBuf,

        /// Deprecated: hostname is no longer used with PSK model
        #[arg(long, hide = true)]
        hostname: Option<String>,
    },

    /// Start Voltron server (coordinator node)
    Server {
        /// Path to pre-shared key file (from keygen)
        #[arg(short, long, default_value = "voltron.key")]
        psk: PathBuf,

        /// Path to SQLite journal database, in a directory only you can write to
        #[arg(short, long, default_value = "voltron.db")]
        journal: PathBuf,

        /// Enable debug logging (verbose output to stderr)
        #[arg(short, long, default_value_t = false)]
        debug: bool,
    },

    /// Start Voltron client (endpoint node)
    Client {
        /// Server address (IP:PORT, default port: 16969)
        #[arg(short, long)]
        server: String,

        /// Path to pre-shared key file (shared with server)
        #[arg(short, long, default_value = "voltron.key")]
        psk: PathBuf,

        /// Client hostname, its own among the hive's clients (default: auto-detected)
        #[arg(long)]
        hostname: Option<String>,

        /// Enable debug logging (verbose output to stderr)
        #[arg(short, long, default_value_t = false)]
        debug: bool,
    },

    /// Run a technique on connected clients, against the sinkhole or a peer
    ///
    /// Without --victim each attacker runs the technique as `signalbench run`
    /// does: against the SignalBench sinkhole (or on itself, for one that
    /// sends nothing; T1110.002 and T1021.004 log in to its own sshd, as the
    /// sinkhole has none).  --victim is the explicit choice to attack that peer
    /// instead, peer to peer; the ICS techniques, T1110.001-S7,
    /// T1071.005-MQTT, T1071.005-IOCONTROL, the malware check-ins
    /// (T1071-IOC-HAVEX to T1071-IOC-HADES), T1021.004-PROTO,
    /// T1021.005-PROTO and T1021.005 can, and any other refuses it.
    ///
    /// Waits for every outcome and exits 0 only when all succeeded (FLOW
    /// PROVEN, for a peer).
    #[command(after_help = "Examples:\n  \
        signalbench voltron run -s HIVE -t T0858-S7 -a client1              target: the sinkhole (the default)\n  \
        signalbench voltron run -s HIVE -t T0858-S7 -a client1 -v client2   target: the peer client2")]
    Run {
        /// Server address for coordination (IP:PORT)
        #[arg(short, long)]
        server: String,

        /// Path to pre-shared key file
        #[arg(short, long, default_value = "voltron.key")]
        psk: PathBuf,

        /// MITRE ATT&CK technique ID (e.g., T1003.001)
        #[arg(short, long)]
        technique: String,

        /// Attacker hostname(s) - comma-separated for multiple: one dispatch and one outcome each
        #[arg(short, long)]
        attacker: String,

        /// Attack this peer, peer to peer [default: no peer, the sinkhole]
        #[arg(short, long)]
        victim: Option<String>,

        /// Custom parameters as a JSON object; each value text, a number, true or false (optional)
        #[arg(long)]
        params: Option<String>,

        /// Return once dispatched, without waiting for the outcome
        #[arg(long, default_value_t = false)]
        no_wait: bool,

        /// Enable debug logging (verbose output to stderr)
        #[arg(short, long, default_value_t = false)]
        debug: bool,
    },

    /// List Voltron-compatible techniques (multi-host/NETWORK category)
    List,

    /// Show connected clients and formation status
    Formed {
        /// Server address (IP:PORT, default port: 16969)
        #[arg(short, long)]
        server: String,

        /// Path to pre-shared key file (shared with server)
        #[arg(short, long, default_value = "voltron.key")]
        psk: PathBuf,
    },
}

// Helper function to get all available categories (MITRE ATT&CK Enterprise)
pub fn get_available_categories() -> Vec<&'static str> {
    vec![
        "persistence",
        "privilege_escalation",
        "defense_evasion",
        "credential_access",
        "discovery",
        "lateral_movement",
        "execution",
        "exfiltration",
        "command_and_control",
        "collection",
        "impact",
        "software",
    ]
}

/// The tactics of MITRE ATT&CK for ICS, as `category` takes them.  Several
/// share a name with an Enterprise category; `--matrix` (default enterprise)
/// says which matrix such a name selects from, and `ics-<tactic>` is always
/// this one (`split_category`).
pub fn get_available_ics_categories() -> Vec<&'static str> {
    vec![
        "collection",
        "command_and_control",
        "discovery",
        "evasion",
        "execution",
        "impact",
        "impair_process_control",
        "inhibit_response_function",
        "initial_access",
        "lateral_movement",
        "persistence",
        "privilege_escalation",
    ]
}

/// The categories valid within `selection`: Enterprise's in their order,
/// then (for `all`) the ICS tactics Enterprise does not also have.
pub fn categories_for(selection: MatrixSelection) -> Vec<&'static str> {
    match selection {
        MatrixSelection::Enterprise => get_available_categories(),
        MatrixSelection::Ics => get_available_ics_categories(),
        MatrixSelection::All => {
            let mut all = get_available_categories();
            for category in get_available_ics_categories() {
                if !all.contains(&category) {
                    all.push(category);
                }
            }
            all
        }
    }
}

// Special meta-category that runs ALL techniques with force mode
pub const ALL_CAPS_CATEGORY: &str = "ALL_CAPS";

/// What `list` prints before an ICS tactic, and `category` takes: `collection`
/// is Enterprise's, `ics-collection` is ICS's.
pub const ICS_CATEGORY_PREFIX: &str = "ics-";

/// The category a name given to `category` means, and the matrix it selects
/// from: `ics-<tactic>` (any case, `-` or `_` between its words) is that tactic
/// in ICS whatever `selection` says; any other name is left as it is.
pub fn split_category(name: &str, selection: MatrixSelection) -> (String, MatrixSelection) {
    let plain = name.to_lowercase().replace('_', "-");
    match plain.strip_prefix(ICS_CATEGORY_PREFIX) {
        Some(tactic) => (tactic.replace('-', "_"), MatrixSelection::Ics),
        None => (name.to_string(), selection),
    }
}

/// Whether `category` (case-insensitive) is a category of `selection`.
pub fn is_valid_category_in(category: &str, selection: MatrixSelection) -> bool {
    let category_lower = category.to_lowercase();
    categories_for(selection)
        .iter()
        .any(|&c| c.to_lowercase() == category_lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn enterprise_categories_are_unchanged_and_the_default() {
        // The pre-1.10 list, in order: `category X` and ALL_CAPS select from it.
        assert_eq!(
            get_available_categories(),
            vec![
                "persistence",
                "privilege_escalation",
                "defense_evasion",
                "credential_access",
                "discovery",
                "lateral_movement",
                "execution",
                "exfiltration",
                "command_and_control",
                "collection",
                "impact",
                "software",
            ]
        );
        assert_eq!(categories_for(MatrixSelection::Enterprise), get_available_categories());
        assert!(is_valid_category_in("Discovery", MatrixSelection::Enterprise));
        assert!(
            !is_valid_category_in("evasion", MatrixSelection::Enterprise),
            "an ICS-only tactic needs --matrix ics"
        );
        assert!(is_valid_category_in("evasion", MatrixSelection::Ics));
        assert!(is_valid_category_in("impair_process_control", MatrixSelection::All));
        assert!(!is_valid_category_in("software", MatrixSelection::Ics));
        let cli = Cli::try_parse_from(["signalbench", "category", "discovery", "--dry-run"]).unwrap();
        match cli.command {
            Commands::Category { matrix, .. } => assert_eq!(matrix, MatrixSelection::Enterprise),
            _ => panic!("not a category command"),
        }
    }

    #[test]
    fn an_ics_name_is_the_ics_tactic_whatever_the_matrix_and_no_other_name_changes() {
        for selection in [MatrixSelection::Enterprise, MatrixSelection::Ics, MatrixSelection::All] {
            for name in ["ics-impair_process_control", "ICS-IMPAIR_PROCESS_CONTROL", "ics_impair-process-control"] {
                assert_eq!(
                    split_category(name, selection),
                    ("impair_process_control".to_string(), MatrixSelection::Ics),
                    "{name}"
                );
            }
            for name in get_available_categories().into_iter().chain(["COLLECTION", "ALL_CAPS", "evasion", "ics", "icscollection"]) {
                assert_eq!(split_category(name, selection), (name.to_string(), selection));
            }
        }
    }

    #[test]
    fn all_lists_each_category_once() {
        let all = categories_for(MatrixSelection::All);
        let mut seen = std::collections::HashSet::new();
        assert!(all.iter().all(|c| seen.insert(*c)), "{all:?}");
        assert_eq!(&all[..12], &get_available_categories()[..]);
        for c in get_available_ics_categories() {
            assert!(all.contains(&c), "{c} missing from all");
        }
    }

    #[test]
    fn voltron_run_takes_no_victim_by_default_and_says_what_that_means() {
        use clap::CommandFactory;
        let base = ["signalbench", "voltron", "run", "-s", "h", "-t", "T0858-S7", "-a", "a,b"];
        match Cli::try_parse_from(base).unwrap().command {
            Commands::Voltron(VoltronCommands::Run { victim, no_wait, attacker, .. }) => {
                assert!(victim.is_none() && !no_wait);
                assert_eq!(attacker, "a,b");
            }
            _ => panic!("not voltron run"),
        }
        assert!(Cli::try_parse_from(base.iter().chain(&["-v", "c", "--no-wait"])).is_ok());
        let mut cli = Cli::command();
        let run = cli.find_subcommand_mut("voltron").unwrap().find_subcommand_mut("run").unwrap();
        let help = run.render_long_help().to_string();
        for said in ["against the SignalBench sinkhole", "-a client1 -v client2   target: the peer client2", "--no-wait"] {
            assert!(help.contains(said), "{said}: {help}");
        }
    }

    #[test]
    fn matrix_flag_parses_and_defaults() {
        let list = Cli::try_parse_from(["signalbench", "list"]).unwrap();
        assert!(matches!(list.command, Commands::List { matrix: MatrixSelection::All }));
        let ics = Cli::try_parse_from(["signalbench", "list", "--matrix", "ics"]).unwrap();
        assert!(matches!(ics.command, Commands::List { matrix: MatrixSelection::Ics }));
        assert!(Cli::try_parse_from(["signalbench", "list", "--matrix", "mobile"]).is_err());
        let run = Cli::try_parse_from(["signalbench", "run", "T1082"]).unwrap();
        assert!(matches!(run.command, Commands::Run { matrix: MatrixSelection::All, .. }));
    }
}
