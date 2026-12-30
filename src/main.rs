// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

// SignalBench - Endpoint Telemetry Generator
// Developed by Simon Sigre at GoCortex.io
// https://gocortex.io
//
// This tool provides a framework for generating endpoint telemetry
// aligned with MITRE ATT&CK techniques for security analytics, research, and training

#![allow(clippy::uninlined_format_args)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::question_mark)]
#![allow(clippy::only_used_in_recursion)]
#![allow(clippy::collapsible_if)]

// First: its println!, print! and eprintln! replace the standard ones in
// every module below, so a closed terminal or pipe cannot end a run before
// its cleanup.
#[macro_use]
mod output;

mod chain;
mod cli;
mod config;
mod easter_egg;
mod logger;
mod runner;
mod safety;
mod suites;
mod techniques;
mod utils;
mod voltron;

use clap::Parser;
use cli::{Cli, Commands, VoltronCommands};
use log::{error, info, warn};
use std::{env, process};

#[tokio::main]
async fn main() {
    // Check for the easter egg flag before normal parsing
    if env::args().any(|arg| arg == "--nedry") {
        easter_egg::jurassic_park_animation();
        return;
    }

    // Parse command line arguments first to extract debug flag
    let cli = Cli::parse();

    // Determine if debug mode is enabled - check global flag first, then Voltron subcommands
    let debug_enabled = cli.debug
        || match &cli.command {
            Commands::Voltron(VoltronCommands::Server { debug, .. }) => *debug,
            Commands::Voltron(VoltronCommands::Client { debug, .. }) => *debug,
            Commands::Voltron(VoltronCommands::Run { debug, .. }) => *debug,
            _ => false,
        };

    // Initialise the logger with appropriate level
    logger::init_logger(debug_enabled);

    // Before anything else is started or created: umask 077, and as root no
    // PATH directory another user could change.
    for line in safety::process::harden() {
        warn!("{line}");
    }

    // Log force mode activation
    if cli.force {
        info!("[FORCE] Force mode enabled - bypassing pre-checks, maximum telemetry generation");
    }

    info!(
        "Starting SignalBench v{} - Endpoint Telemetry Generator by GoCortex.io",
        env!("CARGO_PKG_VERSION")
    );

    // From here on SIGINT, SIGTERM and SIGHUP (the terminal is gone, as when
    // an SSH session drops) clean up the technique in flight before the
    // process exits (val110 PKC-03, v1.10 review S13).
    let handler = match utils::signals::ExitSignals::install() {
        Ok(signals) => tokio::spawn(utils::signals::exit_on_signal(signals)),
        Err(e) => {
            // Without it an interrupted run would leave its changes behind.
            error!("Cannot catch SIGINT, SIGTERM and SIGHUP ({e}): not started");
            process::exit(1);
        }
    };

    // Run the appropriate command
    let outcome = run_command(cli).await;
    // A signal arrived: its handler is cleaning up the technique in flight
    // and exits 130 when done -- exiting here would cut that cleanup short
    // (lab: the handler had taken T1136.001's cleanup during --delay-cleanup,
    // this exit(0) ran under it, and the account stayed).
    if runner::interrupt::interrupted() {
        let _ = handler.await;
    }
    match outcome {
        Ok(_) => {
            info!(
                "SignalBench v{} completed successfully",
                env!("CARGO_PKG_VERSION")
            );
            process::exit(0);
        }
        Err(e) => {
            error!("SignalBench failed: {e}");
            process::exit(1);
        }
    }
}

async fn run_command(cli: Cli) -> Result<(), String> {
    let force = cli.force;
    let debug = cli.debug;
    let delay_cleanup = cli.delay_cleanup;
    let step_delay = cli.step_delay;

    match cli.command {
        Commands::List { matrix } => runner::list_techniques(matrix),
        Commands::Run {
            techniques,
            dry_run,
            no_cleanup,
            config,
            chain,
            matrix,
        } => {
            // Check safety before execution
            safety::check_environment()?;

            // Run the specified technique(s)
            runner::run_techniques(
                &techniques,
                runner::RunOptions {
                    dry_run,
                    no_cleanup,
                    config_path: config,
                    force,
                    debug,
                    delay_cleanup,
                    step_delay,
                    chain,
                    matrix,
                },
            )
            .await
        }
        Commands::Category {
            categories,
            matrix,
            dry_run,
            no_cleanup,
            config,
            chain,
        } => {
            // Check safety before execution
            safety::check_environment()?;

            // Run all techniques in the specified categories
            runner::run_categories(
                &categories,
                runner::RunOptions {
                    dry_run,
                    no_cleanup,
                    config_path: config,
                    force,
                    debug,
                    delay_cleanup,
                    step_delay,
                    chain,
                    matrix,
                },
            )
            .await
        }
        Commands::Suite {
            name,
            dry_run,
            no_cleanup,
            config,
            chain,
        } => {
            safety::check_environment()?;
            runner::run_suite(
                &name,
                runner::RunOptions {
                    dry_run,
                    no_cleanup,
                    config_path: config,
                    force,
                    debug,
                    delay_cleanup,
                    step_delay,
                    chain,
                    matrix: techniques::MatrixSelection::All,
                },
            )
            .await
        }
        Commands::Voltron(voltron_cmd) => match voltron_cmd {
            VoltronCommands::Keygen { output, hostname } => {
                voltron::keygen_command(output, hostname)
            }
            VoltronCommands::Server {
                psk,
                journal,
                debug,
            } => voltron::server_command(psk, journal, debug).await,
            VoltronCommands::Client {
                server,
                psk,
                hostname,
                debug,
            } => voltron::client_command(server, psk, hostname, debug).await,
            VoltronCommands::Run {
                server,
                psk,
                technique,
                attacker,
                victim,
                params,
                no_wait,
                debug,
            } => {
                voltron::run_command(voltron::RunRequest {
                    server,
                    psk,
                    technique,
                    attacker,
                    victim,
                    params,
                    no_wait,
                    debug,
                })
                .await
            }
            VoltronCommands::List => voltron::list_command(),
            VoltronCommands::Formed { server, psk } => voltron::formed_command(server, psk).await,
        },
    }
}
