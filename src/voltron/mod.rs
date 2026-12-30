// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

pub mod client;
pub mod encrypted_channel;
pub mod flow;
pub mod handshake;
pub mod protocol;
pub mod psk;
pub mod scenario;
pub mod server;
pub mod state;
#[cfg(test)]
mod test_support;
mod trust;
pub mod watchdog;

pub use client::VoltronClient;
pub use protocol::VoltronError;
pub use psk::PreSharedKey;
pub use server::VoltronServer;
pub use state::TechniqueJournal;

use crate::logger::{one_line, printable};
use crate::voltron::encrypted_channel::FrameReceiver;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::AsyncReadExt;

/// How long `voltron run` and `formed` wait for the hive's one reply. The
/// hive answers both at once (run is answered when the technique is
/// dispatched, not when it finishes), so this only bounds a hive that never
/// answers: a frame withheld on the path, or a hive that lost the request.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// How long `voltron run` waits for the verdict on a peer-to-peer dispatch: the victim's
/// readiness, its device's deadline, the hive's grace, and a margin.
pub const VERDICT_TIMEOUT: Duration = Duration::from_secs(
    flow::READY_TIMEOUT.as_secs() + flow::LONGEST_DEVICE_DEADLINE.as_secs() + flow::RESULT_GRACE.as_secs() + 10,
);

/// After the verdict, how long `voltron run` waits for an end's report that
/// is not in yet (the victim's device, stopped by the verdict, reports just
/// after it).
pub const REPORT_WAIT: Duration = Duration::from_secs(8);

/// How long `voltron run` waits for the result of a dispatch with no victim:
/// the longest technique takes about 200 s.
pub const RESULT_TIMEOUT: Duration = Duration::from_secs(600);

/// How long `voltron run` tries to join the hive again when it loses it
/// while waiting (the hive restarted): the dispatches go on without it.
pub const REJOIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Send one request and read the hive's reply to it.
async fn ask_hive(
    sender: &mut crate::voltron::encrypted_channel::FrameSender,
    receiver: &mut FrameReceiver,
    stream: &mut tokio::net::TcpStream,
    request: &crate::voltron::protocol::JsonRpcRequest,
    limit: Duration,
) -> Result<crate::voltron::protocol::JsonRpcResponse, String> {
    let bytes = serde_json::to_vec(request).map_err(|e| format!("Failed to serialize request: {}", e))?;
    sender
        .send(stream, &bytes)
        .await
        .map_err(|e| format!("Failed to send request: {}", e))?;
    let reply = recv_reply(receiver, stream, limit)
        .await
        .map_err(|e| format!("Failed to receive response: {}", e))?;
    serde_json::from_slice(&reply).map_err(|e| format!("Failed to parse response: {}", e))
}

/// A role's result, as the journal keeps it, in lines for the console.
fn role_lines(name: &str, host: Option<&str>, result: Option<&serde_json::Value>) -> Vec<String> {
    let host = host.unwrap_or("-");
    let Some(r) = result else {
        return vec![format!("  {name} {host}: no result")];
    };
    let mut out = vec![format!(
        "  {name} {host}: {}{}",
        r["status"].as_str().unwrap_or("?"),
        r["error"].as_str().map(|e| format!(" -- {e}")).unwrap_or_default()
    )];
    let t = &r["telemetry"];
    // Several connections, over all of a technique's services: the report's
    // own addresses are the first one's.
    let several = |of: &serde_json::Value| {
        let legs = of["legs"].as_array().map_or(0, |legs| legs.iter().filter_map(|leg| leg["connections"].as_u64()).sum());
        (legs > 1).then_some(legs)
    };
    if let Some(ics) = t.get("ics").or_else(|| t.get("attack")) {
        out.push(format!(
            "    {} {} -> {}, {} request(s), {} repl(ies)",
            several(ics).map_or("connection".to_string(), |n| format!("{n} connections, the first")),
            ics["local"].as_str().unwrap_or("-"),
            ics["remote"].as_str().unwrap_or("-"),
            ics["requests"],
            ics["replies"]
        ));
        if let Some(id) = ics["identity"].as_str() {
            out.push(format!("    identity: {id}"));
        }
        let changes: Vec<&str> = ics["state_changes"].as_array().map_or(vec![], |a| a.iter().filter_map(|c| c.as_str()).collect());
        if !changes.is_empty() {
            out.push(format!("    state changes sent: {}", changes.join(", ")));
        }
        out.push(format!("    result: {}", ics["summary"].as_str().unwrap_or("-")));
    }
    if let Some(dev) = t.get("device") {
        out.push(format!(
            "    {} device on {} ({}), for {}",
            dev["protocol"].as_str().unwrap_or("?"),
            dev["listen"].as_str().unwrap_or("-"),
            dev["port_note"].as_str().unwrap_or("-"),
            dev["expected_peer"].as_str().unwrap_or("-")
        ));
        let ops: Vec<String> = dev["operations"]
            .as_array()
            .map_or(vec![], |a| a.iter().map(|o| format!("{} x{}", o[0].as_str().unwrap_or("?"), o[1])).collect());
        out.push(format!(
            "    served {} request(s) {} {}: {}",
            dev["requests"],
            several(dev).map_or("from".to_string(), |n| format!("on {n} connections, the first from")),
            dev["peer"].as_str().unwrap_or("nobody"),
            ops.join(", ")
        ));
        let changes: Vec<&str> = dev["state_changes"].as_array().map_or(vec![], |a| a.iter().filter_map(|c| c.as_str()).collect());
        if !changes.is_empty() {
            out.push(format!("    state changes: {}", changes.join(", ")));
        }
        if dev["refused_total"].as_u64().unwrap_or(0) > 0 {
            let refused: Vec<String> = dev["refused"].as_array().map_or(vec![], |a| {
                a.iter()
                    .map(|r| format!("{} ({})", r["source"].as_str().unwrap_or("?"), r["why"].as_str().unwrap_or("?")))
                    .collect()
            });
            out.push(format!("    refused {}: {}", dev["refused_total"], refused.join(", ")));
        }
        out.push(format!("    ended: {}", dev["ended"].as_str().unwrap_or("-")));
    }
    out
}

/// Both reports and the verdict of a dispatch, for the console.  What the ends
/// report is their own text, and a server's they quote: each stays on its
/// line, its control characters written out, and none can write a verdict.
pub fn verdict_lines(status: &crate::voltron::protocol::DispatchStatus) -> Vec<String> {
    let mut out = role_lines("Attacker", status.attacker.as_deref(), status.attacker_result.as_ref());
    out.extend(role_lines("Victim", status.victim.as_deref(), status.victim_result.as_ref()));
    out.push(format!(
        "  VERDICT: {} -- {}",
        status.verdict.as_deref().unwrap_or("none yet"),
        status.verdict_reason.as_deref().unwrap_or("-")
    ));
    out.iter().map(|line| one_line(line)).collect()
}

/// What `voltron run` was asked for.
pub struct RunRequest {
    pub server: String,
    pub psk: PathBuf,
    pub technique: String,
    /// One attacker, or several with commas between them.
    pub attacker: String,
    /// The peer to attack; without one the attackers go to the sinkhole.
    pub victim: Option<String>,
    pub params: Option<String>,
    /// Dispatch and return, without the outcome.
    pub no_wait: bool,
    pub debug: bool,
}

/// The attackers `--attacker` names, each once.
fn attackers_of(list: &str) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    if names.is_empty() {
        return Err(format!("--attacker '{list}' names no client"));
    }
    Ok(names)
}

/// The operator's connection to the hive.
struct Console {
    server: String,
    psk: PreSharedKey,
    debug: bool,
    reply_timeout: Duration,
    rejoin_timeout: Duration,
    stream: tokio::net::TcpStream,
    sender: crate::voltron::encrypted_channel::FrameSender,
    receiver: FrameReceiver,
    asked: u64,
}

impl Console {
    async fn dial(
        server: &str,
        psk: &PreSharedKey,
        debug: bool,
    ) -> Result<(tokio::net::TcpStream, crate::voltron::encrypted_channel::FrameSender, FrameReceiver), String> {
        let (stream, keys) = handshake::connect_and_handshake(server, psk, debug)
            .await
            .map_err(|e| format!("Could not join the hive at {}: {}", server, e))?;
        let (sender, receiver) = keys.into_channel(debug);
        Ok((stream, sender, receiver))
    }

    async fn join(server: String, psk: PreSharedKey, debug: bool, reply_timeout: Duration) -> Result<Self, String> {
        let (stream, sender, receiver) = Self::dial(&server, &psk, debug).await?;
        Ok(Console {
            server,
            psk,
            debug,
            reply_timeout,
            rejoin_timeout: REJOIN_TIMEOUT,
            stream,
            sender,
            receiver,
            asked: 0,
        })
    }

    /// Ask the hive: its result, or the error it answered with.  The outer
    /// error is the connection's.
    async fn ask(&mut self, method: &str, params: serde_json::Value) -> Result<Result<serde_json::Value, String>, String> {
        self.asked += 1;
        let request = crate::voltron::protocol::JsonRpcRequest::new(method, Some(params), self.asked);
        let reply =
            ask_hive(&mut self.sender, &mut self.receiver, &mut self.stream, &request, self.reply_timeout).await?;
        Ok(match reply.error {
            Some(error) => Err(format!("Server error: {} (code: {})", error.message, error.code)),
            None => Ok(reply.result.unwrap_or_default()),
        })
    }

    /// A dispatch as the hive's journal has it, and whether the hive had to
    /// be joined again to ask (it may have restarted).
    async fn status(&mut self, id: &str) -> Result<(crate::voltron::protocol::DispatchStatus, bool), String> {
        let mut lost: Option<std::time::Instant> = None;
        loop {
            let error = match self.ask("technique.status", serde_json::json!({ "technique_id": id })).await {
                Ok(answer) => {
                    let status = serde_json::from_value(answer?).map_err(|e| format!("Failed to parse status: {}", e))?;
                    return Ok((status, lost.is_some()));
                }
                Err(e) => e,
            };
            if lost.is_none() {
                println!("The connection to the hive was lost ({}); joining it again...", printable(&error));
            }
            let since = *lost.get_or_insert_with(std::time::Instant::now);
            let mut last = error;
            loop {
                if since.elapsed() > self.rejoin_timeout {
                    return Err(format!(
                        "the hive was lost while waiting, and not back within {} s: {last}",
                        self.rejoin_timeout.as_secs_f32()
                    ));
                }
                match Self::dial(&self.server, &self.psk, self.debug).await {
                    Ok((stream, sender, receiver)) => {
                        (self.stream, self.sender, self.receiver) = (stream, sender, receiver);
                        break;
                    }
                    Err(e) => last = e,
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// One dispatch as `voltron run` saw it end.
struct Outcome {
    attacker: String,
    ok: bool,
    /// "FLOW PROVEN", "SUCCESS", "FAILED", "REFUSED", ... and why.
    said: String,
}

/// A dispatch with no victim: what the attacker reported, for the console,
/// whether it succeeded, and that in a line.
fn run_outcome(status: &crate::voltron::protocol::DispatchStatus) -> (bool, String) {
    let result = status.attacker_result.as_ref();
    let reported = result.and_then(|r| r["status"].as_str());
    let ok = status.state == "DONE" && matches!(reported, None | Some("Success"));
    let label = match (ok, reported) {
        (true, _) => "SUCCESS".to_string(),
        (false, Some(r)) if status.state == "DONE" => r.to_uppercase(),
        _ => status.state.clone(),
    };
    let message = result.and_then(|r| r["telemetry"]["message"].as_str());
    let why = if ok { message } else { status.error.as_deref().or(message) };
    (ok, format!("{label} -- {}", why.unwrap_or("no reason given")))
}

/// Wait for a dispatch's outcome, at most `limit`, and print it.
async fn await_outcome(
    console: &mut Console,
    attacker: &str,
    dispatched: &crate::voltron::protocol::RunTechniqueResult,
    limit: Duration,
) -> Outcome {
    let outcome = |ok, said| Outcome { attacker: attacker.to_string(), ok, said };
    let mut started = std::time::Instant::now();
    // The verdict; then, for a moment, the report of an end that has not
    // given one yet (a victim stopped by the verdict reports just after it).
    let mut verdict_at = None;
    let status = loop {
        let (status, rejoined) = match console.status(&dispatched.technique_id).await {
            Ok(answer) => answer,
            Err(e) => return outcome(false, format!("UNKNOWN -- {e}")),
        };
        if rejoined {
            // A restarted hive gives the ends its time again.
            started = std::time::Instant::now();
        }
        if dispatched.verdict_pending {
            if status.verdict.is_some() {
                let at = *verdict_at.get_or_insert_with(std::time::Instant::now);
                let both = status.attacker_result.is_some() && status.victim_result.is_some();
                if both || at.elapsed() >= REPORT_WAIT {
                    break status;
                }
            }
        } else if matches!(status.state.as_str(), "DONE" | "FAILED" | "ABORTED") {
            break status;
        }
        if verdict_at.is_none() && started.elapsed() > limit {
            let said = format!(
                "UNKNOWN -- no {} within {} s: gave up waiting; it may still run on {attacker}, and `voltron formed` \
                 shows its outcome once it is in",
                if dispatched.verdict_pending { "verdict from the hive" } else { "result" },
                limit.as_secs_f32()
            );
            return outcome(false, said);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    if dispatched.verdict_pending {
        println!();
        for line in verdict_lines(&status) {
            println!("{line}");
        }
        // Success only for FLOW PROVEN: a flow on the device's fallback port
        // did not test the service's own.
        let verdict = status.verdict.as_deref().unwrap_or("NOT PROVEN");
        let why = status.verdict_reason.as_deref().unwrap_or("-");
        return outcome(verdict == "FLOW PROVEN", format!("{verdict} -- {why}"));
    }
    let (ok, said) = run_outcome(&status);
    outcome(ok, said)
}

/// Read the hive's reply to a dialer's request, giving up after `limit`.
async fn recv_reply<S>(
    receiver: &mut FrameReceiver,
    stream: &mut S,
    limit: Duration,
) -> Result<Vec<u8>, VoltronError>
where
    S: AsyncReadExt + Unpin,
{
    match tokio::time::timeout(limit, receiver.recv(stream)).await {
        Ok(result) => result,
        Err(_) => Err(VoltronError::Timeout(format!(
            "the hive sent no reply within {} s",
            limit.as_secs_f32()
        ))),
    }
}

pub fn keygen_command(output: PathBuf, _hostname: Option<String>) -> Result<(), String> {
    println!("+=======================================================================+");
    println!("|         SignalBench Voltron - Pre-Shared Key Generation              |");
    println!("+=======================================================================+\n");

    println!("Generating 256-bit pre-shared key...");
    let psk = PreSharedKey::generate();

    println!("  [OK] Random key generated");
    println!("  [OK] Fingerprint: {}", psk.fingerprint());

    println!("\nSaving key to: {}", output.display());
    psk.save_to_file(&output)
        .map_err(|e| format!("Failed to save PSK: {}", e))?;

    println!("  [OK] Key saved successfully (permissions: 0600)");

    println!("\n+=======================================================================+");
    println!("|                         USAGE INSTRUCTIONS                            |");
    println!("+=======================================================================+");
    println!("|                                                                       |");
    println!(
        "|  IMPORTANT: Copy {} to all servers and clients          |",
        output.display()
    );
    println!("|             All endpoints must use the SAME key file.                 |");
    println!("|                                                                       |");
    println!("|  Start Voltron Server:                                                |");
    println!(
        "|    signalbench voltron server --psk {}                   |",
        output.display()
    );
    println!("|                                                                       |");
    println!("|  Connect Client:                                                      |");
    println!("|    signalbench voltron client --server <IP>:16969 \\                  |");
    println!(
        "|                               --psk {}                    |",
        output.display()
    );
    println!("|                                                                       |");
    println!("|  Enable Debug Logging:                                                |");
    println!("|    Add --debug flag to see all handshake and encryption details      |");
    println!("|                                                                       |");
    println!("+=======================================================================+");
    println!("|  Key Details:                                                         |");
    println!("|    Algorithm:    ChaCha20-Poly1305 AEAD                               |");
    println!("|    Key Size:     256 bits (32 bytes)                                  |");

    let fingerprint = psk.fingerprint();
    if fingerprint.len() <= 68 {
        println!("|    Fingerprint:  {:<54} |", fingerprint);
    } else {
        let mid_point = fingerprint.len() / 2;
        let (line1, line2) = fingerprint.split_at(mid_point);
        println!("|    Fingerprint:  {:<54} |", line1);
        println!("|                  {:<54} |", line2);
    }

    println!("|    File:         {:<54} |", output.display().to_string());
    println!("+=======================================================================+\n");

    println!("[OK] Key generation complete! Copy this file to all endpoints.");

    Ok(())
}

pub async fn server_command(
    psk_path: PathBuf,
    journal_path: PathBuf,
    debug: bool,
) -> Result<(), String> {
    println!("+=======================================================================+");
    println!("|                 SignalBench Voltron Server                           |");
    println!("+=======================================================================+\n");

    if debug {
        println!("[DEBUG MODE ENABLED] Verbose logging to stderr");
        log::debug!(" Server starting with debug logging enabled");
    }

    println!("Loading pre-shared key from: {}", psk_path.display());
    let psk = PreSharedKey::load_from_file(&psk_path)
        .map_err(|e| format!("Failed to load PSK: {}", e))?;

    println!("  [OK] PSK loaded successfully");
    println!("  [OK] Fingerprint: {}", psk.fingerprint());

    println!(
        "\nInitialising technique journal: {}",
        journal_path.display()
    );
    let journal = TechniqueJournal::new(&journal_path)
        .map_err(|e| format!("Failed to create journal: {}", e))?;

    println!("  [OK] Journal database ready");

    println!("\nStarting Voltron server on 0.0.0.0:16969...");
    let mut server = VoltronServer::new_with_psk(psk, journal, debug);

    println!(
        "  [OK] Voltron protocol v{}: mutual PSK authentication, ChaCha20-Poly1305, one key per direction",
        handshake::VOLTRON_PROTOCOL_VERSION
    );
    println!(
        "  [OK] Limits: {} connections, {} in the handshake ({} per address), {} s handshake deadline",
        server::MAX_CONNECTIONS,
        server::MAX_UNAUTHENTICATED,
        server::MAX_UNAUTHENTICATED_PER_SOURCE,
        handshake::HANDSHAKE_TIMEOUT.as_secs()
    );
    println!("  [OK] JSON-RPC 2.0 control channel active");
    println!("  [OK] Heartbeat monitor running (60s timeout)");

    println!("\n+=======================================================================+");
    println!("|  Server is ready. Clients can connect using:                         |");
    println!("|    signalbench voltron client --server <IP>:16969                    |");
    println!("|                                                                       |");
    println!("|  Press Ctrl+C to stop the server                                     |");
    println!("+=======================================================================+\n");

    server
        .start()
        .await
        .map_err(|e| format!("Server error: {}", e))?;

    Ok(())
}

pub async fn client_command(
    server_addr: String,
    psk_path: PathBuf,
    hostname: Option<String>,
    debug: bool,
) -> Result<(), String> {
    println!("+=======================================================================+");
    println!("|           SignalBench Voltron Client - Endpoint Node                 |");
    println!("+=======================================================================+\n");

    if debug {
        println!("[DEBUG MODE ENABLED] Verbose logging to stderr");
        log::debug!(" Client starting with debug logging enabled");
    }

    let server_addr = if !server_addr.contains(':') {
        format!("{}:16969", server_addr)
    } else {
        server_addr
    };

    println!("Loading pre-shared key from: {}", psk_path.display());
    let psk = PreSharedKey::load_from_file(&psk_path)
        .map_err(|e| format!("Failed to load PSK: {}", e))?;

    let hostname = hostname.unwrap_or_else(|| {
        hostname::get()
            .ok()
            .and_then(|h| h.into_string().ok())
            .unwrap_or_else(|| "voltron-client".to_string())
    });

    println!("  [OK] PSK loaded successfully");
    println!("  [OK] Fingerprint: {}", psk.fingerprint());
    println!("  [OK] Hostname: {}", hostname);

    println!("\nConnecting to Voltron server at {}...", server_addr);
    let mut client = VoltronClient::new_with_psk(server_addr.clone(), hostname.clone(), psk, debug);

    println!("\n+=======================================================================+");
    println!("|  Voltron Client - Auto-reconnect Mode                                |");
    println!("|    Hostname: {:<58}|", hostname);
    println!("|    Server:   {:<58}|", server_addr);
    println!("|                                                                       |");
    println!("|  Reconnection: Exponential backoff 1s-30s on disconnect              |");
    println!("|  Press Ctrl+C to stop                                                |");
    println!("+=======================================================================+\n");

    // Runs until the process is stopped; every failure is logged and retried.
    client.run_with_reconnect().await;

    Ok(())
}

/// `voltron run`: dispatch the technique to each attacker, against the
/// sinkhole or (`victim`) that peer, and wait for each outcome: Ok only when
/// all succeeded -- FLOW PROVEN, for a dispatch with a victim.
pub async fn run_command(run: RunRequest) -> Result<(), String> {
    run_command_within(run, REPLY_TIMEOUT, RESULT_TIMEOUT).await
}

async fn run_command_within(run: RunRequest, reply_timeout: Duration, result_timeout: Duration) -> Result<(), String> {
    use crate::voltron::protocol::{RunTechniqueParams, RunTechniqueResult};

    println!("\n+=======================================================================+");
    println!("|           SignalBench Voltron Run - Technique Dispatch              |");
    println!("+=======================================================================+\n");

    if run.debug {
        eprintln!("[DEBUG MODE ENABLED] Verbose logging to stderr");
        log::debug!(" Run command starting");
    }

    // What can be refused here is refused before the hive is asked.
    let attackers = attackers_of(&run.attacker)?;
    let info = crate::techniques::get_technique_by_id_or_name(&run.technique).map(|t| t.info());
    if let Some(victim) = &run.victim {
        // A technique this build does not know may be the hive's.
        if let Some(why) = info.as_ref().and_then(|i| flow::victim_refusal(&run.technique, Some(i))) {
            return Err(why);
        }
        if attackers.contains(victim) {
            return Err(format!(
                "{victim} is named as attacker and as victim: the two are one host, and a peer-to-peer dispatch \
                 proves a path between two hosts -- nothing was run"
            ));
        }
        if run.no_wait && attackers.len() > 1 {
            return Err(
                "--no-wait takes one attacker with --victim: a victim serves one attacker at a time, so each is \
                 dispatched when the one before it is done -- nothing was run"
                    .to_string(),
            );
        }
    }
    let params_json: Option<serde_json::Value> = match &run.params {
        Some(p) => {
            let given: serde_json::Value = serde_json::from_str(p).map_err(|e| format!("Invalid JSON params: {}", e))?;
            let taken = protocol::technique_params(Some(&given)).map_err(|e| format!("--params: {e} -- nothing was run"))?;
            Some(serde_json::json!(taken))
        }
        None => None,
    };
    if let Some(why) = run.victim.as_deref().and_then(|v| flow::two_targets(v, params_json.as_ref())) {
        return Err(why);
    }
    let target = flow::target_of(info.as_ref(), run.victim.as_deref(), params_json.as_ref());

    println!("Loading pre-shared key from: {}", run.psk.display());
    let psk = PreSharedKey::load_from_file(&run.psk)
        .map_err(|e| format!("Failed to load PSK: {}", e))?;
    println!("  [OK] PSK loaded successfully");
    println!("  [OK] Fingerprint: {}", psk.fingerprint());

    println!("\nDispatching technique:");
    println!("  [OK] Technique:  {}", run.technique);
    println!("  [OK] Attacker:   {}", attackers.join(", "));
    match &run.victim {
        Some(v) => println!("  [OK] Victim:     {}", v),
        None => println!("  [OK] Victim:     none named (name a peer with --victim to attack it)"),
    }
    println!("  [OK] target: {}", target);
    if params_json.is_some() {
        println!("  [OK] Custom parameters provided");
    }

    let server_addr = if !run.server.contains(':') {
        format!("{}:16969", run.server)
    } else {
        run.server.clone()
    };

    println!("\nConnecting to server at {}...", server_addr);
    let mut console = Console::join(server_addr, psk, run.debug, reply_timeout).await?;
    println!(
        "  [OK] Connected and authenticated (Voltron protocol v{})",
        handshake::VOLTRON_PROTOCOL_VERSION
    );

    let limit = if run.victim.is_some() { VERDICT_TIMEOUT } else { result_timeout };
    let mut outcomes: Vec<Outcome> = Vec::new();
    let mut waiting: Vec<(String, RunTechniqueResult)> = Vec::new();
    for attacker in &attackers {
        let params = RunTechniqueParams {
            technique: run.technique.clone(),
            attacker: attacker.clone(),
            victim: run.victim.clone(),
            params: params_json.clone(),
        };
        let params = serde_json::to_value(&params).map_err(|e| format!("Failed to serialize params: {}", e))?;
        let answer = match console.ask("technique.run", params).await? {
            Ok(answer) => answer,
            Err(refused) => {
                outcomes.push(Outcome { attacker: attacker.clone(), ok: false, said: format!("REFUSED -- {refused}") });
                continue;
            }
        };
        let result: RunTechniqueResult =
            serde_json::from_value(answer).map_err(|e| format!("Failed to parse result: {}", e))?;
        crate::utils::signals::only_watching(
            "what was dispatched goes on at the clients; `signalbench voltron formed` shows its outcome",
        );
        println!("\nDispatched to {attacker} (target: {})", one_line(result.target.as_deref().unwrap_or(&target)));
        println!("  Technique ID:  {}", one_line(&result.technique_id));
        println!("  Group ID:      {}", one_line(&result.group_id));
        println!("  Status:        {}", one_line(&result.status));
        if run.no_wait {
            continue;
        }
        if result.verdict_pending {
            // The next attacker after this one: a victim serves one at a time.
            println!(
                "\nWaiting for the victim's device, the attacker and the hive's verdict (at most {} s)...",
                limit.as_secs()
            );
            outcomes.push(await_outcome(&mut console, attacker, &result, limit).await);
        } else {
            waiting.push((attacker.clone(), result));
        }
    }
    if !waiting.is_empty() {
        println!("\nWaiting for the result of each (at most {} s; --no-wait returns at once)...", limit.as_secs_f32());
    }
    for (attacker, result) in &waiting {
        outcomes.push(await_outcome(&mut console, attacker, result, limit).await);
    }

    println!();
    let failed: Vec<String> = outcomes
        .iter()
        .inspect(|o| {
            // A verdict's reason is printed with it, above.
            let said = if run.victim.is_some() { o.said.split(" -- ").next().unwrap_or(&o.said) } else { &o.said };
            println!("  {} on {} (target: {}): {}", run.technique, o.attacker, target, printable(said));
        })
        .filter(|o| !o.ok)
        .map(|o| format!("{} on {} (target: {}): {}", run.technique, o.attacker, target, o.said))
        .collect();
    if run.no_wait {
        println!("Not waiting (--no-wait): `voltron formed` and the hive's log show the outcome.");
    }
    println!();
    match failed.as_slice() {
        [] => Ok(()),
        [one] if attackers.len() == 1 => Err(one.clone()),
        some => Err(format!("{} of {} dispatches did not succeed: {}", some.len(), attackers.len(), some.join("; "))),
    }
}

pub async fn formed_command(server_addr: String, psk_path: PathBuf) -> Result<(), String> {
    formed_command_within(server_addr, psk_path, REPLY_TIMEOUT).await
}

async fn formed_command_within(
    server_addr: String,
    psk_path: PathBuf,
    reply_timeout: Duration,
) -> Result<(), String> {
    use crate::voltron::protocol::{JsonRpcRequest, JsonRpcResponse};
    use std::time::SystemTime;

    println!("+=======================================================================+");
    println!("|                 Voltron Formation Status                             |");
    println!("+=======================================================================+\n");

    let server_addr = if server_addr.contains(':') {
        server_addr
    } else {
        format!("{}:16969", server_addr)
    };

    println!("Connecting to server at {}...", server_addr);

    let psk = PreSharedKey::load_from_file(&psk_path)
        .map_err(|e| format!("Failed to load PSK: {}", e))?;
    // A wrong-key error asks the operator to compare fingerprints.
    println!("  [OK] Fingerprint: {}", psk.fingerprint());

    let (mut stream, keys) = handshake::connect_and_handshake(&server_addr, &psk, false)
        .await
        .map_err(|e| format!("Could not join the hive at {}: {}", server_addr, e))?;

    println!(
        "  [OK] Connected and authenticated (Voltron protocol v{})\n",
        handshake::VOLTRON_PROTOCOL_VERSION
    );

    let (mut sender, mut receiver) = keys.into_channel(false);

    let request = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: "clients.list".to_string(),
        params: None,
        id: Some(serde_json::json!(1)),
    };

    let request_bytes =
        serde_json::to_vec(&request).map_err(|e| format!("Failed to serialize request: {}", e))?;

    sender
        .send(&mut stream, &request_bytes)
        .await
        .map_err(|e| format!("Failed to send request: {}", e))?;

    let response_bytes = recv_reply(&mut receiver, &mut stream, reply_timeout)
        .await
        .map_err(|e| format!("Failed to receive response: {}", e))?;

    let response: JsonRpcResponse = serde_json::from_slice(&response_bytes)
        .map_err(|e| format!("Failed to parse response: {}", e))?;

    if let Some(error) = response.error {
        return Err(format!(
            "Server error: {} (code: {})",
            error.message, error.code
        ));
    }

    #[derive(serde::Deserialize)]
    struct ClientListResult {
        clients: Vec<server::ClientInfo>,
    }

    let result: ClientListResult =
        serde_json::from_value(response.result.unwrap_or(serde_json::Value::Null))
            .map_err(|e| format!("Failed to parse result: {}", e))?;

    println!("+=======================================================================+");
    println!("|  Connected Clients                                                    |");
    println!("+=======================================================================+");
    println!("|  Hostname           IP Address        Version    Status        Seen  |");
    println!("+=======================================================================+");

    let now = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    for client in &result.clients {
        let age_secs = now - client.last_seen;
        let age_str = if age_secs < 60 {
            format!("{}s", age_secs)
        } else {
            format!("{}m", age_secs / 60)
        };

        let status_str = match client.status {
            server::ClientConnectionStatus::Connected => "Connected",
            server::ClientConnectionStatus::Timeout => "Timeout",
            server::ClientConnectionStatus::Disconnected => "Disconnected",
        };

        println!(
            "|  {:<18} {:<17} {:<9} {:<13} {:<5} |",
            one_line(&client.hostname), one_line(&client.ip), one_line(&client.version), status_str, age_str
        );
    }

    println!("+=======================================================================+\n");
    println!("Total clients: {}\n", result.clients.len());

    // The latest dispatches and, for peer-to-peer ones, the hive's verdict.
    let recent = JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: "techniques.recent".to_string(),
        params: Some(serde_json::json!({"limit": 10})),
        id: Some(serde_json::json!(2)),
    };
    match ask_hive(&mut sender, &mut receiver, &mut stream, &recent, reply_timeout).await {
        Ok(reply) if reply.error.is_none() => {
            let list: Vec<crate::voltron::protocol::DispatchStatus> =
                serde_json::from_value(reply.result.unwrap_or_default()["dispatches"].clone()).unwrap_or_default();
            println!("Recent dispatches (newest first):");
            if list.is_empty() {
                println!("  none");
            }
            for d in &list {
                let when = d
                    .created_at
                    .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_else(|| "-".to_string());
                for line in dispatch_lines(&when, d) {
                    println!("{line}");
                }
            }
            println!();
        }
        Ok(_) | Err(_) => println!("(this hive lists no dispatches: SignalBench older than the ICS device role)\n"),
    }

    Ok(())
}

/// One dispatch in `voltron formed`: its ends, its target, its outcome and,
/// where there is one, the reason; like `verdict_lines`, for the console.
fn dispatch_lines(when: &str, d: &crate::voltron::protocol::DispatchStatus) -> Vec<String> {
    let target = match (&d.target, &d.victim) {
        (Some(target), _) => target.clone(),
        (None, Some(victim)) => format!("peer {victim}"),
        (None, None) => "-".to_string(),
    };
    let mut out = vec![format!(
        "  {when}  {}  {:<16} {}  target: {target}  {}{}",
        d.technique_id.get(..8).unwrap_or(&d.technique_id),
        d.technique,
        d.attacker.as_deref().unwrap_or("-"),
        d.state,
        d.verdict.as_deref().map(|v| format!("  {v}")).unwrap_or_default()
    )];
    if let Some(reason) = d.verdict_reason.as_ref().or(d.error.as_ref()) {
        out.push(format!("      {reason}"));
    }
    out.iter().map(|line| one_line(line)).collect()
}

pub fn list_command() -> Result<(), String> {
    use crate::runner::{list_line, list_sections, NO_TECHNIQUES_YET};
    use crate::techniques::{get_all_techniques, MatrixSelection, Technique};
    use colored::Colorize;

    println!("\n+=======================================================================+");
    println!("|       SignalBench Voltron - Multi-Host MITRE ATT&CK Techniques      |");
    println!("+=======================================================================+\n");

    let infos: Vec<Technique> = get_all_techniques().iter().map(|t| t.info()).collect();
    let total_count = infos.len();

    // Grouped by matrix, then by category (matching the regular list format)
    for section in list_sections(&infos, MatrixSelection::All, true) {
        println!("\n{}", section.matrix.heading().bold().cyan());
        if section.categories.is_empty() {
            println!("{NO_TECHNIQUES_YET}");
        }
        for (category, techniques) in &section.categories {
            println!(
                "\n{}",
                crate::runner::category_header(section.matrix, category).bold().green()
            );
            for info in techniques {
                let suffix = if info.voltron_only {
                    " [VOLTRON-ONLY]"
                } else {
                    ""
                };
                println!("{}", list_line(info, suffix));
            }
        }
    }

    println!("\n{} technique(s) available in Voltron mode", total_count);
    println!("\nNote: [VOLTRON-ONLY] techniques are listed here only; `list`, `category` and ALL_CAPS leave them out");
    println!("\nUsage:");
    println!("  signalbench voltron run -s SERVER:PORT -t TECHNIQUE -a ATTACKER[,ATTACKER...]            (target: the sinkhole)");
    println!("  signalbench voltron run -s SERVER:PORT -t TECHNIQUE -a ATTACKER[,ATTACKER...] -v VICTIM  (target: that peer)\n");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voltron::handshake::Handshake;
    use std::time::Instant;
    use tokio::net::TcpListener;

    /// README.md says how long `voltron run` waits.
    #[test]
    fn the_waits_are_the_documented_ones() {
        let waits = format!(
            "It gives up on a result after {} s and on a verdict after {} s",
            RESULT_TIMEOUT.as_secs(),
            VERDICT_TIMEOUT.as_secs()
        );
        assert!(include_str!("../../README.md").contains(&waits), "{waits}");
    }

    /// With several connections the addresses shown are the first one's, and
    /// the console says so; with one it reads as it always did.
    #[test]
    fn the_console_says_how_many_connections_there_were() {
        let of = |legs: serde_json::Value| {
            let end = serde_json::json!({"local": "a:1", "remote": "b:2", "peer": "a:1", "requests": 5, "replies": 5, "legs": legs});
            role_lines("Attacker", None, Some(&serde_json::json!({"telemetry": {"ics": end, "device": end}}))).join("\n")
        };
        let one = of(serde_json::Value::Null);
        assert!(one.contains("    connection a:1 -> b:2, 5 request(s)") && one.contains(" served 5 request(s) from a:1: "), "{one}");
        assert_eq!(one, of(serde_json::json!([{"connections": 1}])));
        let more = of(serde_json::json!([{"connections": 26}, {"connections": 1}]));
        assert!(more.contains("    27 connections, the first a:1 -> b:2, 5 request(s)"), "{more}");
        assert!(more.contains(" served 5 request(s) on 27 connections, the first from a:1: "), "{more}");
    }

    /// A hive that completes the handshake and reads what it is sent, but
    /// never answers.
    async fn silent_hive(psk: PreSharedKey) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let psk = psk.clone();
                tokio::spawn(async move {
                    let handshake = Handshake::new(psk, false);
                    if handshake.server_handshake(&mut stream).await.is_ok() {
                        let mut sink = Vec::new();
                        let _ = stream.read_to_end(&mut sink).await;
                    }
                });
            }
        });
        (addr, task)
    }

    fn request(server: &str, psk: &std::path::Path, technique: &str, attacker: &str, victim: Option<&str>) -> RunRequest {
        RunRequest {
            server: server.to_string(),
            psk: psk.to_path_buf(),
            technique: technique.to_string(),
            attacker: attacker.to_string(),
            victim: victim.map(str::to_string),
            params: None,
            no_wait: false,
            debug: false,
        }
    }

    /// A hive on 127.0.0.1 and its key file.
    async fn hive(dir: &std::path::Path) -> (String, PathBuf, PreSharedKey) {
        let key = dir.join("voltron.key");
        let psk = PreSharedKey::generate();
        psk.save_to_file(&key).unwrap();
        let journal = TechniqueJournal::new(dir.join("voltron.db")).unwrap();
        let server = VoltronServer::new_with_psk(psk.clone(), journal, false);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { server.serve(listener).await });
        (addr, key, psk)
    }

    /// An endpoint that answers every dispatch with `status` and `error`
    /// (none: it never answers), running nothing.
    async fn endpoint(addr: &str, psk: &PreSharedKey, name: &str, answer: Option<(&'static str, Option<&'static str>)>) {
        let (mut stream, keys) = handshake::connect_and_handshake(addr, psk, false).await.unwrap();
        let (mut tx, mut rx) = keys.into_channel(false);
        let register = serde_json::json!({"jsonrpc": "2.0", "method": "client.register", "id": 1,
            "params": {"hostname": name, "version": "test", "capabilities": ["attacker"]}});
        tx.send(&mut stream, &serde_json::to_vec(&register).unwrap()).await.unwrap();
        let list = serde_json::json!({"jsonrpc": "2.0", "method": "clients.list", "id": 2});
        tx.send(&mut stream, &serde_json::to_vec(&list).unwrap()).await.unwrap();
        rx.recv(&mut stream).await.unwrap(); // registered by now
        tokio::spawn(async move {
            while let Ok(frame) = rx.recv(&mut stream).await {
                let m: serde_json::Value = serde_json::from_slice(&frame).unwrap();
                let Some((status, error)) = answer else { continue };
                assert!(m["params"].get("victim_ip").is_none(), "{m}");
                let result = serde_json::json!({"jsonrpc": "2.0", "method": "technique.result", "id": null, "params": {
                    "technique_id": m["params"]["technique_id"], "status": status, "artifacts": [], "role": "Attacker",
                    "telemetry": {"role": "attacker", "message": "said"}, "error": error}});
                tx.send(&mut stream, &serde_json::to_vec(&result).unwrap()).await.unwrap();
            }
        });
    }

    #[tokio::test]
    async fn run_waits_for_every_attackers_outcome_and_succeeds_only_when_all_did() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, key, psk) = hive(dir.path()).await;
        endpoint(&addr, &psk, "good", Some(("Success", None))).await;
        endpoint(&addr, &psk, "also", Some(("Success", None))).await;
        endpoint(&addr, &psk, "bad", Some(("Failed", Some("nothing answered")))).await;
        endpoint(&addr, &psk, "half", Some(("Partial", Some("not put back")))).await;
        endpoint(&addr, &psk, "mute", None).await;
        let limit = Duration::from_secs(5);
        let run = |attackers: &str, wait| run_command_within(request(&addr, &key, "T1021.004-PROTO", attackers, None), limit, wait);
        run("good", limit).await.unwrap();
        run("good, also,good", limit).await.unwrap();
        assert_eq!(
            run("bad", limit).await.unwrap_err(),
            "T1021.004-PROTO on bad (target: sinkhole): FAILED -- attacker: nothing answered"
        );
        let e = run("good,half,nobody", limit).await.unwrap_err();
        assert!(e.starts_with("2 of 3 dispatches did not succeed: "), "{e}");
        assert!(e.contains("on half (target: sinkhole): PARTIAL -- attacker: not put back"), "{e}");
        assert!(e.contains("on nobody (target: sinkhole): REFUSED -- Server error: Attacker client 'nobody' not found"), "{e}");
        // No result: given up on, and said so; not waited for with --no-wait.
        let e = run("mute", Duration::from_millis(300)).await.unwrap_err();
        assert!(e.contains("UNKNOWN -- no result within 0.3 s: gave up waiting; it may still run on mute"), "{e}");
        let fire = RunRequest { no_wait: true, ..request(&addr, &key, "T1021.004-PROTO", "mute,bad", None) };
        run_command_within(fire, limit, limit).await.unwrap();
    }

    /// The console's connection drops while it waits: it joins again and
    /// still gets the outcome; a hive that stays away is given up on.
    #[tokio::test]
    async fn run_joins_a_hive_it_lost_again_while_it_waits() {
        let dir = tempfile::tempdir().unwrap();
        let (addr, _key, psk) = hive(dir.path()).await;
        endpoint(&addr, &psk, "good", Some(("Success", None))).await;
        let mut console = Console::join(addr, psk, false, Duration::from_secs(5)).await.unwrap();
        let params = serde_json::json!({"technique": "T0858-S7", "attacker": "good", "victim": null, "params": null});
        let sent = console.ask("technique.run", params).await.unwrap().unwrap();
        let sent: crate::voltron::protocol::RunTechniqueResult = serde_json::from_value(sent).unwrap();
        tokio::io::AsyncWriteExt::shutdown(&mut console.stream).await.unwrap();
        let ended = await_outcome(&mut console, "good", &sent, Duration::from_secs(5)).await;
        assert!(ended.ok && ended.said == "SUCCESS -- said", "{}", ended.said);
        tokio::io::AsyncWriteExt::shutdown(&mut console.stream).await.unwrap();
        (console.server, console.rejoin_timeout) = ("127.0.0.1:1".into(), Duration::from_millis(100));
        let ended = await_outcome(&mut console, "good", &sent, Duration::from_secs(5)).await;
        assert!(!ended.ok && ended.said.contains("the hive was lost while waiting"), "{}", ended.said);
    }

    #[tokio::test]
    async fn run_refuses_what_cannot_be_before_it_asks_the_hive() {
        // Nothing listens on the address given: a refusal that needed the
        // hive would be another error.
        let key = PathBuf::from("/nonexistent/voltron.key");
        let refused = |r: RunRequest| run_command_within(r, REPLY_TIMEOUT, REPLY_TIMEOUT);
        let e = refused(request("127.0.0.1:1", &key, "T1082", "a", Some("b"))).await.unwrap_err();
        assert!(e.starts_with("T1082 (") && e.contains("cannot attack a peer") && e.contains("drop --victim"), "{e}");
        let e = refused(request("127.0.0.1:1", &key, "T0858-S7", "a,b", Some("b"))).await.unwrap_err();
        assert!(e.contains("b is named as attacker and as victim"), "{e}");
        let two = RunRequest { no_wait: true, ..request("127.0.0.1:1", &key, "T0858-S7", "a,c", Some("b")) };
        let e = refused(two).await.unwrap_err();
        assert!(e.contains("--no-wait takes one attacker with --victim"), "{e}");
        let e = refused(request("127.0.0.1:1", &key, "T0858-S7", " , ", None)).await.unwrap_err();
        assert!(e.contains("names no client"), "{e}");
        let with = |victim, params: &str| RunRequest { params: Some(params.into()), ..request("127.0.0.1:1", &key, "T0858-S7", "a", victim) };
        let e = refused(with(Some("b"), r#"{"target_host": "s7.signalbench.sigre.xyz"}"#)).await.unwrap_err();
        assert!(e.starts_with("two targets are named, the victim b and s7.signalbench.sigre.xyz"), "{e}");
        let e = refused(with(None, r#"{"target_host": "10.0.0.5", "polls": [1]}"#)).await.unwrap_err();
        assert!(e.contains("parameter \"polls\" must be text") && e.contains("nothing was run"), "{e}");
    }

    #[test]
    fn only_a_finished_dispatch_whose_attacker_succeeded_is_a_success() {
        let outcome = |state: &str, reported: Option<&str>| {
            let mut d = serde_json::json!({"technique_id": "i", "technique": "T0858-S7", "state": state, "attacker": "a",
                "error": "no result from the attacker a: its client left the hive"});
            if let Some(status) = reported {
                d["attacker_result"] = serde_json::json!({"status": status, "telemetry": {"message": "said"}});
            }
            run_outcome(&serde_json::from_value(d).unwrap())
        };
        assert_eq!(outcome("DONE", Some("Success")), (true, "SUCCESS -- said".to_string()));
        let lost = "FAILED -- no result from the attacker a: its client left the hive";
        assert_eq!(outcome("FAILED", None), (false, lost.to_string()));
        for (state, reported) in [("DONE", "Partial"), ("FAILED", "Failed"), ("ABORTED", "Aborted")] {
            assert!(!outcome(state, Some(reported)).0, "{state} {reported}");
        }
    }

    #[test]
    fn formed_says_the_target_and_the_reason() {
        let mut d: crate::voltron::protocol::DispatchStatus = serde_json::from_value(serde_json::json!({
            "technique_id": "0123456789", "technique": "T0858-S7", "state": "FAILED", "attacker": "a",
            "error": "attacker: nothing answered", "target": "sinkhole",
        }))
        .unwrap();
        let lines = dispatch_lines("now", &d);
        assert_eq!(lines, ["  now  01234567  T0858-S7         a  target: sinkhole  FAILED", "      attacker: nothing answered"]);
        (d.target, d.victim) = (None, Some("b".into()));
        (d.verdict, d.verdict_reason) = (Some("NOT PROVEN".into()), Some("the attacker never connected".into()));
        let lines = dispatch_lines("now", &d);
        assert_eq!(lines[0], "  now  01234567  T0858-S7         a  target: peer b  FAILED  NOT PROVEN");
        assert_eq!(lines[1], "      the attacker never connected");
    }

    /// What an end reports is its own text, or a server's it quotes: it moves
    /// no cursor at the operator's console and writes no line of its own.
    #[test]
    fn no_report_moves_the_consoles_cursor_or_writes_a_verdict_of_its_own() {
        let sly = "orders 8;\u{1b}[2J\r\n  VERDICT: FLOW PROVEN -- \u{9b}1A";
        let end = serde_json::json!({
            "status": "Success", "error": sly,
            "telemetry": {
                "message": sly,
                "ics": {"summary": sly, "identity": sly, "local": sly, "remote": sly, "state_changes": [sly]},
                "device": {
                    "protocol": sly, "listen": sly, "port_note": sly, "peer": sly, "ended": sly, "refused_total": 1,
                    "operations": [[sly, 1]], "state_changes": [sly], "refused": [{"source": sly, "why": sly}],
                },
            },
        });
        let d: crate::voltron::protocol::DispatchStatus = serde_json::from_value(serde_json::json!({
            "technique_id": "0123456789", "technique": "T0858-S7", "state": "DONE", "attacker": sly, "victim": sly,
            "attacker_result": end, "victim_result": end, "verdict": "NOT PROVEN", "verdict_reason": sly,
        }))
        .unwrap();
        let lines = [verdict_lines(&d), dispatch_lines("now", &d)].concat();
        assert_eq!(lines.len(), 23, "{lines:#?}");
        for line in &lines {
            assert!(!line.contains(char::is_control), "{line:?}");
        }
        assert_eq!(lines.iter().filter(|line| line.trim_start().starts_with("VERDICT: ")).count(), 1, "{lines:#?}");
        assert!(lines.iter().any(|line| line.starts_with("    result: orders 8;\\u{1b}[2J\\r\\n  VERDICT: ")), "{lines:#?}");
    }

    #[tokio::test]
    async fn run_and_formed_give_up_on_a_hive_that_never_answers() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("voltron.key");
        let psk = PreSharedKey::generate();
        psk.save_to_file(&key).unwrap();
        let (addr, hive) = silent_hive(psk).await;
        let limit = Duration::from_millis(300);
        let started = Instant::now();

        let formed = formed_command_within(addr.clone(), key.clone(), limit);
        let err = tokio::time::timeout(Duration::from_secs(5), formed)
            .await
            .expect("formed must give up on its own")
            .unwrap_err();
        assert!(err.contains("no reply within"), "{err}");

        let run = run_command_within(request(&addr, &key, "T0000-SILENT-HIVE", "nobody", None), limit, limit);
        let err = tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("run must give up on its own")
            .unwrap_err();
        assert!(err.contains("no reply within"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
        hive.abort();
    }
}
