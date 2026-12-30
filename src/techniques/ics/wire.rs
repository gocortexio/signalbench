// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What every ICS technique shares: the `Wire` its bytes go out on -- the ICS
//! target guard's `IcsConnection`, and nothing else in production -- and the
//! executor (`run`) that checks the parameters, asks the guard where the
//! traffic may go, plans a dry run (which sends nothing: no resolution, no
//! connection, no file), creates the run's log through the guarded helper,
//! connects, runs the technique's exchange with every step bounded, closes
//! and reports what the device answered.
//!
//! `Wire` is a trait so the exchanges can be driven by a scripted fake in the
//! unit tests (no network); its one real implementation is the guard's
//! connection, whose `send_read` and `send_state_change` decode every frame.
//! A Voltron peer's connection the guard gives only once the victim's device
//! has said it accepted it, so no exchange runs on one that went elsewhere.
//!
//! In a Voltron dispatch's VICTIM role the executor runs the device
//! (`IcsDevices`, outside this module: the sinkhole's PLC for the attacker's
//! one connection) instead; in the ATTACKER role it leaves what the exchange
//! did with the guard (`IcsTarget::record`) for the hive's verdict.
//!
//! A `Probe` has one connection.  A technique that opens several is a `Flow`
//! (flow.rs), which shares this file's parameters, victim's role, log and
//! result.

use crate::config::TechniqueConfig;
use crate::safety::ics_device::IcsDevices;
use crate::safety::ics_target::{AttackRecord, IcsConnection, IcsRefusal, IcsTarget, Leg, StateChange};
use crate::techniques::{Matrix, SimulationResult, Technique, TechniqueParameter};
use async_trait::async_trait;
use log::{info, warn};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::time::Duration;

/// How a request goes out: through the guard's `send_read`, or through
/// `send_state_change` with the label the guard checks against the PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Read,
    Change(StateChange),
}

/// A connection an ICS exchange runs over.  In production the guard's
/// `IcsConnection`: every `put` is decoded by the guard before a byte leaves.
#[async_trait]
pub trait Wire: Send {
    /// What the connection reached, for the log.
    fn peer(&self) -> String;
    /// Err when `put` would send nothing any more: asked before a request is
    /// written into the log.
    fn may_send(&self) -> std::io::Result<()> {
        Ok(())
    }
    /// Send `bytes` (one or more frames) within `timeout`.
    async fn put(&mut self, kind: Kind, bytes: &[u8], timeout: Duration) -> std::io::Result<()>;
    /// Read exactly `buf.len()` bytes within `timeout`.
    async fn take(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<()>;
    /// Close the connection (a FIN).
    fn hang_up(self) -> Pin<Box<dyn Future<Output = ()> + Send>>
    where
        Self: Sized;
    /// The connection's local and remote address, when it has them.
    fn endpoints(&self) -> Option<(String, String)> {
        None
    }
}

#[async_trait]
impl Wire for IcsConnection {
    fn peer(&self) -> String {
        self.target().to_string()
    }

    async fn put(&mut self, kind: Kind, bytes: &[u8], timeout: Duration) -> std::io::Result<()> {
        match kind {
            Kind::Read => self.send_read(bytes, timeout).await,
            Kind::Change(change) => self.send_state_change(change, bytes, timeout).await,
        }
    }

    async fn take(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<()> {
        self.recv_exact(buf, timeout).await
    }

    fn hang_up(self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(self.close())
    }

    fn endpoints(&self) -> Option<(String, String)> {
        IcsConnection::endpoints(self)
    }
}

/// Bytes of a frame shown in the log; the rest is elided.
const HEX_SHOWN: usize = 320;

/// `bytes` as hex, at most `HEX_SHOWN` of them.
pub fn hex_shown(bytes: &[u8]) -> String {
    match bytes.get(..HEX_SHOWN) {
        Some(head) if bytes.len() > HEX_SHOWN => format!("{}...", hex::encode(head)),
        _ => hex::encode(bytes),
    }
}

/// The exchange as it happened: every frame sent and received (hex, with what
/// it is), and notes.  Written to the run's log.  It also remembers every
/// state change sent, so a run that ends early after one says the device may
/// be left changed.
#[derive(Debug, Default)]
pub struct Transcript {
    lines: Vec<String>,
    changes: Vec<String>,
}

impl Transcript {
    pub fn note(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    pub fn sent(&mut self, what: &str, bytes: &[u8]) {
        self.lines
            .push(format!("C->S {what} ({} bytes) {}", bytes.len(), hex_shown(bytes)));
    }

    /// A frame about to go out as `kind`: logged, and a state change
    /// remembered (an upload and a password guessed change nothing on the
    /// device, so they are not).
    pub fn sent_as(&mut self, kind: Kind, what: &str, bytes: &[u8]) {
        if let Kind::Change(change) = kind {
            if !matches!(change, StateChange::Upload | StateChange::Password) {
                self.changes.push(format!("{change:?} ({what})"));
            }
        }
        self.sent(what, bytes);
    }

    /// The state changes sent, in order.
    pub fn changes(&self) -> &[String] {
        &self.changes
    }

    pub fn got(&mut self, what: &str, bytes: &[u8]) {
        self.lines
            .push(format!("S->C {what} ({} bytes) {}", bytes.len(), hex_shown(bytes)));
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }
}

/// The checked parameters of one run.
#[derive(Debug, Clone)]
pub struct Params {
    /// Each step's bound: the connection, every send, every reply.
    pub step: Duration,
    /// Polls (T0801), and the time between them.
    pub polls: u32,
    pub interval: Duration,
}

impl Params {
    /// The bound on a whole exchange: generous for the steps any technique
    /// makes, plus its polling.
    pub fn whole(&self) -> Duration {
        self.step * 96 + self.interval * self.polls
    }
}

const DEFAULT_STEP_MS: u64 = 3000;
const DEFAULT_POLLS: u64 = 5;
const DEFAULT_INTERVAL_MS: u64 = 1000;

/// A parameter's text, trimmed, when it is given and not empty.
pub fn text(config: &TechniqueConfig, key: &str) -> Option<String> {
    config
        .parameters
        .get(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn number(config: &TechniqueConfig, key: &str, default: u64, low: u64, high: u64) -> Result<u64, String> {
    match text(config, key) {
        None => Ok(default),
        Some(v) => {
            let n: Option<u64> = v.parse().ok();
            n.filter(|n| (low..=high).contains(n))
                .ok_or_else(|| format!("{key} must be {low}-{high}, not '{v}'"))
        }
    }
}

/// What a technique is, for `info()`, its parameters, its log and its dry run.
#[derive(Debug, Clone)]
pub struct Spec {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    /// The services it reaches, and the connections it opens to each: one
    /// and one for a `Probe`.
    pub legs: &'static [Leg],
    /// Enterprise for one of that matrix's techniques that goes through the
    /// guard because a controller would obey what it sends.
    pub matrix: Matrix,
    pub description: &'static str,
    pub detection: String,
    /// The default log path.
    pub log: &'static str,
    /// What a run does, after "would connect to <target> and ...".
    pub plan: String,
    /// Some(the longest interval_ms allowed): the technique polls.
    pub polling: Option<u64>,
    /// Some(default path): the technique saves what it uploaded there.
    pub saves: Option<&'static str>,
}

fn parameter(name: &str, description: String, default: Option<String>) -> TechniqueParameter {
    TechniqueParameter {
        name: name.to_string(),
        description,
        required: false,
        default,
    }
}

/// The different texts of `each`, in order, with `between` between them.
pub fn listed(each: impl Iterator<Item = String>, between: &str) -> String {
    let mut all: Vec<String> = Vec::new();
    for text in each {
        if !all.contains(&text) {
            all.push(text);
        }
    }
    all.join(between)
}

/// "S7comm", or "IEC 104, MMS, HTTP proxy".
fn services(legs: &[Leg]) -> String {
    listed(legs.iter().map(|leg| leg.service.label().to_string()), ", ")
}

impl Spec {
    /// Whether it can only go to a Voltron peer: a service of it has no
    /// sinkhole.
    pub fn voltron_only(&self) -> bool {
        self.legs.iter().any(|leg| leg.service.sinkhole_host().is_none())
    }

    pub fn services(&self) -> String {
        services(self.legs)
    }

    /// The sinkhole names it reaches, with their ports.
    fn sinkholes(&self) -> String {
        let hosts = listed(self.legs.iter().filter_map(|leg| leg.service.sinkhole_host()).map(str::to_string), "\n");
        let with_ports = |host: &str| {
            let ports: Vec<String> = self
                .legs
                .iter()
                .filter(|leg| leg.service.sinkhole_host() == Some(host))
                .map(|leg| leg.service.port().to_string())
                .collect();
            let word = if ports.len() == 1 { "port" } else { "ports" };
            format!("the sinkhole name {host} ({word} {})", ports.join(", "))
        };
        let each: Vec<String> = hosts.lines().map(with_ports).collect();
        each.join(", ")
    }

    pub fn info(&self) -> Technique {
        let service = self.services();
        let target = if self.voltron_only() {
            let ports = listed(self.legs.iter().map(|leg| format!("{}/{}", leg.service.port(), leg.service.transport())), ", ");
            format!(
                "{service} target: only the Voltron peer of an authenticated dispatch (port {ports}): name a victim -- \
                 the ICS target guard refuses anything else, the sinkhole included"
            )
        } else {
            format!(
                "{service} target: only {} or the Voltron peer of an authenticated dispatch -- the ICS target guard \
                 refuses anything else",
                self.sinkholes()
            )
        };
        let host = self.legs.first().filter(|_| !self.voltron_only()).and_then(|leg| leg.service.sinkhole_host());
        let mut parameters = vec![
            parameter("target_host", target, host.map(str::to_string)),
            parameter(
                "timeout_ms",
                "Bound on each step (the connection, every send, every reply), 100-30000 ms".into(),
                Some(DEFAULT_STEP_MS.to_string()),
            ),
            parameter("log_file", "Path to save the exchange log".into(), Some(self.log.to_string())),
        ];
        if let Some(max) = self.polling {
            parameters.push(parameter("polls", "Number of polls, 1-60".into(), Some(DEFAULT_POLLS.to_string())));
            parameters.push(parameter(
                "interval_ms",
                format!("Time between polls, 100-{max} ms (polls x interval_ms at most 100 s against a Voltron peer)"),
                Some(DEFAULT_INTERVAL_MS.to_string()),
            ));
        }
        if let Some(path) = self.saves {
            parameters.push(parameter(
                "block_file",
                "Path to save the uploaded block to".into(),
                Some(path.to_string()),
            ));
        }
        Technique {
            id: self.id.to_string(),
            name: self.name.to_string(),
            description: self.description.to_string(),
            category: self.category.to_string(),
            parameters,
            detection: self.detection.clone(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: self.voltron_only(),
            matrix: self.matrix,
        }
    }

    pub fn params(&self, config: &TechniqueConfig) -> Result<Params, String> {
        let step = number(config, "timeout_ms", DEFAULT_STEP_MS, 100, 30_000)?;
        let (polls, interval) = match self.polling {
            Some(max) => (
                number(config, "polls", DEFAULT_POLLS, 1, 60)?,
                number(config, "interval_ms", DEFAULT_INTERVAL_MS.min(max), 100, max)?,
            ),
            None => (0, 0),
        };
        Ok(Params {
            step: Duration::from_millis(step),
            polls: polls as u32,
            interval: Duration::from_millis(interval),
        })
    }
}

/// What an exchange found: the summary for the result, whether something it
/// changed could not be put back (`partial`), what it uploaded, and the
/// device's identity when it read one.
#[derive(Debug, Default)]
pub struct Outcome {
    pub summary: String,
    pub partial: bool,
    pub saved: Option<Vec<u8>>,
    pub identity: Option<String>,
}

impl Outcome {
    pub fn done(summary: String) -> Outcome {
        Outcome {
            summary,
            ..Outcome::default()
        }
    }
}

/// How a change ended: the summary's tail and whether the result is
/// [PARTIAL].  `back`: what was changed was put back and read back as it
/// was; `lost`: the change's own answer never came (or did not parse), so
/// the device may have applied it -- the restore was sent all the same.
pub fn verdict(back: bool, lost: bool, what: &str) -> (String, bool) {
    match (back, lost) {
        (true, false) => (String::new(), false),
        (true, true) => (format!(" -- {what} put back, though the change's own answer was lost"), true),
        (false, _) => (format!(" -- {what} NOT restored"), true),
    }
}

/// An ICS technique's exchange.
#[async_trait]
pub trait Probe: Sync {
    fn spec(&self) -> Spec;

    /// The exchange on an open connection, each step within `p.step`.
    async fn exchange<W: Wire>(&self, wire: &mut W, p: &Params, t: &mut Transcript) -> Result<Outcome, String>;
}

/// The result of a technique's VICTIM role; None in any other.
pub async fn victim_role(spec: &Spec, config: &TechniqueConfig, dry_run: bool) -> Option<SimulationResult> {
    victims_half(spec.id, spec.name, spec.legs, config, dry_run).await
}

/// The same for a technique that has no `Spec`: the malware check-ins, which
/// go through the guard to a Voltron peer only.
pub async fn victims_half(
    id: &str,
    name: &str,
    legs: &[Leg],
    config: &TechniqueConfig,
    dry_run: bool,
) -> Option<SimulationResult> {
    let role = text(config, "__voltron_role").map(|r| r.to_lowercase());
    if role.as_deref() != Some("victim") {
        return None;
    }
    let done = |success: bool, message: String| {
        Some(SimulationResult {
            technique_id: id.to_string(),
            success,
            message,
            artifacts: vec![],
            cleanup_required: false,
        })
    };
    // A Voltron victim dispatch's device: the sinkhole's PLC, for the
    // attacker's connection or connections.
    let Some(device) = IcsDevices::for_dispatch(legs, config) else {
        return done(
            true,
            format!(
                "{name} victim role: nothing to prepare (the attacker's {} traffic comes to this host as \
                 the Voltron peer)",
                services(legs)
            ),
        );
    };
    if dry_run {
        let would = device.describe();
        return done(true, format!("DRY RUN: {name} victim role: would {would}; nothing listened"));
    }
    info!("[{id}] {name} victim role: {}", device.describe());
    let report = device.serve().await;
    done(report.served(), format!("{name} victim role: {}", report.summary()))
}

/// The result of a dry run: what a run would do at `target`.
pub fn planned(spec: &Spec, target: &str, step: Duration, log_name: &str) -> SimulationResult {
    SimulationResult {
        technique_id: spec.id.to_string(),
        success: true,
        message: format!(
            "DRY RUN: {}: would connect to {target} and {} -- each step within {} ms -- and log it to \
             {log_name}; nothing sent",
            spec.name,
            spec.plan,
            step.as_millis()
        ),
        artifacts: vec![],
        cleanup_required: false,
    }
}

/// The run's log, its first lines written.
pub fn begin_log(spec: &Spec, requested: Option<&str>, target: &str) -> Result<(String, impl Write + Send), String> {
    let (path, mut log) = crate::utils::create_run_log(requested, spec.log)?;
    let _ = writeln!(log, "=== SignalBench {} ===", spec.name);
    let matrix = match spec.matrix {
        Matrix::Ics => "MITRE ATT&CK for ICS",
        Matrix::Enterprise => "MITRE ATT&CK Enterprise",
    };
    let _ = writeln!(log, "Technique ID: {} ({matrix})", spec.id);
    let _ = writeln!(log, "Timestamp: {}", chrono::Local::now());
    let _ = writeln!(log, "Target: {target}");
    info!("[{}] {} against {target}", spec.id, spec.name);
    Ok((path, log))
}

/// Run `probe`: parameters, the guard's decision, the dry run, the log, the
/// connection (`connect`: the guard's `IcsTarget::connect` in production),
/// the exchange, the close, the result.
pub async fn run<P, W, C, F>(
    probe: &P,
    config: &TechniqueConfig,
    dry_run: bool,
    connect: C,
) -> Result<SimulationResult, String>
where
    P: Probe,
    W: Wire,
    C: FnOnce(IcsTarget, Duration) -> F + Send,
    F: Future<Output = Result<W, IcsRefusal>> + Send,
{
    let spec = probe.spec();
    let id = spec.id.to_string();
    if let Some(result) = victim_role(&spec, config, dry_run).await {
        return Ok(result);
    }
    let [Leg { service, connections: 1 }] = *spec.legs else {
        return Err(format!("{}: a probe has one connection", spec.id));
    };
    let params = spec.params(config)?;
    let requested = text(config, "target_host");
    let target = IcsTarget::authorize(service, requested.as_deref(), config).map_err(|e| e.to_string())?;
    target.serves_polling_for(params.interval * params.polls)?;
    let requested_log = text(config, "log_file");
    let log_name = requested_log.clone().unwrap_or_else(|| spec.log.to_string());

    if dry_run {
        return Ok(planned(&spec, &target.describe(), params.step, &log_name));
    }

    let (log_path, mut log) = begin_log(&spec, requested_log.as_deref(), &target.describe())?;

    let mut artifacts = vec![log_path];
    let mut t = Transcript::default();
    let started = std::time::Instant::now();
    let mut endpoints = None;
    // The guard connected, from here, and gave no connection: nothing could
    // be sent.
    let mut unconfirmed = None;
    let result = match connect(target.clone(), params.step).await {
        Err(e) => {
            if let IcsRefusal::Unconfirmed { local, .. } = &e {
                unconfirmed = Some(local.to_string());
            }
            Err(e.to_string())
        }
        Ok(mut wire) => {
            let peer = wire.peer();
            endpoints = wire.endpoints();
            t.note(format!("Connected: {peer}"));
            let bound = params.whole();
            let r = match tokio::time::timeout(bound, probe.exchange(&mut wire, &params, &mut t)).await {
                Ok(r) => r,
                Err(_) => Err(format!("the exchange was not done within {} s", bound.as_secs())),
            };
            wire.hang_up().await;
            r.map(|outcome| (outcome, peer))
        }
    };
    for line in t.lines() {
        let _ = writeln!(log, "{line}");
    }
    let answered = result.is_ok();
    let (partial, identity) = match &result {
        Ok((outcome, _)) => (outcome.partial, outcome.identity.clone()),
        Err(_) => (false, None),
    };
    let (success, message) = match result {
        Ok((outcome, peer)) => {
            if let (Some(bytes), Some(default)) = (&outcome.saved, spec.saves) {
                let wanted = text(config, "block_file");
                match crate::utils::create_run_log(wanted.as_deref(), default) {
                    Ok((path, mut file)) => {
                        let _ = file.write_all(bytes);
                        let _ = writeln!(log, "Saved the uploaded block ({} bytes) to {path}", bytes.len());
                        artifacts.push(path);
                    }
                    Err(e) => {
                        let _ = writeln!(log, "The uploaded block was not saved: {e}");
                    }
                }
            }
            let prefix = if outcome.partial { "[PARTIAL] " } else { "" };
            (true, format!("{prefix}{}: {peer}: {}", spec.name, outcome.summary))
        }
        // Ended early after a state change went out (the whole exchange's
        // bound cut it off, or a step failed before the change was put
        // back): it may still be in force.
        Err(e) if !t.changes().is_empty() => (
            false,
            format!(
                "[PARTIAL] {}: {} -- ended early after sending {}: the device may be left changed: {e}",
                spec.name,
                target.describe(),
                t.changes().join(", ")
            ),
        ),
        Err(e) => (false, format!("{}: {} -- ended early: {e}", spec.name, target.describe())),
    };
    let _ = writeln!(log, "Result: {message}");
    let _ = writeln!(log, "Elapsed: {} ms", started.elapsed().as_millis());
    // What it did, for a Voltron dispatch's verdict (the guard keeps it for
    // a peer only).
    let lines = t.lines();
    let (local, remote) = endpoints.unzip();
    target.record(AttackRecord {
        technique: spec.id.to_string(),
        unconfirmed: unconfirmed.is_some(),
        local: local.or(unconfirmed),
        remote,
        requests: lines.iter().filter(|l| l.starts_with("C->S ")).count() as u32,
        replies: lines.iter().filter(|l| l.starts_with("S->C ")).count() as u32,
        state_changes: t.changes().to_vec(),
        answered,
        partial,
        identity,
        summary: message.clone(),
        trace: lines.to_vec(),
        ..AttackRecord::default()
    });
    if success {
        info!("[{}] {message}", spec.id);
    } else {
        warn!("[{}] {message}", spec.id);
    }
    Ok(SimulationResult {
        technique_id: id,
        success,
        message,
        artifacts,
        cleanup_required: true,
    })
}

/// Remove a run's artifacts (its log, an uploaded block) through the guarded
/// helper.
pub async fn cleanup(artifacts: &[String]) -> Result<(), String> {
    crate::utils::remove_artifacts(artifacts)
}

/// The production connector: the guard resolves and connects, within `step`
/// (and a Voltron peer's connection is then confirmed, or refused).
pub async fn guarded(target: IcsTarget, step: Duration) -> Result<IcsConnection, IcsRefusal> {
    target.connect(step).await
}

/// A scripted `Wire` for the unit tests: every `put` is recorded with its
/// kind (in `sent`, shared so a test can read it after the run) and appends
/// the next scripted reply to what `take` reads.  No network.
#[cfg(test)]
pub mod script {
    use super::{Kind, Wire};
    use async_trait::async_trait;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    pub type Sent = Arc<Mutex<Vec<(Kind, Vec<u8>)>>>;

    #[derive(Debug, Default)]
    pub struct Script {
        pub sent: Sent,
        replies: VecDeque<Vec<u8>>,
        pending: VecDeque<u8>,
    }

    impl Script {
        pub fn new(replies: Vec<Vec<u8>>) -> Script {
            Script {
                replies: replies.into(),
                ..Script::default()
            }
        }
    }

    #[async_trait]
    impl Wire for Script {
        fn peer(&self) -> String {
            "scripted peer".into()
        }

        async fn put(&mut self, kind: Kind, bytes: &[u8], _timeout: Duration) -> std::io::Result<()> {
            if let Ok(mut sent) = self.sent.lock() {
                sent.push((kind, bytes.to_vec()));
            }
            if let Some(reply) = self.replies.pop_front() {
                self.pending.extend(reply);
            }
            Ok(())
        }

        async fn take(&mut self, buf: &mut [u8], _timeout: Duration) -> std::io::Result<()> {
            if self.pending.len() < buf.len() {
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "ICS read timed out"));
            }
            for b in buf.iter_mut() {
                *b = self.pending.pop_front().unwrap_or(0);
            }
            Ok(())
        }

        fn hang_up(self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
            Box::pin(async {})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::script::Script;
    use super::*;
    use crate::safety::ics_target::IcsService;

    /// An exchange that sends `kinds` and then fails.
    struct Cut(Vec<Kind>);

    #[async_trait]
    impl Probe for Cut {
        fn spec(&self) -> Spec {
            Spec {
                id: "T0000-TEST",
                name: "A test exchange",
                category: "execution",
                legs: &[Leg { service: IcsService::S7comm, connections: 1 }],
                matrix: Matrix::Ics,
                description: "",
                detection: String::new(),
                log: "/tmp/signalbench_t0000_test.log",
                plan: "fail".into(),
                polling: None,
                saves: None,
            }
        }

        async fn exchange<W: Wire>(&self, wire: &mut W, p: &Params, t: &mut Transcript) -> Result<Outcome, String> {
            for (n, kind) in self.0.iter().enumerate() {
                t.sent_as(*kind, &format!("frame {n}"), &[0x03]);
                wire.put(*kind, &[0x03], p.step).await.map_err(|e| e.to_string())?;
            }
            Err("cut off".into())
        }
    }

    async fn ended(kinds: Vec<Kind>) -> SimulationResult {
        let n: u32 = rand::random();
        let log = std::env::temp_dir().join(format!("sb-ics-wire-{n:08x}.log"));
        let mut c = TechniqueConfig::default();
        c.parameters.insert("log_file".into(), log.to_string_lossy().into_owned());
        let r = run(&Cut(kinds), &c, false, |_, _| async { Ok(Script::new(vec![])) })
            .await
            .unwrap();
        cleanup(&r.artifacts).await.unwrap();
        r
    }

    #[tokio::test]
    async fn a_run_that_ends_early_after_a_state_change_is_partial() {
        let stop = Kind::Change(StateChange::Stop);
        let r = ended(vec![Kind::Read, stop]).await;
        assert!(!r.success, "{}", r.message);
        assert!(
            r.message.starts_with(
                "[PARTIAL] A test exchange: s7.signalbench.sigre.xyz:102 -- ended early after sending Stop (frame 1): \
                 the device may be left changed: cut off"
            ),
            "{}",
            r.message
        );
        // Before any change, or after only an upload (it changes nothing on
        // the device): an error, not [PARTIAL].
        for kinds in [vec![Kind::Read], vec![Kind::Read, Kind::Change(StateChange::Upload)]] {
            let r = ended(kinds).await;
            assert!(!r.success && !r.message.starts_with("[PARTIAL]"), "{}", r.message);
            assert!(r.message.ends_with("-- ended early: cut off"), "{}", r.message);
        }
    }

    #[test]
    fn a_verdict_is_partial_unless_put_back_with_every_answer() {
        assert_eq!(verdict(true, false, "x"), (String::new(), false));
        assert_eq!(verdict(true, true, "x"), (" -- x put back, though the change's own answer was lost".into(), true));
        assert_eq!(verdict(false, false, "x"), (" -- x NOT restored".into(), true));
        assert!(verdict(false, true, "x").1);
    }
}
