// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A technique that opens several connections, to one service or more: what a
//! `Flow` is, and the executor (`run_flow`) that gives it a `Run` to work
//! with.  wire.rs has what it shares with a `Probe` (one connection): the
//! parameters, the victim's role, the dry run, the log.
//!
//! A flow is written as PARTS, each one method over one service, and a part
//! that fails does not stop the next: a firewall may know one method of a
//! threat and miss another, so every one is sent and the result says which
//! got through.
//!
//! ```text
//! run.part(IcsService::Iec104, "clock", async {
//!     let mut call = run.dial(IcsService::Iec104).await?;
//!     call.send(Kind::Read, "STARTDT act", &frame).await?;
//!     let answer = call.read(6).await?;
//!     call.got("STARTDT con", &answer);
//!     call.end().await;
//!     Ok("answered".to_string())
//! })
//! .await;
//! ```
//!
//! `dial` gives a connection of the guard's and nothing else: the technique's
//! `Spec` declares how many it opens to each service, the guard opens no more
//! (`IcsTarget::authorize_legs`), and one to a Voltron peer comes back only
//! once the victim's device has confirmed that very connection.  Parts may
//! run side by side (`futures::join!`).

use super::wire::{begin_log, listed, planned, text, victim_role, Kind, Params, Spec, Transcript, Wire};
use crate::config::TechniqueConfig;
use crate::safety::ics_target::{AttackRecord, IcsConnection, IcsRefusal, IcsService, IcsTarget, LegRecord};
use crate::techniques::SimulationResult;
use async_trait::async_trait;
use log::{info, warn};
use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// The bound on a whole flow: a Voltron victim's device serves for 180 s, and
/// the connections begin a moment after it starts.
const WHOLE: Duration = Duration::from_secs(170);

/// The longest a step of a port sweep waits: with every port silent a sweep
/// ends well before a Voltron victim's device gives up on the next connection.
const KNOCK: Duration = Duration::from_secs(3);

/// Where a flow's connections come from.  In production the guard's targets
/// (`Guarded`); in the tests the device's engines with no network.
#[async_trait]
pub trait Line: Send + Sync {
    type Conn: Wire;

    /// A connection to `service`, opened within `step`.
    async fn dial(&self, service: IcsService, step: Duration) -> Result<Self::Conn, IcsRefusal>;

    /// Open and close a connection to `port` with nothing sent on it: one step
    /// of a port sweep, at the address `service` has.  Whether it opened.
    async fn knock(&self, service: IcsService, port: u16, step: Duration) -> Result<String, IcsRefusal>;

    /// Wait for `time`, or until the run is stopped.
    async fn pause(&self, time: Duration) {
        IcsTarget::pause(time).await;
    }

    /// What says whether a signal, or the hive's abort, has stopped the run.
    fn stop_sign(&self) -> StopSign {
        Box::new(IcsTarget::stopping)
    }

    fn now(&self) -> chrono::DateTime<chrono::Local> {
        chrono::Local::now()
    }
}

pub type StopSign = Box<dyn Fn() -> bool + Send + Sync>;

/// Whether a run may send: not once it is stopped, but for what puts back
/// what it changed (`Run::put_back`).
struct Gate {
    stopped: StopSign,
    putting_back: AtomicUsize,
}

impl Gate {
    fn closed(&self) -> bool {
        self.putting_back.load(Ordering::Relaxed) == 0 && (self.stopped)()
    }
}

/// Said of a request that a stopped run did not send.
const NOT_SENT: &str = "not sent, as the run was stopped before it";

/// The guard's targets, one for each of the technique's services.
pub struct Guarded(Vec<IcsTarget>);

impl Guarded {
    fn target(&self, service: IcsService) -> Result<&IcsTarget, IcsRefusal> {
        let found = self.0.iter().find(|target| target.service() == service);
        found.ok_or_else(|| IcsRefusal::TooMany { service: service.label(), allowed: 0 })
    }
}

#[async_trait]
impl Line for Guarded {
    type Conn = IcsConnection;

    async fn dial(&self, service: IcsService, step: Duration) -> Result<IcsConnection, IcsRefusal> {
        self.target(service)?.connect(step).await
    }

    async fn knock(&self, service: IcsService, port: u16, step: Duration) -> Result<String, IcsRefusal> {
        self.target(service)?.knock(port, step).await
    }
}

/// The production line: what the guard authorized.
pub fn over_the_guard(targets: Vec<IcsTarget>) -> Guarded {
    Guarded(targets)
}

/// One connection of a run, as it ended.
struct Ended {
    number: usize,
    service: IcsService,
    endpoints: Option<(String, String)>,
    requests: u32,
    replies: u32,
    t: Transcript,
}

struct Part {
    service: IcsService,
    name: String,
    /// What it came to, or why it did not come to its end.
    result: Result<String, String>,
}

#[derive(Default)]
struct State {
    dialled: usize,
    ended: Vec<Ended>,
    parts: Vec<Part>,
    /// What was changed on the device and not confirmed back.
    left: Vec<String>,
    identity: Option<String>,
    /// This end of the first connection the victim's device did not confirm.
    unconfirmed: Option<String>,
}

/// One run of a flow: its connections, its parts and what they came to.
pub struct Run<'l, L: Line> {
    line: &'l L,
    /// The run's checked parameters (`step` bounds every step).
    pub params: Params,
    state: Mutex<State>,
    gate: Arc<Gate>,
}

fn locked(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

impl<'l, L: Line> Run<'l, L> {
    pub fn new(line: &'l L, params: Params) -> Run<'l, L> {
        let gate = Gate { stopped: line.stop_sign(), putting_back: AtomicUsize::new(0) };
        Run { line, params, state: Mutex::default(), gate: Arc::new(gate) }
    }

    /// Err once the run is stopped.  Asked before a flow notes that it is
    /// about to change something: what was not sent needs no putting back.
    pub fn goes_on(&self) -> Result<(), String> {
        if self.gate.closed() { Err(NOT_SENT.to_string()) } else { Ok(()) }
    }

    /// Do `what`, which puts back what the run changed: also in a run that
    /// was stopped, which sends nothing else any more.
    pub async fn put_back<F: Future + Send>(&self, what: F) -> F::Output {
        self.gate.putting_back.fetch_add(1, Ordering::Relaxed);
        let done = what.await;
        self.gate.putting_back.fetch_sub(1, Ordering::Relaxed);
        done
    }

    /// Do `what`, the part `name` of the flow, over `service`: whether it came
    /// to its end (Ok: what it came to, for the result).  Else the reason is
    /// kept and the flow goes on.
    pub async fn part<F>(&self, service: IcsService, name: &str, what: F) -> bool
    where
        F: Future<Output = Result<String, String>> + Send,
    {
        let result = what.await;
        let done = result.is_ok();
        locked(&self.state).parts.push(Part { service, name: name.to_string(), result });
        done
    }

    /// The next connection to `service`, opened and (a Voltron peer's)
    /// confirmed.
    pub async fn dial(&self, service: IcsService) -> Result<Call<'_, L::Conn>, String> {
        if self.gate.closed() {
            return Err(IcsRefusal::Stopped { opened: false }.to_string());
        }
        let number = {
            let mut state = locked(&self.state);
            state.dialled += 1;
            state.dialled
        };
        let mut t = Transcript::default();
        match self.line.dial(service, self.params.step).await {
            Ok(wire) => {
                // The source port and the time, to find the connection in a
                // firewall's log.
                let ends = wire.endpoints();
                let from = ends.as_ref().map(|(local, _)| format!(" from {local}")).unwrap_or_default();
                let at = self.now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false);
                t.note(format!("Connected: {}{from} at {at}", wire.peer()));
                let gate = self.gate.clone();
                let wire = Counted { wire: Some(wire), ends, gate, requests: 0, replies: 0, waiting: false };
                let asked = String::new();
                Ok(Call { wire, t, state: &self.state, number, service, step: self.params.step, asked })
            }
            Err(e) => {
                t.note(format!("Not connected: {e}"));
                let mut state = locked(&self.state);
                if let IcsRefusal::Unconfirmed { local, .. } = &e {
                    state.unconfirmed.get_or_insert_with(|| local.to_string());
                }
                state.ended.push(Ended { number, service, endpoints: None, requests: 0, replies: 0, t });
                let same = if matches!(e, IcsRefusal::Connect { .. }) { SAME } else { "" };
                Err(format!("{e}{same}"))
            }
        }
    }

    /// One step of a port sweep: whether `port` opened, in words.
    pub async fn knock(&self, service: IcsService, port: u16) -> Result<String, String> {
        if self.gate.closed() {
            return Err(IcsRefusal::Stopped { opened: false }.to_string());
        }
        self.line.knock(service, port, self.params.step.min(KNOCK)).await.map_err(|e| e.to_string())
    }

    pub async fn pause(&self, time: Duration) {
        self.line.pause(time).await;
    }

    pub fn now(&self) -> chrono::DateTime<chrono::Local> {
        self.line.now()
    }

    /// Something changed on the device that was not confirmed back: the
    /// result is [PARTIAL].
    pub fn left(&self, what: impl Into<String>) {
        locked(&self.state).left.push(what.into());
    }

    /// What the device says it is.
    pub fn identity(&self, what: impl Into<String>) {
        locked(&self.state).identity = Some(what.into());
    }
}

/// A connection that counts what goes over it.
pub struct Counted<W: Wire> {
    wire: Option<W>,
    /// Its two ends, asked for when it was made: a connection that was reset
    /// has none any more.
    ends: Option<(String, String)>,
    gate: Arc<Gate>,
    requests: u32,
    replies: u32,
    waiting: bool,
}

fn closed() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::NotConnected, "the connection is closed")
}

/// Said of every failure that is one: a refused connection, a reset, silence
/// and an answer cut short do not tell what did it.
const SAME: &str = " (a blocking firewall looks the same)";

/// `e`, a socket's error, in the words of a result.
fn named(e: std::io::Error) -> std::io::Error {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof};
    let kind = e.kind();
    match kind {
        UnexpectedEof => std::io::Error::new(kind, format!("the connection was closed before the whole answer came{SAME}")),
        TimedOut | ConnectionReset | ConnectionAborted | BrokenPipe => std::io::Error::new(kind, format!("{e}{SAME}")),
        _ => e,
    }
}

#[async_trait]
impl<W: Wire> Wire for Counted<W> {
    fn peer(&self) -> String {
        self.wire.as_ref().map(Wire::peer).unwrap_or_default()
    }

    fn may_send(&self) -> std::io::Result<()> {
        if self.gate.closed() { Err(std::io::Error::other(NOT_SENT)) } else { Ok(()) }
    }

    async fn put(&mut self, kind: Kind, bytes: &[u8], timeout: Duration) -> std::io::Result<()> {
        self.may_send()?;
        self.wire.as_mut().ok_or_else(closed)?.put(kind, bytes, timeout).await.map_err(named)?;
        self.requests += 1;
        self.waiting = true;
        Ok(())
    }

    async fn take(&mut self, buf: &mut [u8], timeout: Duration) -> std::io::Result<()> {
        self.wire.as_mut().ok_or_else(closed)?.take(buf, timeout).await.map_err(named)?;
        if std::mem::take(&mut self.waiting) {
            self.replies += 1;
        }
        Ok(())
    }

    fn hang_up(mut self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        match self.wire.take() {
            Some(wire) => wire.hang_up(),
            None => Box::pin(async {}),
        }
    }

    fn endpoints(&self) -> Option<(String, String)> {
        self.ends.clone()
    }
}

/// An open connection of a run.  What went over it reaches the run's log and
/// record when it is dropped, however its part ended.
pub struct Call<'r, W: Wire> {
    wire: Counted<W>,
    t: Transcript,
    state: &'r Mutex<State>,
    number: usize,
    service: IcsService,
    step: Duration,
    /// The last request, for the reason of a failure; empty before the first.
    asked: String,
}

impl<W: Wire> Call<'_, W> {
    /// Send `bytes`, one request (`what`, for the log), as `kind`: the guard
    /// decodes it and refuses one that is not what it is called.
    pub async fn send(&mut self, kind: Kind, what: &str, bytes: &[u8]) -> Result<(), String> {
        self.wire.may_send().map_err(|e| format!("{what}: {e}"))?;
        self.t.sent_as(kind, what, bytes);
        self.asked = what.to_string();
        let sent = self.wire.put(kind, bytes, self.step).await;
        sent.map_err(|e| {
            self.t.note(format!("the send of {what} failed: {e}"));
            format!("{what}: {e}")
        })
    }

    /// Send `bytes`, which nothing answers: no request, as the other end
    /// counts them.
    pub async fn tell(&mut self, kind: Kind, what: &str, bytes: &[u8]) -> Result<(), String> {
        let before = (self.wire.requests, self.wire.waiting);
        let sent = self.send(kind, what, bytes).await;
        (self.wire.requests, self.wire.waiting) = before;
        sent
    }

    /// "answer to GET /", or what a server says before it is asked anything.
    fn answer(&self) -> String {
        if self.asked.is_empty() { "greeting".to_string() } else { format!("answer to {}", self.asked) }
    }

    /// The next `n` bytes of the answer.
    pub async fn read(&mut self, n: usize) -> Result<Vec<u8>, String> {
        self.read_within(n, self.step).await
    }

    /// The same, waited for no longer than `time`: for what may come or not.
    pub async fn read_within(&mut self, n: usize, time: Duration) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; n];
        self.wire.take(&mut buf, time).await.map_err(|e| format!("no {}: {e}", self.answer()))?;
        Ok(buf)
    }

    /// The answer up to and with `end` (a text protocol's line, a header's
    /// blank line), at most `max` bytes.
    pub async fn read_until(&mut self, end: &[u8], max: usize) -> Result<Vec<u8>, String> {
        let mut got = Vec::new();
        while !got.ends_with(end) {
            if got.len() >= max {
                return Err(format!("the {} has no end within {max} bytes", self.answer()));
            }
            got.extend(self.read(1).await?);
        }
        Ok(got)
    }

    /// Everything until the other end closes, at most `max` bytes.
    pub async fn read_to_close(&mut self, max: usize) -> Result<Vec<u8>, String> {
        let mut got = Vec::new();
        let mut one = [0u8; 1];
        loop {
            match self.wire.take(&mut one, self.step).await {
                Ok(()) if got.len() < max => got.push(one[0]),
                Ok(()) => return Err(format!("the {} is longer than {max} bytes", self.answer())),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(got),
                Err(e) => return Err(format!("no whole {}: {e}", self.answer())),
            }
        }
    }

    /// Whether anything came for the last request.
    pub fn answered(&self) -> bool {
        self.wire.replies > 0 && !self.wire.waiting
    }

    /// Log an answer.
    pub fn got(&mut self, what: &str, bytes: &[u8]) {
        self.t.got(what, bytes);
    }

    #[allow(dead_code)] // no technique uses it yet
    pub fn note(&mut self, line: impl Into<String>) {
        self.t.note(line);
    }

    /// The connection and its transcript, for a session that takes both
    /// (`s7::S7::open`, `modbus`'s).
    pub fn session(&mut self) -> (&mut Counted<W>, &mut Transcript) {
        (&mut self.wire, &mut self.t)
    }

    /// Close it (a FIN).
    pub async fn end(mut self) {
        let endpoints = self.wire.endpoints();
        if let Some(wire) = self.wire.wire.take() {
            wire.hang_up().await;
        }
        self.keep(endpoints);
    }

    fn keep(&mut self, endpoints: Option<(String, String)>) {
        locked(self.state).ended.push(Ended {
            number: self.number,
            service: self.service,
            endpoints,
            requests: self.wire.requests,
            replies: self.wire.replies,
            t: std::mem::take(&mut self.t),
        });
        self.number = 0;
    }
}

impl<W: Wire> Drop for Call<'_, W> {
    fn drop(&mut self) {
        // `end` has kept it already.
        if self.number != 0 {
            let endpoints = self.wire.endpoints();
            self.keep(endpoints);
        }
    }
}

/// A technique of several connections.
#[async_trait]
pub trait Flow: Sync {
    fn spec(&self) -> Spec;

    /// Every part of it, each through `run.part`.
    async fn exchange<L: Line>(&self, run: &Run<'_, L>);
}

/// What a run came to.
struct Findings {
    success: bool,
    message: String,
    record: AttackRecord,
    log: Vec<String>,
}

/// The run `state` as a result: every part done, some, or none.  `cut`: why
/// its time ended before it did; `stopped`: by a signal, or by the hive.
fn findings(spec: &Spec, target: &str, mut state: State, cut: Option<String>, stopped: bool) -> Findings {
    state.ended.sort_by_key(|call| call.number);
    let mut log = Vec::new();
    for call in &state.ended {
        log.push(format!("-- connection {} ({})", call.number, call.service.label()));
        log.extend_from_slice(call.t.lines());
    }
    let lines: Vec<String> = log.clone();
    let mut done = Vec::new();
    // Parts that failed for one reason are named together before it.
    let mut failed: Vec<(Vec<&str>, &str)> = Vec::new();
    let mut total = state.parts.len();
    for part in &state.parts {
        match &part.result {
            Ok(what) => done.push(format!("{}: {what}", part.name)),
            Err(why) => match failed.iter_mut().find(|(_, other)| other == why) {
                Some((names, _)) => names.push(&part.name),
                None => failed.push((vec![&part.name], why)),
            },
        }
    }
    let mut not_done: Vec<String> = failed.iter().map(|(names, why)| format!("{}: {why}", names.join(", "))).collect();
    if let Some(cut) = &cut {
        not_done.push(cut.clone());
        total += 1;
    }
    let legs: Vec<LegRecord> = spec
        .legs
        .iter()
        .map(|leg| {
            let calls = || state.ended.iter().filter(|call| call.service == leg.service);
            let open = || calls().filter_map(|call| call.endpoints.as_ref());
            let parts = || state.parts.iter().filter(|part| part.service == leg.service);
            let failed = parts().find_map(|p| p.result.as_ref().err().map(|why| format!("{}: {why}", p.name)));
            let why = failed.or_else(|| cut.clone());
            let why = why.or_else(|| parts().next().is_none().then(|| "nothing was done over it".to_string()));
            LegRecord {
                service: leg.service.label().to_string(),
                port: leg.service.port(),
                remote: open().next().map(|(_, remote)| remote.clone()),
                connections: open().count() as u32,
                requests: calls().map(|call| call.requests).sum(),
                replies: calls().map(|call| call.replies).sum(),
                answered: why.is_none(),
                why,
            }
        })
        .collect();
    let first = state.ended.iter().find_map(|call| call.endpoints.clone());
    let changes: Vec<String> = state.ended.iter().flat_map(|call| call.t.changes().to_vec()).collect();
    let whole = not_done.is_empty() && !done.is_empty();
    let stopped = stopped && !whole;
    let mut summary = done.join("; ");
    if !whole {
        let did = if done.is_empty() { String::new() } else { format!(": {summary}") };
        summary = format!("{} of {total} parts done{did}; NOT DONE: {}", done.len(), not_done.join("; "));
        if stopped {
            let sum = |of: fn(&LegRecord) -> u32| -> u32 { legs.iter().map(of).sum() };
            let (asked, answered) = (sum(|leg| leg.requests), sum(|leg| leg.replies));
            summary = format!("stopped before its end, {answered} of {asked} requests answered by then: {summary}");
        }
    }
    if !state.left.is_empty() {
        summary.push_str(&format!("; NOT put back: {}", state.left.join(", ")));
    }
    let some = !done.is_empty() || (stopped && !changes.is_empty());
    let partial = some && !(whole && state.left.is_empty());
    let message = format!("{}{}: {target}: {summary}", if partial { "[PARTIAL] " } else { "" }, spec.name);
    let (local, remote) = first.unzip();
    let unconfirmed = state.unconfirmed.filter(|_| local.is_none());
    let record = AttackRecord {
        technique: spec.id.to_string(),
        unconfirmed: unconfirmed.is_some(),
        local: local.or(unconfirmed),
        remote,
        requests: legs.iter().map(|leg| leg.requests).sum(),
        replies: legs.iter().map(|leg| leg.replies).sum(),
        state_changes: changes,
        answered: whole,
        partial: !state.left.is_empty(),
        identity: state.identity,
        summary: message.clone(),
        trace: lines,
        uploads: vec![],
        legs,
    };
    for part in &state.parts {
        log.push(match &part.result {
            Ok(what) => format!("Part done: {}: {what}", part.name),
            Err(why) => format!("Part NOT DONE: {}: {why}", part.name),
        });
    }
    Findings { success: !done.is_empty(), message, record, log }
}

/// Run `flow`: parameters, the guard's decision on every service, the dry
/// run, the log, the parts over what `line` makes of the guard's targets
/// (`over_the_guard` in production), the result.
pub async fn run_flow<F, L, C>(
    flow: &F,
    config: &TechniqueConfig,
    dry_run: bool,
    line: C,
) -> Result<SimulationResult, String>
where
    F: Flow,
    L: Line,
    C: FnOnce(Vec<IcsTarget>) -> L + Send,
{
    let spec = flow.spec();
    if let Some(result) = victim_role(&spec, config, dry_run).await {
        return Ok(result);
    }
    let params = spec.params(config)?;
    let requested = text(config, "target_host");
    let targets =
        IcsTarget::authorize_legs(spec.legs, requested.as_deref(), config).map_err(|e| e.to_string())?;
    let target = listed(targets.iter().map(IcsTarget::describe), ", ");
    let requested_log = text(config, "log_file");
    if dry_run {
        let log_name = requested_log.unwrap_or_else(|| spec.log.to_string());
        return Ok(planned(&spec, &target, params.step, &log_name));
    }
    let (log_path, mut log) = begin_log(&spec, requested_log.as_deref(), &target)?;
    let started = std::time::Instant::now();
    let keeps = targets.first().cloned();
    let line = line(targets);
    let run = Run::new(&line, params);
    let cut = match tokio::time::timeout(WHOLE, flow.exchange(&run)).await {
        Ok(()) => None,
        Err(_) => Some(format!("cut off: not done within {} s", WHOLE.as_secs())),
    };
    let stopped = run.gate.closed();
    let state = run.state.into_inner().unwrap_or_else(|e| e.into_inner());
    let found = findings(&spec, &target, state, cut, stopped);
    for line in &found.log {
        let _ = writeln!(log, "{line}");
    }
    let _ = writeln!(log, "Result: {}", found.message);
    let _ = writeln!(log, "Elapsed: {} ms", started.elapsed().as_millis());
    // For a Voltron dispatch's verdict (the guard keeps it for a peer only).
    if let Some(target) = keeps {
        target.record(found.record);
    }
    if found.success {
        info!("[{}] {}", spec.id, found.message);
    } else {
        warn!("[{}] {}", spec.id, found.message);
    }
    Ok(SimulationResult {
        technique_id: spec.id.to_string(),
        success: found.success,
        message: found.message,
        artifacts: vec![log_path],
        cleanup_required: true,
    })
}
