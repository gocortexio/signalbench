// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron ICS device -- what the VICTIM of an ICS dispatch is: the
//! sinkhole's S7-300 CPU 315-2 PN/DP (for an -S7 technique), its Modicon M580
//! (for -MODBUS), its RTU560, relay, outstation and proxy (for the power
//! grid's), its ControlLogix and Vision (EtherNet/IP and PCOM), its broker,
//! relay logins and controllers' web pages (MQTT, FTP and Telnet, HTTP), and a
//! safety controller the sinkhole has not (TriStation, over UDP), served to
//! the attacker's one connection or to as many as the technique declares, so
//! two endpoints prove an IT-to-OT path end to end.  Its web server also has
//! the sites of the malware check-ins, for T1071-IOC-HAVEX to -HADES
//! (techniques/malware_check_ins.rs).
//!
//! The protocol engines (`s7`, `modbus`, and those behind `engine::of`) are
//! ports of the sinkhole responder, reply for reply (goldens.rs and
//! tests/fixtures/sinkhole_*.txt hold the responder's own bytes); this file is
//! the network part and the one typed API the ICS executor may use
//! (`IcsDevices`: tests/ics_target_safety.rs allows that name and nothing
//! else of this module).  The network part, `VoltronDevice::serve_one`, also
//! serves the victims of T1021.004-PROTO, T1021.005-PROTO and T1021.005
//! (techniques/protocol_lateral_movement.rs has their sessions).  The device
//! is never a vector:
//!
//!   * it exists only for an authenticated victim dispatch: `VoltronDevice`
//!     has one constructor, called only by src/voltron/client.rs, and
//!     `TechniqueConfig::voltron_device` is never read from --config;
//!   * it listens on the victim's own address on the hive's network (the
//!     local address of its control connection), never 0.0.0.0, on the
//!     service's port when the process may bind it, else on its documented
//!     fallback (S7 10102, Modbus 5020, IEC 104 12404; SSH and VNC have none);
//!   * it serves ONE connection, or the number the technique's legs declare
//!     (`serve_legs`: at most 80, over at most 4 ports), and only from the
//!     attacker's IP (as the hive saw it): any other connection, and one more
//!     from the attacker, is closed at once, nothing read and nothing
//!     written, and recorded (the first 16 logged one by one, then one in
//!     1000); of UDP it answers one flow, from the attacker's address and one
//!     source port, and anything else with silence;
//!   * it says at once which connection it accepted (`DeviceLink::accepted`:
//!     its source, and the address it came in on; each of several, in the
//!     order it accepted them), which the client tells the
//!     hive and the hive the attacker: until then the attacker sends nothing
//!     (`safety::ics_target::Confirmation`), as a port forward on this host
//!     or on the path would have taken its connection past this device;
//!   * it does not listen at all when the attacker's address is its own (an
//!     ICS dispatch proves a path between two hosts) or when the hive sees
//!     this host at another address than the one it would listen on (NAT
//!     between them: the attacker would be sent to that address, not here);
//!   * every read and write is bounded in bytes and time (the responder's
//!     limits), its state per connection is capped, hostile bytes close the
//!     connection (never a panic), and it ends at a hard deadline (120 s by
//!     default): the listener and the connection belong to `serve_one`'s
//!     future, so success, error, the deadline, the hive's stop, an aborted
//!     task and the process's exit all close them.  The hive's stop
//!     (abort_technique, once it has its verdict) and a SIGINT or SIGTERM to
//!     the client end the device cleanly: it still reports what it saw.

mod checkins;
mod dnp3;
mod engine;
mod enip;
#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod goldens;
mod iec104;
#[cfg(test)]
mod leg_tests;
mod mms;
pub mod modbus;
mod mqtt;
mod pcom;
mod proxy;
pub mod s7;
mod sel;
mod tristation;
mod web;

use crate::config::TechniqueConfig;
use crate::safety::ics_target::{connections_of, legs_refused, upload_list, Accepted, IcsService, Leg, Upload, CONFIRM_WAIT};
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// How long the device listens and serves, by default and at most.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(120);
pub const MIN_DEADLINE: Duration = Duration::from_secs(10);
pub const MAX_DEADLINE: Duration = Duration::from_secs(300);
/// Refused connections listed in the report (all are counted).
const MAX_REFUSED: usize = 16;
/// Refused connections logged one by one; past these, one line in
/// REFUSED_LOG_EVERY (another host's flood must not flood the log).
const REFUSED_LOGGED: u32 = 16;
const REFUSED_LOG_EVERY: u32 = 1000;
/// How long the S7 CPU has been in RUN when the process first makes a
/// device, in days: drawn once, in this range.
const UPTIME_DAYS: std::ops::Range<f64> = 2.0..40.0;
/// Distinct operations counted by name, and state changes listed.
const MAX_OPERATIONS: usize = 48;
const MAX_CHANGES: usize = 32;
/// With several connections planned: how long the device waits for the next
/// one when none is open, and how long open ones may still end by themselves
/// once the hive says the attacker is done.
const BETWEEN_CONNECTIONS: Duration = Duration::from_secs(40);
const DRAIN: Duration = Duration::from_secs(1);

/// The time the engines see: the system clock, or a fixed one (tests).
#[derive(Debug, Clone, Copy)]
pub enum Clock {
    System,
    Fixed(f64),
}

impl Clock {
    pub fn now(self) -> f64 {
        match self {
            Clock::System => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0),
            Clock::Fixed(t) => t,
        }
    }

    /// The same as an HTTP Date header has it.
    fn http_date(self) -> String {
        let at = chrono::DateTime::from_timestamp(self.now() as i64, 0).unwrap_or_default();
        at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
    }
}

/// Python's float floor division (CPython's float_floor_div), so the
/// plants' values are the responder's at the same moment.
pub fn py_floordiv(a: f64, b: f64) -> f64 {
    let m = a % b;
    let mut div = (a - m) / b;
    if m != 0.0 && ((b < 0.0) != (m < 0.0)) {
        div -= 1.0;
    }
    if div != 0.0 {
        let mut f = div.floor();
        if div - f > 0.5 {
            f += 1.0;
        }
        f
    } else {
        0.0f64.copysign(a / b)
    }
}

/// Python's float modulo (CPython's float_rem).
pub fn py_mod(a: f64, b: f64) -> f64 {
    let m = a % b;
    if m != 0.0 {
        if (b < 0.0) != (m < 0.0) {
            m + b
        } else {
            m
        }
    } else {
        0.0f64.copysign(b)
    }
}

/// A triangle wave of the time `t` with the period given, -1 to 1 (the
/// responder's `_s7_wave` and `_mb_wave`).
pub fn wave(t: f64, period: f64) -> f64 {
    let x = py_mod(t / period, 1.0);
    if x < 0.5 {
        4.0 * x - 1.0
    } else {
        3.0 - 4.0 * x
    }
}

/// RUN since, `days` before `now`.  The sinkhole's CPU has been in RUN
/// since the sinkhole started (hours or days before any probe); a plant's
/// PLC runs for weeks between power cycles and downloads.  The device's is
/// days before the process first made one -- never the moment of the first
/// connection, which would date the start-up entries of the diagnostic
/// buffer (SZL 0x00A0, 0x0124) and the STOP time of 0x0424 to a few hundred
/// ms before the attacker connected: a tell.
pub(crate) fn run_since(now: f64, days: f64) -> f64 {
    now - days * 86_400.0
}

fn s7_tables() -> &'static s7::Tables {
    static TABLES: OnceLock<s7::Tables> = OnceLock::new();
    TABLES.get_or_init(|| s7::Tables::new(run_since(Clock::System.now(), rand::random_range(UPTIME_DAYS))))
}

fn umas_tables() -> &'static modbus::Umas {
    static UMAS: OnceLock<modbus::Umas> = OnceLock::new();
    UMAS.get_or_init(modbus::Umas::new)
}

/// The device's ports: the service's, and the fallback when the process
/// may not bind it (no root, no CAP_NET_BIND_SERVICE) or something else
/// holds it.
pub fn ports(service: IcsService) -> (u16, u16) {
    (service.port(), service.fallback_port())
}

/// The device listens: where, and on which port and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listening {
    pub listen: SocketAddr,
    pub protocol: &'static str,
    pub note: String,
    /// The device's other services, when the technique has several.
    pub more: Vec<Listening>,
}

/// What serves the attacker's one connection, until the deadline: it counts
/// what it served in the report and returns how the session ended.
pub type Session = Box<
    dyn for<'a> FnOnce(TcpStream, Instant, &'a mut DeviceReport) -> Pin<Box<dyn Future<Output = String> + Send + 'a>>
        + Send,
>;

/// Where the device's report is left for the client (read after the run).
pub type ReportSlot = Arc<Mutex<Option<DeviceReport>>>;

/// What an authenticated VICTIM dispatch handed the Voltron client: the
/// attacker's address (the only source served), the victim's own address
/// on the hive's network, the deadline, and where the device says it
/// listens and leaves its report.  Made only by
/// `for_victim_of_authenticated_dispatch`, which only src/voltron/client.rs
/// calls; never read from --config (`TechniqueConfig::voltron_device` is
/// `#[serde(skip)]`).
#[derive(Clone)]
pub struct VoltronDevice {
    attacker: IpAddr,
    bind: Option<IpAddr>,
    /// The victim's address as the hive sees it (where it sends the attacker).
    seen_as: Option<IpAddr>,
    deadline: Duration,
    ports: Option<(u16, u16)>,
    ready: mpsc::UnboundedSender<Listening>,
    accepted: mpsc::UnboundedSender<Accepted>,
    report: ReportSlot,
    /// The hive's stop: Some(reason) ends the device, which still reports.
    stop: Option<watch::Receiver<Option<String>>>,
}

/// An address a device may listen on: never an unspecified (0.0.0.0, ::),
/// multicast or broadcast one.
fn listenable(ip: &IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && *ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
}

/// Where a victim's device listens: this host's address on the hive's
/// network (`local`, its control connection's local address), else the
/// address the hive sees it at (`seen_as`); never one that is not
/// `listenable`.
pub(crate) fn listen_address(local: Option<IpAddr>, seen_as: Option<IpAddr>) -> Option<IpAddr> {
    local
        .map(|ip| ip.to_canonical())
        .filter(listenable)
        .or_else(|| seen_as.map(|ip| ip.to_canonical()).filter(listenable))
}

impl std::fmt::Debug for VoltronDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoltronDevice")
            .field("attacker", &self.attacker)
            .field("bind", &self.bind)
            .field("deadline", &self.deadline)
            .finish()
    }
}

/// The client's ends of a device: where it says it listens, which connection
/// it accepted, and its report.
pub struct DeviceLink {
    pub ready: mpsc::UnboundedReceiver<Listening>,
    pub accepted: mpsc::UnboundedReceiver<Accepted>,
    pub report: ReportSlot,
}

impl VoltronDevice {
    /// For src/voltron/client.rs only: the device of a victim dispatch that
    /// arrived over the authenticated channel, naming `attacker` (an IP
    /// address, else None), listening on `bind` for `deadline_secs`
    /// (clamped to 10-300 s; None: 120 s).
    pub(crate) fn for_victim_of_authenticated_dispatch(
        attacker: &str,
        bind: Option<IpAddr>,
        deadline_secs: Option<u64>,
    ) -> Option<(VoltronDevice, DeviceLink)> {
        let attacker: IpAddr = attacker.trim().parse::<IpAddr>().ok()?.to_canonical();
        let bind = bind.map(|ip| ip.to_canonical()).filter(listenable);
        let deadline = deadline_secs
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_DEADLINE)
            .clamp(MIN_DEADLINE, MAX_DEADLINE);
        let (tx, rx) = mpsc::unbounded_channel();
        let (accepted_tx, accepted_rx) = mpsc::unbounded_channel();
        let report: ReportSlot = Arc::new(Mutex::new(None));
        Some((
            VoltronDevice {
                attacker,
                bind,
                seen_as: None,
                deadline,
                ports: None,
                ready: tx,
                accepted: accepted_tx,
                report: report.clone(),
                stop: None,
            },
            DeviceLink { ready: rx, accepted: accepted_rx, report },
        ))
    }

    /// The victim's address as the hive sees it: the device listens only
    /// if it is the address it binds (else NAT sits between them, and the
    /// attacker would be sent elsewhere).
    pub(crate) fn with_hive_view(mut self, seen_as: Option<IpAddr>) -> Self {
        self.seen_as = seen_as.map(|ip| ip.to_canonical());
        self
    }

    /// The hive's stop: when it holds a reason, the device stops listening
    /// or serving, and reports.
    pub(crate) fn with_stop(mut self, stop: watch::Receiver<Option<String>>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// The device of a dispatch from `attacker` on this host's loopback, on
    /// ephemeral ports (tests).
    #[cfg(test)]
    fn on_loopback(attacker: &str) -> (Self, DeviceLink) {
        let bind = Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let (device, link) = Self::for_victim_of_authenticated_dispatch(attacker, bind, None).unwrap();
        (device.with_ports(0, 0), link)
    }

    /// Other ports than the service's own and fallback (tests: a port
    /// already taken, an ephemeral one).
    #[cfg(test)]
    pub(crate) fn with_ports(mut self, standard: u16, fallback: u16) -> Self {
        self.ports = Some((standard, fallback));
        self
    }

    /// A shorter deadline than the dispatch may give (tests).
    #[cfg(test)]
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    pub fn attacker(&self) -> IpAddr {
        self.attacker
    }
}

/// A connection the device refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    pub source: String,
    pub after_ms: u64,
    pub why: String,
}

/// What the device saw and served: the victim's evidence (bounded: at most
/// 48 operation names, 32 state changes, 16 refused connections listed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceReport {
    pub protocol: String,
    pub listen: Option<String>,
    pub port_note: Option<String>,
    pub expected_peer: String,
    /// The attacker's address and port, as the connection came.
    pub peer: Option<String>,
    pub requests: u32,
    pub operations: Vec<(String, u32)>,
    pub state_changes: Vec<String>,
    pub refused: Vec<Refused>,
    pub refused_total: u32,
    pub ended: String,
    pub listened_ms: u64,
    /// The session ran as the technique runs it, to the attacker's close at
    /// the end of a message (the SSH and VNC sessions; an ICS one never
    /// says so).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub complete: bool,
    /// The files received (T1021.005-PROTO); never written to disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uploads: Vec<Upload>,
    /// What each service saw, when several connections were planned (`peer`,
    /// `listen` and `port_note` are then the first one's, the counts all).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legs: Vec<LegReport>,
}

/// One service of a device with several connections planned.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegReport {
    /// `IcsService::label`, and its own port.
    pub service: String,
    pub port: u16,
    pub listen: Option<String>,
    pub port_note: Option<String>,
    /// Connections served, of those planned, and the requests on them.
    pub connections: u32,
    pub planned: u32,
    pub requests: u32,
    /// How the last of them ended.
    pub ended: Option<String>,
}

impl DeviceReport {
    /// The attacker connected and was served at least one request.
    pub fn served(&self) -> bool {
        self.peer.is_some() && self.requests > 0
    }

    pub(crate) fn count(&mut self, op: Option<String>, change: Option<String>) {
        self.requests = self.requests.saturating_add(1);
        let op = op.unwrap_or_else(|| "a request".to_string());
        if let Some(slot) = self.operations.iter_mut().find(|(name, _)| *name == op) {
            slot.1 = slot.1.saturating_add(1);
        } else if self.operations.len() < MAX_OPERATIONS {
            self.operations.push((op, 1));
        } else if let Some(other) = self.operations.iter_mut().find(|(name, _)| name == "other") {
            other.1 = other.1.saturating_add(1);
        } else if let Some(last) = self.operations.last_mut() {
            *last = ("other".to_string(), last.1.saturating_add(1));
        }
        if let Some(c) = change {
            if self.state_changes.len() < MAX_CHANGES {
                self.state_changes.push(c);
            }
        }
    }

    /// Add what one connection of several was served (its bounds stay).
    fn absorb(&mut self, one: DeviceReport) {
        for (op, n) in one.operations {
            self.count(Some(op.clone()), None);
            if let Some(slot) = self.operations.iter_mut().find(|(name, _)| *name == op || name == "other") {
                slot.1 = slot.1.saturating_add(n - 1);
            }
        }
        // `count` took each operation for one request.
        self.requests = self.operations.iter().fold(0, |sum, (_, n)| sum.saturating_add(*n));
        let room = MAX_CHANGES.saturating_sub(self.state_changes.len());
        self.state_changes.extend(one.state_changes.into_iter().take(room));
        let room = MAX_REFUSED.saturating_sub(self.refused.len());
        self.refused.extend(one.refused.into_iter().take(room));
        self.refused_total = self.refused_total.saturating_add(one.refused_total);
    }

    /// Record a refused connection; whether it was logged (the first
    /// REFUSED_LOGGED, then one in REFUSED_LOG_EVERY with the count).
    fn refuse(&mut self, source: SocketAddr, after: Duration, why: &str) -> bool {
        self.refused_total = self.refused_total.saturating_add(1);
        if self.refused.len() < MAX_REFUSED {
            self.refused.push(Refused {
                source: source.to_string(),
                after_ms: after.as_millis() as u64,
                why: why.to_string(),
            });
        }
        let n = self.refused_total;
        if n <= REFUSED_LOGGED {
            log::warn!("[Voltron device] refused {source}: {why}");
            true
        } else if n.is_multiple_of(REFUSED_LOG_EVERY) {
            log::warn!(
                "[Voltron device] refused {n} connections so far (the latest {source}: {why}); past the first \
                 {REFUSED_LOGGED}, one in {REFUSED_LOG_EVERY} is logged"
            );
            true
        } else {
            false
        }
    }

    /// The report in a sentence, for the technique's result.
    pub fn summary(&self) -> String {
        let listen = self.listen.as_deref().unwrap_or("-");
        let mut s = match &self.peer {
            Some(peer) => {
                let ops: Vec<String> = self.operations.iter().map(|(o, n)| format!("{o} x{n}")).collect();
                format!(
                    "{} device on {listen} ({}): {peer} connected and was served {} request(s): {}",
                    self.protocol,
                    self.port_note.as_deref().unwrap_or("-"),
                    self.requests,
                    ops.join(", ")
                )
            }
            None => format!(
                "{} device on {listen} ({}): no connection from {} was served",
                self.protocol,
                self.port_note.as_deref().unwrap_or("-"),
                self.expected_peer
            ),
        };
        if !self.state_changes.is_empty() {
            s.push_str(&format!("; state changes: {}", self.state_changes.join(", ")));
        }
        if !self.uploads.is_empty() {
            s.push_str(&format!("; received {}", upload_list(&self.uploads)));
        }
        if self.refused_total > 0 {
            let shown: Vec<String> = self.refused.iter().map(|r| format!("{} ({})", r.source, r.why)).collect();
            s.push_str(&format!("; refused {}: {}", self.refused_total, shown.join(", ")));
        }
        s.push_str(&format!("; ended: {}", self.ended));
        s
    }
}

/// The device of one victim dispatch, for every service of a technique: what
/// the ICS executor gets (`for_dispatch`) and runs (`serve`).
#[derive(Debug)]
pub struct IcsDevices {
    legs: Vec<Leg>,
    setup: VoltronDevice,
}

impl IcsDevices {
    /// The device of the victim dispatch `config` carries, or None: not a
    /// Voltron victim (a standalone run, or the attacker).
    pub fn for_dispatch(legs: &[Leg], config: &TechniqueConfig) -> Option<IcsDevices> {
        config.voltron_device.clone().map(|setup| IcsDevices { legs: legs.to_vec(), setup })
    }

    /// The service of the technique's one TCP connection, if it has no more:
    /// then nothing but `VoltronDevice::serve_one` is involved.
    fn one(&self) -> Option<IcsService> {
        match self.legs[..] {
            [Leg { service, connections: 1 }] if !service.is_udp() => Some(service),
            _ => None,
        }
    }

    /// What it will do, for a dry run and the log.
    pub fn describe(&self) -> String {
        let device = |leg: &Leg| {
            let (standard, fallback) = self.setup.ports.unwrap_or_else(|| ports(leg.service));
            (emulates(leg.service), standard, fallback, leg.service.transport(), leg.connections)
        };
        let (attacker, deadline) = (self.setup.attacker, self.setup.deadline.as_secs());
        let bind = self.setup.bind.map_or("-".to_string(), |ip| ip.to_string());
        match self.legs[..] {
            [leg] if leg.connections == 1 && !leg.service.is_udp() => {
                let (what, standard, fallback, ..) = device(&leg);
                format!(
                    "answer as {what} on {bind} port {standard} (or {fallback}) for one connection from {attacker}, \
                     at most {deadline} s"
                )
            }
            _ => {
                let all: Vec<String> = self
                    .legs
                    .iter()
                    .map(|leg| {
                        let (what, standard, fallback, transport, n) = device(leg);
                        format!("as {what} on {standard}/{transport} (or {fallback}) for {n} connection(s)")
                    })
                    .collect();
                format!("answer on {bind} {}, from {attacker} only, at most {deadline} s", all.join(" and "))
            }
        }
    }

    /// Serve them all, and report.
    pub async fn serve(self) -> DeviceReport {
        match self.one() {
            Some(service) => IcsDevice { service, setup: self.setup }.serve_one().await,
            None => self.setup.serve_legs(&self.legs).await,
        }
    }
}

/// The equipment the device is for a service, by name.
fn emulates(service: IcsService) -> &'static str {
    match service {
        IcsService::S7comm => "an S7-300 CPU 315-2 PN/DP",
        IcsService::ModbusTcp => "a Modicon M580",
        IcsService::Iec104 => "an RTU560 (IEC 104)",
        IcsService::Mms => "a feeder relay (IEC 61850)",
        IcsService::Dnp3 => "an outstation (DNP3)",
        IcsService::EtherNetIp => "a Logix controller (EtherNet/IP)",
        IcsService::Pcom => "a Unitronics controller (PCOM)",
        IcsService::TriStation => "a Triconex safety controller (TriStation)",
        IcsService::HttpProxy => "a web proxy",
        IcsService::Http => "the sinkhole's web server",
        IcsService::Ftp => "an SEL-2032's FTP server",
        IcsService::Telnet => "an SEL-2032's Telnet server",
        IcsService::Mqtt => "the sinkhole's MQTT broker",
    }
}

/// The device of one victim dispatch, for one ICS service and one connection
/// (`serve_one`).
#[derive(Debug)]
struct IcsDevice {
    service: IcsService,
    setup: VoltronDevice,
}

impl IcsDevice {
    fn ports(&self) -> (u16, u16) {
        self.setup.ports.unwrap_or_else(|| ports(self.service))
    }

    /// `VoltronDevice::serve_one`, with the service's PLC.
    async fn serve_one(self) -> DeviceReport {
        let (standard, fallback) = self.ports();
        let service = self.service;
        self.setup
            .serve_one(
                service.label(),
                standard,
                Some(fallback),
                Box::new(move |stream, deadline, stats| Box::pin(session(service, stream, deadline, stats))),
            )
            .await
    }
}

impl VoltronDevice {
    /// Listen on `standard` (or `fallback`, if there is one), serve the
    /// attacker's one connection with `session`, and report: never an
    /// error, every failure is in the report (`ended`).  The report is also
    /// left in the dispatch's slot for the client.
    pub async fn serve_one(
        self,
        protocol: &'static str,
        standard: u16,
        fallback: Option<u16>,
        session: Session,
    ) -> DeviceReport {
        let started = Instant::now();
        let mut report = DeviceReport {
            protocol: protocol.to_string(),
            expected_peer: self.attacker.to_string(),
            ..DeviceReport::default()
        };
        self.serve(&mut report, started, protocol, (standard, fallback), session).await;
        self.reported(report, started)
    }

    /// `report` as it stands at the end, left in the dispatch's slot too.
    fn reported(&self, mut report: DeviceReport, started: Instant) -> DeviceReport {
        report.listened_ms = started.elapsed().as_millis() as u64;
        log::info!("[Voltron device] {}", report.summary());
        if let Ok(mut slot) = self.report.lock() {
            *slot = Some(report.clone());
        }
        report
    }

    /// The address to listen on, or why nothing may listen.
    fn may_listen(&self) -> Result<IpAddr, String> {
        let Some(ip) = self.bind else {
            return Err("no address of this host on the hive's network to listen on".to_string());
        };
        if ip == self.attacker {
            return Err(format!(
                "the attacker's address {ip} is this host's own: a Voltron flow proves a path between two hosts, \
                 so nothing listened"
            ));
        }
        if let Some(seen) = self.seen_as.filter(|seen| *seen != ip) {
            return Err(format!(
                "the hive sees this host as {seen}, but its address on the hive's network is {ip} (NAT between \
                 them?): the attacker would be sent to {seen}, not to this device, so nothing listened"
            ));
        }
        if let Some(why) = self.stop.as_ref().and_then(|rx| rx.borrow().clone()) {
            return Err(format!("stopped by the hive ({why}) before it listened"));
        }
        Ok(ip)
    }

    async fn serve(
        &self,
        report: &mut DeviceReport,
        started: Instant,
        protocol: &'static str,
        (standard, fallback): (u16, Option<u16>),
        session: Session,
    ) {
        let deadline = started + self.deadline;
        let ip = match self.may_listen() {
            Ok(ip) => ip,
            Err(why) => {
                report.ended = why;
                return;
            }
        };
        let mut stop = self.stop.clone();
        let (listener, fell_back) = match bind(ip, standard, fallback).await {
            Ok(l) => l,
            Err(e) => {
                report.ended = e;
                return;
            }
        };
        let local = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => {
                report.ended = format!("the listener has no address: {e}");
                return;
            }
        };
        let note = match fell_back {
            None if fallback.is_none() => format!("port {}", local.port()),
            other => port_note(local, standard, other),
        };
        report.listen = Some(local.to_string());
        report.port_note = Some(note.clone());
        log::info!(
            "[Voltron device] {protocol} listening on {local} ({note}) for {} until {} s from now",
            self.attacker,
            self.deadline.as_secs()
        );
        let _ = self.ready.send(Listening {
            listen: local,
            protocol,
            note,
            more: Vec::new(),
        });
        // One connection, from the attacker; anything else is refused.
        let (stream, from) = loop {
            let accepted = tokio::select! {
                why = stopped(&mut stop) => {
                    report.ended = format!("stopped by {why} with no connection from {}", self.attacker);
                    return;
                }
                accepted = tokio::time::timeout_at(deadline, listener.accept()) => accepted,
            };
            match accepted {
                Err(_) => {
                    report.ended = format!(
                        "the deadline ({} s) passed with no connection from {}",
                        self.deadline.as_secs(),
                        self.attacker
                    );
                    return;
                }
                Ok(Err(e)) => {
                    log::warn!("[Voltron device] accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Ok(Ok((s, from))) if from.ip().to_canonical() == self.attacker => break (s, from),
                Ok(Ok((s, from))) => {
                    drop(s);
                    report.refuse(from, started.elapsed(), "not the attacker's address");
                }
            }
        };
        report.peer = Some(from.to_string());
        log::info!("[Voltron device] {protocol} connection from {from} (the attacker)");
        // Before a byte is read: the attacker sends none until it hears this.
        // The connection's own address, not the listener's: they are one (it
        // never listens on 0.0.0.0), and this is what the attacker reached.
        let _ = self.accepted.send(Accepted {
            peer: from,
            listen: stream.local_addr().unwrap_or(local),
        });
        let mut served = DeviceReport::default();
        let ended = {
            let mut session = session(stream, deadline, &mut served);
            loop {
                tokio::select! {
                    ended = &mut session => break ended,
                    why = stopped(&mut stop) => break format!("stopped by {why}"),
                    accepted = listener.accept() => match accepted {
                        Ok((s, other)) => {
                            drop(s);
                            let why = if other.ip().to_canonical() == self.attacker {
                                "a second connection (one per dispatch)"
                            } else {
                                "not the attacker's address"
                            };
                            report.refuse(other, started.elapsed(), why);
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    },
                }
            }
        };
        drop(listener);
        report.requests = served.requests;
        report.operations = served.operations;
        report.state_changes = served.state_changes;
        report.complete = served.complete;
        report.uploads = served.uploads;
        report.ended = ended;
    }
}

/// One service of a device with several connections planned: its listener (or
/// UDP socket) and what it has seen.
struct Ear {
    leg: Leg,
    tcp: Option<TcpListener>,
    udp: Option<UdpSocket>,
    local: SocketAddr,
    note: String,
    taken: u32,
    ended: Option<String>,
}

impl Ear {
    async fn open(leg: Leg, ip: IpAddr, (standard, fallback): (u16, u16)) -> Result<Ear, String> {
        let gone = |e: std::io::Error| format!("the listener has no address: {e}");
        let (tcp, udp, local, fell_back) = if leg.service.is_udp() {
            let (socket, why) = bind_with(ip, standard, Some(fallback), UdpSocket::bind).await?;
            let local = socket.local_addr().map_err(gone)?;
            (None, Some(socket), local, why)
        } else {
            let (listener, why) = bind(ip, standard, Some(fallback)).await?;
            let local = listener.local_addr().map_err(gone)?;
            (Some(listener), None, local, why)
        };
        Ok(Ear { leg, tcp, udp, local, note: port_note(local, standard, fell_back), taken: 0, ended: None })
    }

    fn listening(&self) -> Listening {
        Listening { listen: self.local, protocol: self.leg.service.label(), note: self.note.clone(), more: Vec::new() }
    }
}

fn port_note(local: SocketAddr, standard: u16, fell_back: Option<&'static str>) -> String {
    match fell_back {
        None => format!("the standard port {}", local.port()),
        Some(why) => format!("the fallback port {}: {standard} {why}", local.port()),
    }
}

/// The next TCP connection to any of `ears`, and which: each has its turn, so
/// a flood on one port keeps no other waiting.
async fn next_connection(ears: &[Ear], turn: usize) -> (usize, std::io::Result<(TcpStream, SocketAddr)>) {
    std::future::poll_fn(|cx| {
        for k in 0..ears.len() {
            let at = (turn + k) % ears.len();
            let ready = ears[at].tcp.as_ref().map(|listener| listener.poll_accept(cx));
            if let Some(std::task::Poll::Ready(got)) = ready {
                return std::task::Poll::Ready((at, got));
            }
        }
        std::task::Poll::Pending
    })
    .await
}

impl VoltronDevice {
    /// Listen for every one of `legs` and serve the attacker as many
    /// connections as each declares, several at a time, until all were
    /// served, the hive says the attacker is done, none comes any more or the
    /// deadline passes.  All of them listen or none does.
    async fn serve_legs(self, legs: &[Leg]) -> DeviceReport {
        let started = Instant::now();
        let labels: Vec<&str> = legs.iter().map(|leg| leg.service.label()).collect();
        let mut report = DeviceReport {
            protocol: labels.join(" + "),
            expected_peer: self.attacker.to_string(),
            ..DeviceReport::default()
        };
        report.ended = match self.hear(legs).await {
            Ok(mut ears) => self.attend(&mut report, &mut ears, started).await,
            Err(why) => why,
        };
        self.reported(report, started)
    }

    /// The listeners of `legs`, or why there are none.
    async fn hear(&self, legs: &[Leg]) -> Result<Vec<Ear>, String> {
        if let Some(why) = legs_refused(legs) {
            return Err(format!("the technique declares {why}: nothing listened"));
        }
        if let Some(leg) = legs.iter().find(|leg| !engine::emulated(leg.service)) {
            return Err(format!("this release has no {} device: nothing listened", leg.service.label()));
        }
        let ip = self.may_listen()?;
        let mut ears = Vec::new();
        for leg in legs {
            ears.push(Ear::open(*leg, ip, self.ports.unwrap_or_else(|| ports(leg.service))).await?);
        }
        Ok(ears)
    }

    /// Serve what comes to `ears`: how it ended.
    async fn attend(&self, report: &mut DeviceReport, ears: &mut [Ear], started: Instant) -> String {
        let deadline = started + self.deadline;
        let mut stop = self.stop.clone();
        let mut all = ears.iter().map(Ear::listening);
        let first = all.next();
        let more: Vec<Listening> = all.collect();
        report.listen = first.as_ref().map(|l| l.listen.to_string());
        report.port_note = first.as_ref().map(|l| l.note.clone());
        for ear in ears.iter() {
            log::info!(
                "[Voltron device] {} listening on {}/{} ({}) for {} connection(s) from {} until {} s from now",
                ear.leg.service.label(),
                ear.local,
                ear.leg.service.transport(),
                ear.note,
                ear.leg.connections,
                self.attacker,
                self.deadline.as_secs()
            );
        }
        if let Some(first) = first {
            let _ = self.ready.send(Listening { more, ..first });
        }
        let planned = connections_of(&ears.iter().map(|ear| ear.leg).collect::<Vec<_>>());
        // One report for each connection there may be: no more can be served,
        // and a stop loses none of what was counted.
        let mut slots: Vec<(usize, DeviceReport)> = vec![(0, DeviceReport::default()); planned as usize];
        // The sockets of UDP services, each served by its own future.
        let sockets: Vec<(usize, IcsService, UdpSocket)> = ears
            .iter_mut()
            .enumerate()
            .filter_map(|(at, ear)| ear.udp.take().map(|socket| (at, ear.leg.service, socket)))
            .collect();
        let ended = {
            let mut free = slots.iter_mut();
            type Serving<'a> = Pin<Box<dyn Future<Output = (usize, String)> + Send + 'a>>;
            let mut open: FuturesUnordered<Serving> = FuturesUnordered::new();
            for (at, service, socket) in &sockets {
                let Some((leg, slot)) = free.next() else { break };
                *leg = *at;
                ears[*at].taken = 1;
                let (attacker, accepted) = (self.attacker, &self.accepted);
                open.push(Box::pin(async move {
                    let ended = match engine::of(*service) {
                        Some(mut e) => {
                            engine::datagram_session(&mut *e, socket, attacker, deadline, accepted, slot).await
                        }
                        None => "no such device".to_string(),
                    };
                    (*at, ended)
                }));
            }
            let mut turn = 0;
            let mut until = deadline;
            let mut done: Option<String> = None;
            loop {
                let all_taken = ears.iter().all(|ear| ear.taken >= ear.leg.connections);
                if open.is_empty() && (all_taken || done.is_some()) {
                    break done.unwrap_or_else(|| format!("all {planned} connection(s) served"));
                }
                let next = tokio::select! {
                    why = stopped(&mut stop), if done.is_none() => {
                        // The hive's stop: what is open may still end by itself.
                        let hives = why.starts_with("the hive");
                        done = Some(format!("stopped by {why}"));
                        until = deadline.min(Instant::now() + if hives { DRAIN } else { Duration::ZERO });
                        continue;
                    }
                    Some((at, why)) = open.next(), if !open.is_empty() => {
                        ears[at].ended = Some(why);
                        if open.is_empty() && done.is_none() {
                            until = deadline.min(Instant::now() + BETWEEN_CONNECTIONS);
                        }
                        continue;
                    }
                    next = next_connection(ears, turn) => next,
                    () = tokio::time::sleep_until(until) => {
                        break done.unwrap_or_else(|| {
                            if Instant::now() >= deadline {
                                format!("the deadline ({} s) passed", self.deadline.as_secs())
                            } else {
                                format!("no further connection for {} s", BETWEEN_CONNECTIONS.as_secs())
                            }
                        });
                    }
                };
                let (at, got) = next;
                turn = at + 1;
                let (stream, from) = match got {
                    Ok(got) => got,
                    Err(e) => {
                        log::warn!("[Voltron device] accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let ear = &mut ears[at];
                let why = if from.ip().to_canonical() != self.attacker {
                    Some("not the attacker's address".to_string())
                } else if done.is_some() {
                    Some("the attacker was done".to_string())
                } else if ear.taken >= ear.leg.connections {
                    Some(format!("one more than the {} connection(s) the technique opens", ear.leg.connections))
                } else {
                    None
                };
                let slot = if why.is_none() { free.next() } else { None };
                let Some((leg, slot)) = slot else {
                    drop(stream);
                    let why = why.unwrap_or_else(|| "one more than the technique opens".to_string());
                    report.refuse(from, started.elapsed(), &why);
                    continue;
                };
                *leg = at;
                ear.taken += 1;
                until = deadline;
                slot.peer = Some(from.to_string());
                let service = ear.leg.service;
                log::info!(
                    "[Voltron device] {} connection {} of {} from {from} (the attacker)",
                    service.label(),
                    ear.taken,
                    ear.leg.connections
                );
                // Before a byte is read, as in `serve`; the order these are
                // sent in is the connections' number.
                let listen = stream.local_addr().unwrap_or(ear.local);
                let _ = self.accepted.send(Accepted { peer: from, listen });
                open.push(Box::pin(async move { (at, session(service, stream, deadline, slot).await) }));
            }
        };
        let mut requests = vec![0u32; ears.len()];
        for (at, slot) in slots {
            if slot.peer.is_some() || slot.refused_total > 0 {
                requests[at] = requests[at].saturating_add(slot.requests);
                if report.peer.is_none() {
                    report.peer = slot.peer.clone();
                }
                report.absorb(slot);
            }
        }
        report.legs = ears
            .iter()
            .zip(requests)
            .map(|(ear, requests)| LegReport {
                service: ear.leg.service.label().to_string(),
                port: ear.leg.service.port(),
                listen: Some(ear.local.to_string()),
                port_note: Some(ear.note.clone()),
                connections: ear.taken,
                planned: ear.leg.connections,
                requests,
                ended: ear.ended.clone(),
            })
            .collect();
        ended
    }
}

/// Who stopped the device, once someone does: the hive, or a SIGINT or
/// SIGTERM to this client (its handler waits for the device's report, which
/// must not take the device's whole deadline).
async fn stopped(stop: &mut Option<watch::Receiver<Option<String>>>) -> String {
    tokio::select! {
        why = hives_stop(stop) => format!("the hive ({why})"),
        () = crate::runner::interrupt::signalled() => "a signal to this client".to_string(),
    }
}

/// The hive's stop: its reason, once it holds one; never, when there is no
/// stop or the client that holds it is gone.
async fn hives_stop(stop: &mut Option<watch::Receiver<Option<String>>>) -> String {
    loop {
        let closed = match stop.as_mut() {
            None => return std::future::pending::<String>().await,
            Some(rx) => {
                if let Some(why) = rx.borrow_and_update().clone() {
                    return why;
                }
                rx.changed().await.is_err()
            }
        };
        if closed {
            *stop = None;
        }
    }
}

/// Bind `ip`:`standard`, else `ip`:`fallback` (if there is one) when the
/// standard port may not be bound or is taken: the listener, and why it is
/// not on the standard port (None: it is).
async fn bind(ip: IpAddr, standard: u16, fallback: Option<u16>) -> Result<(TcpListener, Option<&'static str>), String> {
    bind_with(ip, standard, fallback, TcpListener::bind).await
}

/// `bind` with the socket's own `open`.
async fn bind_with<S, F>(
    ip: IpAddr,
    standard: u16,
    fallback: Option<u16>,
    open: impl Fn(SocketAddr) -> F,
) -> Result<(S, Option<&'static str>), String>
where
    F: Future<Output = std::io::Result<S>>,
{
    use std::io::ErrorKind::{AddrInUse, PermissionDenied};
    let e = match open(SocketAddr::new(ip, standard)).await {
        Ok(l) => return Ok((l, None)),
        Err(e) => e,
    };
    match (fallback, e.kind()) {
        (Some(fallback), PermissionDenied | AddrInUse) => {
            let why = if e.kind() == PermissionDenied {
                "may not be bound by this process (no root, no CAP_NET_BIND_SERVICE)"
            } else {
                "is in use"
            };
            match open(SocketAddr::new(ip, fallback)).await {
                Ok(l) => Ok((l, Some(why))),
                Err(e2) => Err(format!("could not listen on {ip}:{standard} ({e}) nor on {ip}:{fallback} ({e2})")),
            }
        }
        _ => Err(format!("could not listen on {ip}:{standard}: {e}")),
    }
}

/// Exactly `n` bytes, or fewer when the peer closes, says nothing for
/// `idle`, or the deadline passes (`_s7_recv`).
async fn recv(stream: &mut TcpStream, n: usize, deadline: Instant, idle: Duration) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let wait = idle.min(deadline - now);
        match tokio::time::timeout(wait, stream.read(&mut buf[got..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(k)) => got += k,
        }
    }
    buf.truncate(got);
    buf
}

/// What there is, at most `n` bytes; none when the peer closes, says nothing
/// for `idle`, or the deadline passes.
async fn recv_some(stream: &mut TcpStream, n: usize, deadline: Instant, idle: Duration) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let wait = idle.min(deadline.saturating_duration_since(Instant::now()));
    let got = match tokio::time::timeout(wait, stream.read(&mut buf)).await {
        Ok(Ok(k)) => k,
        _ => 0,
    };
    buf.truncate(got);
    buf
}

/// Write it all within min(`idle`, the time left), at least 10 ms.
async fn send(stream: &mut TcpStream, data: &[u8], deadline: Instant, idle: Duration) -> Result<(), String> {
    let left = deadline.saturating_duration_since(Instant::now());
    let wait = idle.min(left).max(Duration::from_millis(10));
    match tokio::time::timeout(wait, stream.write_all(data)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(format!("socket: {e}")),
        Err(_) => Err("socket: the peer did not read the reply in time".to_string()),
    }
}

fn ended_why(deadline: Instant) -> String {
    if Instant::now() >= deadline {
        "the session time limit".to_string()
    } else {
        "the peer closed the connection, or was idle".to_string()
    }
}

/// Until the attacker's first byte, at most CONFIRM_WAIT: it sends none until
/// it hears that this connection was accepted, so the PLC's idle limits (2 s
/// for Modbus) start only then.
async fn first_byte(stream: &TcpStream, deadline: Instant) {
    let until = deadline.min(Instant::now() + CONFIRM_WAIT);
    let _ = tokio::time::timeout_at(until, stream.peek(&mut [0u8; 1])).await;
}

async fn session(service: IcsService, mut stream: TcpStream, deadline: Instant, stats: &mut DeviceReport) -> String {
    if let Some(mut engine) = engine::of(service) {
        return engine::stream_session(&mut *engine, stream, deadline, stats).await;
    }
    first_byte(&stream, deadline).await;
    match service {
        IcsService::S7comm => {
            let (dur, job) = s7::Cpu::random_starts();
            let mut cpu = s7::Cpu::new(s7_tables(), Clock::System, dur, job);
            let ended = s7_session(&mut cpu, &mut stream, deadline, stats).await;
            linger(stream).await;
            ended
        }
        IcsService::ModbusTcp => {
            let umas = umas_tables();
            let mut plc = modbus::M580::new(umas, Clock::System, modbus::M580::random_key());
            modbus_session(&mut plc, &mut stream, deadline, stats).await
        }
        other => format!("this release has no {} device", other.label()),
    }
}

/// `_s7_serve`'s loop over a connection.
pub(crate) async fn s7_session(
    cpu: &mut s7::Cpu<'_>,
    stream: &mut TcpStream,
    deadline: Instant,
    stats: &mut DeviceReport,
) -> String {
    let mut tpkts: u32 = 0;
    loop {
        if tpkts >= s7::MAX_TPKTS {
            return format!("{} TPKTs", s7::MAX_TPKTS);
        }
        let mut idle = if cpu.connected() { s7::IDLE } else { s7::CONNECT_IDLE };
        if let Some(job) = cpu.download_deadline() {
            let now = std::time::Instant::now();
            if job <= now {
                return "download: no answer to the CPU's job".to_string();
            }
            idle = idle.min(job - now);
        }
        let head = recv(stream, 4, deadline, idle).await;
        if head.len() != 4 {
            if cpu.download_deadline().is_some_and(|d| d <= std::time::Instant::now()) {
                return "download: no answer to the CPU's job".to_string();
            }
            return ended_why(deadline);
        }
        tpkts += 1;
        if head[0] != 0x03 {
            return if tpkts == 1 { "not a TPKT".to_string() } else { "bad TPKT version".to_string() };
        }
        let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if size < 7 || size > cpu.max_tpkt() {
            return format!("TPKT length {size}");
        }
        let body = recv(stream, size - 4, deadline, idle).await;
        if body.len() != size - 4 {
            return "truncated TPKT".to_string();
        }
        let tpkt = [head, body].concat();
        let out = match cpu.on_tpkt(&tpkt) {
            Ok(out) => out,
            Err(why) => return why,
        };
        if cpu.last_op.is_some() {
            stats.count(cpu.last_op.take(), cpu.last_change.take());
        }
        if !out.is_empty() {
            if let Err(e) = send(stream, &out, deadline, s7::IDLE).await {
                return e;
            }
        }
    }
}

/// `_s7_close`: the FIN first, then what the client still sends read and
/// dropped for a moment (at most 1 s, 64 KiB), so the close is no reset.
async fn linger(mut stream: TcpStream) {
    let _ = stream.shutdown().await;
    let end = Instant::now() + s7::LINGER;
    let mut left = s7::LINGER_BYTES;
    let mut sink = vec![0u8; 8192];
    while left > 0 {
        let now = Instant::now();
        if now >= end {
            break;
        }
        let wait = (end - now).min(Duration::from_millis(250));
        let room = left.min(sink.len());
        match tokio::time::timeout(wait, stream.read(&mut sink[..room])).await {
            Ok(Ok(k)) if k > 0 => left = left.saturating_sub(k),
            _ => break,
        }
    }
}

/// `_mb_serve`'s loop over a connection.
pub(crate) async fn modbus_session(
    plc: &mut modbus::M580<'_>,
    stream: &mut TcpStream,
    deadline: Instant,
    stats: &mut DeviceReport,
) -> String {
    loop {
        if plc.requests >= modbus::MAX_REQUESTS {
            return format!("{} requests", modbus::MAX_REQUESTS);
        }
        let head = recv(stream, 7, deadline, modbus::IDLE).await;
        let head: [u8; 7] = match head.try_into() {
            Ok(h) => h,
            Err(_) => return ended_why(deadline),
        };
        let length = match modbus::M580::header_length(&head) {
            Ok(l) => l,
            Err(why) => return why,
        };
        let func = recv(stream, 1, deadline, modbus::IDLE).await;
        let Some(&f) = func.first() else {
            return "truncated request".to_string();
        };
        if let Err(why) = modbus::M580::length_allowed(f, length) {
            return why;
        }
        let rest = recv(stream, length - 2, deadline, modbus::IDLE).await;
        if rest.len() != length - 2 {
            return "truncated request".to_string();
        }
        plc.requests += 1;
        let pdu = [vec![f], rest].concat();
        let reply = plc.on_pdu(head[6], &pdu);
        stats.count(plc.last_op.take(), plc.last_change.take());
        if let Err(e) = send(stream, &modbus::M580::frame(&head, &reply), deadline, modbus::IDLE).await {
            return e;
        }
    }
}

/// Tests that bind the device's ports (the service's own and its fallback)
/// run one at a time.
#[cfg(test)]
pub(crate) static PORTS_IN_USE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    fn device(attacker: &str, bind: &str) -> (VoltronDevice, DeviceLink) {
        VoltronDevice::for_victim_of_authenticated_dispatch(attacker, Some(bind.parse().unwrap()), None).unwrap()
    }

    #[test]
    fn python_float_division_and_modulo() {
        assert_eq!(py_floordiv(7.5, 2.0), 3.0);
        assert_eq!(py_floordiv(-7.5, 2.0), -4.0);
        assert_eq!(py_mod(-7.5, 2.0), 0.5);
        assert_eq!(py_mod(7.5, -2.0), -0.5);
        assert_eq!(py_floordiv(1206.0 * 3.0, 1206.0), 3.0);
        assert!((wave(0.25, 1.0) - 0.0).abs() < 1e-12);
        assert!((wave(0.5, 1.0) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn only_an_address_makes_a_device_and_the_deadline_is_clamped() {
        assert!(VoltronDevice::for_victim_of_authenticated_dispatch("attacker.example", None, None).is_none());
        let (d, _) = VoltronDevice::for_victim_of_authenticated_dispatch(" 10.0.0.1 ", None, Some(1)).unwrap();
        assert_eq!(d.deadline, MIN_DEADLINE);
        let (d, _) = VoltronDevice::for_victim_of_authenticated_dispatch("10.0.0.1", None, Some(9999)).unwrap();
        assert_eq!(d.deadline, MAX_DEADLINE);
        let (d, _) = VoltronDevice::for_victim_of_authenticated_dispatch("10.0.0.1", None, None).unwrap();
        assert_eq!(d.deadline, DEFAULT_DEADLINE);
        // A --config file never carries one.
        let cfg: TechniqueConfig =
            serde_json::from_str(r#"{"parameters":{},"timeout_seconds":1,"cleanup_after":true,"voltron_device":{"attacker":"10.0.0.1"}}"#)
                .unwrap();
        assert!(cfg.voltron_device.is_none());
        assert!(IcsDevices::for_dispatch(&[Leg { service: IcsService::S7comm, connections: 1 }], &cfg).is_none());
    }

    async fn listening(link: &mut DeviceLink) -> SocketAddr {
        tokio::time::timeout(Duration::from_secs(5), link.ready.recv()).await.unwrap().unwrap().listen
    }

    /// The connection the device says it accepted.
    async fn accepted(link: &mut DeviceLink) -> Accepted {
        tokio::time::timeout(Duration::from_secs(5), link.accepted.recv()).await.unwrap().unwrap()
    }

    /// A connection to `addr` from the loopback address `from`.
    async fn connect_from(from: &str, addr: SocketAddr) -> TcpStream {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::new(from.parse().unwrap(), 0)).unwrap();
        sock.connect(addr).await.unwrap()
    }

    #[test]
    fn a_device_never_listens_on_an_unspecified_address() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(listen_address(ip("0.0.0.0"), ip("0.0.0.0")), None);
        assert_eq!(listen_address(ip("0.0.0.0"), ip("10.0.0.5")), ip("10.0.0.5"));
        assert_eq!(listen_address(None, ip("::")), None);
        assert_eq!(listen_address(None, ip("224.0.0.1")), None);
        assert_eq!(listen_address(None, ip("255.255.255.255")), None);
        assert_eq!(listen_address(ip("::ffff:10.0.0.5"), ip("10.0.0.9")), ip("10.0.0.5"));
        assert_eq!(listen_address(ip("10.0.0.5"), ip("10.0.0.9")), ip("10.0.0.5"));
        // The constructor drops one too, whoever passes it.
        let (d, _) = VoltronDevice::for_victim_of_authenticated_dispatch("10.0.0.1", ip("0.0.0.0"), None).unwrap();
        assert_eq!(d.bind, None);
        let (d, _) = VoltronDevice::for_victim_of_authenticated_dispatch("::ffff:10.0.0.1", ip("::"), None).unwrap();
        assert_eq!((d.attacker, d.bind), ("10.0.0.1".parse().unwrap(), None));
    }

    #[tokio::test]
    async fn no_device_listens_for_its_own_host_nor_behind_nat() {
        // The attacker's address is the victim's own: no two hosts.
        let (setup, mut link) = device("127.0.0.1", "127.0.0.1");
        let report = IcsDevice { service: IcsService::S7comm, setup: setup.with_ports(0, 0) }.serve_one().await;
        assert!(report.ended.starts_with("the attacker's address 127.0.0.1 is this host's own"), "{}", report.ended);
        assert!(link.ready.try_recv().is_err() && report.listen.is_none());
        // The hive sees the victim at another address than the one it
        // would listen on: the attacker would be sent there.
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let setup = setup.with_ports(0, 0).with_hive_view(Some("10.9.9.9".parse().unwrap()));
        let report = IcsDevice { service: IcsService::ModbusTcp, setup }.serve_one().await;
        assert!(
            report.ended.starts_with("the hive sees this host as 10.9.9.9, but its address on the hive's network is 127.0.0.1"),
            "{}",
            report.ended
        );
        assert!(link.ready.try_recv().is_err() && report.listen.is_none());
        // The same address (an IPv4-mapped one is the same): it listens.
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let setup = setup
            .with_ports(0, 0)
            .with_deadline(Duration::from_millis(200))
            .with_hive_view(Some("::ffff:127.0.0.1".parse().unwrap()));
        let task = tokio::spawn(IcsDevice { service: IcsService::ModbusTcp, setup }.serve_one());
        listening(&mut link).await;
        assert!(task.await.unwrap().ended.contains("passed with no connection"));
    }

    #[tokio::test]
    async fn the_hives_stop_ends_the_device_and_it_still_reports() {
        // Stopped while listening: the connections it refused are reported.
        let (stop_tx, stop_rx) = watch::channel(None);
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice { service: IcsService::S7comm, setup: setup.with_ports(0, 0).with_stop(stop_rx) };
        let task = tokio::spawn(dev.serve_one());
        let addr = listening(&mut link).await;
        for _ in 0..3 {
            let mut wrong = TcpStream::connect(addr).await.unwrap();
            let mut got = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), wrong.read_to_end(&mut got)).await;
            assert!(got.is_empty());
        }
        stop_tx.send(Some("NOT PROVEN: the attacker never connected".into())).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        assert_eq!(
            report.ended,
            "stopped by the hive (NOT PROVEN: the attacker never connected) with no connection from 127.0.0.2"
        );
        assert_eq!(report.refused_total, 3, "{}", report.summary());
        assert!(report.listen.is_some() && report.peer.is_none());
        assert_eq!(*link.report.lock().unwrap(), Some(report));
        assert!(TcpStream::connect(addr).await.is_err(), "still listening after the stop");
        // Stopped while serving: what it served is reported, and the
        // connection is closed.
        let (stop_tx, stop_rx) = watch::channel(None);
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice { service: IcsService::ModbusTcp, setup: setup.with_ports(0, 0).with_stop(stop_rx) };
        let task = tokio::spawn(dev.serve_one());
        let addr = listening(&mut link).await;
        let mut right = connect_from("127.0.0.2", addr).await;
        right.write_all(&hex::decode("000100000006010300000001").unwrap()).await.unwrap();
        let mut reply = [0u8; 11];
        right.read_exact(&mut reply).await.unwrap();
        stop_tx.send(Some("the verdict".into())).unwrap();
        let report = tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        assert_eq!(report.ended, "stopped by the hive (the verdict)");
        assert_eq!(report.requests, 1);
        assert!(report.peer.as_deref().unwrap().starts_with("127.0.0.2:"));
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), right.read_to_end(&mut rest)).await;
        assert!(rest.is_empty());
        // Stopped before it listened: nothing listens.
        let (stop_tx, stop_rx) = watch::channel(None);
        stop_tx.send(Some("early".into())).unwrap();
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice { service: IcsService::S7comm, setup: setup.with_ports(0, 0).with_stop(stop_rx) };
        assert_eq!(dev.serve_one().await.ended, "stopped by the hive (early) before it listened");
        assert!(link.ready.try_recv().is_err());
        // No stop, or its sender gone: the device runs to its deadline.
        let (stop_tx, stop_rx) = watch::channel(None);
        drop(stop_tx);
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let setup = setup.with_ports(0, 0).with_stop(stop_rx).with_deadline(Duration::from_millis(300));
        let task = tokio::spawn(IcsDevice { service: IcsService::S7comm, setup }.serve_one());
        listening(&mut link).await;
        assert!(task.await.unwrap().ended.contains("passed with no connection"));
    }

    #[test]
    fn refusals_are_logged_sparingly_and_all_counted() {
        let mut report = DeviceReport::default();
        let from: SocketAddr = "10.0.0.9:4000".parse().unwrap();
        let logged = (0..5000).filter(|_| report.refuse(from, Duration::ZERO, "not the attacker's address")).count();
        assert_eq!(logged, 16 + 5);
        assert_eq!((report.refused.len(), report.refused_total), (16, 5000));
    }

    #[test]
    fn the_cpu_has_been_in_run_for_days_not_since_the_connection() {
        assert_eq!(run_since(1_000_000.0, 2.0), 1_000_000.0 - 172_800.0);
        let age = Clock::System.now() - s7_tables().run_since();
        assert!((2.0 * 86_400.0 - 5.0..=40.0 * 86_400.0 + 600.0).contains(&age), "in RUN for {age} s");
    }

    #[tokio::test]
    async fn another_source_is_refused_without_a_byte_and_recorded() {
        // The attacker is 127.0.0.2; a connection from 127.0.0.1 is closed
        // unread and unanswered, then the attacker's is served.
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice { service: IcsService::ModbusTcp, setup: setup.with_ports(0, 0) };
        let task = tokio::spawn(dev.serve_one());
        let addr = listening(&mut link).await;
        let mut wrong = TcpStream::connect(addr).await.unwrap();
        let _ = wrong.write_all(&hex::decode("000100000006010300000001").unwrap()).await;
        let mut got = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), wrong.read_to_end(&mut got)).await;
        assert!(matches!(n, Ok(Ok(0)) | Ok(Err(_))), "{n:?} {got:?}");
        assert!(got.is_empty(), "the wrong source got {got:02x?}");
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut right = sock.connect(addr).await.unwrap();
        right.write_all(&hex::decode("000100000006010300000001").unwrap()).await.unwrap();
        let mut reply = [0u8; 11];
        right.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..9], &hex::decode("000100000005010302").unwrap()[..]);
        // A second connection from the attacker is refused too.
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut second = sock.connect(addr).await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut got)).await;
        assert!(got.is_empty());
        drop(right);
        let report = tokio::time::timeout(Duration::from_secs(10), task).await.unwrap().unwrap();
        assert!(report.served(), "{}", report.summary());
        assert_eq!(report.requests, 1);
        assert_eq!(report.refused_total, 2, "{}", report.summary());
        assert!(report.refused[0].source.starts_with("127.0.0.1:"), "{:?}", report.refused);
        assert_eq!(report.refused[0].why, "not the attacker's address");
        assert_eq!(report.refused[1].why, "a second connection (one per dispatch)");
        assert!(report.peer.as_deref().unwrap().starts_with("127.0.0.2:"));
        assert_eq!(*link.report.lock().unwrap(), Some(report));
    }

    #[tokio::test]
    async fn the_device_says_which_connection_it_accepted_before_a_byte_and_waits_for_the_first() {
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice { service: IcsService::ModbusTcp, setup: setup.with_ports(0, 0) };
        let task = tokio::spawn(dev.serve_one());
        let addr = listening(&mut link).await;
        // Another source's is refused, and never named.
        drop(TcpStream::connect(addr).await.unwrap());
        let mut attacker = connect_from("127.0.0.2", addr).await;
        let said = accepted(&mut link).await;
        assert_eq!(said, Accepted { peer: attacker.local_addr().unwrap(), listen: addr });
        // Nothing sent for longer than Modbus's idle limit (2 s), as while
        // that word travels: the device still serves it.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        attacker.write_all(&hex::decode("000100000006010300000001").unwrap()).await.unwrap();
        let mut reply = [0u8; 11];
        attacker.read_exact(&mut reply).await.unwrap();
        // One connection, one word of it.
        drop(attacker);
        let report = tokio::time::timeout(Duration::from_secs(10), task).await.unwrap().unwrap();
        assert_eq!((report.requests, report.peer), (1, Some(said.peer.to_string())));
        assert!(link.accepted.recv().await.is_none());
    }

    #[tokio::test]
    async fn the_deadline_closes_the_listener() {
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice {
            service: IcsService::S7comm,
            setup: setup.with_ports(0, 0).with_deadline(Duration::from_millis(600)),
        };
        let started = std::time::Instant::now();
        let task = tokio::spawn(dev.serve_one());
        let addr = listening(&mut link).await;
        let report = tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(!report.served());
        assert!(report.ended.contains("passed with no connection from 127.0.0.2"), "{}", report.ended);
        assert!(TcpStream::connect(addr).await.is_err(), "the listener outlived its deadline");
        assert!(report.summary().contains("no connection from 127.0.0.2 was served"), "{}", report.summary());
    }

    #[tokio::test]
    async fn a_taken_standard_port_falls_back() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = taken.local_addr().unwrap().port();
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice {
            service: IcsService::S7comm,
            setup: setup.with_ports(port, 0).with_deadline(Duration::from_millis(300)),
        };
        let task = tokio::spawn(dev.serve_one());
        let ready = tokio::time::timeout(Duration::from_secs(5), link.ready.recv()).await.unwrap().unwrap();
        assert_ne!(ready.listen.port(), port);
        assert_eq!(ready.note, format!("the fallback port {}: {port} is in use", ready.listen.port()));
        let report = task.await.unwrap();
        assert_eq!(report.port_note.as_deref(), Some(ready.note.as_str()));
        // Both taken: the reason, and nothing listens.
        let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (setup, _link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice {
            service: IcsService::S7comm,
            setup: setup.with_ports(port, other.local_addr().unwrap().port()),
        };
        let report = dev.serve_one().await;
        assert!(report.ended.starts_with("could not listen on 127.0.0.1:"), "{}", report.ended);
        assert!(report.listen.is_none());
    }

    #[tokio::test]
    async fn the_real_ports_are_the_services_or_their_fallback() {
        let _lock = PORTS_IN_USE.lock().await;
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice {
            service: IcsService::S7comm,
            setup: setup.with_deadline(Duration::from_millis(300)),
        };
        let task = tokio::spawn(dev.serve_one());
        let ready = tokio::time::timeout(Duration::from_secs(5), link.ready.recv()).await.unwrap().unwrap();
        assert!([102, 10102].contains(&ready.listen.port()), "{ready:?}");
        assert_eq!(ready.listen.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_aborted_device_closes_its_port() {
        let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
        let dev = IcsDevice { service: IcsService::ModbusTcp, setup: setup.with_ports(0, 0) };
        let task = tokio::spawn(dev.serve_one());
        let addr = listening(&mut link).await;
        task.abort();
        let _ = task.await;
        assert!(TcpStream::connect(addr).await.is_err(), "the port is still open after the abort");
    }

    #[tokio::test]
    async fn no_address_to_listen_on_is_reported() {
        let (setup, mut link) = VoltronDevice::for_victim_of_authenticated_dispatch("10.0.0.1", None, None).unwrap();
        let report = IcsDevice { service: IcsService::S7comm, setup }.serve_one().await;
        assert!(report.ended.contains("no address of this host"), "{}", report.ended);
        assert!(link.ready.try_recv().is_err());
    }

    #[tokio::test]
    async fn hostile_framing_closes_the_s7_session() {
        // Each closed for its own reason: one a byte longer than a Connection
        // Request may be is refused by its length, not read and found short.
        let too_long = format!("0300{:04x}", s7::Cpu::new(s7_tables(), Clock::System, 0, 1).max_tpkt() + 1);
        for (bytes, why) in [
            ("ffff0000", "not a TPKT"),
            ("0300ffff", "TPKT length 65535"),
            (too_long.as_str(), "TPKT length "),
            ("0300000702f080", "TPDU"), // DT before the Connection Request
            ("0300000b06e000000001", "truncated TPKT"),
        ] {
            let (setup, mut link) = device("127.0.0.2", "127.0.0.1");
            let dev = IcsDevice { service: IcsService::S7comm, setup: setup.with_ports(0, 0) };
            let task = tokio::spawn(dev.serve_one());
            let addr = listening(&mut link).await;
            let mut s = connect_from("127.0.0.2", addr).await;
            s.write_all(&hex::decode(bytes).unwrap()).await.unwrap();
            let _ = s.shutdown().await;
            let mut got = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut got)).await;
            assert!(got.is_empty(), "{bytes}: {got:02x?}");
            let report = tokio::time::timeout(Duration::from_secs(15), task).await.unwrap().unwrap();
            assert!(report.ended.contains(why), "{bytes}: {}", report.ended);
        }
    }
}
