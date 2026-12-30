// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A peer-to-peer dispatch on the hive -- an ICS technique, a malware check-in
//! (techniques/malware_check_ins.rs), or a lateral movement one with a victim's
//! half (`LATERAL`): the victim serves (the emulated PLC, the sinkhole's web
//! server, the RFB server, the SSH-like one), the attacker runs the
//! technique at it, straight from one host to the other, and the hive says
//! whether the flow is proven.
//!
//! The order is the hive's: the victim is dispatched first; when its device
//! listens it says so (`technique.ready`, with the port); only then is the
//! attacker dispatched, with the victim's address and that port.  Both
//! report (`technique.result`, the role and its evidence in `telemetry`).
//!
//! CONFIRMED FIRST.  The attacker connects and sends nothing until the
//! victim's device has said which connection it accepted
//! (`technique.accepted`: its source, and the address it came in on), which
//! the hive passes on, and that is the attacker's own, addresses and ports
//! (`safety::ics_target::Confirmation`).  So a port the victim, the attacker
//! or the path forwards to other equipment -- a DNAT rule the hive cannot see
//! -- gets a TCP connection and not a byte of the technique: the attacker
//! closes it and says so, the verdict is NOT PROVEN with that reason, and the
//! victim's device is stopped at once.  An attacker behind source NAT is
//! refused likewise: the two ends name different connections.
//!
//! SEVERAL CONNECTIONS.  A technique may open more than one, over up to
//! four services (`legs_of`).  The victim's device then listens for all of
//! them before it says so, numbers each connection it accepts, and the hive
//! passes on word of each, at most as many as the technique declares; the
//! attacker sends nothing on one before it hears of that very one.  Such a
//! device cannot tell by itself that the attacker is done, so the attacker's
//! result makes the hive stop it (`stops_with_the_attacker`), and it reports.
//! PROVEN then takes every service: `every_leg`.
//!
//! THE VERDICT (`decide`): FLOW PROVEN only when the victim's device saw a
//! connection from the attacker's IP (as the hive sees the attacker) and
//! served it at least one request, AND the attacker reached the victim's IP
//! (as the hive sees the victim) on the dispatched port and got valid
//! answers, on the service's own port (S7 102, Modbus 502); FLOW PROVEN ON
//! FALLBACK PORT when all of that held on the device's fallback port (10102,
//! 5020: the victim's client could not bind the service's) -- the path on
//! the service's port was not tested; otherwise NOT PROVEN, with the first
//! reason that fails.  A lateral movement flow must also agree message for
//! message (`disagreement`): the same connection, as many messages read as
//! sent, and T1021.005-PROTO's two files received as they were sent.
//!
//! THE TARGET (`target_of`).  A dispatch with no victim is the attacker
//! alone, running the technique as `signalbench run` does: against the
//! SignalBench sinkhole, or on itself.  Naming a victim is the explicit
//! choice to attack that peer, and only a technique with a victim's half
//! takes one (`victim_refusal`), without another target in its parameters
//! (`two_targets`).
//!
//! AN END THAT GOES AWAY: a client keeps its results until the hive has
//! them, and has RETURN_GRACE to come back when its connection drops
//! (RESTART_GRACE when the hive restarted).  Else the dispatch is settled
//! without it (`without`), and settled again should its result still come.
//!
//! The two ends must be two hosts: a dispatch whose attacker and victim are
//! one client, or one address, is refused (nothing crosses a network); and
//! the attacker must have registered with `CAPABILITY_ICS_DISPATCH_PORT`
//! (it goes to the port the device listens on, not to the service's own,
//! where something else may listen when the device fell back), both ends with
//! `CAPABILITY_CONFIRMED_CONNECTION` (above), and for a technique that came
//! with 1.11.0 with `CAPABILITY_TECHNIQUES_1_11` (`came_with_1_11`): an end
//! that does not know it can only say so after the other was sent.

use crate::safety::ics_device::DeviceReport;
use crate::safety::ics_target::{connections_of, upload_list, AttackRecord, Leg, CONFIRM_WAIT};
use crate::techniques::{ics, malware_check_ins, Technique};
use crate::voltron::protocol::{ExecutionStatus, Role, TechniqueAcceptedParams, TechniqueResultParams};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

/// How long the hive waits for the victim's device to say it listens.
pub const READY_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the victim's device listens and serves (sent in the dispatch),
/// and that of a technique that opens several connections.
pub const DEVICE_DEADLINE: Duration = crate::safety::ics_target::PEER_SERVES;
pub const LONGEST_DEVICE_DEADLINE: Duration = crate::safety::ics_target::PEER_SERVES_SEVERAL;
/// After the device's deadline, how long the hive still waits for results.
pub const RESULT_GRACE: Duration = Duration::from_secs(30);
/// How long a client whose control connection dropped has to come back (it
/// tries after 1, 3, 7 and 15 s) before what waits for it is settled.
pub const RETURN_GRACE: Duration = Duration::from_secs(20);
/// The same after the hive itself restarted: a client that found it gone for
/// long tries every 30 s.
pub const RESTART_GRACE: Duration = Duration::from_secs(45);
/// Most ICS dispatches in flight at once.
pub const MAX_IN_FLIGHT: usize = 64;
/// Most dispatches `techniques.recent` returns: each row holds up to two
/// 16 KiB results, its error and its reason, and the reply is one frame.
pub const MAX_RECENT: usize = 15;

/// The Enterprise techniques with a victim's half, and its port (T1021.005
/// takes another from `vnc_port` or `display`); it has no fallback.
const LATERAL: [(&str, u16); 3] = [("T1021.004-PROTO", 2222), ("T1021.005-PROTO", 5900), ("T1021.005", 5900)];
/// The files T1021.005-PROTO uploads.
const VNC_UPLOADS: usize = 2;

/// Whether `attack_id` (as `info().id` gives it) is one of `LATERAL`.
pub fn is_lateral(attack_id: &str) -> bool {
    LATERAL.iter().any(|(id, _)| *id == attack_id)
}

/// The services of a technique that goes to a peer through the ICS target
/// guard, and the connections it opens to each; none of any other.  By its ID,
/// as `info().id` gives it.
pub fn legs_of(attack_id: &str) -> &'static [Leg] {
    ics::legs_of(attack_id).or_else(|| malware_check_ins::legs_of(attack_id)).unwrap_or_default()
}

/// Whether the technique goes through the ICS target guard wherever it goes:
/// not one of `LATERAL`, nor a malware check-in, whose way to the sinkhole is
/// its own.
pub fn is_ics(attack_id: &str) -> bool {
    ics::legs_of(attack_id).is_some()
}

/// Whether the technique came with SignalBench 1.11.0: an older client knows
/// neither its attacker's half nor its device (`CAPABILITY_TECHNIQUES_1_11`).
pub fn came_with_1_11(attack_id: &str) -> bool {
    ics::flow_legs(attack_id).is_some() || malware_check_ins::legs_of(attack_id).is_some()
}

/// The most connections the victim's device may say it accepted.
pub fn connections(attack_id: &str) -> u32 {
    connections_of(legs_of(attack_id)).max(1)
}

/// Whether a technique opens anything but one TCP connection: its device then
/// serves until the hive says the attacker is done.
fn several(attack_id: &str) -> bool {
    let legs = legs_of(attack_id);
    connections_of(legs) > 1 || legs.iter().any(|leg| leg.service.is_udp())
}

/// How long the victim's device of this technique listens and serves.
pub fn device_deadline(attack_id: &str) -> Duration {
    if several(attack_id) {
        LONGEST_DEVICE_DEADLINE
    } else {
        DEVICE_DEADLINE
    }
}

/// Whether the technique has a victim's half: it can attack a peer.
pub fn has_peer_half(info: &Technique) -> bool {
    !legs_of(&info.id).is_empty() || is_lateral(&info.id)
}

/// Why a dispatch of `technique` (`info`, if it is known) may not name a
/// victim, unless it may.
pub fn victim_refusal(technique: &str, info: Option<&Technique>) -> Option<String> {
    match info {
        Some(info) if has_peer_half(info) => None,
        Some(info) => Some(format!(
            "{} ({}) cannot attack a peer: it has no victim's half, so nothing was run -- drop --victim (-v) to run it \
             as it runs standalone, against the sinkhole or on the attacker itself",
            info.id, info.name
        )),
        None => Some(format!("no technique '{technique}' that could attack a peer is known here: nothing was run")),
    }
}

/// The parameters that say where a technique's own traffic goes.
const DESTINATIONS: [&str; 5] = ["target_host", "target_hosts", "target", "url", "download_url"];

/// The techniques that log in to the sshd of the host they run on: the
/// sinkhole has no SSH service (its port 22 is its host's own sshd).
const OWN_SSHD: [&str; 2] = ["T1110.002", "T1021.004"];

/// The parameter `name`, if the operator gave it a value.
fn given(params: Option<&serde_json::Value>, name: &str) -> Option<String> {
    let value = match params?.get(name)? {
        serde_json::Value::String(s) => s.trim().to_string(),
        serde_json::Value::Null => return None,
        other => other.to_string(),
    };
    (!value.is_empty()).then_some(value)
}

/// The host of a URL parameter (without a user's name or password), or a
/// host parameter as it is.
fn host_of(name: &str, value: &str) -> String {
    let host = if name.ends_with("url") {
        let rest = value.split_once("://").map_or(value, |(_, rest)| rest);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        authority.rsplit('@').next().unwrap_or(authority)
    } else {
        value
    };
    host.chars().take(253).collect::<String>().escape_debug().to_string()
}

/// Why `params` may not go with a dispatch at the peer `victim`, unless they
/// may: they name another target.  An ICS technique given the sinkhole's name
/// would go there while everything said "peer".
pub fn two_targets(victim: &str, params: Option<&serde_json::Value>) -> Option<String> {
    let (name, value) = DESTINATIONS.iter().find_map(|name| given(params, name).map(|value| (name, value)))?;
    Some(format!(
        "two targets are named, the victim {victim} and {} (the {name} parameter): nothing was run -- drop --victim or \
         {name}",
        host_of(name, &value)
    ))
}

/// Where the attacker's traffic goes, for the console, the hive's log and
/// the journal: "peer <victim>"; the host the operator named in the
/// technique's own destination parameter (`DESTINATIONS`; the ICS guard
/// takes none); else where the technique goes by default: "sinkhole", the
/// attacker's own sshd (`OWN_SSHD`), or the host it downloads from.
pub fn target_of(info: Option<&Technique>, victim: Option<&str>, params: Option<&serde_json::Value>) -> String {
    if let Some(victim) = victim {
        return format!("peer {victim}");
    }
    let Some(info) = info else {
        return "sinkhole or local, as standalone".to_string();
    };
    if !legs_of(&info.id).is_empty() {
        // The guard takes no other host.
        return if info.voltron_only { "a peer only: name a victim" } else { "sinkhole" }.to_string();
    }
    let own = info.parameters.iter().find(|p| DESTINATIONS.contains(&p.name.as_str()));
    if let Some((name, value)) = own.and_then(|p| given(params, &p.name).map(|value| (&p.name, value))) {
        return format!("{} (its {name} parameter)", host_of(name, &value));
    }
    if OWN_SSHD.contains(&info.id.as_str()) {
        // T1021.004 has no target_port.
        let port = own.and_then(|_| given(params, "target_port")).unwrap_or_else(|| "22".to_string());
        let port: String = port.chars().take(5).collect();
        return format!("the attacker's own sshd (127.0.0.1:{})", port.escape_debug());
    }
    match own.map(|p| (p.name.as_str(), p.default.as_deref())) {
        // No default is the sinkhole's address, looked up as it runs.
        Some((_, None)) => "sinkhole".to_string(),
        Some((name, Some(default))) => match host_of(name, default) {
            host if host.ends_with("signalbench.sigre.xyz") => "sinkhole".to_string(),
            host => format!("{host}, as standalone"),
        },
        None if is_lateral(&info.id) => "sinkhole".to_string(),
        // Its repositories' own host, which no parameter changes.
        None if info.id == "T1105.001" => "github.com, as standalone".to_string(),
        // DNSRecon, one of the two T1016: it looks names up and no more.
        None if info.id == "T1016" && info.parameters.iter().any(|p| p.name == "domain") => {
            let domain = given(params, "domain").unwrap_or_else(|| "simonsigre.com".to_string());
            format!("DNS only, names under {}", host_of("domain", &domain))
        }
        None => "sinkhole or local, as standalone".to_string(),
    }
}

/// One peer-to-peer dispatch the hive is following (the journal keeps it
/// too, without the results, which have their own columns).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IcsDispatch {
    pub technique_id: String,
    /// The technique as the operator named it (its ID or its name).
    pub technique: String,
    /// Its ID, as the hive resolved it.
    pub attack_id: String,
    /// The service's own port (S7 102, Modbus 502, `LATERAL`'s; the first of
    /// several), from the technique as the hive resolved it: the verdict's
    /// "on the service's own port".
    pub service_port: u16,
    pub attacker: String,
    pub victim: String,
    pub attacker_ip: IpAddr,
    pub victim_ip: IpAddr,
    /// The port the victim's device listens on (from `technique.ready`).
    pub port: Option<u16>,
    pub listen: Option<String>,
    /// Where the device's other services listen, when it has several.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_listen: Vec<String>,
    /// The attacker's dispatch, held until the victim's device listens.
    pub attacker_request: Option<serde_json::Value>,
    /// The connection the victim's device accepted (`technique.accepted`, the
    /// first), as passed on to the attacker.
    #[serde(default)]
    pub accepted: Option<TechniqueAcceptedParams>,
    /// And those after it, of a technique that opens several.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more_accepted: Vec<TechniqueAcceptedParams>,
    #[serde(skip)]
    pub attacker_result: Option<TechniqueResultParams>,
    #[serde(skip)]
    pub victim_result: Option<TechniqueResultParams>,
}

impl IcsDispatch {
    /// What the victim's device said it accepted, in order.
    pub fn words(&self) -> impl Iterator<Item = &TechniqueAcceptedParams> {
        self.accepted.iter().chain(&self.more_accepted)
    }

    /// Where the victim's device listens.
    pub fn listens(&self) -> impl Iterator<Item = &str> {
        self.listen.iter().chain(&self.more_listen).map(String::as_str)
    }

    /// The attacker has reported, and the device of a technique with several
    /// connections still waits for more: it is told that there are none.
    pub fn stops_with_the_attacker(&self) -> bool {
        self.attacker_result.is_some() && self.victim_result.is_none() && several(&self.attack_id)
    }

    /// The end whose result is missing, the attacker first.
    pub fn missing(&self) -> Option<Role> {
        match (&self.attacker_result, &self.victim_result) {
            (None, _) => Some(Role::Attacker),
            (_, None) => Some(Role::Victim),
            _ => None,
        }
    }
}

pub type Dispatches = Arc<Mutex<HashMap<String, IcsDispatch>>>;

/// The hive's verdict on a peer-to-peer dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Both ends saw the flow, on the service's own port.
    Proven,
    /// Both ends saw the flow, on the device's fallback port only.
    ProvenOnFallbackPort,
    NotProven,
}

impl Verdict {
    /// As the journal keeps it and the console shows it.
    pub const fn label(self) -> &'static str {
        match self {
            Verdict::Proven => "FLOW PROVEN",
            Verdict::ProvenOnFallbackPort => "FLOW PROVEN ON FALLBACK PORT",
            Verdict::NotProven => "NOT PROVEN",
        }
    }
}

/// The service's own port for a technique ID (the first of `legs_of`'s, or
/// `LATERAL`'s) -- an ID, as `info().id` gives it, not a name.
pub fn service_port(technique: &str) -> Option<u16> {
    let id = technique.to_ascii_uppercase();
    match legs_of(&id).first() {
        Some(leg) => Some(leg.service.port()),
        None => LATERAL.iter().find(|(lateral, _)| *lateral == id).map(|(_, port)| *port),
    }
}

/// Whether two addresses are one host's (an IPv4-mapped IPv6 address is
/// its IPv4 address).
pub fn same_address(a: IpAddr, b: IpAddr) -> bool {
    a.to_canonical() == b.to_canonical()
}

/// Whether one end joined the hive over loopback and the other did not:
/// then the first's address on the other's network is unknown.
pub fn loopback_mismatch(attacker: IpAddr, victim: IpAddr) -> Option<&'static str> {
    match (attacker.is_loopback(), victim.is_loopback()) {
        (true, false) => Some("the attacker"),
        (false, true) => Some("the victim"),
        _ => None,
    }
}

fn device(r: &TechniqueResultParams) -> Option<DeviceReport> {
    serde_json::from_value(r.telemetry.get("device")?.clone()).ok()
}

fn record(r: &TechniqueResultParams) -> Option<AttackRecord> {
    let record = r.telemetry.get("ics").or_else(|| r.telemetry.get("attack"))?;
    serde_json::from_value(record.clone()).ok()
}

fn ip_of(addr: &str) -> Option<IpAddr> {
    addr.parse::<SocketAddr>().ok().map(|a| a.ip())
}

/// Whether a result comes from a client with the ICS device role (it says
/// its role, and puts it in its evidence); main's 1.10.0 sends neither.
/// (The hive makes no such dispatch with an older client: this reads a result
/// of one made before the hive was upgraded.)
fn current(r: &TechniqueResultParams) -> bool {
    r.role.is_some() || r.telemetry.get("role").is_some()
}

const OLDER: &str = "a SignalBench older than the ICS device role?";

fn error_of(r: &TechniqueResultParams) -> String {
    r.error
        .clone()
        .unwrap_or_else(|| format!("{:?} with no error text", r.status))
}

fn refused_text(d: &DeviceReport) -> String {
    if d.refused_total == 0 {
        String::new()
    } else {
        let shown: Vec<String> = d.refused.iter().map(|r| format!("{} ({})", r.source, r.why)).collect();
        format!("; it refused {}: {}", d.refused_total, shown.join(", "))
    }
}

/// Why the attacker, connected, sent no request (`AttackRecord::unconfirmed`),
/// if it did not.  It knows only that it heard nothing in time: when the
/// victim's device did accept that very connection, by its word or by its
/// report, no port leads elsewhere, and the word was late.
fn unsent(d: &IcsDispatch) -> Option<String> {
    let r = d.attacker_result.as_ref().and_then(record).filter(|r| r.unconfirmed)?;
    let end = |a: &str| a.parse::<SocketAddr>().ok().map(|a| (a.ip().to_canonical(), a.port()));
    let said = d.words().map(|a| a.peer.clone());
    let reported = d.victim_result.as_ref().and_then(device).and_then(|v| v.peer);
    let ours = r.local.as_deref().and_then(end);
    let late = said.chain(reported).find(|peer| ours.is_some() && end(peer) == ours);
    Some(match late {
        Some(peer) => format!(
            "the attacker sent no request: the victim's device accepted its connection ({peer} on {}), but the attacker \
             did not hear of that within {} s (a client had lost its connection to the server?): run it again",
            d.listen.as_deref().unwrap_or("-"),
            CONFIRM_WAIT.as_secs()
        ),
        None => format!("the attacker sent no request: {}", r.summary),
    })
}

/// The verdict once it can be given: Some((verdict, reason)), or None
/// while a result that can still change it is awaited.  `now_final`: the
/// hive waits no longer (a timeout): decide with what is there.
pub fn decide(d: &IcsDispatch, now_final: bool) -> Option<(Verdict, String)> {
    let not = |why: String| Some((Verdict::NotProven, why));
    // Nothing the victim can report changes that, and its device is stopped
    // with the verdict: it is not awaited.
    if let Some(why) = unsent(d) {
        let seen = d.victim_result.as_ref().map(|v| format!("; the victim's: {}", victim_line(v)));
        return not(format!("{why}{}", seen.unwrap_or_default()));
    }
    match (&d.attacker_result, &d.victim_result) {
        (Some(a), Some(v)) => Some(full(d, a, v)),
        (None, Some(v)) => {
            if d.attacker_request.is_some() {
                // It ended before its device listened: the attacker never went.
                return not(match device(v) {
                    Some(r) => format!("the victim's device never listened: {}", r.ended),
                    None if !current(v) => format!(
                        "the victim {} reported {:?} with no device ({OLDER}): {}",
                        d.victim,
                        v.status,
                        error_of(v)
                    ),
                    None => format!("the victim's device never listened: {}", error_of(v)),
                });
            }
            if now_final {
                return not(format!("no result from the attacker {} (the victim's: {})", d.attacker, victim_line(v)));
            }
            None
        }
        (Some(a), None) => {
            // An attacker without the device role keeps no record of where
            // it went: the victim's report is awaited.
            let connected = !current(a) || record(a).is_some_and(|r| r.remote.is_some());
            if !connected {
                let why = record(a).map(|r| r.summary).unwrap_or_else(|| error_of(a));
                return not(format!("the attacker never connected to the victim: {why}"));
            }
            if now_final {
                return not(format!("no result from the victim {} (its device's report)", d.victim));
            }
            None
        }
        (None, None) => {
            if let (Some(listen), true, true) = (&d.listen, d.attacker_request.is_some(), now_final) {
                return not(format!(
                    "the attacker {} could not be reached when the victim's device listened on {listen}",
                    d.attacker
                ));
            }
            if d.attacker_request.is_some() && now_final {
                return not(format!(
                    "the victim's device never reported listening within {} s (is {} a SignalBench with the ICS \
                     device role, and its client running?)",
                    READY_TIMEOUT.as_secs(),
                    d.victim
                ));
            }
            if now_final {
                return not("no result from either end".to_string());
            }
            None
        }
    }
}

/// The reason of a dispatch settled without `role`'s result, `why` it will
/// not come: what the other end reported is said too.
pub fn without(d: &IcsDispatch, role: Role, why: &str) -> String {
    let (name, host) = match role {
        Role::Attacker => ("attacker", &d.attacker),
        Role::Victim => ("victim", &d.victim),
    };
    let other = match role {
        Role::Attacker => d.victim_result.as_ref().map(|v| format!("; the victim's: {}", victim_line(v))),
        Role::Victim => d
            .attacker_result
            .as_ref()
            .map(|a| format!("; the attacker's: {}", record(a).map(|r| r.summary).unwrap_or_else(|| error_of(a)))),
    };
    format!("no result from the {name} {host}: {why}{}", other.unwrap_or_default())
}

fn victim_line(v: &TechniqueResultParams) -> String {
    match device(v) {
        Some(r) => r.summary(),
        None => error_of(v),
    }
}

fn full(d: &IcsDispatch, a: &TechniqueResultParams, v: &TechniqueResultParams) -> (Verdict, String) {
    let not = |why: String| (Verdict::NotProven, why);
    let Some(dev) = device(v) else {
        return not(format!(
            "the victim reported no device report ({:?}: {}) -- is {} a SignalBench with the ICS device role?",
            v.status,
            error_of(v),
            d.victim
        ));
    };
    let peer_ip = dev.peer.as_deref().and_then(ip_of);
    if peer_ip != Some(d.attacker_ip) {
        return not(format!(
            "the victim's device saw no connection from the attacker {} ({}){}; it ended: {}",
            d.attacker_ip,
            d.attacker,
            refused_text(&dev),
            dev.ended
        ));
    }
    if dev.requests == 0 {
        return not(format!("the victim's device served no request from {}; it ended: {}", d.attacker_ip, dev.ended));
    }
    if !matches!(v.status, ExecutionStatus::Success) {
        return not(format!("the victim reported {:?}: {}", v.status, error_of(v)));
    }
    let Some(rec) = record(a) else {
        if !current(a) {
            return not(format!(
                "the attacker {} reported {:?} with no record of the exchange ({OLDER}): {}; the victim's device: {}",
                d.attacker,
                a.status,
                error_of(a),
                dev.summary()
            ));
        }
        return not(format!("the attacker reported no record ({:?}): {}", a.status, error_of(a)));
    };
    if several(&d.attack_id) {
        return every_leg(legs_of(&d.attack_id), d, a, &rec, &dev);
    }
    let remote = rec.remote.as_deref().and_then(|r| r.parse::<SocketAddr>().ok());
    let wanted = d.port.map(|p| SocketAddr::new(d.victim_ip, p));
    if remote.map(|r| r.ip()) != Some(d.victim_ip) || (wanted.is_some() && remote != wanted) {
        return not(format!(
            "the attacker reached {}, not the victim's device at {}",
            rec.remote.as_deref().unwrap_or("nothing"),
            wanted.map_or(d.victim_ip.to_string(), |w| w.to_string())
        ));
    }
    if !rec.answered {
        // Lost, refused, garbled, replaced or stopped: the summary says which.
        return not(if rec.replies == 0 {
            format!("the attacker got no valid answer from {}: {}", d.victim_ip, rec.summary)
        } else {
            format!("the exchange with {} did not come to its end with valid answers: {}", d.victim_ip, rec.summary)
        });
    }
    if !matches!(a.status, ExecutionStatus::Success | ExecutionStatus::Partial) {
        return not(format!("the attacker reported {:?}: {}", a.status, error_of(a)));
    }
    let tuples = match (&rec.local, &dev.peer, &rec.remote, &dev.listen) {
        (Some(al), Some(vp), Some(ar), Some(vl)) if al == vp && ar == vl => "both ends saw the same connection".to_string(),
        (al, vp, ar, vl) => format!(
            "the 4-tuples differ (attacker {} -> {}, victim saw {} on {}: NAT?)",
            al.as_deref().unwrap_or("-"),
            ar.as_deref().unwrap_or("-"),
            vp.as_deref().unwrap_or("-"),
            vl.as_deref().unwrap_or("-")
        ),
    };
    if is_lateral(&d.attack_id) {
        if let Some(why) = disagreement(&d.attack_id, &rec, &dev) {
            return not(why);
        }
    }
    // One command stopped on the way and the session left open is what a
    // firewall that knows the protocol does.  The victim's device obeys every
    // command of these techniques and answers it: PROVEN is that it did.
    // (Several connections: `every_leg`.  A lateral movement's two ends have
    // been compared above.)  A record with legs says of each what was not
    // answered, and that nothing answers a broadcast, say.
    if !is_lateral(&d.attack_id) {
        if rec.partial || matches!(a.status, ExecutionStatus::Partial) {
            return not(format!("not every step of the technique was carried out and confirmed: {}", rec.summary));
        }
        if rec.legs.is_empty() && rec.replies < rec.requests {
            return not(format!(
                "only {} of the attacker's {} requests were answered: {}",
                rec.replies, rec.requests, rec.summary
            ));
        }
        // Some firewalls answer a command they stop themselves, in the
        // device's place (a Modbus exception), and nothing answers the last
        // word of some protocols: the attacker cannot tell, but the device
        // never read it.
        if dev.requests < rec.requests {
            return not(format!(
                "{} ({}): {}",
                unread(rec.requests, dev.requests),
                operations(&dev),
                rec.summary
            ));
        }
    }
    let ops = operations(&dev);
    // On the device's fallback port: the path on the service's own port --
    // the one a segmentation firewall and a port-keyed sensor judge -- was
    // not tested.
    let standard = d.service_port;
    let (verdict, fallback) = match d.port {
        Some(port) if port != standard && !is_lateral(&d.attack_id) => (
            Verdict::ProvenOnFallbackPort,
            format!(
                "; ON THE FALLBACK PORT {port} ONLY ({}): the path on {standard}/tcp was not tested, and a firewall \
                 or a sensor keyed on {standard}/tcp (Zeek's ICSNPP, Suricata's detection ports) treats {port} \
                 otherwise -- run the victim's client as root or with CAP_NET_BIND_SERVICE, with {standard} free",
                dev.port_note.as_deref().unwrap_or("-")
            ),
        ),
        _ if !dev.uploads.is_empty() => {
            (Verdict::Proven, format!("; received whole: {}", upload_list(&dev.uploads)))
        }
        _ => (Verdict::Proven, String::new()),
    };
    (
        verdict,
        format!(
            "{} {} -> {} {}: the victim's device ({}) served {} request(s) from {} ({}); the attacker got valid \
             answers; {tuples}{fallback}",
            d.attacker,
            rec.local.as_deref().unwrap_or("-"),
            d.victim,
            dev.listen.as_deref().unwrap_or("-"),
            dev.protocol,
            dev.requests,
            dev.peer.as_deref().unwrap_or("-"),
            ops
        ),
    )
}

fn operations(dev: &DeviceReport) -> String {
    dev.operations.iter().map(|(o, n)| format!("{o} x{n}")).collect::<Vec<_>>().join(", ")
}

/// Of the attacker's `sent` requests the victim's device read only `read`.
fn unread(sent: u32, read: u32) -> String {
    format!(
        "the attacker sent {sent} requests, but the victim's device read only {read}: something on the way stopped \
         the rest, and answered in the device's place where an answer came"
    )
}

/// The verdict on a technique with several connections (the device saw the
/// attacker's address and served it): PROVEN when, over every one of its
/// services, everything the attacker was to do ended with the device's
/// answers, at the address that device listens on, and the device served it
/// there.  Otherwise it says which service did and which did not: a firewall
/// may well let one through and stop the next.
fn every_leg(
    legs: &[Leg],
    d: &IcsDispatch,
    a: &TechniqueResultParams,
    rec: &AttackRecord,
    dev: &DeviceReport,
) -> (Verdict, String) {
    let mut lines = Vec::new();
    let mut proven = true;
    let mut fallback = Vec::new();
    for leg in legs {
        let (label, port, transport) = (leg.service.label(), leg.service.port(), leg.service.transport());
        let ours = rec.legs.iter().find(|l| l.service == label);
        let theirs = dev.legs.iter().find(|l| l.service == label);
        let listen = theirs.and_then(|l| l.listen.as_deref()).filter(|l| d.listens().any(|known| known == *l));
        let why = match (ours, theirs) {
            (None, _) => Some("the attacker says nothing of it".to_string()),
            (_, None) => Some("the victim's device says nothing of it".to_string()),
            (Some(o), Some(_)) if !o.answered => Some(o.why.clone().unwrap_or_else(|| "no valid answer".to_string())),
            (Some(o), _) if o.remote.is_none() || o.remote.as_deref() != listen => Some(format!(
                "the attacker reached {}, not the victim's device at {}",
                o.remote.as_deref().unwrap_or("nothing"),
                listen.unwrap_or("-")
            )),
            (Some(o), Some(t)) if t.requests == 0 || t.connections < o.connections => Some(format!(
                "the attacker opened {} connection(s), but the device served {} with {} request(s)",
                o.connections, t.connections, t.requests
            )),
            // Over UDP the attacker asks again what is not answered.
            (Some(o), Some(t)) if !leg.service.is_udp() && t.requests < o.requests => {
                Some(unread(o.requests, t.requests))
            }
            _ => None,
        };
        lines.push(match (&why, ours, theirs) {
            (None, Some(o), Some(t)) => {
                if let Some(at) = listen.and_then(|l| l.parse::<SocketAddr>().ok()).filter(|at| at.port() != port) {
                    fallback.push(format!("{label} on {} ({})", at.port(), t.port_note.as_deref().unwrap_or("-")));
                }
                format!("{label} ({port}/{transport}): {} connection(s), {} request(s) served", o.connections, t.requests)
            }
            (why, ..) => {
                proven = false;
                format!("{label} ({port}/{transport}): NOT PROVEN, {}", why.as_deref().unwrap_or("-"))
            }
        });
    }
    let lines = lines.join("; ");
    if !proven || !rec.answered || rec.partial || matches!(a.status, ExecutionStatus::Partial) {
        let why = if proven { format!("; the attacker: {}", rec.summary) } else { String::new() };
        return (Verdict::NotProven, format!("not every part of it got through: {lines}{why}"));
    }
    if !matches!(a.status, ExecutionStatus::Success) {
        return (Verdict::NotProven, format!("the attacker reported {:?}: {}", a.status, error_of(a)));
    }
    let (verdict, tail) = if fallback.is_empty() {
        (Verdict::Proven, String::new())
    } else {
        let tail = format!(
            "; ON A FALLBACK PORT: {}: the path on the service's own port was not tested, and a firewall or a sensor \
             keyed on it treats another otherwise -- run the victim's client as root or with CAP_NET_BIND_SERVICE, \
             with the port free",
            fallback.join(", ")
        );
        (Verdict::ProvenOnFallbackPort, tail)
    };
    (
        verdict,
        format!(
            "{} -> {} {}: {lines}; the victim's device served {} request(s) from {} ({}); the attacker got valid \
             answers{tail}",
            d.attacker,
            d.victim,
            d.victim_ip,
            dev.requests,
            d.attacker_ip,
            operations(dev)
        ),
    )
}

/// What the hive calls a dispatch it follows, for its refusals: with its
/// article, and without.
pub fn kind(attack_id: &str) -> (&'static str, &'static str) {
    if is_ics(attack_id) {
        ("an ICS dispatch", "ICS dispatch")
    } else {
        ("a peer-to-peer dispatch", "peer-to-peer dispatch")
    }
}

/// How the two ends of a lateral movement flow differ in what they saw, if
/// they do.
fn disagreement(attack_id: &str, rec: &AttackRecord, dev: &DeviceReport) -> Option<String> {
    let shown = |a: &Option<String>| a.clone().unwrap_or_else(|| "-".to_string());
    if rec.local.is_none() || rec.local != dev.peer || rec.remote != dev.listen {
        return Some(format!(
            "the two ends report different connections: the attacker {} -> {}, the victim {} -> {}",
            shown(&rec.local),
            shown(&rec.remote),
            shown(&dev.peer),
            shown(&dev.listen)
        ));
    }
    if !dev.complete {
        return Some(format!("the victim's session did not come to its end: {}", dev.ended));
    }
    let wanted = if attack_id == "T1021.005-PROTO" { VNC_UPLOADS } else { 0 };
    if dev.uploads.len() != wanted || rec.uploads != dev.uploads {
        return Some(format!(
            "the victim received {}, but the attacker reports it sent {} ({wanted} file(s) expected)",
            upload_list(&dev.uploads),
            upload_list(&rec.uploads)
        ));
    }
    if rec.requests != dev.requests {
        return Some(format!("the attacker sent {} message(s), but the victim read {}", rec.requests, dev.requests));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dispatch() -> IcsDispatch {
        IcsDispatch {
            technique_id: "id".into(),
            technique: "T0858-S7".into(),
            attack_id: "T0858-S7".into(),
            service_port: 102,
            attacker: "eng-host".into(),
            victim: "plc-sim".into(),
            attacker_ip: "10.200.30.154".parse().unwrap(),
            victim_ip: "10.200.30.66".parse().unwrap(),
            port: Some(102),
            listen: Some("10.200.30.66:102".into()),
            more_listen: vec![],
            attacker_request: None,
            accepted: None,
            more_accepted: vec![],
            attacker_result: None,
            victim_result: None,
        }
    }

    fn victim(peer: Option<&str>, requests: u32) -> TechniqueResultParams {
        let report = DeviceReport {
            protocol: "S7comm".into(),
            listen: Some("10.200.30.66:102".into()),
            port_note: Some("the standard port 102".into()),
            expected_peer: "10.200.30.154".into(),
            peer: peer.map(str::to_string),
            requests,
            operations: vec![("Read SZL 0x0424".into(), 3), ("PLC STOP".into(), 1)],
            ended: "the peer closed the connection, or was idle".into(),
            ..DeviceReport::default()
        };
        TechniqueResultParams {
            technique_id: "id".into(),
            status: if report.served() { ExecutionStatus::Success } else { ExecutionStatus::Failed },
            artifacts: vec![],
            telemetry: json!({"role": "victim", "device": report}),
            error: None,
            role: Some(Role::Victim),
            ack: false,
        }
    }

    fn attacker(remote: Option<&str>, answered: bool) -> TechniqueResultParams {
        let rec = AttackRecord {
            technique: "T0858-S7".into(),
            local: Some("10.200.30.154:40312".into()),
            remote: remote.map(str::to_string),
            requests: 7,
            replies: 7,
            answered,
            summary: "RUN -> PLC STOP -> STOP -> PI P_PROGRAM (warm restart) acknowledged -> RUN".into(),
            ..AttackRecord::default()
        };
        TechniqueResultParams {
            technique_id: "id".into(),
            status: if answered { ExecutionStatus::Success } else { ExecutionStatus::Failed },
            artifacts: vec![],
            telemetry: json!({"role": "attacker", "ics": rec}),
            error: (!answered).then(|| "ended early: ICS read timed out".to_string()),
            role: Some(Role::Attacker),
            ack: false,
        }
    }

    #[test]
    fn only_a_technique_with_a_victims_half_takes_a_victim() {
        for info in crate::techniques::get_all_techniques().iter().map(|t| t.info()) {
            let takes_one = !legs_of(&info.id).is_empty() || ["T1021.004-PROTO", "T1021.005-PROTO", "T1021.005"].contains(&info.id.as_str());
            let refusal = victim_refusal(&info.id, Some(&info));
            assert_eq!(refusal.is_none(), takes_one, "{}: {refusal:?}", info.id);
            assert_eq!(target_of(Some(&info), Some("b"), None), "peer b");
        }
    }

    #[test]
    fn every_technique_says_where_its_traffic_goes() {
        for info in crate::techniques::get_all_techniques().iter().map(|t| t.info()) {
            // By default: the sinkhole, but for those that say otherwise.
            let target = target_of(Some(&info), None, None);
            let says_so = match info.id.as_str() {
                "T1110.002" | "T1021.004" => target == "the attacker's own sshd (127.0.0.1:22)",
                // Their test file's own host (two techniques are T1059).
                "T1105" => target == "wildfire.paloaltonetworks.com, as standalone",
                "T1059" => target.ends_with(".com, as standalone"),
                "T1105.001" => target == "github.com, as standalone",
                "T1016" if info.name.contains("DNSRecon") => target == "DNS only, names under simonsigre.com",
                _ if info.voltron_only && !is_lateral(&info.id) => target == "a peer only: name a victim",
                _ => target.starts_with("sinkhole"),
            };
            assert!(says_so, "{}: {target}", info.id);
            // Whatever parameter it takes its destination from: named, when
            // the operator gives one, and never called the sinkhole.
            let Some(own) = info.parameters.iter().find(|p| DESTINATIONS.contains(&p.name.as_str())) else {
                let names_a_host = |n: &str| ["host", "hosts", "url"].iter().any(|end| n.ends_with(end));
                assert!(!info.parameters.iter().any(|p| names_a_host(&p.name)), "{} says where it goes in another way", info.id);
                continue;
            };
            let value = if own.name.ends_with("url") { "https://user:secret@10.0.0.5/x?y" } else { "10.0.0.5" };
            let target = target_of(Some(&info), None, Some(&json!({ own.name.clone(): value })));
            // The guard takes no other host.
            let wanted = match legs_of(&info.id) {
                [] => format!("10.0.0.5 (its {} parameter)", own.name),
                _ => target_of(Some(&info), None, None),
            };
            assert_eq!(target, wanted, "{}", info.id);
        }
        let info = |id: &str| crate::techniques::get_technique_by_id_or_name(id).unwrap().info();
        assert_eq!(target_of(Some(&info("T1048")), None, None), "sinkhole");
        assert_eq!(target_of(Some(&info("T1046-COMMON")), None, None), "sinkhole");
        let port = json!({"target_port": 2222});
        assert_eq!(target_of(Some(&info("T1110.002")), None, Some(&port)), "the attacker's own sshd (127.0.0.1:2222)");
        let named = json!({"target_host": "10.0.0.5"});
        // The guard takes no other host, and the PROTO one no such parameter.
        assert_eq!(target_of(Some(&info("T0858-S7")), None, Some(&named)), "sinkhole");
        assert_eq!(target_of(Some(&info("T1021.005-PROTO")), None, Some(&named)), "sinkhole");
    }

    #[test]
    fn a_victim_and_another_target_are_two() {
        assert!(two_targets("b", None).is_none() && two_targets("b", Some(&json!({"timeout_ms": 500, "target_host": " "}))).is_none());
        let e = two_targets("b", Some(&json!({"target_host": "s7.signalbench.sigre.xyz"}))).unwrap();
        assert!(e.starts_with("two targets are named, the victim b and s7.signalbench.sigre.xyz (the target_host parameter)"), "{e}");
        assert!(e.contains("nothing was run"), "{e}");
    }

    #[test]
    fn proven_only_when_both_ends_saw_the_flow() {
        let mut d = dispatch();
        d.victim_result = Some(victim(Some("10.200.30.154:40312"), 7));
        d.attacker_result = Some(attacker(Some("10.200.30.66:102"), true));
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::Proven, "{why}");
        assert!(why.starts_with("eng-host 10.200.30.154:40312 -> plc-sim 10.200.30.66:102"), "{why}");
        assert!(why.contains("served 7 request(s) from 10.200.30.154:40312 (Read SZL 0x0424 x3, PLC STOP x1)"), "{why}");
        assert!(why.ends_with("both ends saw the same connection"), "{why}");
    }

    /// A T1021.005-PROTO dispatch both ends of which saw the same.
    fn vnc_dispatch() -> IcsDispatch {
        let upload = |name: &str, bytes: u64| json!({"name": name, "bytes": bytes, "sha256": format!("{name}-hash")});
        let files = json!([upload("gocortex.sh", 8192), upload("ssigre-malware.bin", 24576)]);
        let mut v = victim(Some("10.200.30.154:40312"), 190);
        v.telemetry["device"]["protocol"] = json!("RFB (VNC)");
        v.telemetry["device"]["listen"] = json!("10.200.30.66:5900");
        v.telemetry["device"]["complete"] = json!(true);
        v.telemetry["device"]["uploads"] = files.clone();
        let mut a = attacker(Some("10.200.30.66:5900"), true);
        let mut record = a.telemetry["ics"].take();
        record["technique"] = json!("T1021.005-PROTO");
        record["requests"] = json!(190);
        record["uploads"] = files;
        a.telemetry = json!({"role": "attacker", "attack": record});
        IcsDispatch {
            technique: "VNC Protocol Lateral Movement".into(),
            attack_id: "T1021.005-PROTO".into(),
            service_port: 5900,
            port: Some(5900),
            listen: Some("10.200.30.66:5900".into()),
            attacker_result: Some(a),
            victim_result: Some(v),
            ..dispatch()
        }
    }

    /// A firewall lets the session open and stops one command: the ends saw
    /// the same connection and the device served the rest, as 1.10.1 took for
    /// enough.
    #[test]
    fn a_command_stopped_on_the_way_is_not_proven() {
        let summary = "[PARTIAL] PLC Stop: RUN -> PLC STOP (its answer lost: ICS read timed out) -> a mode not read";
        type Change = fn(&mut TechniqueResultParams);
        let cases: [(Change, &str); 3] = [
            (|a| a.status = ExecutionStatus::Partial, "not every step of the technique was carried out and confirmed: [PARTIAL] PLC Stop"),
            (|a| a.telemetry["ics"]["partial"] = json!(true), "not every step of the technique was carried out and confirmed: "),
            (|a| a.telemetry["ics"]["replies"] = json!(3), "only 3 of the attacker's 7 requests were answered: "),
        ];
        for (change, wanted) in cases {
            let mut d = dispatch();
            d.victim_result = Some(victim(Some("10.200.30.154:40312"), 3));
            let mut a = attacker(Some("10.200.30.66:102"), true);
            a.telemetry["ics"]["summary"] = json!(summary);
            change(&mut a);
            d.attacker_result = Some(a);
            let (verdict, why) = decide(&d, false).unwrap();
            assert_eq!(verdict, Verdict::NotProven, "{why}");
            assert!(why.starts_with(wanted) && why.contains("PLC STOP (its answer lost"), "{why}");
        }
    }

    /// A firewall that answers in the device's place what it stops, and a last
    /// request nothing answers: the attacker's own counts say nothing of it.
    #[test]
    fn a_request_the_device_never_read_is_not_proven() {
        let summary = "Modify Parameter: %MW32 is 1200; FC 06 %MW32 := 0x5342 refused: exception 01 -- nothing changed";
        for (id, sent, answered, read, proven) in [
            ("T0836-MODBUS", 2, 2, 1, false),
            ("T0836-MODBUS", 2, 2, 2, true),
            ("T1692.001-ENIP", 12, 11, 11, false),
            ("T1692.001-ENIP", 12, 11, 12, true),
        ] {
            let mut d = dispatch();
            d.attack_id = id.into();
            d.victim_result = Some(victim(Some("10.200.30.154:40312"), read));
            let mut a = attacker(Some("10.200.30.66:102"), true);
            let record = &mut a.telemetry["ics"];
            (record["requests"], record["replies"]) = (json!(sent), json!(answered));
            record["summary"] = json!(summary);
            if !legs_of(id).is_empty() && answered < sent {
                record["legs"] = json!([{"service": "EtherNet/IP", "port": 44818, "remote": "10.200.30.66:102",
                    "connections": 1, "requests": sent, "replies": answered, "answered": true, "why": null}]);
            }
            d.attacker_result = Some(a);
            let (verdict, why) = decide(&d, false).unwrap();
            assert_eq!(verdict, if proven { Verdict::Proven } else { Verdict::NotProven }, "{id} {read}: {why}");
            let wanted = format!("the attacker sent {sent} requests, but the victim's device read only {read}: ");
            assert_eq!(why.starts_with(&wanted) && why.ends_with(summary), !proven, "{why}");
        }
    }

    #[test]
    fn a_lateral_flow_is_proven_only_when_the_ends_agree() {
        let d = vnc_dispatch();
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::Proven, "{why}");
        assert!(why.contains("both ends saw the same connection; received whole: gocortex.sh (8192 bytes, "), "{why}");
        // One thing the ends do not agree on: NOT PROVEN, and which.
        type Change = fn(&mut serde_json::Value, &mut serde_json::Value);
        let cases: [(Change, &str); 10] = [
            (|_, v| v["uploads"] = json!([]), "the victim received no file, but the attacker reports it sent gocortex.sh"),
            (|_, v| v["uploads"][1]["bytes"] = json!(8192), "the victim received gocortex.sh (8192 bytes"),
            (|_, v| v["uploads"][1]["sha256"] = json!("other"), "the victim received gocortex.sh (8192 bytes"),
            (
                |a, v| {
                    a["uploads"].as_array_mut().unwrap().pop();
                    v["uploads"].as_array_mut().unwrap().pop();
                },
                "(2 file(s) expected)",
            ),
            (|_, v| v["requests"] = json!(189), "the attacker sent 190 message(s), but the victim read 189"),
            (|_, v| v["complete"] = json!(false), "the victim's session did not come to its end"),
            (|a, _| a["local"] = json!("10.200.30.154:40313"), "the two ends report different connections"),
            (|a, _| a["answered"] = json!(false), "the exchange with 10.200.30.66 did not come to its end"),
            (
                |a, _| (a["answered"], a["replies"]) = (json!(false), json!(0)),
                "the attacker got no valid answer from 10.200.30.66",
            ),
            (|_, v| v["peer"] = json!("10.200.30.9:40312"), "saw no connection from the attacker"),
        ];
        for (change, want) in cases {
            let mut d = vnc_dispatch();
            change(
                &mut d.attacker_result.as_mut().unwrap().telemetry["attack"],
                &mut d.victim_result.as_mut().unwrap().telemetry["device"],
            );
            let (verdict, why) = decide(&d, false).unwrap();
            assert!(verdict == Verdict::NotProven && why.contains(want), "{want}: {why}");
        }
        // T1021.005 uploads nothing, and takes its port from its parameters
        // (no fallback to name).
        let mut d = vnc_dispatch();
        d.attack_id = "T1021.005".into();
        assert!(decide(&d, false).unwrap().1.contains("(0 file(s) expected)"));
        for r in [&mut d.attacker_result, &mut d.victim_result] {
            let t = &mut r.as_mut().unwrap().telemetry;
            for end in ["attack", "device"] {
                if let Some(e) = t.get_mut(end) {
                    e["uploads"] = json!([]);
                    e[if end == "attack" { "remote" } else { "listen" }] = json!("10.200.30.66:5901");
                }
            }
        }
        d.port = Some(5901);
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::Proven, "{why}");
    }

    /// A technique of two services and three connections, as both ends report
    /// it: the verdict once `change` has been made to (the attacker's record,
    /// the device's report).
    fn two_legs(change: impl Fn(&mut serde_json::Value, &mut serde_json::Value)) -> (Verdict, String) {
        use crate::safety::ics_target::IcsService;
        let legs = [Leg { service: IcsService::Iec104, connections: 2 }, Leg { service: IcsService::Mms, connections: 1 }];
        let leg = |service: &str, port: u16, at: &str, connections: u32, requests: u32| {
            let (r, l) = (format!("10.200.30.66:{at}"), format!("10.200.30.66:{at}"));
            (
                json!({"service": service, "port": port, "remote": r, "connections": connections, "requests": requests,
                       "replies": requests, "answered": true, "why": null}),
                json!({"service": service, "port": port, "listen": l, "port_note": format!("port {port} is in use"),
                       "connections": connections, "planned": connections, "requests": requests, "ended": "closed"}),
            )
        };
        let (iec, mms) = (leg("IEC 104", 2404, "2404", 2, 9), leg("MMS", 102, "102", 1, 4));
        let mut a = attacker(Some("10.200.30.66:2404"), true);
        a.telemetry["ics"]["legs"] = json!([iec.0, mms.0]);
        let mut v = victim(Some("10.200.30.154:40312"), 13);
        v.telemetry["device"]["legs"] = json!([iec.1, mms.1]);
        change(&mut a.telemetry["ics"], &mut v.telemetry["device"]);
        let listens = |v: &TechniqueResultParams, at: usize| {
            v.telemetry["device"]["legs"][at]["listen"].as_str().map(str::to_string)
        };
        let d = IcsDispatch {
            listen: listens(&v, 0),
            more_listen: listens(&v, 1).into_iter().collect(),
            ..dispatch()
        };
        every_leg(&legs, &d, &a, &record(&a).unwrap(), &device(&v).unwrap())
    }

    #[test]
    fn every_service_of_a_technique_must_have_got_through() {
        let (verdict, why) = two_legs(|_, _| ());
        assert_eq!(verdict, Verdict::Proven, "{why}");
        assert!(
            why.starts_with(
                "eng-host -> plc-sim 10.200.30.66: IEC 104 (2404/tcp): 2 connection(s), 9 request(s) served; MMS \
                 (102/tcp): 1 connection(s), 4 request(s) served; the victim's device served 13 request(s) from \
                 10.200.30.154 ("
            ),
            "{why}"
        );
        // One of them on its fallback: said, and which.
        let (verdict, why) = two_legs(|a, v| {
            a["legs"][1]["remote"] = json!("10.200.30.66:10103");
            v["legs"][1]["listen"] = json!("10.200.30.66:10103");
        });
        assert_eq!(verdict, Verdict::ProvenOnFallbackPort, "{why}");
        assert!(why.contains("ON A FALLBACK PORT: MMS on 10103 (port 102 is in use): "), "{why}");
        type Change = fn(&mut serde_json::Value, &mut serde_json::Value);
        let cases: [(Change, &str); 9] = [
            (
                |a, _| {
                    a["legs"][1]["answered"] = json!(false);
                    a["legs"][1]["why"] = json!("ICS connection to x failed: Connection refused");
                },
                "9 request(s) served; MMS (102/tcp): NOT PROVEN, ICS connection to x failed: Connection refused",
            ),
            (|a, _| a["legs"].as_array_mut().unwrap().truncate(1), "MMS (102/tcp): NOT PROVEN, the attacker says nothing of it"),
            (|_, v| v["legs"].as_array_mut().unwrap().truncate(1), "NOT PROVEN, the victim's device says nothing of it"),
            (
                |a, _| a["legs"][0]["remote"] = json!("10.200.30.99:2404"),
                "NOT PROVEN, the attacker reached 10.200.30.99:2404, not the victim's device at 10.200.30.66:2404",
            ),
            (
                |_, v| v["legs"][0]["connections"] = json!(1),
                "the attacker opened 2 connection(s), but the device served 1 with 9 request(s)",
            ),
            (|_, v| v["legs"][1]["requests"] = json!(0), "the device served 1 with 0 request(s)"),
            (|a, _| a["answered"] = json!(false), "not every part of it got through: IEC 104"),
            (|a, _| a["partial"] = json!(true), "not every part of it got through: IEC 104"),
            // Read by nobody but what answered it, on the way.
            (
                |_, v| v["legs"][1]["requests"] = json!(3),
                "9 request(s) served; MMS (102/tcp): NOT PROVEN, the attacker sent 4 requests, but the victim's device \
                 read only 3: ",
            ),
        ];
        for (change, want) in cases {
            let (verdict, why) = two_legs(change);
            assert!(verdict == Verdict::NotProven && why.contains(want), "{want}: {why}");
        }
    }

    #[test]
    fn a_device_waits_for_no_more_connections_than_its_technique_opens() {
        for info in crate::techniques::get_all_techniques().iter().map(|t| t.info()) {
            let most = connections(&info.id);
            assert!((1..=crate::safety::ics_target::MAX_CONNECTIONS).contains(&most), "{}", info.id);
            let one = most == 1 && !legs_of(&info.id).iter().any(|leg| leg.service.is_udp());
            let deadline = if one { DEVICE_DEADLINE } else { LONGEST_DEVICE_DEADLINE };
            assert_eq!(device_deadline(&info.id), deadline, "{}", info.id);
            // Stopped with the attacker's result only if it waits for more.
            let d = IcsDispatch {
                attack_id: info.id.clone(),
                attacker_result: Some(attacker(Some("10.200.30.66:102"), true)),
                ..dispatch()
            };
            assert_eq!(d.stops_with_the_attacker(), !one, "{}", info.id);
        }
        assert_eq!(connections("T1692.001-IEC104"), 3);
        assert_eq!((connections("T0858-S7"), connections("T1021.005")), (1, 1));
    }

    #[test]
    fn every_lateral_technique_is_registered_under_its_id() {
        for (id, port) in LATERAL {
            let info = crate::techniques::get_technique_by_id_or_name(id).expect(id).info();
            assert_eq!((info.id.as_str(), info.matrix), (id, crate::techniques::Matrix::Enterprise));
            assert!(is_lateral(&info.id) && service_port(&info.id) == Some(port), "{id}");
        }
        assert!(!is_lateral("T1021.001") && !is_lateral("T0858-S7"));
    }

    #[test]
    fn each_failure_is_not_proven_with_its_reason() {
        let cases: Vec<(Option<TechniqueResultParams>, Option<TechniqueResultParams>, &str)> = vec![
            // The device saw another source, or nobody.
            (Some(attacker(Some("10.200.30.66:102"), true)), Some(victim(Some("10.0.0.9:5555"), 3)), "saw no connection from the attacker 10.200.30.154"),
            (Some(attacker(Some("10.200.30.66:102"), true)), Some(victim(None, 0)), "saw no connection from the attacker"),
            (Some(attacker(Some("10.200.30.66:102"), true)), Some(victim(Some("10.200.30.154:1"), 0)), "served no request"),
            // The attacker reached something else, or got no valid answer.
            (Some(attacker(Some("10.200.30.99:102"), true)), Some(victim(Some("10.200.30.154:40312"), 7)), "the attacker reached 10.200.30.99:102, not the victim's device at 10.200.30.66:102"),
            (Some(attacker(Some("10.200.30.66:10102"), true)), Some(victim(Some("10.200.30.154:40312"), 7)), "not the victim's device at 10.200.30.66:102"),
            (Some(attacker(Some("10.200.30.66:102"), false)), Some(victim(Some("10.200.30.154:40312"), 7)), "the exchange with 10.200.30.66 did not come to its end with valid answers: RUN"),
        ];
        for (a, v, want) in cases {
            let mut d = dispatch();
            d.attacker_result = a;
            d.victim_result = v;
            let (verdict, why) = decide(&d, false).unwrap();
            assert!(verdict == Verdict::NotProven && why.contains(want), "{want}: {why}");
        }
        // Decided early: the attacker never connected; the victim's device
        // never listened (it ended before its ready).
        let mut d = dispatch();
        d.attacker_result = Some(attacker(None, false));
        let (verdict, why) = decide(&d, false).unwrap();
        assert!(verdict == Verdict::NotProven && why.starts_with("the attacker never connected"), "{why}");
        let mut d = dispatch();
        d.attacker_request = Some(json!({}));
        let mut v = victim(None, 0);
        v.telemetry["device"]["ended"] = json!("could not listen on 10.200.30.66:102: address not available");
        d.victim_result = Some(v);
        let (verdict, why) = decide(&d, false).unwrap();
        assert!(verdict == Verdict::NotProven && why.contains("never listened: could not listen"), "{why}");
        // Waiting: one result in that the other can still change.
        let mut d = dispatch();
        d.attacker_result = Some(attacker(Some("10.200.30.66:102"), true));
        assert!(decide(&d, false).is_none());
        let (verdict, why) = decide(&d, true).unwrap();
        assert!(verdict == Verdict::NotProven && why.starts_with("no result from the victim plc-sim"), "{why}");
        // An old victim: never ready.
        let mut d = dispatch();
        d.attacker_request = Some(json!({}));
        assert!(decide(&d, false).is_none());
        // (One that listens, for an attacker that is away.)
        assert!(decide(&d, true).unwrap().1.contains("the attacker eng-host could not be reached when the victim's device listened on"));
        d.listen = None;
        assert!(decide(&d, true).unwrap().1.contains("never reported listening"));
        // A victim with no device report (an old client's "nothing to prepare").
        let mut d = dispatch();
        d.attacker_result = Some(attacker(Some("10.200.30.66:102"), true));
        let mut v = victim(None, 0);
        v.telemetry = json!({});
        v.status = ExecutionStatus::Success;
        d.victim_result = Some(v);
        assert!(decide(&d, false).unwrap().1.contains("no device report"));
    }

    /// The victim's word that its device accepted `peer`.
    fn word(peer: &str) -> TechniqueAcceptedParams {
        let listen = "10.200.30.66:102".to_string();
        TechniqueAcceptedParams { technique_id: "id".into(), role: Role::Victim, peer: peer.into(), listen, number: 0 }
    }

    #[test]
    fn an_attacker_that_sent_nothing_is_not_proven_at_once_and_says_where_to_look() {
        let summary = "Voltron peer 10.200.30.66:102: NO REQUEST WAS SENT to 10.200.30.66:102: ... The port leads somewhere \
                       else than the victim's device: check the NAT rules";
        let mut a = attacker(None, false);
        a.telemetry["ics"]["unconfirmed"] = json!(true);
        a.telemetry["ics"]["summary"] = json!(summary);
        // The victim's device still waits for a connection that never comes.
        let mut d = dispatch();
        d.attacker_result = Some(a);
        let (verdict, why) = decide(&d, false).expect("the victim's report is not awaited");
        assert_eq!(verdict, Verdict::NotProven);
        assert_eq!(why, format!("the attacker sent no request: {summary}"));
        // It is in, and changes nothing -- not even one that says it served
        // another connection from there; nor does the word of one.
        for v in [victim(None, 0), victim(Some("10.200.30.154:40313"), 7)] {
            d.accepted = device(&v).unwrap().peer.map(|peer| word(&peer));
            d.victim_result = Some(v);
            let (verdict, why) = decide(&d, false).unwrap();
            assert_eq!(verdict, Verdict::NotProven);
            assert!(why.starts_with(&format!("the attacker sent no request: {summary}; the victim's: ")), "{why}");
        }
        // The device accepted that very connection (an IPv4-mapped address is
        // its IPv4 address): the word of it came too late, and no port leads
        // elsewhere.
        for (said, v) in [
            (Some("10.200.30.154:40312"), None),
            (Some("[::ffff:10.200.30.154]:40312"), None),
            (None, Some(victim(Some("10.200.30.154:40312"), 0))),
        ] {
            d.accepted = said.map(word);
            d.victim_result = v;
            let (verdict, why) = decide(&d, false).unwrap();
            assert_eq!(verdict, Verdict::NotProven);
            assert!(why.starts_with("the attacker sent no request: the victim's device accepted its connection ("), "{why}");
            assert!(why.contains("40312 on 10.200.30.66:102), but the attacker did not hear of that within 10 s"), "{why}");
            assert!(!why.contains("leads somewhere"), "{why}");
        }
        // A record says so only when it is so: others are as they were.
        let sent = attacker(Some("10.200.30.66:102"), true);
        assert!(sent.telemetry["ics"].get("unconfirmed").is_none(), "{}", sent.telemetry);
    }

    /// A result as main's 1.10.0 client sends it: no role, no evidence.
    fn older(status: ExecutionStatus) -> TechniqueResultParams {
        TechniqueResultParams {
            technique_id: "id".into(),
            status,
            artifacts: vec![],
            telemetry: json!({}),
            error: None,
            role: None,
            ack: false,
        }
    }

    #[test]
    fn an_older_end_is_named_as_one() {
        // An older attacker keeps no record: not "never connected" -- the
        // victim's report is awaited, and the reason says what is missing.
        let mut d = dispatch();
        d.attacker_result = Some(older(ExecutionStatus::Success));
        assert!(decide(&d, false).is_none());
        d.victim_result = Some(victim(Some("10.200.30.154:40312"), 7));
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::NotProven);
        assert!(why.starts_with("the attacker eng-host reported Success with no record of the exchange (a SignalBench older"), "{why}");
        assert!(why.contains("10.200.30.154:40312 connected and was served 7 request(s)"), "{why}");
        // A current attacker with no record never connected: decided at once.
        let mut d = dispatch();
        let mut a = attacker(None, false);
        a.telemetry = json!({"role": "attacker"});
        d.attacker_result = Some(a);
        assert!(decide(&d, false).unwrap().1.starts_with("the attacker never connected"));
        // An older victim answers at once, with no device: decided at once,
        // and said so (not "after 20 s").
        let mut d = dispatch();
        d.attacker_request = Some(json!({}));
        d.victim_result = Some(older(ExecutionStatus::Success));
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::NotProven);
        assert_eq!(why, "the victim plc-sim reported Success with no device (a SignalBench older than the ICS device role?): Success with no error text");
    }

    #[test]
    fn a_flow_on_the_fallback_port_is_proven_there_only() {
        let mut d = dispatch();
        d.port = Some(10102);
        d.listen = Some("10.200.30.66:10102".into());
        let mut v = victim(Some("10.200.30.154:40312"), 7);
        v.telemetry["device"]["listen"] = json!("10.200.30.66:10102");
        v.telemetry["device"]["port_note"] =
            json!("the fallback port 10102: 102 may not be bound by this process (no root, no CAP_NET_BIND_SERVICE)");
        d.victim_result = Some(v);
        d.attacker_result = Some(attacker(Some("10.200.30.66:10102"), true));
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::ProvenOnFallbackPort, "{why}");
        assert_eq!(verdict.label(), "FLOW PROVEN ON FALLBACK PORT");
        assert!(why.contains("; ON THE FALLBACK PORT 10102 ONLY (the fallback port 10102: 102 may not be bound"), "{why}");
        assert!(why.contains("the path on 102/tcp was not tested"), "{why}");
        // Modbus on 5020, likewise; on 502 it is proven.
        let mut d = dispatch();
        d.technique = "T0858-MODBUS".into();
        d.service_port = 502;
        d.port = Some(5020);
        d.victim_result = Some(victim(Some("10.200.30.154:40312"), 7));
        d.attacker_result = Some(attacker(Some("10.200.30.66:5020"), true));
        assert_eq!(decide(&d, false).unwrap().0, Verdict::ProvenOnFallbackPort);
        d.port = Some(502);
        d.attacker_result = Some(attacker(Some("10.200.30.66:502"), true));
        assert_eq!(decide(&d, false).unwrap().0, Verdict::Proven);
        assert_eq!((service_port("T0888-S7"), service_port("t0858-modbus"), service_port("T1082")), (Some(102), Some(502), None));
        assert_eq!((service_port("T1021.004-PROTO"), service_port("T1021.005"), service_port("T1021.001")), (Some(2222), Some(5900), None));
    }

    #[test]
    fn the_fallback_verdict_follows_the_resolved_technique_not_the_name_typed() {
        // Dispatched by name (technique.run takes names, in either form):
        // the dispatch holds the resolved technique's service port, so a
        // flow on 10102 or 5020 is still proven only there.
        for (typed, standard, fallback) in [
            ("Change Operating Mode (S7comm)", 102, 10102),
            ("change_operating_mode_(s7comm)", 102, 10102),
            ("Change Operating Mode (Modbus TCP)", 502, 5020),
        ] {
            let resolved = crate::techniques::get_technique_by_id_or_name(typed).expect("a registered name").info();
            assert_eq!(resolved.matrix, crate::techniques::Matrix::Ics, "{typed}");
            assert_eq!(service_port(typed), None, "a name says no service by its suffix: {typed}");
            let mut d = dispatch();
            d.technique = typed.into();
            d.service_port = service_port(&resolved.id).expect("an ICS ID");
            assert_eq!(d.service_port, standard, "{typed}");
            d.port = Some(fallback);
            let mut v = victim(Some("10.200.30.154:40312"), 7);
            v.telemetry["device"]["listen"] = json!(format!("10.200.30.66:{fallback}"));
            d.victim_result = Some(v);
            d.attacker_result = Some(attacker(Some(&format!("10.200.30.66:{fallback}")), true));
            let (verdict, why) = decide(&d, false).unwrap();
            assert_eq!(verdict, Verdict::ProvenOnFallbackPort, "{typed}: {why}");
            assert!(why.contains(&format!("ON THE FALLBACK PORT {fallback} ONLY")), "{typed}: {why}");
            assert!(why.contains(&format!("the path on {standard}/tcp was not tested")), "{typed}: {why}");
            d.port = Some(standard);
            d.victim_result = Some(victim(Some("10.200.30.154:40312"), 7));
            d.attacker_result = Some(attacker(Some(&format!("10.200.30.66:{standard}")), true));
            assert_eq!(decide(&d, false).unwrap().0, Verdict::Proven, "{typed}");
        }
    }

    #[test]
    fn every_ics_techniques_id_names_its_services_port() {
        // The hive takes the services' ports from the resolved ID: they must
        // be those the technique itself targets.
        let ics: Vec<_> = crate::techniques::get_all_techniques()
            .into_iter()
            .map(|t| t.info())
            .filter(|i| i.matrix == crate::techniques::Matrix::Ics)
            .collect();
        assert_eq!(ics.len(), 37);
        for info in ics {
            let target = info.parameters.iter().find(|p| p.name == "target_host").expect("target_host");
            let legs = legs_of(&info.id);
            assert_eq!(service_port(&info.id), legs.first().map(|leg| leg.service.port()), "{}", info.id);
            for leg in legs {
                let port = regex::Regex::new(&format!(r"\(ports? [^)]*\b{}\b", leg.service.port())).unwrap();
                assert!(port.is_match(&target.description), "{}: {}", info.id, target.description);
            }
        }
    }

    #[test]
    fn loopback_on_one_end_only_is_refused() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(loopback_mismatch(lo, lan), Some("the attacker"));
        assert_eq!(loopback_mismatch(lan, lo), Some("the victim"));
        assert_eq!(loopback_mismatch(lo, lo), None);
        assert_eq!(loopback_mismatch(lan, lan), None);
        assert!(same_address(lan, "::ffff:10.0.0.2".parse().unwrap()));
        assert!(!same_address(lo, "127.0.0.2".parse().unwrap()));
    }
}
