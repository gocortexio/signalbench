// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! ICS target guard -- the one way an ATT&CK-for-ICS technique reaches the
//! network.
//!
//! An ICS technique's bytes are harmless only because what answers them is a
//! sinkhole.  The same Write Var, PLC STOP or program download sent to a real
//! controller can stop a physical process.  So, like the destructive-write
//! chokepoint beside it, this guard is a hard rule and not a speed bump:
//!
//!   ICS traffic goes ONLY to
//!     (a) the sinkhole name of its service -- s7.signalbench.sigre.xyz for
//!         S7comm, sinkhole.signalbench.sigre.xyz for Modbus and the other
//!         bare-address services -- resolved through the system resolver.
//!         A service without one (TriStation, over UDP) has no such
//!         destination at all: a Voltron peer or nothing
//!         (`IcsRefusal::PeerOnly`).
//!         /etc/hosts can point a lab at its own sinkhole, but an address
//!         that is not a public one is taken only if the operator names it
//!         in SIGNALBENCH_ICS_LAB_SINKHOLE (`LabSinkholes`): a DNS answer
//!         forged on the LAN must not turn the name into a real PLC; or
//!     (b) the Voltron peer IP an authenticated hive dispatch handed the
//!         Voltron client (`VoltronPeer`: only src/voltron/client.rs calls
//!         its constructor, and the ICS module may name neither the type nor
//!         `TechniqueConfig::voltron_peer`).
//!
//!   And to a Voltron peer NOT ONE BYTE of it goes before the victim's device
//!   has said, over the authenticated control channel, that it accepted THIS
//!   connection: from this end's address and port, on the address and port
//!   this end reached (`Confirmation`).  A DNAT rule on the victim, on this
//!   host or on the path hands the connection to whatever is behind it -- a
//!   real controller behind a gateway -- while the device listens at the
//!   dispatched address all the same, so where the dispatch points proves
//!   nothing.  No word within CONFIRM_WAIT, or word of another connection:
//!   it is closed with nothing sent (`IcsRefusal::Unconfirmed`), and there is
//!   no `IcsConnection` to send on.  What still reaches whatever the port is
//!   forwarded to is the bare TCP connection, opened and closed.  No
//!   parameter, --force, --config or environment variable turns it off.
//!
//!   SEVERAL CONNECTIONS.  A technique may open several, to one service or
//!   more (`Leg`), never more than it declares.  Each is confirmed by itself
//!   before its first byte: the device numbers what it accepts, and only word
//!   that came after this connection was begun and names exactly it counts
//!   (`Words`); word of another says nothing about this one.  After one that
//!   was not confirmed no other is opened to that service: its port is taken
//!   to lead somewhere else.  With one connection planned the device's first
//!   word decides, as always.  Nor is any opened to a peer once the run is
//!   told to stop: nothing would be sent on it (`IcsRefusal::Stopped`).
//!
//!   UDP (TriStation, peer only) has no handshake, so the flow's own first
//!   datagrams take its place: they are EMPTY, not one byte of payload, sent
//!   once a second from the socket the technique will use, until the device
//!   says it received one from this very address and port on the address and
//!   port this end sent it to.  That is as strict as TCP's rule: address
//!   translation keys on the 5-tuple, is decided by a flow's first packet and
//!   kept for the flow, so what takes the empty datagram to the device takes
//!   the next one there too, and a DNAT rule that leads elsewhere takes an
//!   empty datagram there and nothing more, as no word comes.  The kernel's
//!   ephemeral source port is the nonce that ties the word to this run.
//!   Conntrack forgets a flow nobody answered after 30 s, so one that was
//!   silent for UDP_SILENCE is not written to again.
//!
//!   THE MALWARE CHECK-INS (techniques/malware_check_ins.rs) are Enterprise's
//!   and carry no controller protocol: to the sinkhole they have a way of
//!   their own.  To a Voltron peer they go through here like all the rest,
//!   whatever name their Host header has, to the HTTP service alone.
//!
//!   A PORT SWEEP (`IcsTarget::knock`) opens and closes bare TCP connections
//!   to the ports of one fixed list (`SWEEP_PORTS`, never 22) and sends
//!   nothing on them.
//!
//!   Never a literal IP or any other host from a parameter or --config, never
//!   the 198.135.184.22 fallback the Enterprise network techniques use (a
//!   third party's sinkhole; there is no fallback here: a name that does not
//!   resolve is an error), and NOT bypassable by --force, ALL_CAPS or any
//!   parameter -- `authorize` never reads `TechniqueConfig::force` or
//!   `TechniqueConfig::parameters`, and the lab override is the process's
//!   environment alone, which no --config or hive dispatch can set.
//!
//! An ICS technique gets a connection only from `IcsTarget::connect`, sends
//! only through `IcsConnection::send_read` and
//! `IcsConnection::send_state_change`, and never holds the socket.  What
//! makes that so is structural, and tests/ics_target_safety.rs pins each
//! part: every ICS technique is defined and registered in
//! `crate::techniques::ics` (the registry is the Enterprise list, then that
//! module's list, and each list holds only its own matrix, checked on the
//! techniques' own `info()`); and every file of that module, helpers
//! included, is scanned -- no socket, resolver, process, `unsafe`, FFI,
//! macro or other network crate, also under a `use ... as` rename, a raw
//! identifier or a global `::` path, and no `crate::` path but this guard's
//! typed API (`IcsTarget`, `IcsService`, `IcsConnection`, `IcsRefusal`,
//! `StateChange`), `TechniqueConfig`, the technique types and the guarded
//! log helpers, so it cannot borrow another module's socket code or make a
//! Voltron peer either.
//!
//! The split between `send_read` and `send_state_change` is decoded, not
//! declared: both parse the request (Modbus TCP ADUs with Schneider's UMAS,
//! TPKT/COTP/S7comm PDUs, and in `frames` every other service's, every frame
//! of the buffer), `send_read` refuses anything that is not a known read or
//! session set-up, and `send_state_change` refuses a label the
//! PDU contradicts -- so every state change on the wire is logged as what it
//! is.  Resolution, connection and every send and receive are bounded by the
//! caller's timeout.

use crate::config::TechniqueConfig;
use crate::techniques::{SINKHOLE_IP_FALLBACK, SINKHOLE_LOOKUP_DOMAIN};
use std::fmt;
use std::future::Future;
use std::io;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

pub(crate) mod frames;

/// The S7comm sinkhole (ISO-on-TCP, port 102): the responder's s7. identity.
pub const S7_SINKHOLE_HOST: &str = "s7.signalbench.sigre.xyz";
/// The sinkhole for Modbus and every other service answered by bare address.
pub const BARE_SINKHOLE_HOST: &str = SINKHOLE_LOOKUP_DOMAIN;

/// The environment variable that names a lab's own sinkhole: the address (or
/// addresses, comma-separated) that a sinkhole name may resolve to although
/// it is private, loopback or link-local.
pub const LAB_SINKHOLE_ENV: &str = "SIGNALBENCH_ICS_LAB_SINKHOLE";

/// The non-public addresses the operator allows a sinkhole name to resolve
/// to.  Each is named exactly: "=1" would allow whatever private address a
/// DNS answer gives, a real controller's included.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabSinkholes(Vec<IpAddr>);

impl LabSinkholes {
    /// The addresses in a `LAB_SINKHOLE_ENV` value; anything in it that is
    /// not an address allows nothing.
    pub fn parse(value: &str) -> Self {
        let mut allowed = Vec::new();
        for word in value.split(',').map(str::trim).filter(|w| !w.is_empty()) {
            match word.parse::<IpAddr>() {
                Ok(ip) => allowed.push(ip.to_canonical()),
                Err(_) => log::warn!("{LAB_SINKHOLE_ENV}: '{word}' is not an IP address: ignored"),
            }
        }
        LabSinkholes(allowed)
    }

    fn from_env() -> Self {
        std::env::var(LAB_SINKHOLE_ENV).map(|v| Self::parse(&v)).unwrap_or_default()
    }

    fn allow(&self, ip: IpAddr) -> bool {
        self.0.contains(&ip.to_canonical())
    }
}

/// An ICS service the guard knows, each with the one sinkhole name it may
/// reach, or none.  A new service is a new variant: its name is fixed here,
/// not taken from a technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcsService {
    /// Siemens S7comm over ISO-on-TCP (RFC 1006), TCP 102.
    S7comm,
    /// Modbus TCP, TCP 502.
    ModbusTcp,
    /// IEC 60870-5-104, TCP 2404.
    Iec104,
    /// MMS (ISO 9506, IEC 61850's client/server protocol) over ISO-on-TCP:
    /// S7comm's port, told from it by what follows COTP.
    Mms,
    /// DNP3 (IEEE 1815), TCP 20000.
    Dnp3,
    /// EtherNet/IP with CIP (Rockwell), TCP 44818.
    EtherNetIp,
    /// Unitronics PCOM, TCP 20256.
    Pcom,
    /// Triconex TriStation, UDP 1502: to a Voltron peer only.
    TriStation,
    /// A web proxy (Industroyer's way home), TCP 3128.
    HttpProxy,
    /// A controller's web server, TCP 80.
    Http,
    /// A relay's FTP server (its control connection), TCP 21.
    Ftp,
    /// A relay's or communications processor's Telnet server, TCP 23.
    Telnet,
    /// MQTT, TCP 1883.
    Mqtt,
}

impl IcsService {
    pub const ALL: [IcsService; 13] = [
        IcsService::S7comm,
        IcsService::ModbusTcp,
        IcsService::Iec104,
        IcsService::Mms,
        IcsService::Dnp3,
        IcsService::EtherNetIp,
        IcsService::Pcom,
        IcsService::TriStation,
        IcsService::HttpProxy,
        IcsService::Http,
        IcsService::Ftp,
        IcsService::Telnet,
        IcsService::Mqtt,
    ];

    /// The only host name this service's traffic may be sent to (outside a
    /// Voltron dispatch); None: no name at all, a Voltron peer or nothing.
    /// TriStation has none: it is UDP, and the public sinkhole answers no UDP
    /// that a false source address could turn on somebody else.
    pub const fn sinkhole_host(self) -> Option<&'static str> {
        match self {
            IcsService::S7comm => Some(S7_SINKHOLE_HOST),
            IcsService::TriStation => None,
            _ => Some(BARE_SINKHOLE_HOST),
        }
    }

    pub const fn port(self) -> u16 {
        match self {
            IcsService::S7comm | IcsService::Mms => 102,
            IcsService::ModbusTcp => 502,
            IcsService::Iec104 => 2404,
            IcsService::Dnp3 => 20000,
            IcsService::EtherNetIp => 44818,
            IcsService::Pcom => 20256,
            IcsService::TriStation => 1502,
            IcsService::HttpProxy => 3128,
            IcsService::Http => 80,
            IcsService::Ftp => 21,
            IcsService::Telnet => 23,
            IcsService::Mqtt => 1883,
        }
    }

    /// The port a Voltron victim's device listens on when it may not bind
    /// `port()` (no root, no CAP_NET_BIND_SERVICE) or something else holds
    /// it: the only other port a dispatch may name.  No two services share
    /// one.
    pub const fn fallback_port(self) -> u16 {
        match self {
            IcsService::S7comm => 10102,
            IcsService::ModbusTcp => 5020,
            IcsService::Iec104 => 12404,
            IcsService::Mms => 10103,
            IcsService::Dnp3 => 12000,
            IcsService::EtherNetIp => 14818,
            IcsService::Pcom => 12256,
            IcsService::TriStation => 11502,
            IcsService::HttpProxy => 13128,
            IcsService::Http => 10080,
            IcsService::Ftp => 10021,
            IcsService::Telnet => 10023,
            IcsService::Mqtt => 11883,
        }
    }

    pub const fn is_udp(self) -> bool {
        matches!(self, IcsService::TriStation)
    }

    /// "tcp" or "udp", as in "2404/tcp".
    pub const fn transport(self) -> &'static str {
        if self.is_udp() {
            "udp"
        } else {
            "tcp"
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            IcsService::S7comm => "S7comm",
            IcsService::ModbusTcp => "Modbus TCP",
            IcsService::Iec104 => "IEC 104",
            IcsService::Mms => "MMS",
            IcsService::Dnp3 => "DNP3",
            IcsService::EtherNetIp => "EtherNet/IP",
            IcsService::Pcom => "PCOM",
            IcsService::TriStation => "TriStation",
            IcsService::HttpProxy => "HTTP proxy",
            IcsService::Http => "HTTP",
            IcsService::Ftp => "FTP",
            IcsService::Telnet => "Telnet",
            IcsService::Mqtt => "MQTT",
        }
    }
}

/// One service of a technique, and the most connections a run opens to it (a
/// UDP flow counts as one).  A technique's legs are fixed in its code: the
/// victim's device listens for each, the hive passes on word of so many, and
/// the guard opens no more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leg {
    pub service: IcsService,
    pub connections: u32,
}

/// The most connections a technique may declare, over all its legs, and the
/// most legs.
pub const MAX_CONNECTIONS: u32 = 80;
pub const MAX_LEGS: usize = 4;

/// The connections of all of `legs`.
pub fn connections_of(legs: &[Leg]) -> u32 {
    legs.iter().fold(0, |n, leg| n.saturating_add(leg.connections))
}

/// Why `legs` are none a technique may declare: no leg or too many, no
/// connection or too many, two on one port (S7comm and MMS are).
pub fn legs_refused(legs: &[Leg]) -> Option<String> {
    let ports = |at: usize| legs[..at].iter().any(|other| other.service.port() == legs[at].service.port());
    if legs.is_empty() || legs.len() > MAX_LEGS {
        Some(format!("{} services: 1 to {MAX_LEGS} are allowed", legs.len()))
    } else if legs.iter().any(|leg| leg.connections == 0) || connections_of(legs) > MAX_CONNECTIONS {
        Some(format!("{} connections: 1 to {MAX_CONNECTIONS} are allowed", connections_of(legs)))
    } else {
        (0..legs.len()).find(|at| ports(*at)).map(|at| format!("two services on port {}", legs[at].service.port()))
    }
}

/// The ports a sweep may knock on (`IcsTarget::knock`): those of the attack on
/// Poland's grid in 2025, as published.  Never 22, the sinkhole host's own.
pub const SWEEP_PORTS: [u16; 8] = [102, 502, 11740, 554, 3389, 5900, 80, 443];

/// A Voltron peer's address, as an authenticated hive dispatch gave it to the
/// Voltron client (`TargetInfo::ip`, and the port its device listens on).
/// It has no public constructor -- the crate-visible one is called only by
/// src/voltron/client.rs, and the ICS module may not name it or this type
/// (tests/ics_target_safety.rs pins both) -- and is never read from --config
/// (`TechniqueConfig::voltron_peer` is `#[serde(skip)]`) or from a parameter
/// such as `__voltron_target_ip`.  It is the ATTACKER's: the client makes
/// none for a victim (whose dispatch names the attacker).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoltronPeer {
    ip: IpAddr,
    port: Option<u16>,
    /// The ports of a device with several services, beside the first.
    more: Vec<u16>,
    record: RecordSink,
    confirmation: Confirmation,
}

impl VoltronPeer {
    /// For src/voltron/client.rs only (tests/ics_target_safety.rs pins that):
    /// the peer address of a dispatch that arrived over the authenticated
    /// channel.  None for anything that is not an IP address.
    pub(crate) fn from_authenticated_dispatch(ip: &str) -> Option<Self> {
        ip.trim().parse().ok().map(|ip| VoltronPeer {
            ip,
            port: None,
            more: Vec::new(),
            record: RecordSink::default(),
            confirmation: Confirmation::default(),
        })
    }

    /// The port the dispatch named (the victim device's, as it reported
    /// listening); the guard takes only the service's port or its fallback.
    pub(crate) fn with_dispatch_port(mut self, port: Option<u16>) -> Self {
        self.port = port;
        self
    }

    /// The device's other ports, when it serves more than one service.
    pub(crate) fn with_more_ports(mut self, ports: Vec<u16>) -> Self {
        self.more = ports;
        self
    }

    /// The port this dispatch gives `service`: the one it names that is the
    /// service's own or its device fallback; the service's own when it names
    /// none.  A dispatch that names only others is refused.
    fn port_for(&self, service: IcsService) -> Result<u16, IcsRefusal> {
        let (standard, fallback) = (service.port(), service.fallback_port());
        let Some(first) = self.port else {
            return Ok(standard);
        };
        let named = std::iter::once(first).chain(self.more.iter().copied());
        named
            .into_iter()
            .find(|port| *port == standard || *port == fallback)
            .ok_or(IcsRefusal::PortNotAllowed { port: first, standard, fallback })
    }

    /// Where the client hands over what the victim's device says it
    /// accepted.  A peer without one is connected to and sent nothing.
    pub(crate) fn with_confirmation(mut self, confirmation: Confirmation) -> Self {
        self.confirmation = confirmation;
        self
    }

    /// What a connection to this peer must have before a byte goes out on it
    /// (`Confirmation::confirmed`).
    pub(crate) fn confirmation(&self) -> &Confirmation {
        &self.confirmation
    }

    /// Where the technique leaves what it did (`IcsTarget::record`), for
    /// the client's report to the hive.
    pub(crate) fn record_sink(&self) -> RecordSink {
        self.record.clone()
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

/// How long an attacker's open connection to a Voltron peer waits, silent,
/// for the victim's device to say through the hive that it accepted it: long
/// enough for a control connection that dropped to be back on its client's
/// third try, 7 s after.
pub const CONFIRM_WAIT: Duration = Duration::from_secs(10);

/// A connection the victim's device accepted, as its client told the hive:
/// the address and port it came from, and those it came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accepted {
    pub peer: SocketAddr,
    pub listen: SocketAddr,
}

/// An IPv4-mapped IPv6 address is its IPv4 address; the port stays.
fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

impl Accepted {
    /// Both as "ip:port"; None if either is not that.
    pub(crate) fn parse(peer: &str, listen: &str) -> Option<Accepted> {
        Some(Accepted {
            peer: canonical(peer.trim().parse().ok()?),
            listen: canonical(listen.trim().parse().ok()?),
        })
    }

    /// Whether it is the connection from `local` to `remote`: addresses and
    /// ports.  The address alone says nothing: a port forward keeps it.
    fn is(&self, local: SocketAddr, remote: SocketAddr) -> bool {
        canonical(self.peer) == canonical(local) && canonical(self.listen) == canonical(remote)
    }
}

/// The connections the victim's device says it accepted, each under its
/// number: its place, from 0, in the order the device accepted them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Words(BTreeMap<u32, Accepted>);

impl Words {
    /// Word of the device's connection `number`, if it is the first of it
    /// (the hive says it again when a client joins again): whether it is.
    pub(crate) fn hear(&mut self, number: u32, accepted: Accepted) -> bool {
        let new = number < MAX_CONNECTIONS && !self.0.contains_key(&number);
        if new {
            self.0.insert(number, accepted);
        }
        new
    }

    /// The device's first connection.
    pub(crate) fn first(&self) -> Option<Accepted> {
        self.0.get(&0).copied()
    }

    /// The number after the last one heard of: a connection begun now is
    /// accepted under it or a later one.
    fn next(&self) -> u32 {
        self.0.last_key_value().map_or(0, |(number, _)| number + 1)
    }

    /// Those numbered `from` or later.
    fn since(&self, from: u32) -> impl Iterator<Item = &Accepted> {
        self.0.range(from..).map(|(_, accepted)| accepted)
    }
}

/// Word of the device's first connection.
#[cfg(test)]
impl From<Option<Accepted>> for Words {
    fn from(first: Option<Accepted>) -> Words {
        Words(first.into_iter().map(|a| (0, a)).collect())
    }
}

/// Where the Voltron client hands an attacker's run the connections the
/// victim's device says it accepted.  A watch channel, as that can come
/// before `connect()` has returned here.  The default has none: nothing is
/// ever confirmed.
#[derive(Clone)]
pub struct Confirmation {
    accepted: Option<watch::Receiver<Words>>,
    wait: Duration,
    /// The run may open several connections (`IcsTarget::authorize_legs`).
    several: bool,
}

impl Default for Confirmation {
    fn default() -> Self {
        Confirmation {
            accepted: None,
            wait: CONFIRM_WAIT,
            several: false,
        }
    }
}

impl Confirmation {
    /// The client's end, and the run's.
    pub(crate) fn channel() -> (watch::Sender<Words>, Confirmation) {
        let (tx, rx) = watch::channel(Words::default());
        (
            tx,
            Confirmation {
                accepted: Some(rx),
                ..Confirmation::default()
            },
        )
    }

    /// For a run that may open several connections (`several`), or one.
    fn for_several(mut self, several: bool) -> Self {
        self.several = several;
        self
    }

    /// What was heard before a connection is begun: asked for before its
    /// first packet, and given back to `confirmed`, which counts nothing older.
    fn heard(&self) -> u32 {
        self.accepted.as_ref().map_or(0, |rx| rx.borrow().next())
    }

    /// A shorter wait (tests).
    #[cfg(test)]
    pub(crate) fn waiting(mut self, wait: Duration) -> Self {
        self.wait = wait;
        self
    }

    /// The first word there is for this run's connection from `local` to
    /// `remote`: with one connection planned the device's first, whichever it
    /// names; with several the one that names it, among those since `heard`.
    fn word(&self, words: &Words, heard: u32, local: SocketAddr, remote: SocketAddr) -> Option<Accepted> {
        if self.several {
            words.since(heard).find(|a| a.is(local, remote)).copied()
        } else {
            words.first()
        }
    }

    /// `stream`, the one connection of a run, open to a Voltron peer and
    /// nothing sent on it, once the victim's device has said it accepted it
    /// (`confirmed`).
    pub(crate) async fn of(&self, stream: TcpStream) -> Result<TcpStream, IcsRefusal> {
        match self.confirmed(Link::Tcp(stream), 0).await? {
            Link::Tcp(stream) => Ok(stream),
            Link::Udp { .. } => Err(IcsRefusal::Legs("a UDP flow where a TCP connection was opened".to_string())),
        }
    }

    /// `link`, open to a Voltron peer and nothing sent on it, once the
    /// victim's device has said it accepted this very connection.  Else it is
    /// closed as it is: every unclear case -- no word in time, word of
    /// another connection, nobody left to pass it on -- is a refusal.  `heard`
    /// is what `heard()` gave before the connection was begun.  A UDP flow is
    /// opened here, by empty datagrams (the file's header).
    async fn confirmed(&self, link: Link, heard: u32) -> Result<Link, IcsRefusal> {
        let ended = |detail: String| IcsRefusal::Connect {
            target: "the Voltron peer".to_string(),
            detail: format!("{detail}; no request was sent"),
        };
        let (local, remote) = match link.endpoints() {
            Ok((local, remote)) => (canonical(local), canonical(remote)),
            Err(e) => return Err(ended(format!("the connection was gone at once: {e}"))),
        };
        let started = Instant::now();
        let mut others = Vec::new();
        let accepted = match self.accepted.clone() {
            Some(mut rx) => {
                let there = |words: &Words| self.word(words, heard, local, remote).is_some();
                let said = async {
                    let words = rx.wait_for(|words| there(words)).await.ok()?;
                    self.word(&words, heard, local, remote)
                };
                let said = tokio::select! {
                    said = tokio::time::timeout(self.wait, said) => said.ok().flatten(),
                    e = link.greet() => return Err(ended(format!("the flow could not be opened: {e}"))),
                    () = crate::runner::interrupt::signalled() => return Err(IcsRefusal::Stopped { opened: true }),
                };
                others.extend(rx.borrow().since(heard).copied());
                said
            }
            None => None,
        };
        match accepted {
            Some(a) if a.is(local, remote) => {
                log::info!("[Voltron] the victim's device confirms the connection {local} -> {remote}");
                Ok(link)
            }
            other => {
                let udp = matches!(link, Link::Udp { .. });
                drop(link);
                // With several planned, one other connection since this one
                // was begun is most likely this one, renumbered on the way.
                let other = other.or(match others[..] {
                    [only] if self.several => Some(only),
                    _ => None,
                });
                Err(IcsRefusal::Unconfirmed {
                    local,
                    remote,
                    other: other.map(Box::new),
                    waited: started.elapsed(),
                    udp,
                })
            }
        }
    }
}

impl PartialEq for Confirmation {
    fn eq(&self, other: &Self) -> bool {
        let same = match (&self.accepted, &other.accepted) {
            (Some(a), Some(b)) => a.same_channel(b),
            (None, None) => true,
            _ => false,
        };
        same && self.wait == other.wait && self.several == other.several
    }
}

impl Eq for Confirmation {}

impl fmt::Debug for Confirmation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.accepted.is_some() { "Confirmation" } else { "Confirmation (none can come)" })
    }
}

/// Where an ICS technique's `AttackRecord` is left for the Voltron client.
#[derive(Clone, Default)]
pub struct RecordSink(Arc<Mutex<Option<AttackRecord>>>);

impl RecordSink {
    pub fn take(&self) -> Option<AttackRecord> {
        self.0.lock().ok().and_then(|mut r| r.take())
    }

    /// Bounded (`AttackRecord::bounded`), whoever leaves it.
    pub(crate) fn put(&self, record: AttackRecord) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(record.bounded());
        }
    }
}

impl PartialEq for RecordSink {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for RecordSink {}

impl fmt::Debug for RecordSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordSink")
    }
}

/// A file sent over a Voltron flow (T1021.005-PROTO's two VNC uploads), as
/// one end sent it or as the other received it: the hive compares the two.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Upload {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

impl fmt::Display for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({} bytes, SHA-256 {}...)", self.name, self.bytes, self.sha256.get(..16).unwrap_or(&self.sha256))
    }
}

/// `uploads` in a sentence.
pub fn upload_list(uploads: &[Upload]) -> String {
    if uploads.is_empty() {
        return "no file".to_string();
    }
    uploads.iter().map(Upload::to_string).collect::<Vec<_>>().join(", ")
}

/// What a technique did to a Voltron peer, for the hive's verdict:
/// the connection's local and remote address, the frames sent and received,
/// the state changes sent (as the guard labelled them), whether the
/// exchange ended with the device's answers, whether something changed was
/// not confirmed back, the identity read, the result and the first and last
/// lines of the exchange.  Bounded (`bounded`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackRecord {
    pub technique: String,
    pub local: Option<String>,
    pub remote: Option<String>,
    pub requests: u32,
    pub replies: u32,
    pub state_changes: Vec<String>,
    pub answered: bool,
    pub partial: bool,
    pub identity: Option<String>,
    pub summary: String,
    pub trace: Vec<String>,
    /// The files it sent (T1021.005-PROTO).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uploads: Vec<Upload>,
    /// It connected, from `local`, but did not hear that the victim's device
    /// accepted that connection: no request was sent (`IcsRefusal::Unconfirmed`,
    /// whose text is in `summary`).  `remote` stays empty: whom it reached is
    /// not known, and 1.10.0's hive would wait for the victim's report.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unconfirmed: bool,
    /// What went over each of its services, when it opens several connections
    /// (`local` and `remote` are then the first one's).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub legs: Vec<LegRecord>,
}

/// What a technique did over one of its services, for the hive's verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegRecord {
    /// `IcsService::label`, and its own port.
    pub service: String,
    pub port: u16,
    /// The address its first connection reached.
    pub remote: Option<String>,
    /// Connections opened (a peer's: and confirmed), requests, and requests
    /// that something came back for.
    pub connections: u32,
    pub requests: u32,
    pub replies: u32,
    /// Everything it was to do over this service came to its end.
    pub answered: bool,
    /// Else the first thing that did not, and why.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

fn cut(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_string()
    } else {
        let mut t: String = text.chars().take(max).collect();
        t.push_str("...");
        t
    }
}

impl AttackRecord {
    pub const MAX_SUMMARY: usize = 2000;
    pub const MAX_LINE: usize = 160;
    pub const MAX_CHANGES: usize = 32;
    pub const MAX_UPLOADS: usize = 8;
    pub const TRACE_HEAD: usize = 24;
    pub const TRACE_TAIL: usize = 8;

    /// Each part cut to its bound: the summary 2000 characters, the state
    /// changes 32 of 120, the trace the first 24 and last 8 lines of 160.
    pub fn bounded(mut self) -> AttackRecord {
        self.summary = cut(&self.summary, Self::MAX_SUMMARY);
        self.identity = self.identity.map(|i| cut(&i, 300));
        self.technique = cut(&self.technique, 40);
        self.uploads.truncate(Self::MAX_UPLOADS);
        self.legs.truncate(MAX_LEGS);
        for leg in &mut self.legs {
            leg.why = leg.why.take().map(|w| cut(&w, 300));
        }
        self.state_changes.truncate(Self::MAX_CHANGES);
        self.state_changes = self.state_changes.iter().map(|c| cut(c, 120)).collect();
        let n = self.trace.len();
        if n > Self::TRACE_HEAD + Self::TRACE_TAIL {
            let mut kept: Vec<String> = self.trace[..Self::TRACE_HEAD].to_vec();
            kept.push(format!("({} lines)", n - Self::TRACE_HEAD - Self::TRACE_TAIL));
            kept.extend_from_slice(&self.trace[n - Self::TRACE_TAIL..]);
            self.trace = kept;
        }
        self.trace = self.trace.iter().map(|l| cut(l, Self::MAX_LINE)).collect();
        self
    }
}

/// A state-changing request.  Every PDU that writes to a device, changes its
/// run state, moves a program, takes or gives up its reservation or touches
/// its protection goes out through `IcsConnection::send_state_change` with
/// one of these, and is logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateChange {
    /// A write of a value: Modbus 0x05/0x06/0x0F/0x10, S7 Write Var.
    Write,
    /// A run-state change to STOP (S7 PLC Stop, UMAS STOP_PLC).
    Stop,
    /// A run-state change to RUN (S7 PI service PLC start, UMAS START_PLC).
    Start,
    /// A program change: a block downloaded to the device, inserted or
    /// deleted (S7 jobs 0x1A, the PG's answers to the CPU's 0x1B and 0x1C,
    /// PI _INSE and _DELE; UMAS 0x30-0x32).
    Download,
    /// A program or block upload from the device.
    Upload,
    /// A protection or password change or attempt.
    Password,
    /// Exclusive control of the device taken or given up (UMAS
    /// TAKE_PLC_RESERVATION 0x10, RELEASE_PLC_RESERVATION 0x11): PLC-wide,
    /// the lock that lets its holder STOP, START or download and shuts every
    /// other engineering station out -- unlike S7's Setup Communication,
    /// which is the connection's own.
    Reserve,
    /// An output, a breaker or a valve operated (IEC 104 single and double
    /// commands, an IEC 61850 control object, DNP3 select and operate).
    Operate,
    /// The device's clock set.
    Clock,
    /// The device or its communications restarted, or taken out of service
    /// until a restart (Modbus restart and listen-only, DNP3 cold and warm
    /// restart, CIP Reset).
    Restart,
    /// How the device reports or counts, changed, or its settings (Modbus
    /// clear counters, DNP3 unsolicited responses).
    Settings,
    /// A request the guard cannot tell the effect of: only for one it does
    /// not know, as in a scan of function codes.
    Other,
}

/// Why ICS traffic was refused.  Each names what was asked for and the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcsRefusal {
    /// A literal IP address was requested.
    LiteralAddress(String),
    /// A host other than the service's sinkhole name was requested.
    HostNotAllowed {
        requested: String,
        allowed: &'static str,
    },
    /// The sinkhole name did not resolve (there is no fallback).
    Unresolved { host: &'static str, detail: String },
    /// The sinkhole name resolved to no address.
    NoAddress { host: &'static str },
    /// The name resolved to the third-party fallback sinkhole.
    FallbackAddress { host: &'static str },
    /// The name resolved to an address that is not a public one and that the
    /// operator has not named as the lab's sinkhole.
    PrivateAddress { host: &'static str, address: IpAddr },
    /// The connection could not be made (refused, unreachable, timed out).
    Connect { target: String, detail: String },
    /// A Voltron dispatch named a port that is neither the service's nor its
    /// device fallback.
    PortNotAllowed { port: u16, standard: u16, fallback: u16 },
    /// The service has no sinkhole, and there is no Voltron peer.
    PeerOnly { service: &'static str, port: u16 },
    /// More connections than the technique declares.
    TooMany { service: &'static str, allowed: u32 },
    /// The victim's device did not confirm an earlier connection of this run
    /// to the service: not opened.
    AfterUnconfirmed { service: &'static str },
    /// The technique declares legs no technique may (`legs_refused`).
    Legs(String),
    /// A port sweep named a port that is not in its list.
    PortNotSwept(u16),
    /// The run was told to stop (a signal, or the hive's abort) before the
    /// victim's device had confirmed the connection, or (not `opened`) before
    /// it was made.  No request was sent.
    Stopped { opened: bool },
    /// The victim's device did not confirm the connection (`Confirmation`):
    /// it said nothing, or accepted `other`.  Closed with nothing sent.
    Unconfirmed {
        local: SocketAddr,
        remote: SocketAddr,
        /// Boxed: a refusal is every connection's Err.
        other: Option<Box<Accepted>>,
        waited: Duration,
        /// Datagrams: no connection opened, only empty ones went out.
        udp: bool,
    },
}

impl fmt::Display for IcsRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IcsRefusal::LiteralAddress(a) => write!(
                f,
                "ICS traffic refused: '{a}' is a literal address; ICS techniques reach only their \
                 sinkhole name (or a Voltron peer) -- point the name at a lab sinkhole in /etc/hosts and name \
                 its address in {LAB_SINKHOLE_ENV}"
            ),
            IcsRefusal::HostNotAllowed { requested, allowed } => write!(
                f,
                "ICS traffic refused: '{requested}' is not {allowed}, the only host this service may \
                 reach -- point {allowed} at a lab sinkhole in /etc/hosts and name its address in \
                 {LAB_SINKHOLE_ENV} instead"
            ),
            IcsRefusal::Unresolved { host, detail } => write!(
                f,
                "ICS traffic refused: {host} does not resolve ({detail}); ICS has no fallback \
                 address -- to use a lab sinkhole, add {host} to /etc/hosts and name its address in \
                 {LAB_SINKHOLE_ENV}"
            ),
            IcsRefusal::NoAddress { host } => {
                write!(f, "ICS traffic refused: {host} resolved to no address")
            }
            IcsRefusal::FallbackAddress { host } => write!(
                f,
                "ICS traffic refused: {host} resolved to {SINKHOLE_IP_FALLBACK}, a third-party \
                 sinkhole (a DNS security policy rewriting the name?), never an ICS target"
            ),
            IcsRefusal::PrivateAddress { host, address } => write!(
                f,
                "ICS traffic refused: {host} resolved to {address}, which is not a public address: it \
                 may be a real controller on this network, not the sinkhole (a forged or rewritten DNS \
                 answer?). If it is your lab's own sinkhole, say so in the environment of the signalbench \
                 that sends the traffic (under Voltron the attacker's client): {LAB_SINKHOLE_ENV}={address} \
                 (--force does not)"
            ),
            IcsRefusal::Connect { target, detail } => {
                write!(f, "ICS connection to {target} failed: {detail}")
            }
            IcsRefusal::PortNotAllowed { port, standard, fallback } => write!(
                f,
                "ICS traffic refused: the dispatch names port {port}; a Voltron peer is reached only on \
                 {standard} or its device fallback {fallback}"
            ),
            IcsRefusal::PeerOnly { service, port } => write!(
                f,
                "ICS traffic refused: {service} (UDP {port}) goes only to a Voltron peer, never to the sinkhole -- \
                 name a victim: signalbench voltron run -t <technique> -a <attacker> -v <victim>"
            ),
            IcsRefusal::TooMany { service, allowed } => write!(
                f,
                "ICS traffic refused: the technique declares {allowed} {service} connection(s) and asks for one more"
            ),
            IcsRefusal::AfterUnconfirmed { service } => write!(
                f,
                "not tried: the victim's device did not confirm the {service} connection before, and none is opened \
                 after that"
            ),
            IcsRefusal::Legs(why) => write!(f, "ICS traffic refused: the technique declares {why}"),
            IcsRefusal::PortNotSwept(port) => {
                write!(f, "ICS traffic refused: port {port} is not one a sweep may knock on")
            }
            IcsRefusal::Stopped { opened: true } => write!(
                f,
                "the run was stopped before the victim's device had confirmed the connection; no request was sent"
            ),
            IcsRefusal::Stopped { opened: false } => write!(f, "not tried: the run was stopped before it"),
            IcsRefusal::Unconfirmed { local, remote, other, waited, udp } => {
                write!(f, "NO REQUEST WAS SENT to {remote}: ")?;
                match other {
                    Some(a) => write!(
                        f,
                        "the victim's device accepted another connection ({} on {}), not this one (from {local})",
                        a.peer, a.listen
                    )?,
                    None if *udp => write!(
                        f,
                        "empty datagrams went out first (from {local}), but the victim's device did not say within \
                         {:.1} s that one had come",
                        waited.as_secs_f32()
                    )?,
                    None => write!(
                        f,
                        "the connection opened, but the victim's device did not confirm within {:.1} s that it \
                         accepted it (from {local})",
                        waited.as_secs_f32()
                    )?,
                }
                // Without a word of another connection, the cause is not known.
                let (either, or) = match other {
                    Some(_) => (
                        "The",
                        ". Source NAT on the way, which gives the attacker's connection another address or port, \
                         looks the same",
                    ),
                    None => (
                        if *udp {
                            "A firewall that stops this UDP port on the path looks like this. Or the"
                        } else {
                            "Either the"
                        },
                        ". Or the device refused it, as it came from another address than the one the server sees \
                         the attacker at (a second interface of the attacker, source NAT on the way): the victim's \
                         report lists what its device refused. Or a client had lost its connection to the server, or \
                         the server or the victim's client is an older SignalBench",
                    ),
                };
                write!(
                    f,
                    ", so it was closed unused. {either} port leads somewhere else than the victim's device: check \
                     the NAT rules (iptables -t nat -S, nft list ruleset) on the victim, on the attacker and on the \
                     path between them{or}"
                )
            }
        }
    }
}

impl std::error::Error for IcsRefusal {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Destination {
    Sinkhole(&'static str),
    Peer(IpAddr, u16),
}

/// How long the device of a Voltron victim serves the attacker (the hive
/// sends it in the victim's dispatch).
pub const PEER_SERVES: Duration = Duration::from_secs(120);
/// The same for a technique that opens several connections, each confirmed by
/// itself, some with seconds between their messages.
pub const PEER_SERVES_SEVERAL: Duration = Duration::from_secs(180);
/// The longest a run may poll it: the exchange has other steps.
const MAX_PEER_POLLING: Duration = Duration::from_secs(100);

/// Where one ICS service's traffic may go for this run.  Opaque: made only by
/// `authorize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcsTarget {
    service: IcsService,
    destination: Destination,
    record: Option<RecordSink>,
    /// A peer's; for the sinkhole name there is none to wait for.
    confirmation: Confirmation,
    /// The connections left of those the technique declared; None: one
    /// technique, one connection, which its executor opens once.
    left: Budget,
}

/// The connections a run may open to one service, shared by a target's
/// clones.
#[derive(Clone, Default)]
struct Budget(Option<Arc<Connections>>);

struct Connections {
    /// Those it may still open, and those it might at first.
    left: AtomicU32,
    all: u32,
    /// One was not confirmed: no more.
    unconfirmed: AtomicBool,
}

impl Budget {
    fn of(all: u32) -> Budget {
        Budget(Some(Arc::new(Connections { left: AtomicU32::new(all), all, unconfirmed: AtomicBool::new(false) })))
    }

    /// Take one of them, or why there is none.
    fn take(&self, service: &'static str) -> Result<(), IcsRefusal> {
        let Some(own) = &self.0 else {
            return Ok(());
        };
        if own.unconfirmed.load(Ordering::SeqCst) {
            return Err(IcsRefusal::AfterUnconfirmed { service });
        }
        let mut now = own.left.load(Ordering::SeqCst);
        while now > 0 {
            match own.left.compare_exchange(now, now - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Ok(()),
                Err(other) => now = other,
            }
        }
        Err(IcsRefusal::TooMany { service, allowed: own.all })
    }

    /// One was not confirmed.
    fn stop(&self) {
        if let Some(own) = &self.0 {
            own.unconfirmed.store(true, Ordering::SeqCst);
        }
    }
}

impl PartialEq for Budget {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

impl Eq for Budget {}

impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(own) => write!(f, "Budget({} of {})", own.left.load(Ordering::SeqCst), own.all),
            None => f.write_str("Budget"),
        }
    }
}

/// `host`, lower-cased, without one trailing dot, compared with `allowed`.
fn same_host(host: &str, allowed: &str) -> bool {
    let host = host.trim();
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case(allowed)
}

/// A literal address, with or without brackets or a port suffix.
fn literal_address(text: &str) -> bool {
    let t = text.trim();
    let bare = t.trim_start_matches('[').split(']').next().unwrap_or(t);
    bare.parse::<IpAddr>().is_ok() || t.parse::<SocketAddr>().is_ok()
}

impl IcsTarget {
    /// Whether a signal, or the hive's abort, has stopped the run.  Here, as
    /// `pause` is, because the ICS module names nothing of `crate::runner`.
    pub fn stopping() -> bool {
        crate::runner::interrupt::stopping()
    }

    /// Wait for `time`, or until the run is stopped.
    pub async fn pause(time: std::time::Duration) {
        crate::runner::interrupt::sleep_unless_interrupted(time).await;
    }

    /// Decide where `service` traffic may go.  `requested` is what a
    /// parameter or --config named (None: the default).  Reads nothing else
    /// of `config` but `voltron_peer` (and whether it is a victim's
    /// dispatch, `voltron_device`, which makes no peer a destination): not
    /// `force`, not a parameter.  A peer is reached on the dispatch's port,
    /// which must be the service's or its device fallback.
    pub fn authorize(
        service: IcsService,
        requested: Option<&str>,
        config: &TechniqueConfig,
    ) -> Result<IcsTarget, IcsRefusal> {
        let to_peer = |peer: &VoltronPeer| -> Result<IcsTarget, IcsRefusal> {
            Ok(IcsTarget {
                service,
                destination: Destination::Peer(peer.ip(), peer.port_for(service)?),
                record: Some(peer.record_sink()),
                confirmation: peer.confirmation().clone(),
                left: Budget::default(),
            })
        };
        // A victim's dispatch names the attacker: never a destination.
        let peer = if config.voltron_device.is_some() {
            None
        } else {
            config.voltron_peer.as_ref()
        };
        let requested = requested.map(str::trim).filter(|r| !r.is_empty());
        match (peer, requested) {
            (Some(peer), None) => to_peer(peer),
            (Some(peer), Some(r)) if r.parse::<IpAddr>().ok() == Some(peer.ip()) => to_peer(peer),
            // No name: nowhere else to go, whatever was asked for.
            _ if service.sinkhole_host().is_none() => Err(IcsRefusal::PeerOnly {
                service: service.label(),
                port: service.port(),
            }),
            (_, requested) => {
                let allowed = service.sinkhole_host().unwrap_or(BARE_SINKHOLE_HOST);
                match requested {
                    Some(r) if literal_address(r) => Err(IcsRefusal::LiteralAddress(r.to_string())),
                    Some(r) if !same_host(r, allowed) => Err(IcsRefusal::HostNotAllowed {
                        requested: r.to_string(),
                        allowed,
                    }),
                    _ => Ok(IcsTarget {
                        service,
                        destination: Destination::Sinkhole(allowed),
                        record: None,
                        confirmation: Confirmation::default(),
                        left: Budget::default(),
                    }),
                }
            }
        }
    }

    /// `authorize` for a technique that declares `legs`: one target each, in
    /// order, which opens at most the leg's connections.  `requested` may name
    /// the sinkhole of any one of them (the others keep their own), or the
    /// peer; anything else is refused as for one service.
    pub fn authorize_legs(
        legs: &[Leg],
        requested: Option<&str>,
        config: &TechniqueConfig,
    ) -> Result<Vec<IcsTarget>, IcsRefusal> {
        if let Some(why) = legs_refused(legs) {
            return Err(IcsRefusal::Legs(why));
        }
        let several = connections_of(legs) > 1;
        let names = |service: IcsService, r: &str| service.sinkhole_host().is_some_and(|host| same_host(r, host));
        legs.iter()
            .map(|leg| {
                let of_another = |r: &&str| !names(leg.service, r) && legs.iter().any(|l| names(l.service, r));
                let target = IcsTarget::authorize(leg.service, requested.filter(|r| !of_another(r)), config)?;
                Ok(IcsTarget {
                    confirmation: target.confirmation.clone().for_several(several),
                    left: Budget::of(leg.connections),
                    ..target
                })
            })
            .collect()
    }

    pub fn service(&self) -> IcsService {
        self.service
    }

    /// Refuse, before anything is sent, a run that polls for `whole` (T0801)
    /// if this is a peer whose device would end in the middle of it: the
    /// verdict on a path that works would be NOT PROVEN.
    pub fn serves_polling_for(&self, whole: Duration) -> Result<(), String> {
        if matches!(self.destination, Destination::Peer(..)) && whole > MAX_PEER_POLLING {
            return Err(format!(
                "polls x interval_ms is {} s: at most {} s against a Voltron peer, whose device serves for {} s -- \
                 nothing was sent",
                whole.as_secs(),
                MAX_PEER_POLLING.as_secs(),
                PEER_SERVES.as_secs()
            ));
        }
        Ok(())
    }

    /// What this target is, for logs: the sinkhole name or "Voltron peer <ip>".
    pub fn describe(&self) -> String {
        match &self.destination {
            Destination::Sinkhole(host) => format!("{host}:{}", self.service.port()),
            Destination::Peer(ip, port) => format!("Voltron peer {}", SocketAddr::new(*ip, *port)),
        }
    }

    /// A peer's address, for a request that names it; the sinkhole is a name.
    pub fn peer_ip(&self) -> Option<IpAddr> {
        match &self.destination {
            Destination::Sinkhole(_) => None,
            Destination::Peer(ip, _) => Some(*ip),
        }
    }

    /// Leave what the technique did for the Voltron client's report (a peer
    /// of a dispatch only; for the sinkhole name it goes nowhere).
    pub fn record(&self, record: AttackRecord) {
        if let Some(sink) = &self.record {
            sink.put(record);
        }
    }

    /// The address to connect to: the peer's, or the sinkhole name resolved
    /// with no fallback and no search domain (`resolve_sinkhole`): what
    /// /etc/hosts gives the exact name, else the system resolver's answer for
    /// the absolute name; a public address, or the lab's sinkhole the
    /// operator named in the environment (`LabSinkholes`).
    pub async fn resolve(&self) -> Result<SocketAddr, IcsRefusal> {
        let port = self.service.port();
        self.resolve_via(read_hosts_file().as_deref(), move |name| system_dns(name, port))
            .await
    }

    async fn resolve_via<F, Fut>(&self, hosts: Option<&str>, dns: F) -> Result<SocketAddr, IcsRefusal>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
    {
        let port = self.service.port();
        match &self.destination {
            Destination::Peer(ip, peer_port) => Ok(SocketAddr::new(*ip, *peer_port)),
            Destination::Sinkhole(host) => {
                resolve_sinkhole(host, port, hosts, &LabSinkholes::from_env(), dns).await
            }
        }
    }

    /// One step of a port sweep: a bare TCP connection to `port` of this
    /// target, opened and closed with nothing sent on it, within `timeout`.
    /// Only a port of `SWEEP_PORTS`.  Whether it opened, or how not, in words.
    pub async fn knock(&self, port: u16, timeout: Duration) -> Result<String, IcsRefusal> {
        if !SWEEP_PORTS.contains(&port) {
            return Err(IcsRefusal::PortNotSwept(port));
        }
        self.goes_on()?;
        let addr = tokio::time::timeout(timeout, self.resolve()).await.map_err(|_| IcsRefusal::Connect {
            target: self.describe(),
            detail: format!("not resolved within {} ms", timeout.as_millis()),
        })??;
        let addr = SocketAddr::new(addr.ip(), port);
        Ok(match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => match stream.local_addr() {
                Ok(local) => format!("open ({local} -> {addr})"),
                Err(_) => "open".to_string(),
            },
            Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => "closed".to_string(),
            Ok(Err(e)) => format!("no connection: {e}"),
            Err(_) => format!("no answer within {} ms", timeout.as_millis()),
        })
    }

    /// A run that was told to stop begins no other connection to a peer.  To
    /// the sinkhole it goes on, as it always has.
    fn goes_on(&self) -> Result<(), IcsRefusal> {
        match self.destination {
            Destination::Peer(..) if crate::runner::interrupt::stopping() => Err(IcsRefusal::Stopped { opened: false }),
            _ => Ok(()),
        }
    }

    /// Resolve and connect, both within `timeout` (a resolver that does not
    /// answer is given up on at the deadline; its lookup thread finishes on
    /// its own).  A Voltron peer's connection is then held back until the
    /// victim's device confirms it (`Confirmation::confirmed`, at most CONFIRM_WAIT
    /// more), or refused with nothing sent, and every later one of the run to
    /// this service with it.
    pub async fn connect(&self, timeout: Duration) -> Result<IcsConnection, IcsRefusal> {
        let port = self.service.port();
        let connected = self.connect_via(timeout, read_hosts_file(), move |name| system_dns(name, port)).await;
        if matches!(connected, Err(IcsRefusal::Unconfirmed { .. })) {
            self.left.stop();
        }
        connected
    }

    async fn connect_via<F, Fut>(
        &self,
        timeout: Duration,
        hosts: Option<String>,
        dns: F,
    ) -> Result<IcsConnection, IcsRefusal>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
    {
        // `authorize` makes no such target; were there one, it ends here.
        if self.service.is_udp() && !matches!(self.destination, Destination::Peer(..)) {
            return Err(IcsRefusal::PeerOnly { service: self.service.label(), port: self.service.port() });
        }
        self.goes_on()?;
        self.left.take(self.service.label())?;
        let heard = self.confirmation.heard();
        let attempt = async {
            let addr = self.resolve_via(hosts.as_deref(), dns).await?;
            let target = format!("{} ({addr})", self.describe());
            match Link::to(self.service, addr).await {
                Ok(link) => Ok((link, target)),
                Err(e) => Err(IcsRefusal::Connect {
                    target,
                    detail: e.to_string(),
                }),
            }
        };
        let (link, target) = match tokio::time::timeout(timeout, attempt).await {
            Ok(result) => result?,
            Err(_) => {
                // A peer is named by its address: nothing to resolve.
                let peer = matches!(self.destination, Destination::Peer(..));
                let what = if peer { "not connected" } else { "not resolved and connected" };
                return Err(IcsRefusal::Connect {
                    target: self.describe(),
                    detail: format!("{what} within {} ms", timeout.as_millis()),
                })
            }
        };
        // Nothing has been written, and only an `IcsConnection` writes.
        let link = match &self.destination {
            Destination::Peer(..) => self.confirmation.confirmed(link, heard).await?,
            Destination::Sinkhole(_) => link,
        };
        log::info!("[ICS] {} connection to {target}", self.service.label());
        Ok(IcsConnection {
            link,
            service: self.service,
            target,
            state_changes: Vec::new(),
        })
    }
}

/// /etc/hosts: where a lab points the sinkhole names at its own sinkhole.
const HOSTS_FILE: &str = "/etc/hosts";
/// Most bytes of /etc/hosts read.
const MAX_HOSTS_FILE: u64 = 1 << 20;

fn read_hosts_file() -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(HOSTS_FILE)
        .ok()?
        .take(MAX_HOSTS_FILE)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The system resolver's answer for `name` (getaddrinfo, on tokio's blocking
/// pool).
async fn system_dns(name: String, port: u16) -> io::Result<Vec<SocketAddr>> {
    tokio::net::lookup_host((name.as_str(), port))
        .await
        .map(|addrs| addrs.collect())
}

/// The addresses an /etc/hosts text gives `host`: every address on a line
/// naming it, as canonical name or alias, in any case and with or without one
/// trailing dot, in file order.  A line whose address does not parse is
/// skipped.
pub fn hosts_file_addresses(hosts: &str, host: &str) -> Vec<IpAddr> {
    hosts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('#').next().unwrap_or("").split_whitespace();
            let address: IpAddr = fields.next()?.parse().ok()?;
            fields.any(|name| same_host(name, host)).then_some(address)
        })
        .collect()
}

/// The name the guard asks DNS for: absolute, with one trailing dot, so no
/// resolver appends a `search` domain to it (glibc tries the search list
/// after an NXDOMAIN, and glibc and musl both try it first under
/// `options ndots:5`) -- a search domain's record for
/// s7.signalbench.sigre.xyz.<domain> is never an ICS target.
pub fn absolute_name(host: &str) -> String {
    format!("{}.", host.trim_end_matches('.'))
}

/// Resolve a sinkhole name: the addresses `hosts` (the /etc/hosts text)
/// gives the exact name when it names it, else what `dns` answers for the
/// absolute name; then `choose_address` (no fallback, the third-party
/// sinkhole refused in any form, a private address only if `lab` has it --
/// from either source: a hosts line is a lab's, but so may be a line left
/// from one on a host that has since moved to the plant network).
pub async fn resolve_sinkhole<F, Fut>(
    host: &'static str,
    port: u16,
    hosts: Option<&str>,
    lab: &LabSinkholes,
    dns: F,
) -> Result<SocketAddr, IcsRefusal>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = io::Result<Vec<SocketAddr>>>,
{
    let listed = hosts.map(|h| hosts_file_addresses(h, host)).unwrap_or_default();
    if !listed.is_empty() {
        let addrs = listed.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        return choose_address(host, port, lab, Ok(addrs));
    }
    choose_address(host, port, lab, dns(absolute_name(host)).await)
}

/// The IPv4 address an IPv6 address carries at each RFC 6052 prefix length
/// (/32, /40, /48, /56, /64, /96; bits 64-71 are never used).  The /96 form
/// is also where IPv4-mapped and IPv4-compatible addresses carry it.
fn rfc6052_embedded(v6: Ipv6Addr) -> [Ipv4Addr; 6] {
    let o = v6.octets();
    [
        Ipv4Addr::new(o[4], o[5], o[6], o[7]),
        Ipv4Addr::new(o[5], o[6], o[7], o[9]),
        Ipv4Addr::new(o[6], o[7], o[9], o[10]),
        Ipv4Addr::new(o[7], o[9], o[10], o[11]),
        Ipv4Addr::new(o[9], o[10], o[11], o[12]),
        Ipv4Addr::new(o[12], o[13], o[14], o[15]),
    ]
}

/// Whether `ip` is the third-party fallback sinkhole in any form: the IPv4
/// address, or an IPv6 address embedding it (IPv4-mapped ::ffff:a.b.c.d,
/// IPv4-compatible, or NAT64-synthesised at any RFC 6052 prefix length --
/// 64:ff9b::/96 and the local-use 64:ff9b:1::/48 included).
pub fn is_fallback_address(ip: IpAddr) -> bool {
    let fallback: Ipv4Addr = SINKHOLE_IP_FALLBACK
        .parse()
        .expect("SINKHOLE_IP_FALLBACK is an IPv4 address");
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4 == fallback,
        IpAddr::V6(v6) => rfc6052_embedded(v6).contains(&fallback),
    }
}

/// Whether an IPv4 address is one the public Internet routes: not private,
/// shared (100.64/10), loopback, link-local, multicast, reserved, or kept
/// for protocols, documentation or benchmarks.
fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || o[0] == 0
        || o[0] >= 224
        || (o[0] == 100 && o[1] & 0xc0 == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && o[1] & 0xfe == 18))
}

/// Whether `ip` is a public address.  An IPv6 address that only carries an
/// IPv4 one to a translator (IPv4-mapped, NAT64, 6to4) is as public as that.
pub fn is_public_address(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let at = |i: usize| Ipv4Addr::from((u32::from(s[i]) << 16) | u32::from(s[i + 1]));
            match s {
                // NAT64: the well-known prefix, public only; and the
                // local-use one, which is some network's own translator.
                [0x64, 0xff9b, 0, 0, 0, 0, _, _] => is_public_v4(at(6)),
                [0x64, 0xff9b, 1, ..] => false,
                // 6to4: 2002:a.b.c.d::
                [0x2002, ..] => is_public_v4(at(1)),
                // Documentation; everything else in the global unicast 2000::/3.
                [0x2001, 0xdb8, ..] => false,
                _ => s[0] & 0xe000 == 0x2000,
            }
        }
    }
}

/// The address a sinkhole name may be reached at, from what the resolver
/// answered: an error is `Unresolved` (no fallback), nothing is `NoAddress`,
/// and an answer holding the third-party fallback sinkhole -- in any IPv4 or
/// IPv6 form (`is_fallback_address`) -- is refused whole, as is one holding
/// an address that is neither public (`is_public_address`) nor in `lab`.
/// IPv4 first, as the Enterprise network techniques do.
pub fn choose_address(
    host: &'static str,
    port: u16,
    lab: &LabSinkholes,
    resolved: io::Result<Vec<SocketAddr>>,
) -> Result<SocketAddr, IcsRefusal> {
    let addrs = resolved.map_err(|e| IcsRefusal::Unresolved {
        host,
        detail: e.to_string(),
    })?;
    if addrs.iter().any(|a| is_fallback_address(a.ip())) {
        return Err(IcsRefusal::FallbackAddress { host });
    }
    if let Some(a) = addrs.iter().find(|a| !is_public_address(a.ip()) && !lab.allow(a.ip())) {
        return Err(IcsRefusal::PrivateAddress { host, address: a.ip() });
    }
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .map(|a| SocketAddr::new(a.ip(), port))
        .ok_or(IcsRefusal::NoAddress { host })
}

/// The most a UDP flow may be silent before it is written to again:
/// conntrack keeps one that nobody answered for 30 s, and a new entry could
/// lead elsewhere than the confirmed one.
const UDP_SILENCE: Duration = Duration::from_secs(20);
/// Between the empty datagrams that open a UDP flow.
const UDP_HELLO: Duration = Duration::from_secs(1);
/// The most one datagram may carry, either way.
const MAX_DATAGRAM: usize = 2048;

/// The transport of one connection.  Private to this file: a technique never
/// holds it.
#[derive(Debug)]
enum Link {
    Tcp(TcpStream),
    Udp {
        socket: UdpSocket,
        /// When a datagram last went out or came in.
        last: Instant,
        /// What is left of the datagram being read.
        rest: Vec<u8>,
    },
}

impl Link {
    /// A TCP connection to `addr`, or a UDP socket that sends there and hears
    /// from there alone (nothing is sent by it yet).
    async fn to(service: IcsService, addr: SocketAddr) -> io::Result<Link> {
        if !service.is_udp() {
            return TcpStream::connect(addr).await.map(Link::Tcp);
        }
        let any: IpAddr = if addr.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = UdpSocket::bind((any, 0)).await?;
        socket.connect(addr).await?;
        Ok(Link::Udp { socket, last: Instant::now(), rest: Vec::new() })
    }

    fn endpoints(&self) -> io::Result<(SocketAddr, SocketAddr)> {
        match self {
            Link::Tcp(stream) => Ok((stream.local_addr()?, stream.peer_addr()?)),
            Link::Udp { socket, .. } => Ok((socket.local_addr()?, socket.peer_addr()?)),
        }
    }

    /// Open a UDP flow: empty datagrams until the caller has heard enough.
    /// Returns only when that is not possible.  TCP needs none.
    async fn greet(&self) -> io::Error {
        let Link::Udp { socket, .. } = self else {
            return std::future::pending().await;
        };
        loop {
            if let Err(e) = socket.send(&[]).await {
                return e;
            }
            tokio::time::sleep(UDP_HELLO).await;
        }
    }

    async fn write(&mut self, pdu: &[u8]) -> io::Result<()> {
        match self {
            Link::Tcp(stream) => stream.write_all(pdu).await,
            Link::Udp { socket, last, .. } => {
                if pdu.len() > MAX_DATAGRAM || last.elapsed() > UDP_SILENCE {
                    let why = format!("not sent: {} bytes, {} s after the flow's last datagram", pdu.len(), last.elapsed().as_secs());
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, why));
                }
                socket.send(pdu).await?;
                *last = Instant::now();
                Ok(())
            }
        }
    }

    /// What is there, at most `buf.len()` bytes; of UDP, of one datagram.
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Link::Tcp(stream) => stream.read(buf).await,
            Link::Udp { socket, last, rest } => {
                if rest.is_empty() {
                    let mut datagram = vec![0u8; MAX_DATAGRAM];
                    let n = socket.recv(&mut datagram).await?;
                    *last = Instant::now();
                    datagram.truncate(n);
                    *rest = datagram;
                }
                let n = buf.len().min(rest.len());
                buf[..n].copy_from_slice(&rest[..n]);
                rest.drain(..n);
                Ok(n)
            }
        }
    }

    /// Exactly `buf.len()` bytes; of UDP, all of one datagram.
    async fn read_exact(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if let Link::Tcp(stream) = self {
            return stream.read_exact(buf).await.map(|_| ());
        }
        let n = self.read(buf).await?;
        if n < buf.len() {
            let why = format!("a datagram ended after {n} of {} bytes", buf.len());
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, why));
        }
        Ok(())
    }
}

/// An open ICS connection to an authorised target.  The socket is private:
/// bytes go out only through `send_read` and `send_state_change`, each of
/// which decodes the request first (`check_read`, `check_state_change`).
#[derive(Debug)]
pub struct IcsConnection {
    link: Link,
    service: IcsService,
    target: String,
    state_changes: Vec<StateChange>,
}

fn refused(reason: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("ICS send refused: {reason}"))
}

impl IcsConnection {
    pub fn target(&self) -> &str {
        &self.target
    }

    /// The connection's local and remote address ("ip:port" each).
    pub fn endpoints(&self) -> Option<(String, String)> {
        let (local, remote) = self.link.endpoints().ok()?;
        Some((local.to_string(), remote.to_string()))
    }

    async fn write(&mut self, pdu: &[u8], timeout: Duration) -> io::Result<()> {
        match tokio::time::timeout(timeout, self.link.write(pdu)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "ICS write timed out")),
        }
    }

    /// Send requests that change nothing on the device (identification, a
    /// read, session set-up), within `timeout`.  Refused, and nothing sent,
    /// unless every frame decodes as one (`check_read`).
    pub async fn send_read(&mut self, pdu: &[u8], timeout: Duration) -> io::Result<()> {
        check_read(self.service, pdu).map_err(refused)?;
        self.write(pdu, timeout).await
    }

    /// Send a state-changing request (see `StateChange`) within `timeout`:
    /// refused, and nothing sent, if nothing in it changes state or if it is
    /// not what `change` says (`check_state_change`); else logged with what
    /// it decodes as, and counted in `state_changes`.
    pub async fn send_state_change(
        &mut self,
        change: StateChange,
        pdu: &[u8],
        timeout: Duration,
    ) -> io::Result<()> {
        let frames = check_state_change(self.service, change, pdu).map_err(refused)?;
        let what: Vec<&str> = frames
            .iter()
            .filter(|f| f.effect != Effect::Read)
            .map(|f| f.what)
            .collect();
        log::warn!(
            "[ICS] state change {change:?}: {} ({} bytes) -> {}",
            what.join(", "),
            pdu.len(),
            self.target
        );
        self.state_changes.push(change);
        self.write(pdu, timeout).await
    }

    /// The state changes sent on this connection, in order.
    pub fn state_changes(&self) -> &[StateChange] {
        &self.state_changes
    }

    /// Read what is there (at most `buf.len()` bytes) within `timeout`;
    /// Ok(0) at end of stream.
    pub async fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        match tokio::time::timeout(timeout, self.link.read(buf)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "ICS read timed out")),
        }
    }

    /// Read exactly `buf.len()` bytes within `timeout`.
    pub async fn recv_exact(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<()> {
        match tokio::time::timeout(timeout, self.link.read_exact(buf)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "ICS read timed out")),
        }
    }

    /// Close the write side and drop the connection.
    pub async fn close(mut self) {
        if let Link::Tcp(stream) = &mut self.link {
            let _ = stream.shutdown().await;
        }
    }
}

// ---------------------------------------------------------------------------
// What a request does: Modbus TCP and S7comm decoded far enough to tell a read
// from a state change.  Unknown function codes count as state changes.
// ---------------------------------------------------------------------------

/// What one frame of a request does to the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Changes nothing: identification, a read, session set-up or teardown.
    Read,
    /// Changes device state; `Some` when the guard knows which change.
    Changes(Option<StateChange>),
}

/// One frame of a request (a Modbus ADU, a TPKT), as the guard reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame {
    pub what: &'static str,
    pub effect: Effect,
}

const fn frame(what: &'static str, effect: Effect) -> Frame {
    Frame { what, effect }
}

/// Every frame of `pdu`, in order.  Malformed framing (a short or overlong
/// frame, a wrong protocol identifier) is an error: nothing is sent.
pub fn classify(service: IcsService, pdu: &[u8]) -> Result<Vec<Frame>, String> {
    if pdu.is_empty() {
        return Err(format!("an empty {} request", service.label()));
    }
    match service {
        IcsService::ModbusTcp => modbus_frames(pdu),
        IcsService::S7comm => iso_on_tcp(pdu, s7_request),
        IcsService::Mms => iso_on_tcp(pdu, frames::mms),
        IcsService::Iec104 => frames::iec104(pdu),
        IcsService::Dnp3 => frames::dnp3(pdu),
        IcsService::EtherNetIp => frames::enip(pdu),
        IcsService::Pcom => frames::pcom(pdu),
        IcsService::TriStation => frames::tristation(pdu),
        IcsService::HttpProxy => frames::http(pdu, true),
        IcsService::Http => frames::http(pdu, false),
        IcsService::Ftp => frames::ftp(pdu),
        IcsService::Telnet => frames::telnet(pdu),
        IcsService::Mqtt => frames::mqtt(pdu),
    }
}

/// `pdu` may go out through `send_read`: every frame is a read.
pub fn check_read(service: IcsService, pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let frames = classify(service, pdu)?;
    if let Some(f) = frames.iter().find(|f| f.effect != Effect::Read) {
        return Err(format!(
            "{} changes device state: it goes out through send_state_change, never send_read",
            f.what
        ));
    }
    Ok(frames)
}

/// `pdu` may go out through `send_state_change(change, ..)`: something in it
/// changes state, and nothing in it is a known change other than `change`.
pub fn check_state_change(service: IcsService, change: StateChange, pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let frames = classify(service, pdu)?;
    if frames.iter().all(|f| f.effect == Effect::Read) {
        let what: Vec<&str> = frames.iter().map(|f| f.what).collect();
        return Err(format!(
            "nothing in it changes device state ({}): it goes out through send_read",
            what.join(", ")
        ));
    }
    for f in &frames {
        if let Effect::Changes(Some(actual)) = f.effect {
            if actual != change {
                return Err(format!("labelled {change:?}, but {} is {actual:?}", f.what));
            }
        }
    }
    Ok(frames)
}

/// Modbus TCP: MBAP header (transaction, protocol 0, length, unit) and the
/// function code, for each ADU of the buffer.
fn modbus_frames(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        if rest.len() < 8 {
            return Err(format!(
                "a Modbus TCP ADU of {} bytes, shorter than its header and function code",
                rest.len()
            ));
        }
        if rest[2..4] != [0, 0] {
            return Err("an MBAP protocol identifier that is not 0 (Modbus)".into());
        }
        let length = u16::from_be_bytes([rest[4], rest[5]]) as usize;
        if !(2..=254).contains(&length) || rest.len() < 6 + length {
            return Err(format!("an MBAP length of {length} that does not frame the ADU"));
        }
        let (adu, tail) = rest.split_at(6 + length);
        frames.push(modbus_frame(&adu[7..]));
        rest = tail;
    }
    Ok(frames)
}

/// One Modbus PDU (function code and data; at least the function code).
fn modbus_frame(pdu: &[u8]) -> Frame {
    use Effect::{Changes, Read};
    let write = Changes(Some(StateChange::Write));
    match pdu[0] {
        0x01 => frame("Modbus 0x01 Read Coils", Read),
        0x02 => frame("Modbus 0x02 Read Discrete Inputs", Read),
        0x03 => frame("Modbus 0x03 Read Holding Registers", Read),
        0x04 => frame("Modbus 0x04 Read Input Registers", Read),
        0x07 => frame("Modbus 0x07 Read Exception Status", Read),
        0x0B => frame("Modbus 0x0B Get Comm Event Counter", Read),
        0x0C => frame("Modbus 0x0C Get Comm Event Log", Read),
        0x11 => frame("Modbus 0x11 Report Server ID", Read),
        0x14 => frame("Modbus 0x14 Read File Record", Read),
        0x18 => frame("Modbus 0x18 Read FIFO Queue", Read),
        0x08 => match pdu.get(1..3) {
            Some([0, 0x00]) => frame("Modbus 0x08/0x0000 Return Query Data", Read),
            Some([0, 0x02]) => frame("Modbus 0x08/0x0002 Return Diagnostic Register", Read),
            Some([0, 0x0B..=0x12]) => frame("Modbus 0x08 diagnostic counter read", Read),
            Some([0, 0x01]) => frame("Modbus 0x08/0x0001 restart communications", Changes(Some(StateChange::Restart))),
            Some([0, 0x04]) => frame("Modbus 0x08/0x0004 force listen-only mode", Changes(Some(StateChange::Restart))),
            Some([0, 0x0A | 0x14]) => frame("Modbus 0x08 clear counters", Changes(Some(StateChange::Settings))),
            _ => frame("Modbus 0x08 Diagnostics the guard does not know", Changes(None)),
        },
        0x2B => match pdu.get(1) {
            Some(0x0E) => frame("Modbus 0x2B/0x0E Read Device Identification", Read),
            _ => frame("Modbus 0x2B encapsulated interface transport", Changes(None)),
        },
        0x5A => umas_frame(pdu),
        0x05 => frame("Modbus 0x05 Write Single Coil", write),
        0x06 => frame("Modbus 0x06 Write Single Register", write),
        0x0F => frame("Modbus 0x0F Write Multiple Coils", write),
        0x10 => frame("Modbus 0x10 Write Multiple Registers", write),
        0x15 => frame("Modbus 0x15 Write File Record", write),
        0x16 => frame("Modbus 0x16 Mask Write Register", write),
        0x17 => frame("Modbus 0x17 Read/Write Multiple Registers", write),
        _ => frame("a Modbus function code the guard does not know", Changes(None)),
    }
}

/// Schneider's UMAS (Modbus function code 0x5A): 5A, the session key, the
/// function, its data.  Reads and KEEP_ALIVE are reads; taking and releasing
/// the PLC reservation (a PLC-wide lock, not the connection's own) are
/// labelled Reserve; START, STOP, downloads, uploads and writes are
/// labelled; anything else -- MONITOR_PLC (which can write), a function the
/// guard does not know, a frame with no function -- is an unknown state
/// change.
fn umas_frame(pdu: &[u8]) -> Frame {
    use Effect::{Changes, Read};
    let write = Changes(Some(StateChange::Write));
    let download = Changes(Some(StateChange::Download));
    let upload = Changes(Some(StateChange::Upload));
    let reserve = Changes(Some(StateChange::Reserve));
    match pdu.get(2) {
        None => frame("UMAS (0x5A) with no function", Changes(None)),
        Some(0x01) => frame("UMAS 0x01 INIT_COMM", Read),
        Some(0x02) => frame("UMAS 0x02 READ_ID", Read),
        Some(0x03) => frame("UMAS 0x03 READ_PROJECT_INFO", Read),
        Some(0x04) => frame("UMAS 0x04 READ_PLC_INFO", Read),
        Some(0x06) => frame("UMAS 0x06 READ_CARD_INFO", Read),
        Some(0x10) => frame("UMAS 0x10 TAKE_PLC_RESERVATION (the PLC-wide lock)", reserve),
        Some(0x11) => frame("UMAS 0x11 RELEASE_PLC_RESERVATION", reserve),
        Some(0x12) => frame("UMAS 0x12 KEEP_ALIVE", Read),
        Some(0x20) => frame("UMAS 0x20 READ_MEMORY_BLOCK", Read),
        Some(0x23) => frame("UMAS 0x23 WRITE_VARIABLES", write),
        Some(0x25) => frame("UMAS 0x25 WRITE_COILS_REGISTERS", write),
        Some(0x30) => frame("UMAS 0x30 INITIALIZE_DOWNLOAD", download),
        Some(0x31) => frame("UMAS 0x31 DOWNLOAD_BLOCK", download),
        Some(0x32) => frame("UMAS 0x32 END_STRATEGY_DOWNLOAD", download),
        Some(0x33) => frame("UMAS 0x33 INITIALIZE_UPLOAD", upload),
        Some(0x34) => frame("UMAS 0x34 UPLOAD_BLOCK", upload),
        Some(0x35) => frame("UMAS 0x35 END_STRATEGY_UPLOAD", upload),
        Some(0x40) => frame("UMAS 0x40 START_PLC", Changes(Some(StateChange::Start))),
        Some(0x41) => frame("UMAS 0x41 STOP_PLC", Changes(Some(StateChange::Stop))),
        Some(_) => frame("a UMAS function the guard does not know", Changes(None)),
    }
}

/// ISO-on-TCP: TPKT (RFC 1006) and COTP (ISO 8073 class 0), for each TPKT of
/// the buffer, then what its data is to the service (`data`): S7comm's header
/// and parameters, or MMS.
fn iso_on_tcp(pdu: &[u8], data: fn(&[u8]) -> Result<Frame, String>) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        if rest.len() < 7 || rest[0] != 3 || rest[1] != 0 {
            return Err("not a TPKT (RFC 1006: version 3, at least 7 bytes)".into());
        }
        let length = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if length < 7 || length > rest.len() {
            return Err(format!("a TPKT length of {length} that does not frame the PDU"));
        }
        let (tpkt, tail) = rest.split_at(length);
        frames.push(cotp_tpdu(&tpkt[4..], data)?);
        rest = tail;
    }
    Ok(frames)
}

fn cotp_tpdu(cotp: &[u8], data: fn(&[u8]) -> Result<Frame, String>) -> Result<Frame, String> {
    let li = cotp[0] as usize;
    if li == 0 || li + 1 > cotp.len() {
        return Err("a COTP length indicator past the end of the TPKT".into());
    }
    match cotp[1] & 0xF0 {
        0xE0 => Ok(frame("COTP Connection Request", Effect::Read)),
        0x80 => Ok(frame("COTP Disconnect Request", Effect::Read)),
        0xF0 => data(&cotp[li + 1..]),
        _ => Ok(frame("a COTP TPDU the guard does not know", Effect::Changes(None))),
    }
}

fn s7_request(s7: &[u8]) -> Result<Frame, String> {
    use Effect::{Changes, Read};
    if s7.is_empty() {
        return Ok(frame("COTP data, empty", Read));
    }
    if s7[0] != 0x32 {
        return Ok(frame("COTP data that is not S7comm (S7comm-plus?)", Changes(None)));
    }
    if s7.len() < 10 {
        return Err("an S7comm header shorter than 10 bytes".into());
    }
    let rosctr = s7[1];
    let header = if matches!(rosctr, 2 | 3) { 12 } else { 10 };
    let params = u16::from_be_bytes([s7[6], s7[7]]) as usize;
    let data = u16::from_be_bytes([s7[8], s7[9]]) as usize;
    if s7.len() < header + params + data {
        return Err("S7comm parameters and data past the end of the TPKT".into());
    }
    let params = &s7[header..header + params];
    match rosctr {
        0x01 => Ok(match params.first() {
            None => return Err("an S7comm job without a function".into()),
            Some(0xF0) => frame("S7 Job 0xF0 Setup Communication", Read),
            Some(0x04) => frame("S7 Job 0x04 Read Var", Read),
            Some(0x05) => frame("S7 Job 0x05 Write Var", Changes(Some(StateChange::Write))),
            Some(0x1A) => frame("S7 Job 0x1A Request Download", Changes(Some(StateChange::Download))),
            Some(0x1B) => frame("S7 Job 0x1B Download Block", Changes(Some(StateChange::Download))),
            Some(0x1C) => frame("S7 Job 0x1C Download Ended", Changes(Some(StateChange::Download))),
            Some(0x1D) => frame("S7 Job 0x1D Start Upload", Changes(Some(StateChange::Upload))),
            Some(0x1E) => frame("S7 Job 0x1E Upload", Changes(Some(StateChange::Upload))),
            Some(0x1F) => frame("S7 Job 0x1F End Upload", Changes(Some(StateChange::Upload))),
            Some(0x28) if params.windows(9).any(|w| w == b"P_PROGRAM") => frame(
                "S7 Job 0x28 PI-Service P_PROGRAM (PLC start)",
                Changes(Some(StateChange::Start)),
            ),
            // The service's name ends the parameters, after its length.
            Some(0x28) if params.ends_with(b"\x05_INSE") => frame(
                "S7 Job 0x28 PI-Service _INSE (insert a downloaded block)",
                Changes(Some(StateChange::Download)),
            ),
            Some(0x28) if params.ends_with(b"\x05_DELE") => frame(
                "S7 Job 0x28 PI-Service _DELE (delete a block)",
                Changes(Some(StateChange::Download)),
            ),
            Some(0x28) => frame("S7 Job 0x28 PI-Service (compress, copy RAM to ROM ...)", Changes(None)),
            Some(0x29) => frame("S7 Job 0x29 PLC Stop", Changes(Some(StateChange::Stop))),
            Some(_) => frame("an S7 job function the guard does not know", Changes(None)),
        }),
        0x07 => {
            if params.len() < 8 || params[..3] != [0x00, 0x01, 0x12] {
                return Err("S7comm userdata parameters shorter than their head".into());
            }
            Ok(match (params[5] & 0x0F, params[6]) {
                (0x4, 0x01) => frame("S7 Userdata CPU functions: Read SZL", Read),
                (0x3, 0x01..=0x03) => frame("S7 Userdata block functions: list blocks, block info", Read),
                (0x7, 0x01) => frame("S7 Userdata time functions: Read Clock", Read),
                (0x5, _) => frame("S7 Userdata security: PLC password", Changes(Some(StateChange::Password))),
                _ => frame("an S7 userdata function the guard does not know", Changes(None)),
            })
        }
        // A PG's Ack_Data to the CPU's own download jobs: the first carries
        // the block itself.
        0x03 => Ok(match params.first() {
            Some(0x1B) => frame(
                "S7 Ack_Data 0x1B Download Block (the block, to the CPU's job)",
                Changes(Some(StateChange::Download)),
            ),
            Some(0x1C) => frame(
                "S7 Ack_Data 0x1C Download Ended (to the CPU's job)",
                Changes(Some(StateChange::Download)),
            ),
            _ => frame("an S7comm PDU that is no request (Ack, Ack_Data)", Changes(None)),
        }),
        _ => Ok(frame("an S7comm PDU that is no request (Ack, Ack_Data)", Changes(None))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> TechniqueConfig {
        TechniqueConfig::default()
    }

    fn with_peer(ip: &str) -> TechniqueConfig {
        TechniqueConfig {
            voltron_peer: VoltronPeer::from_authenticated_dispatch(ip),
            ..TechniqueConfig::default()
        }
    }

    #[test]
    fn a_dispatched_peer_is_the_default_target() {
        let cfg = with_peer("10.200.30.21");
        let t = IcsTarget::authorize(IcsService::S7comm, None, &cfg).unwrap();
        assert_eq!(t.destination, Destination::Peer("10.200.30.21".parse().unwrap(), 102));
        assert_eq!(t.describe(), "Voltron peer 10.200.30.21:102");
        // The peer's own address may be named; the sinkhole name still works.
        assert!(IcsTarget::authorize(IcsService::S7comm, Some("10.200.30.21"), &cfg).is_ok());
        let sink = IcsTarget::authorize(IcsService::S7comm, Some(S7_SINKHOLE_HOST), &cfg).unwrap();
        assert_eq!(sink.destination, Destination::Sinkhole(S7_SINKHOLE_HOST));
    }

    #[tokio::test]
    async fn a_peer_is_not_polled_past_the_end_of_its_device() {
        let polling = |config: TechniqueConfig, interval: &'static str| async move {
            let monitor = crate::techniques::get_technique_by_id_or_name("T0801-S7").unwrap();
            let mut config = config;
            config.parameters.insert("polls".into(), "60".into());
            config.parameters.insert("interval_ms".into(), interval.into());
            monitor.execute(&config, true).await.map(|r| r.message)
        };
        assert!(polling(config(), "5000").await.is_ok(), "the sinkhole serves as long as it is asked");
        let e = polling(with_peer("10.200.30.21"), "5000").await.unwrap_err();
        assert!(e.contains("polls x interval_ms is 300 s: at most 100 s against a Voltron peer"), "{e}");
        assert!(polling(with_peer("10.200.30.21"), "1600").await.is_ok());
        let monitor = crate::techniques::get_technique_by_id_or_name("T0801-S7").unwrap().info();
        let interval = monitor.parameters.iter().find(|p| p.name == "interval_ms").unwrap();
        assert!(interval.description.contains(&format!("at most {} s against", MAX_PEER_POLLING.as_secs())));
    }

    /// A connection over loopback: this end, the other, and what the other
    /// says it accepted.
    async fn open() -> (TcpStream, TcpStream, Accepted) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (end, peer) = listener.accept().await.unwrap();
        let listen = end.local_addr().unwrap();
        (stream, end, Accepted { peer, listen })
    }

    /// What came out at `end` before its connection was closed.
    async fn read_all(mut end: TcpStream) -> Vec<u8> {
        let mut got = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), end.read_to_end(&mut got)).await;
        read.expect("the connection stays open").unwrap();
        got
    }

    #[tokio::test]
    async fn only_the_connection_the_victims_device_accepted_is_confirmed() {
        let moved = |a: SocketAddr| SocketAddr::new(a.ip(), a.port() ^ 1);
        let elsewhere = |a: SocketAddr| SocketAddr::new("127.0.0.9".parse().unwrap(), a.port());
        let cases: [(&str, &dyn Fn(Accepted) -> Accepted); 4] = [
            ("another source port", &|a| Accepted { peer: moved(a.peer), ..a }),
            ("another source address", &|a| Accepted { peer: elsewhere(a.peer), ..a }),
            ("another listen address", &|a| Accepted { listen: elsewhere(a.listen), ..a }),
            ("another listen port", &|a| Accepted { listen: moved(a.listen), ..a }),
        ];
        for (what, change) in cases {
            let (tell, confirmation) = Confirmation::channel();
            let (stream, end, accepted) = open().await;
            tell.send_replace(Some(change(accepted)).into());
            let refused = confirmation.of(stream).await.expect_err(what);
            assert!(matches!(&refused, IcsRefusal::Unconfirmed { other: Some(a), .. } if **a == change(accepted)), "{what}");
            let text = refused.to_string();
            assert!(text.starts_with(&format!("NO REQUEST WAS SENT to {}: ", accepted.listen)), "{what}: {text}");
            assert!(text.contains("the victim's device accepted another connection"), "{what}: {text}");
            assert!(text.ends_with("Source NAT on the way, which gives the attacker's connection another address or port, looks the same"), "{text}");
            for wanted in ["The port leads somewhere else", "check the NAT rules", "on the victim, on the attacker and on the path"] {
                assert!(text.contains(wanted), "{what}: {text}");
            }
            assert!(read_all(end).await.is_empty(), "{what}");
        }
        // The right one, there before it is asked for, and coming later; an
        // IPv4-mapped address is its IPv4 address.
        for (late, mapped) in [(false, false), (true, false), (false, true)] {
            let (tell, confirmation) = Confirmation::channel();
            let (stream, end, accepted) = open().await;
            let (peer, listen) = (accepted.peer.to_string(), accepted.listen.to_string());
            let said = if mapped {
                let mapped = |a: SocketAddr| format!("[::ffff:{}]:{}", a.ip(), a.port());
                Accepted::parse(&mapped(accepted.peer), &mapped(accepted.listen))
            } else {
                Accepted::parse(&peer, &listen)
            };
            assert_eq!(said, Some(accepted));
            let teller = tokio::spawn(async move {
                if late {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
                tell.send_replace(said.into());
            });
            if !late {
                teller.await.unwrap();
            }
            let mut stream = confirmation.of(stream).await.unwrap_or_else(|e| panic!("late {late}, mapped {mapped}: {e}"));
            stream.write_all(b"whole").await.unwrap();
            drop(stream);
            assert_eq!(read_all(end).await, b"whole");
        }
        assert_eq!(Accepted::parse("127.0.0.1", "127.0.0.1:102"), None);
        assert_eq!(Accepted::parse("127.0.0.1:1", "a.example:102"), None);
    }

    #[tokio::test]
    async fn a_connection_nobody_confirms_is_closed_unused() {
        // Nobody says anything: after the wait, and not before.
        let wait = Duration::from_millis(300);
        let (_tell, confirmation) = Confirmation::channel();
        assert_eq!(confirmation.wait, CONFIRM_WAIT);
        let (stream, end, _) = open().await;
        let started = Instant::now();
        let refused = confirmation.waiting(wait).of(stream).await.unwrap_err();
        assert!(started.elapsed() >= wait, "{:?}", started.elapsed());
        let text = refused.to_string();
        for wanted in [
            "NO REQUEST WAS SENT to ",
            "the victim's device did not confirm within ",
            " s that it accepted it",
            "Either the port leads somewhere else than the victim's device: check the NAT rules",
            "Or the device refused it, as it came from another address than the one the server sees the attacker at",
            "Or a client had lost its connection to the server",
            "the server or the victim's client is an older SignalBench",
        ] {
            assert!(text.contains(wanted), "{text}");
        }
        assert!(read_all(end).await.is_empty());
        // Nobody can: at once.  A peer made without one, and a client that
        // no longer runs the dispatch.
        let (tell, orphan) = Confirmation::channel();
        drop(tell);
        let unset = with_peer("127.0.0.1").voltron_peer.unwrap().confirmation().clone();
        for confirmation in [orphan, unset] {
            let (stream, end, _) = open().await;
            let refused = tokio::time::timeout(Duration::from_secs(2), confirmation.of(stream)).await.expect("at once");
            assert!(matches!(refused, Err(IcsRefusal::Unconfirmed { other: None, .. })), "{refused:?}");
            assert!(read_all(end).await.is_empty());
        }
    }

    /// A peer at 127.0.0.77, its device on the services' fallback ports, and
    /// the end that says what it accepted.
    fn peer_with_ports(ports: &[u16]) -> (watch::Sender<Words>, TechniqueConfig) {
        let (tell, confirmation) = Confirmation::channel();
        let peer = VoltronPeer::from_authenticated_dispatch("127.0.0.77")
            .unwrap()
            .with_dispatch_port(ports.first().copied())
            .with_more_ports(ports[1..].to_vec())
            .with_confirmation(confirmation.waiting(Duration::from_millis(400)));
        (tell, TechniqueConfig { voltron_peer: Some(peer), ..TechniqueConfig::default() })
    }

    fn leg(service: IcsService, connections: u32) -> Leg {
        Leg { service, connections }
    }

    #[test]
    fn each_leg_has_its_own_target_and_the_dispatchs_port_for_it() {
        let legs = [leg(IcsService::Iec104, 3), leg(IcsService::S7comm, 1), leg(IcsService::HttpProxy, 1)];
        let described = |requested: Option<&str>, cfg: &TechniqueConfig| {
            let targets = IcsTarget::authorize_legs(&legs, requested, cfg)?;
            Ok::<_, IcsRefusal>(targets.iter().map(IcsTarget::describe).collect::<Vec<_>>())
        };
        let sinkholes = [
            "sinkhole.signalbench.sigre.xyz:2404",
            "s7.signalbench.sigre.xyz:102",
            "sinkhole.signalbench.sigre.xyz:3128",
        ];
        // Either of its names may be asked for: each service keeps its own.
        for requested in [None, Some(S7_SINKHOLE_HOST), Some(BARE_SINKHOLE_HOST)] {
            assert_eq!(described(requested, &config()).unwrap(), sinkholes, "{requested:?}");
        }
        for requested in ["10.0.0.5", "plc.corp.example", "rdp.signalbench.sigre.xyz"] {
            assert!(described(Some(requested), &config()).is_err(), "{requested}");
        }
        // The device's ports, in whatever order; one it does not name is refused.
        let (_tell, cfg) = peer_with_ports(&[13128, 2404, 10102]);
        let peers = ["Voltron peer 127.0.0.77:2404", "Voltron peer 127.0.0.77:10102", "Voltron peer 127.0.0.77:13128"];
        assert_eq!(described(None, &cfg).unwrap(), peers);
        assert!(matches!(
            described(None, &peer_with_ports(&[2404, 102, 22]).1),
            Err(IcsRefusal::PortNotAllowed { port: 2404, standard: 3128, fallback: 13128 })
        ));
        // And what no technique may declare.
        for legs in [
            vec![],
            vec![leg(IcsService::Iec104, 0)],
            vec![leg(IcsService::Iec104, MAX_CONNECTIONS + 1)],
            vec![leg(IcsService::S7comm, 1), leg(IcsService::Mms, 1)],
        ] {
            assert!(matches!(IcsTarget::authorize_legs(&legs, None, &config()), Err(IcsRefusal::Legs(_))), "{legs:?}");
        }
    }

    #[tokio::test]
    async fn with_several_connections_each_is_confirmed_by_itself_and_counted() {
        let listener = tokio::net::TcpListener::bind("127.0.0.77:12404").await.unwrap();
        let (tell, cfg) = peer_with_ports(&[12404]);
        let run = || IcsTarget::authorize_legs(&[leg(IcsService::Iec104, 3)], None, &cfg).unwrap().remove(0);
        let target = run();
        let connect = |target: &IcsTarget| {
            let target = target.clone();
            tokio::spawn(async move { target.connect(Duration::from_secs(5)).await })
        };
        let accept = async || {
            let (end, peer) = listener.accept().await.unwrap();
            let accepted = Accepted { peer, listen: end.local_addr().unwrap() };
            (end, accepted)
        };
        let say = |number: u32, accepted: Accepted| tell.send_modify(|words| assert!(words.hear(number, accepted)));
        // Two begun at once, told of in the other order.
        let (one, first) = (connect(&target), accept().await);
        let (two, second) = (connect(&target), accept().await);
        say(0, second.1);
        let mut two = two.await.unwrap().unwrap();
        assert!(!one.is_finished(), "confirmed by word of another connection");
        say(1, first.1);
        let mut one = one.await.unwrap().unwrap();
        let start = [0x68, 4, 7, 0, 0, 0];
        for (conn, (end, _)) in [(&mut one, first), (&mut two, second)] {
            conn.send_read(&start, Duration::from_secs(1)).await.unwrap();
            let mut end = end;
            let mut got = [0u8; 6];
            end.read_exact(&mut got).await.unwrap();
            assert_eq!(got, start);
        }
        // The third is the last it declares.
        let (third, (_end, accepted)) = (connect(&target), accept().await);
        say(2, accepted);
        third.await.unwrap().unwrap();
        assert_eq!(
            target.connect(Duration::from_secs(1)).await.unwrap_err(),
            IcsRefusal::TooMany { service: "IEC 104", allowed: 3 }
        );
        // Word heard before a connection was begun does not confirm it, even
        // if it names it; nor does word of any other.
        let target = run();
        let (fourth, (end, accepted)) = (connect(&target), accept().await);
        tell.send_modify(|words| assert!(!words.hear(1, accepted), "a number is taken once"));
        say(3, Accepted { peer: SocketAddr::new(accepted.peer.ip(), accepted.peer.port() ^ 1), ..accepted });
        let refused = fourth.await.unwrap().unwrap_err();
        assert!(matches!(refused, IcsRefusal::Unconfirmed { .. }), "{refused}");
        assert!(read_all(end).await.is_empty(), "bytes went out unconfirmed");
        // And no other is opened to the service in that run.
        assert_eq!(
            target.connect(Duration::from_secs(1)).await.unwrap_err(),
            IcsRefusal::AfterUnconfirmed { service: "IEC 104" }
        );
        assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "one more came");
        // Said before it was begun: not of this connection.
        let mut words = Words::default();
        assert!(words.hear(0, accepted));
        let confirmation = Confirmation::default().for_several(true);
        assert_eq!(confirmation.word(&words, 1, accepted.peer, accepted.listen), None);
        assert_eq!(confirmation.word(&words, 0, accepted.peer, accepted.listen), Some(accepted));
        assert!(!words.hear(MAX_CONNECTIONS, accepted), "no more words than connections a technique may open");
    }

    /// A run that is told to stop -- a signal at its client, the hive's
    /// abort -- closes the connection it waits on, and opens no other, not
    /// even a sweep's.  Its result blames no firewall for that.
    #[tokio::test]
    async fn a_stopped_run_opens_no_other_connection_to_a_peer() {
        use crate::safety::run_record::{scope, RunRecord};
        use crate::techniques::ics::controller_flows::{ControllerFlow, ControllerOp};
        use crate::techniques::ics::flow::{over_the_guard, run_flow};
        let modbus = tokio::net::TcpListener::bind("127.0.0.77:5020").await.unwrap();
        let s7 = tokio::net::TcpListener::bind("127.0.0.77:10102").await.unwrap();
        let (_tell, mut cfg) = peer_with_ports(&[5020, 10102]);
        // Nobody confirms anything, and nobody is waited for that long.
        cfg.voltron_peer = cfg.voltron_peer.map(|mut peer| {
            peer.confirmation = peer.confirmation.waiting(Duration::from_secs(20));
            peer
        });
        let dir = tempfile::tempdir().unwrap();
        cfg.parameters.insert("log_file".into(), dir.path().join("flow.log").to_string_lossy().into_owned());
        let record = Arc::new(RunRecord::default());
        let run = {
            let (record, cfg) = (record.clone(), cfg.clone());
            let flow = ControllerFlow { op: ControllerOp::Forescout };
            tokio::spawn(scope(record, async move { run_flow(&flow, &cfg, false, over_the_guard).await }))
        };
        let (first, _) = modbus.accept().await.unwrap();
        record.stop("Aborted by server request");
        let result = tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap().unwrap();
        assert!(read_all(first).await.is_empty(), "bytes went out unconfirmed");
        for listener in [&modbus, &s7] {
            assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "one more came");
        }
        assert!(!result.success, "{}", result.message);
        let ended = ": 0 of 3 parts done; NOT DONE: reads: the run was stopped before the victim's device had confirmed \
                     the connection; no request was sent; coils, S7: not tried: the run was stopped before it";
        assert!(result.message.ends_with(ended), "{}", result.message);

        let target = IcsTarget::authorize(IcsService::S7comm, None, &peer_with_ports(&[10102]).1).unwrap();
        let knock = scope(record, target.knock(554, Duration::from_secs(1))).await;
        assert_eq!(knock, Err(IcsRefusal::Stopped { opened: false }));
        assert_eq!(target.knock(554, Duration::from_secs(1)).await.unwrap(), "closed", "in a run that goes on");
    }

    /// The first request ot_lab.py's triton sends.
    fn tristation_request() -> Vec<u8> {
        let fixture = include_str!("../../tests/fixtures/ot_lab_requests.txt");
        let sent = |line: &&str| line.starts_with("triton ") && line.contains(" send ");
        hex::decode(fixture.lines().find(sent).unwrap().rsplit(' ').next().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn nothing_but_empty_datagrams_goes_to_a_udp_peer_that_has_not_confirmed_the_flow() {
        let device = UdpSocket::bind("127.0.0.77:11502").await.unwrap();
        let listen = device.local_addr().unwrap();
        let legs = [leg(IcsService::TriStation, 1)];
        // Never to the sinkhole, whatever is asked for.
        for requested in [None, Some(BARE_SINKHOLE_HOST), Some("127.0.0.77")] {
            let refused = IcsTarget::authorize_legs(&legs, requested, &config()).unwrap_err();
            assert!(matches!(refused, IcsRefusal::PeerOnly { port: 1502, .. }), "{refused}");
        }
        let request = tristation_request();
        let mut buf = [0u8; 64];
        // No word, and word of another port of the attacker's.
        for wrong in [false, true] {
            let (tell, cfg) = peer_with_ports(&[11502]);
            let target = IcsTarget::authorize_legs(&legs, None, &cfg).unwrap().remove(0);
            let connect = tokio::spawn(async move { target.connect(Duration::from_secs(5)).await });
            let (n, peer) = device.recv_from(&mut buf).await.unwrap();
            assert_eq!(n, 0);
            if wrong {
                let peer = SocketAddr::new(peer.ip(), peer.port() ^ 1);
                tell.send_modify(|words| assert!(words.hear(0, Accepted { peer, listen })));
            }
            let refused = connect.await.unwrap().unwrap_err();
            assert!(matches!(refused, IcsRefusal::Unconfirmed { .. }), "{refused}");
            while let Ok(got) = tokio::time::timeout(Duration::from_millis(200), device.recv_from(&mut buf)).await {
                assert_eq!(got.unwrap().0, 0, "a byte went to an unconfirmed peer");
            }
        }
        // The word, and then the request, from the same port.
        let (tell, cfg) = peer_with_ports(&[11502]);
        let target = IcsTarget::authorize_legs(&legs, None, &cfg).unwrap().remove(0);
        let connect = tokio::spawn(async move { target.connect(Duration::from_secs(5)).await });
        let (n, peer) = device.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 0);
        tell.send_modify(|words| assert!(words.hear(0, Accepted { peer, listen })));
        let mut conn = connect.await.unwrap().unwrap();
        conn.send_read(&request, Duration::from_secs(1)).await.unwrap();
        let sent = loop {
            let (n, from) = device.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, peer);
            if n > 0 {
                break buf[..n].to_vec();
            }
        };
        assert_eq!(sent, request);
        // Only the peer's answers are read, a datagram at a time.
        let stranger = UdpSocket::bind("127.0.0.78:0").await.unwrap();
        let _ = stranger.send_to(b"false", peer).await;
        device.send_to(b"answer", peer).await.unwrap();
        let mut answer = [0u8; 6];
        conn.recv_exact(&mut answer, Duration::from_secs(1)).await.unwrap();
        assert_eq!(&answer, b"answer");
        // A flow silent for so long that the way there may be forgotten.
        let Link::Udp { last, .. } = &mut conn.link else { panic!("not UDP") };
        *last = Instant::now() - UDP_SILENCE - Duration::from_secs(1);
        let refused = conn.send_read(&request, Duration::from_secs(1)).await.unwrap_err();
        assert!(refused.to_string().contains("after the flow's last datagram"), "{refused}");
    }

    #[tokio::test]
    async fn a_sweep_knocks_on_its_own_ports_only_and_sends_nothing() {
        let listener = tokio::net::TcpListener::bind("127.0.0.77:11740").await.unwrap();
        let (_tell, cfg) = peer_with_ports(&[10102]);
        let target = IcsTarget::authorize(IcsService::S7comm, None, &cfg).unwrap();
        for port in [22, 0, 8080, 2404] {
            assert_eq!(target.knock(port, Duration::from_secs(1)).await, Err(IcsRefusal::PortNotSwept(port)));
        }
        assert!(!SWEEP_PORTS.contains(&22), "the sinkhole host's own sshd");
        let said = target.knock(11740, Duration::from_secs(2)).await.unwrap();
        assert!(said.starts_with("open (127.0.0.1:") && said.ends_with(" -> 127.0.0.77:11740)"), "{said}");
        let (end, _) = listener.accept().await.unwrap();
        assert!(read_all(end).await.is_empty());
        drop(listener);
        assert_eq!(target.knock(11740, Duration::from_secs(2)).await.unwrap(), "closed");
    }

    #[test]
    fn a_dispatched_peer_does_not_open_other_targets() {
        let cfg = with_peer("10.200.30.21");
        assert_eq!(
            IcsTarget::authorize(IcsService::ModbusTcp, Some("10.200.30.22"), &cfg),
            Err(IcsRefusal::LiteralAddress("10.200.30.22".into()))
        );
        assert!(matches!(
            IcsTarget::authorize(IcsService::ModbusTcp, Some("plc.corp.example"), &cfg),
            Err(IcsRefusal::HostNotAllowed { .. })
        ));
    }

    #[test]
    fn only_an_address_makes_a_peer() {
        assert!(VoltronPeer::from_authenticated_dispatch("plc.corp.example").is_none());
        assert!(VoltronPeer::from_authenticated_dispatch("").is_none());
        assert_eq!(
            VoltronPeer::from_authenticated_dispatch(" fd00::5 ").unwrap().ip(),
            "fd00::5".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn the_peer_parameter_is_not_a_peer() {
        let mut cfg = config();
        cfg.parameters.insert("__voltron_target_ip".into(), "10.0.0.5".into());
        let t = IcsTarget::authorize(IcsService::S7comm, None, &cfg).unwrap();
        assert_eq!(t.destination, Destination::Sinkhole(S7_SINKHOLE_HOST));
    }

    #[test]
    fn a_peer_is_reached_on_its_dispatch_port_only_the_services_or_the_fallback() {
        let mut cfg = with_peer("10.200.30.21");
        for (service, port, ok) in [
            (IcsService::S7comm, 10102, true),
            (IcsService::S7comm, 102, true),
            (IcsService::S7comm, 22, false),
            (IcsService::S7comm, 5020, false),
            (IcsService::ModbusTcp, 5020, true),
            (IcsService::ModbusTcp, 10102, false),
        ] {
            cfg.voltron_peer = VoltronPeer::from_authenticated_dispatch("10.200.30.21")
                .map(|p| p.with_dispatch_port(Some(port)));
            match IcsTarget::authorize(service, None, &cfg) {
                Ok(t) => {
                    assert!(ok, "{port}");
                    assert_eq!(t.describe(), format!("Voltron peer 10.200.30.21:{port}"));
                }
                Err(e) => {
                    assert!(!ok, "{port}: {e}");
                    assert!(matches!(e, IcsRefusal::PortNotAllowed { .. }), "{e}");
                }
            }
        }
    }

    #[test]
    fn a_victims_dispatch_makes_no_peer_a_destination() {
        // A victim's config carries the attacker as its device's only
        // source; were a peer there too, it is not a destination.
        let mut cfg = with_peer("10.200.30.21");
        let (device, _) =
            crate::safety::ics_device::VoltronDevice::for_victim_of_authenticated_dispatch("10.200.30.21", None, None)
                .unwrap();
        cfg.voltron_device = Some(device);
        let t = IcsTarget::authorize(IcsService::S7comm, None, &cfg).unwrap();
        assert_eq!(t.destination, Destination::Sinkhole(S7_SINKHOLE_HOST));
        assert!(matches!(
            IcsTarget::authorize(IcsService::S7comm, Some("10.200.30.21"), &cfg),
            Err(IcsRefusal::LiteralAddress(_))
        ));
    }

    #[test]
    fn a_record_reaches_the_dispatch_and_is_bounded() {
        let peer = VoltronPeer::from_authenticated_dispatch("10.200.30.21").unwrap();
        let sink = peer.record_sink();
        let cfg = TechniqueConfig {
            voltron_peer: Some(peer),
            ..TechniqueConfig::default()
        };
        let t = IcsTarget::authorize(IcsService::ModbusTcp, None, &cfg).unwrap();
        t.record(AttackRecord {
            summary: "x".repeat(5000),
            trace: (0..100).map(|n| format!("{n} {}", "y".repeat(300))).collect(),
            state_changes: (0..50).map(|n| n.to_string()).collect(),
            ..AttackRecord::default()
        });
        let r = sink.take().unwrap();
        assert_eq!(r.summary.chars().count(), AttackRecord::MAX_SUMMARY + 3);
        assert_eq!(r.trace.len(), AttackRecord::TRACE_HEAD + 1 + AttackRecord::TRACE_TAIL);
        assert!(r.trace.iter().all(|l| l.chars().count() <= AttackRecord::MAX_LINE + 3));
        assert_eq!(r.state_changes.len(), AttackRecord::MAX_CHANGES);
        assert!(sink.take().is_none());
        // The sinkhole name records nothing.
        let t = IcsTarget::authorize(IcsService::ModbusTcp, None, &TechniqueConfig::default()).unwrap();
        t.record(AttackRecord::default());
    }

    #[tokio::test]
    async fn a_peer_resolves_without_dns() {
        let t = IcsTarget::authorize(IcsService::ModbusTcp, None, &with_peer("192.0.2.7")).unwrap();
        assert_eq!(t.resolve().await.unwrap(), "192.0.2.7:502".parse().unwrap());
    }

    #[test]
    fn hosts_lines_name_the_exact_host_only() {
        let hosts = "127.0.0.1\tlocalhost\n\
                     # 10.0.0.1 s7.signalbench.sigre.xyz (a comment)\n\
                     10.200.30.66 sinkhole.signalbench.sigre.xyz S7.SIGNALBENCH.SIGRE.XYZ. # lab\n\
                     not-an-address s7.signalbench.sigre.xyz\n\
                     fd00::66 s7.signalbench.sigre.xyz\n\
                     10.99.99.99 s7.signalbench.sigre.xyz.corp.example xs7.signalbench.sigre.xyz\n";
        assert_eq!(
            hosts_file_addresses(hosts, S7_SINKHOLE_HOST),
            vec!["10.200.30.66".parse::<IpAddr>().unwrap(), "fd00::66".parse().unwrap()]
        );
        assert!(hosts_file_addresses("10.0.0.9 other.example\n", S7_SINKHOLE_HOST).is_empty());
        assert_eq!(absolute_name(S7_SINKHOLE_HOST), "s7.signalbench.sigre.xyz.");
        assert_eq!(absolute_name("s7.signalbench.sigre.xyz."), "s7.signalbench.sigre.xyz.");
    }

    #[tokio::test]
    async fn resolving_is_inside_the_connect_timeout() {
        let t = IcsTarget::authorize(IcsService::S7comm, None, &config()).unwrap();
        let started = Instant::now();
        let e = t
            .connect_via(Duration::from_millis(200), None, |_| async {
                // A resolver that answers after five seconds.
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(vec!["127.0.0.1:9".parse().unwrap()])
            })
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert!(matches!(e, IcsRefusal::Connect { .. }), "{e}");
        assert!(e.to_string().contains("not resolved and connected within 200 ms"), "{e}");
    }

    /// A connection to a loopback peer that accepts and never reads, both
    /// socket buffers small so a write stalls quickly.
    async fn stalled_connection(service: IcsService) -> (IcsConnection, tokio::net::TcpStream) {
        let listen = tokio::net::TcpSocket::new_v4().unwrap();
        listen.set_recv_buffer_size(4096).unwrap();
        listen.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listen.local_addr().unwrap();
        let listener = listen.listen(1).unwrap();
        let client = tokio::net::TcpSocket::new_v4().unwrap();
        client.set_send_buffer_size(4096).unwrap();
        let stream = client.connect(addr).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let conn = IcsConnection {
            link: Link::Tcp(stream),
            service,
            target: format!("test peer {addr}"),
            state_changes: Vec::new(),
        };
        (conn, peer)
    }

    /// A Modbus TCP ADU: function `fc`, then `data`.
    fn modbus(fc: u8, data: &[u8]) -> Vec<u8> {
        let mut adu = vec![0, 1, 0, 0];
        adu.extend_from_slice(&((data.len() + 2) as u16).to_be_bytes());
        adu.push(1);
        adu.push(fc);
        adu.extend_from_slice(data);
        adu
    }

    #[tokio::test]
    async fn a_write_that_never_drains_is_bounded() {
        let (mut conn, _peer) = stalled_connection(IcsService::ModbusTcp).await;
        let read = modbus(0x03, &[0, 0, 0, 10]);
        let many: Vec<u8> = read.iter().copied().cycle().take(read.len() * 100_000).collect();
        let r = tokio::time::timeout(Duration::from_secs(10), conn.send_read(&many, Duration::from_millis(300)))
            .await
            .expect("send_read must give up by itself");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn a_state_change_never_goes_out_as_a_read() {
        let (mut conn, mut peer) = stalled_connection(IcsService::ModbusTcp).await;
        let write = modbus(0x06, &[0, 1, 0, 0xff]);
        let read = modbus(0x03, &[0, 0, 0, 10]);
        // A write, alone or behind a read, is refused by send_read: nothing goes out.
        for pdu in [write.clone(), [read.clone(), write.clone()].concat()] {
            let e = conn.send_read(&pdu, Duration::from_secs(1)).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
            assert!(e.to_string().contains("Write Single Register"), "{e}");
        }
        assert!(conn.state_changes().is_empty());
        // Through send_state_change it goes out, logged and counted.
        conn.send_state_change(StateChange::Write, &write, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(conn.state_changes(), &[StateChange::Write]);
        conn.send_read(&read, Duration::from_secs(1)).await.unwrap();
        let mut got = vec![0u8; write.len() + read.len()];
        tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, [write, read].concat(), "only what was allowed reached the peer");
    }
}
