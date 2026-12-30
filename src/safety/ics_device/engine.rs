// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What answers as the device, one engine per service: requests in, answers
//! out, and no socket, so an engine can be tested against the sinkhole
//! responder's own bytes.  `of` gives each service its engine; S7comm and
//! Modbus TCP have their own sessions in `super`, written before this frame.
//!
//! To add a device: a file beside this one with an `Engine`, and its line in
//! `of`.  Everything about the network is here and in `super`: which
//! connection is served, how much is read, how long it may take, when it is
//! closed.  An engine must answer as sinkhole_responder.py does
//! (the attacker's end cannot tell the two apart; `tristation`, which the
//! sinkhole has not, answers as ot_lab.py's own server), must not panic on any
//! input, and must bound whatever it keeps.

use super::{ended_why, first_byte, linger, recv_some, send, DeviceReport};
use crate::safety::ics_target::{Accepted, IcsService, CONFIRM_WAIT};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;

/// The most messages one connection may carry, and the longest one.
pub(crate) const MAX_MESSAGES: u32 = 4000;
pub(crate) const MAX_MESSAGE: usize = 8192;
/// The most datagrams read of the attacker's flow, the empty ones too.
pub(crate) const MAX_DATAGRAMS: u32 = 20_000;

/// One request's answer.
#[derive(Debug, Default)]
pub(crate) struct Answer {
    /// What the request was, for the report: None counts nothing (an
    /// acknowledgement).  Few and fixed: at most 48 different ones are listed.
    pub op: Option<String>,
    /// What it changed on the device, if it did: "station 1 output 10 ON".
    pub change: Option<String>,
    /// What to send, each part in a write of its own.
    pub out: Vec<Vec<u8>>,
    /// Then close the connection, for this reason.
    pub close: Option<String>,
}

impl Answer {
    pub fn to(op: impl Into<String>, out: Vec<Vec<u8>>) -> Answer {
        Answer { op: Some(op.into()), out, ..Answer::default() }
    }

    pub fn changing(mut self, change: impl Into<String>) -> Answer {
        self.change = Some(change.into());
        self
    }

    pub fn closing(mut self, why: impl Into<String>) -> Answer {
        self.close = Some(why.into());
        self
    }
}

/// One connection's device.
pub(crate) trait Engine: Send {
    /// What the device says before it is asked anything (FTP, Telnet).
    fn greeting(&mut self) -> Vec<u8> {
        Vec::new()
    }

    /// The length of the whole message `buf` starts with; None while more of
    /// it must come; Err, and the connection is closed, when it starts with
    /// none.  Of a datagram: its whole length.
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String>;

    /// The answer to one whole message.
    fn answer(&mut self, message: &[u8]) -> Answer;

    /// How long the client may say nothing.
    fn patience(&self) -> Duration {
        Duration::from_secs(20)
    }

    /// The client said nothing for so long: what the device sends then (and
    /// waits again), or None to close the connection.
    fn silence(&mut self) -> Option<Vec<u8>> {
        None
    }
}

/// `service`'s engine for one connection; None for the two services that have
/// their own session in `super`.
pub(crate) fn of(service: IcsService) -> Option<Box<dyn Engine>> {
    match service {
        IcsService::Iec104 => Some(Box::new(super::iec104::Rtu::new(super::Clock::System))),
        IcsService::Mms => Some(Box::new(super::mms::Relay::new(super::Clock::System))),
        IcsService::Dnp3 => Some(Box::new(super::dnp3::Outstation::new(super::Clock::System))),
        IcsService::HttpProxy => Some(Box::new(super::proxy::Proxy::new(super::Clock::System))),
        IcsService::EtherNetIp => {
            let handle = super::enip::Controller::random_handle();
            Some(Box::new(super::enip::Controller::new(super::Clock::System, handle)))
        }
        IcsService::Pcom => Some(Box::new(super::pcom::Vision::new(super::Clock::System))),
        IcsService::TriStation => Some(Box::new(super::tristation::Tricon::new())),
        IcsService::Http => Some(Box::new(super::web::Site::new(super::Clock::System))),
        IcsService::Ftp => Some(Box::new(super::sel::Ftp::new())),
        IcsService::Telnet => Some(Box::new(super::sel::Terminal::new(super::Clock::System))),
        IcsService::Mqtt => Some(Box::new(super::mqtt::Broker::new())),
        IcsService::S7comm | IcsService::ModbusTcp => None,
    }
}

/// Whether the device can be `service` at all: a technique whose victim could
/// not is no technique for a peer.
pub(crate) fn emulated(service: IcsService) -> bool {
    matches!(service, IcsService::S7comm | IcsService::ModbusTcp) || of(service).is_some()
}

/// Serve one TCP connection with `engine`, to its end: why it ended.
pub(crate) async fn stream_session(
    engine: &mut dyn Engine,
    mut stream: TcpStream,
    deadline: Instant,
    stats: &mut DeviceReport,
) -> String {
    let _ = stream.set_nodelay(true);
    let ended = stream_loop(engine, &mut stream, deadline, stats).await;
    linger(stream).await;
    ended
}

async fn stream_loop(
    engine: &mut dyn Engine,
    stream: &mut TcpStream,
    deadline: Instant,
    stats: &mut DeviceReport,
) -> String {
    let greeting = engine.greeting();
    if !greeting.is_empty() {
        if let Err(e) = send(stream, &greeting, deadline, engine.patience()).await {
            return e;
        }
    }
    first_byte(stream, deadline).await;
    let mut buf: Vec<u8> = Vec::new();
    let mut messages = 0;
    loop {
        loop {
            let size = match engine.cut(&buf) {
                Ok(Some(n)) if n > 0 && n <= buf.len() => n,
                Ok(_) => break,
                Err(why) => return why,
            };
            messages += 1;
            if messages > MAX_MESSAGES {
                return format!("{MAX_MESSAGES} messages");
            }
            let message: Vec<u8> = buf.drain(..size).collect();
            let answer = engine.answer(&message);
            if answer.op.is_some() {
                stats.count(answer.op, answer.change);
            }
            for part in &answer.out {
                if let Err(e) = send(stream, part, deadline, engine.patience()).await {
                    return e;
                }
            }
            if let Some(why) = answer.close {
                return why;
            }
        }
        if buf.len() >= MAX_MESSAGE {
            return format!("a message of more than {MAX_MESSAGE} bytes");
        }
        let began = Instant::now();
        let patience = engine.patience();
        let more = recv_some(stream, MAX_MESSAGE - buf.len(), deadline, patience).await;
        if !more.is_empty() {
            buf.extend_from_slice(&more);
            continue;
        }
        if began.elapsed() < patience || Instant::now() >= deadline {
            return ended_why(deadline);
        }
        match engine.silence() {
            Some(out) => {
                if let Err(e) = send(stream, &out, deadline, patience).await {
                    return e;
                }
            }
            None => return ended_why(deadline),
        }
    }
}

/// Serve one UDP flow with `engine`: the first the attacker opens, with an
/// EMPTY datagram (`safety::ics_target`'s header says why), which is told on
/// `accepted` once; the address it came from, and why it ended.
///
/// Only the attacker's address is answered, and only that one source port:
/// anything else is counted and refused in silence, so a forged source gets
/// this host to send nothing; nor does it keep the device waiting, or use up
/// what the flow may send.  So is a datagram with something in it before the
/// flow is open: no attacker of this release sends one.
pub(crate) async fn datagram_session(
    engine: &mut dyn Engine,
    socket: &UdpSocket,
    attacker: IpAddr,
    deadline: Instant,
    accepted: &mpsc::UnboundedSender<Accepted>,
    stats: &mut DeviceReport,
) -> String {
    let started = Instant::now();
    let mut flow: Option<SocketAddr> = None;
    // The flow's own: how many datagrams, how many of them messages, and when
    // the last one came.
    let (mut datagrams, mut messages, mut last) = (0, 0, Instant::now());
    let mut buf = vec![0u8; MAX_MESSAGE];
    while datagrams < MAX_DATAGRAMS {
        // Before the first request the attacker waits for its confirmation.
        let until = match flow {
            None => deadline,
            Some(_) if messages == 0 => deadline.min(last + CONFIRM_WAIT + engine.patience()),
            Some(_) => deadline.min(last + engine.patience()),
        };
        // Looked at before each: a stranger may see to it that there is
        // always one to read.
        let got = match Instant::now() < until {
            true => tokio::time::timeout_at(until, socket.recv_from(&mut buf)).await.ok(),
            false => None,
        };
        let (n, from) = match got {
            Some(Ok(got)) => got,
            // An ICMP error for something sent before; the flow goes on.
            Some(Err(_)) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            None if flow.is_none() => return "no flow from the attacker".to_string(),
            None => return ended_why(deadline),
        };
        let why = match flow {
            _ if from.ip().to_canonical() != attacker => Some("not the attacker's address"),
            Some(open) if open != from => Some("a second flow (one per dispatch)"),
            None if n > 0 => Some("a datagram before its flow was opened"),
            _ => None,
        };
        if let Some(why) = why {
            stats.refuse(from, started.elapsed(), why);
            continue;
        }
        datagrams += 1;
        last = Instant::now();
        if flow.is_none() {
            flow = Some(from);
            stats.peer = Some(from.to_string());
            log::info!("[Voltron device] flow from {from} (the attacker)");
            if let Ok(listen) = socket.local_addr() {
                let _ = accepted.send(Accepted { peer: from, listen });
            }
        }
        // An empty datagram opens the flow, or says again that it is open.
        if n == 0 || engine.cut(&buf[..n]) != Ok(Some(n)) {
            continue;
        }
        messages += 1;
        if messages > MAX_MESSAGES {
            return format!("{MAX_MESSAGES} messages");
        }
        let answer = engine.answer(&buf[..n]);
        if answer.op.is_some() {
            stats.count(answer.op, answer.change);
        }
        for part in &answer.out {
            let _ = socket.send_to(part, from).await;
        }
        if let Some(why) = answer.close {
            return why;
        }
    }
    format!("{MAX_DATAGRAMS} datagrams")
}
