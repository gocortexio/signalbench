// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's EtherNet/IP controller: the sinkhole's ControlLogix
//! 1756-L83E/B on port 44818 (sinkhole_responder.py,
//! `_EnipSession` and the `_enip_*` and `_cip_*` functions), ported function
//! for function, so every reply is the responder's byte for byte
//! (tests/fixtures/sinkhole_enip.txt).  One `Controller` per connection.
//!
//! It answers ListServices, ListIdentity, ListInterfaces, RegisterSession and
//! SendRRData with an unconnected CIP request: the Identity object, the mode
//! (class 0x8E) and the tags of `TAGS`.  In remote run when a connection
//! starts; a stopped one holds the plant's values as they were.

use super::engine::{Answer, Engine};
use super::{py_floordiv, wave, Clock};
use std::time::Duration;

const CONNECT_IDLE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
const MAX_COMMANDS: u32 = 2000;
const MAX_DATA: usize = 1024;
const NAME: &[u8] = b"1756-L83E/B";
/// 172.16.30.21, port 44818, as a ListIdentity item has them.
const ADDRESS: [u8; 18] = [1, 0, 0, 2, 0xAF, 0x12, 172, 16, 30, 21, 0, 0, 0, 0, 0, 0, 0, 0];
const SERVICES: &[u8] = b"\x01\0\0\x01\x14\0\x01\0\x20\x01Communications\0\0";
const BOOL: u8 = 0xC1;
const INT: u8 = 0xC3;
const DINT: u8 = 0xC4;
const REAL: u8 = 0xCA;
/// Its tags, with their types; `Controller::program` has their values.
const TAGS: [(&str, u8); 9] = [
    ("OTLAB_SP", DINT),
    ("TANK1_LEVEL", REAL),
    ("TANK1_TEMP", REAL),
    ("FLOW1_PV", REAL),
    ("CL2_PV", REAL),
    ("PUMP1_SPEED", INT),
    ("PUMP1_RUN", BOOL),
    ("PUMP2_RUN", BOOL),
    ("HEARTBEAT", DINT),
];

/// The water plant's two controllers (`_plc_now`), this one and the PCOM one.
pub(super) struct Water {
    /// Tank level, %.
    pub level: f64,
    /// m3/h.
    pub flow: f64,
    /// degC.
    pub temp: f64,
    /// mg/l.
    pub chlorine: f64,
    /// bar.
    pub pressure: f64,
    /// %.
    pub speed: f64,
    pub pumps: [bool; 2],
}

/// The plant at the UTC time `t`.  Pure.
pub(super) fn water(t: f64) -> Water {
    let flow = 118.0 + 46.0 * wave(t + 21600.0, 86400.0) + 3.0 * wave(t, 53.0);
    let first = (py_floordiv(t, 28800.0) as i64).rem_euclid(2) == 0;
    let both = flow > 150.0;
    Water {
        level: 62.0 + 14.0 * wave(t, 5200.0) + 0.3 * wave(t, 11.0),
        flow,
        temp: 14.5 + 2.5 * wave(t + 7_889_400.0, 31_557_600.0),
        chlorine: 0.62 + 0.06 * wave(t, 1800.0) + 0.01 * wave(t, 13.0),
        pressure: 4.80 + 0.07 * wave(t, 3.7) + 0.03 * wave(t, 17.0),
        speed: (42.0 + 0.3 * flow / if both { 2.0 } else { 1.0 }).min(98.0),
        pumps: [first || both, !first || both],
    }
}

/// An EPATH: what it names, the first of each; None for a path with any other
/// segment (`_cip_path`).
#[derive(Default)]
struct Path<'a> {
    class: Option<u16>,
    instance: Option<u16>,
    attribute: Option<u16>,
    symbols: Vec<&'a [u8]>,
}

fn path(mut rest: &[u8]) -> Option<Path<'_>> {
    let mut found = Path::default();
    while !rest.is_empty() {
        let (kind, value);
        (kind, value, rest) = match rest {
            [kind @ (0x20 | 0x24 | 0x30), value, rest @ ..] => (*kind, u16::from(*value), rest),
            [kind @ (0x21 | 0x25 | 0x31), _, low, high, rest @ ..] => {
                (kind - 1, u16::from_le_bytes([*low, *high]), rest)
            }
            [0x91, n, name @ ..] => {
                let n = usize::from(*n);
                found.symbols.push(name.get(..n).filter(|name| !name.is_empty())?);
                rest = name.get(n + (n & 1)..).unwrap_or_default();
                continue;
            }
            _ => return None,
        };
        let place = match kind {
            0x20 => &mut found.class,
            0x24 => &mut found.instance,
            _ => &mut found.attribute,
        };
        place.get_or_insert(value);
    }
    Some(found)
}

/// `_cip_answer`: a CIP reply.
fn reply(service: u8, status: u8, extended: Option<u16>, data: &[u8]) -> Vec<u8> {
    let mut out = vec![service | 0x80, 0, status];
    match extended {
        None => out.push(0),
        Some(more) => {
            out.push(1);
            out.extend_from_slice(&more.to_le_bytes());
        }
    }
    out.extend_from_slice(data);
    out
}

/// A CIP request's reply, and what it was.
type Done = (Vec<u8>, Answer);

fn refused(service: u8, status: u8, extended: Option<u16>) -> Done {
    let op = format!("CIP service {service:#04x}, refused ({status:#04x})");
    // Few: a service it has, or one line for all the others.
    let known = matches!(service, 0x01 | 0x05..=0x07 | 0x0E | 0x4C | 0x4D | 0x52 | 0x54 | 0x5B);
    let op = if known { op } else { "a CIP service it does not have, refused".to_string() };
    (reply(service, status, extended, &[]), Answer::to(op, vec![]))
}

/// One connection's controller.
pub(crate) struct Controller {
    clock: Clock,
    /// The handle it gives a session, random as the responder's.
    draw: u32,
    /// The session's handle, 0 before there is one.
    handle: u32,
    /// In remote program: since when.
    stopped: Option<f64>,
    /// The tags written, beside `TAGS`.
    tags: [Option<Vec<u8>>; TAGS.len()],
    commands: u32,
}

impl Controller {
    pub fn new(clock: Clock, draw: u32) -> Controller {
        Controller { clock, draw: draw.max(1), handle: 0, stopped: None, tags: Default::default(), commands: 0 }
    }

    pub fn random_handle() -> u32 {
        rand::random_range(1..u32::MAX)
    }

    /// `_enip_identity`: the Identity object's attributes 1 to 7.
    fn identity(&self) -> [Vec<u8>; 7] {
        let status = if self.stopped.is_none() { 0x60 } else { 0x70 };
        [
            vec![0x01, 0x00],
            vec![0x0E, 0x00],
            vec![0xA6, 0x00],
            vec![0x20, 0x0B],
            vec![status, 0x30],
            0x01A7_C53Eu32.to_le_bytes().to_vec(),
            [&[NAME.len() as u8][..], NAME].concat(),
        ]
    }

    /// What the program has in the tag at `at` of `TAGS`.
    fn program(&self, at: usize) -> Vec<u8> {
        let t = self.stopped.unwrap_or_else(|| self.clock.now());
        let now = water(t);
        let real = |v: f64| (v as f32).to_le_bytes().to_vec();
        match at {
            0 => 650i32.to_le_bytes().to_vec(),
            1 => real(now.level),
            2 => real(now.temp),
            3 => real(now.flow),
            4 => real(now.chlorine),
            5 => (if now.pumps[0] { (10.0 * now.speed) as i16 } else { 0 }).to_le_bytes().to_vec(),
            6 | 7 => vec![u8::from(now.pumps[at - 6])],
            _ => ((t as i64 & 0x7FFF_FFFF) as i32).to_le_bytes().to_vec(),
        }
    }

    /// `_cip_tag`: Read Tag and Write Tag.
    fn tag(&mut self, service: u8, symbols: &[&[u8]], data: &[u8]) -> Done {
        let named = |(name, _): &(&str, u8)| matches!(symbols, [s] if s.eq_ignore_ascii_case(name.as_bytes()));
        let Some(at) = TAGS.iter().position(named) else {
            return refused(service, 0x05, Some(0));
        };
        let (name, kind) = TAGS[at];
        let size = match kind {
            BOOL => 1,
            INT => 2,
            _ => 4,
        };
        let length = |wanted: usize| refused(service, if data.len() < wanted { 0x13 } else { 0x15 }, None);
        match service {
            0x4C if data.len() != 2 => length(2),
            0x4C if data != [1, 0] => refused(service, 0xFF, Some(0x2105)),
            0x4C => {
                let value = self.tags[at].clone().unwrap_or_else(|| self.program(at));
                let data = [&[kind, 0][..], &value].concat();
                (reply(service, 0, None, &data), Answer::to(format!("CIP Read Tag {name}"), vec![]))
            }
            0x4D if data.len() < 4 => length(4),
            0x4D if data[..2] != [kind, 0] => refused(service, 0xFF, Some(0x2107)),
            0x4D if data[2..4] != [1, 0] => refused(service, 0xFF, Some(0x2105)),
            0x4D if data.len() != 4 + size => length(4 + size),
            0x4D => {
                let value = if kind == BOOL { vec![u8::from(data[4] != 0)] } else { data[4..].to_vec() };
                let change = format!("tag {name} written");
                self.tags[at] = Some(value);
                (reply(service, 0, None, &[]), Answer::to(format!("CIP Write Tag {name}"), vec![]).changing(change))
            }
            _ => refused(service, 0x08, None),
        }
    }

    /// `_cip_identity`: class 1.
    fn identity_object(&mut self, service: u8, attribute: Option<u16>, data: &[u8]) -> Done {
        let op = |what: &str| Answer::to(what, vec![]);
        match (service, attribute) {
            (0x01, _) => {
                (reply(service, 0, None, &self.identity().concat()), op("CIP Get Attributes All of the identity"))
            }
            (0x0E, Some(n @ 1..=7)) => {
                let value = &self.identity()[usize::from(n) - 1];
                (reply(service, 0, None, value), op("CIP Get Attribute Single of the identity"))
            }
            (0x0E, _) => refused(service, 0x14, None),
            (0x05, _) => {
                if !matches!(data, [] | [0 | 1]) {
                    return refused(service, if data.len() == 1 { 0x20 } else { 0x15 }, None);
                }
                self.stopped = None;
                if data == [1] {
                    self.tags = Default::default();
                }
                (reply(service, 0, None, &[]), op("CIP Reset").changing("reset, in remote run again"))
            }
            _ => refused(service, 0x08, None),
        }
    }

    /// `_cip_mode`: class 0x8E.
    fn mode(&mut self, service: u8) -> Done {
        let (op, change) = match service {
            0x07 => ("CIP Stop", "in remote program (stopped)"),
            0x06 => ("CIP Start", "in remote run"),
            _ => return refused(service, 0x08, None),
        };
        self.stopped = if service == 0x07 { self.stopped.or_else(|| Some(self.clock.now())) } else { None };
        (reply(service, 0, None, &[]), Answer::to(op, vec![]).changing(change))
    }

    /// `_cip_request`: None when it is no request.
    fn cip(&mut self, request: &[u8], routed: bool) -> Option<Done> {
        let [service, words, rest @ ..] = request else {
            return None;
        };
        let service = *service;
        if service & 0x80 != 0 {
            return None;
        }
        let Some((named, data)) = rest.split_at_checked(2 * usize::from(*words)) else {
            return Some(refused(service, 0x26, None));
        };
        let Some(path) = path(named) else {
            return Some(refused(service, 0x04, None));
        };
        if !path.symbols.is_empty() && path.class.is_none() {
            return Some(self.tag(service, &path.symbols, data));
        }
        if path.instance != Some(1) || !path.symbols.is_empty() {
            return Some(refused(service, 0x05, None));
        }
        Some(match path.class {
            Some(0x01) => self.identity_object(service, path.attribute, data),
            Some(0x8E) => self.mode(service),
            // The Connection Manager.
            Some(0x06) if service == 0x52 && !routed => {
                let n = data.get(2..4).map_or(0, |n| usize::from(u16::from_le_bytes([n[0], n[1]])));
                let route = data.get(4 + n + (n & 1)..).unwrap_or_default();
                if n == 0 || route.len() < 2 || route.len() != 2 + 2 * usize::from(route[0]) {
                    return Some(refused(service, 0x13, None));
                }
                if !matches!(route[2..], [] | [1, 0]) {
                    // No module in that slot, and no way on.
                    let (_, was) = refused(service, 0x01, None);
                    return Some((reply(service, 0x01, Some(0x0312), &route[..1]), was));
                }
                return self.cip(&data[4..4 + n], true);
            }
            Some(0x06) if matches!(service, 0x54 | 0x5B) && data.len() >= 18 => {
                let (_, was) = refused(service, 0x01, None);
                (reply(service, 0x01, Some(0x0113), &[&data[10..18], &[0, 0]].concat()), was)
            }
            Some(0x06) if matches!(service, 0x54 | 0x5B) => refused(service, 0x13, None),
            Some(0x06) => refused(service, 0x08, None),
            _ => refused(service, 0x05, None),
        })
    }

    /// `_enip_answer`: the status, the session and the data answered to one
    /// encapsulation command, and what it was.
    fn command(&mut self, command: u16, session: u32, data: &[u8]) -> (u32, u32, Vec<u8>, Answer) {
        let op = |what: &str| Answer::to(what, vec![]);
        match command {
            0x0004 => (0, session, SERVICES.to_vec(), op("ListServices")),
            0x0063 => {
                let item = [&ADDRESS[..], &self.identity().concat(), &[3]].concat();
                let head = [1, 0, 0x0C, 0, item.len() as u8, 0];
                (0, session, [&head[..], &item].concat(), op("ListIdentity"))
            }
            0x0064 => (0, session, vec![0, 0], op("ListInterfaces")),
            0x0065 => {
                let (code, session, data) = match data {
                    [1, 0, 0, 0] if self.handle != 0 => (0x01, self.handle, vec![]),
                    [1, 0, 0, 0] => {
                        self.handle = self.draw;
                        (0, self.handle, data.to_vec())
                    }
                    [_, _, _, _] => (0x69, session, vec![1, 0, 0, 0]),
                    _ => (0x65, session, vec![]),
                };
                (code, session, data, op(if code == 0 { "RegisterSession" } else { "RegisterSession, refused" }))
            }
            0x006F | 0x0070 if self.handle == 0 || session != self.handle => {
                (0x64, session, vec![], op("a request outside its session, refused"))
            }
            0x006F => {
                let asked = match data {
                    // No interface, a null address, one unconnected item.
                    [0, 0, 0, 0, _, _, 2, 0, 0, 0, 0, 0, 0xB2, 0, low, high, request @ ..]
                        if request.len() == usize::from(u16::from_le_bytes([*low, *high])) =>
                    {
                        self.cip(request, false)
                    }
                    _ => None,
                };
                match asked {
                    Some((reply, was)) => {
                        let mut out = vec![0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0xB2, 0];
                        out.extend_from_slice(&(reply.len() as u16).to_le_bytes());
                        out.extend(reply);
                        (0, session, out, was)
                    }
                    None => (0x03, session, vec![], op("SendRRData it cannot read, refused")),
                }
            }
            0x0070 => (0x03, session, vec![], op("SendUnitData, refused")),
            _ => (0x01, session, vec![], op("a command it does not have, refused")),
        }
    }
}

impl Engine for Controller {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let Some(head) = buf.get(..24) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_le_bytes([head[2], head[3]]));
        if size > MAX_DATA {
            return Err(format!("not EtherNet/IP, or {size} bytes at once"));
        }
        Ok(Some(24 + size).filter(|n| buf.len() >= *n))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.commands += 1;
        if self.commands > MAX_COMMANDS {
            return Answer::default().closing(format!("{MAX_COMMANDS} commands"));
        }
        let (head, data) = message.split_at(24);
        let command = u16::from_le_bytes([head[0], head[1]]);
        // No request, or a NOP: ignored, as specified.
        if head[8..12] != [0; 4] || head[20..] != [0; 4] || command == 0 {
            return Answer::default();
        }
        if command == 0x0066 {
            return Answer::to("UnRegisterSession", vec![]).closing("UnRegisterSession");
        }
        let session = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        let (code, session, data, was) = self.command(command, session, data);
        let mut out = command.to_le_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(&session.to_le_bytes());
        out.extend_from_slice(&code.to_le_bytes());
        out.extend_from_slice(&head[12..20]);
        out.extend_from_slice(&[0; 4]);
        out.extend(data);
        Answer { out: vec![out], ..was }
    }

    fn patience(&self) -> Duration {
        if self.commands == 0 {
            CONNECT_IDLE
        } else {
            IDLE
        }
    }
}
