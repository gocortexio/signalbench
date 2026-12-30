// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's DNP3 outstation: the sinkhole's SCADAPack RTU on port
//! 20000 (sinkhole_responder.py, `_Dnp3Session` and the `_dnp3_*`
//! functions), ported function for function, so every reply is the responder's
//! byte for byte (tests/fixtures/sinkhole_dnp3.txt).  One `Outstation` per
//! connection.
//!
//! Address 10, four feeder breakers, all closed when a connection starts, as
//! after either restart.  Binary inputs 0-7 (the breakers, the supply, the
//! battery, remote control, the application runs), binary outputs 0-3 (the
//! breakers), analog inputs 0-5 (kV, A, MW, Mvar, Hz, battery V), counters 0-1
//! (breaker operations, MWh).  A broadcast is obeyed and not answered; the
//! next answer says that one came.

use super::engine::{Answer, Engine};
use super::iec104::grid;
use super::{wave, Clock};
use crate::safety::ics_target::frames::dnp3_crc;
use std::time::Duration;

const CONNECT_IDLE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
const MAX_FRAMES: u32 = 2000;
/// The longest answer: one frame, 250 bytes less the transport's one.
const MAX_APP: usize = 249;
const SELECT_SECS: f64 = 10.0;
const ADDRESS: u16 = 10;
const BREAKERS: usize = 4;
/// Group 0, by variation.
const ATTRIBUTES: [(u8, &str); 6] = [
    (242, "8.05.4"),
    (243, "357E"),
    (246, "SIGNALBENCH-RTU-01"),
    (248, "P357E-A17-204417"),
    (250, "SCADAPack 357E"),
    (252, "Schneider Electric"),
];
/// Group 52 variation 2: one, 0 ms.
const DELAY: [u8; 6] = [0x34, 0x02, 0x07, 0x01, 0x00, 0x00];

/// `_dnp3_frame`: a link frame from the outstation.
fn frame(control: u8, to: u16, user: &[u8]) -> Vec<u8> {
    let mut head = vec![0x05, 0x64, 5 + user.len() as u8, control];
    head.extend_from_slice(&to.to_le_bytes());
    head.extend_from_slice(&ADDRESS.to_le_bytes());
    let mut out = Vec::new();
    for block in std::iter::once(&head[..]).chain(user.chunks(16)) {
        out.extend_from_slice(block);
        out.extend_from_slice(&dnp3_crc(block));
    }
    out
}

/// One object header of a read: the first point and the last, or every one.
struct Header {
    group: u8,
    variation: u8,
    range: Option<(i64, i64)>,
}

/// `_dnp3_objects`: a read's headers; None when they are malformed.
fn headers(mut data: &[u8]) -> Option<Vec<Header>> {
    let number = |b: &[u8]| b.iter().rev().fold(0i64, |n, b| n << 8 | i64::from(*b));
    let mut out = Vec::new();
    while !data.is_empty() {
        let [group, variation, qualifier, rest @ ..] = data else {
            return None;
        };
        let size = match qualifier {
            0x00 | 0x08 => 2,
            0x01 => 4,
            0x06 => 0,
            0x07 => 1,
            _ => return None,
        };
        let (given, rest) = rest.split_at_checked(size)?;
        let range = match qualifier {
            0x00 | 0x01 => Some((number(&given[..size / 2]), number(&given[size / 2..]))),
            0x06 => None,
            _ => Some((0, number(given) - 1)),
        };
        out.push(Header { group: *group, variation: *variation, range });
        data = rest;
    }
    Some(out)
}

struct Select {
    objects: Vec<u8>,
    sequence: u8,
    until: f64,
}

/// One connection's outstation.
pub(crate) struct Outstation {
    clock: Clock,
    closed: [bool; BREAKERS],
    running: bool,
    /// The restart flag, IIN1.7.
    restarted: bool,
    unsolicited: bool,
    /// A broadcast came since the last answer.
    broadcast: bool,
    operations: u32,
    selected: Option<Select>,
    /// The transport's sequence number.
    seq: u8,
    frames: u32,
}

impl Outstation {
    pub fn new(clock: Clock) -> Outstation {
        Outstation {
            clock,
            closed: [true; BREAKERS],
            running: true,
            restarted: true,
            unsolicited: false,
            broadcast: false,
            operations: 0,
            selected: None,
            seq: 0,
            frames: 0,
        }
    }

    fn restart(&mut self) {
        let new = Outstation::new(self.clock);
        *self = Outstation { broadcast: self.broadcast, seq: self.seq, frames: self.frames, ..new };
    }

    /// `_dnp3_points`: a static group: the variation answered, and each point.
    fn points(&self, group: u8) -> Option<(u8, Vec<Vec<u8>>)> {
        let bit = |on: &bool| vec![0x01 | if *on { 0x80 } else { 0 }];
        let now = self.clock.now();
        Some(match group {
            1 => {
                let more = [true, true, true, self.running];
                (2, self.closed.iter().chain(&more).map(bit).collect())
            }
            10 => (2, self.closed.iter().map(bit).collect()),
            30 => {
                let share = self.closed.iter().filter(|on| **on).count() as f64 / BREAKERS as f64;
                let mut values = grid(now, share).to_vec();
                values.push(27.1 + 0.1 * wave(now, 611.0));
                (5, values.iter().map(|v| [&[0x01][..], &(*v as f32).to_le_bytes()].concat()).collect())
            }
            20 => {
                let energy = ((now - 1_577_836_800.0) / 3600.0 * 14.0) as i64 as u32;
                let counters = [1184 + self.operations, energy];
                (1, counters.iter().map(|v| [&[0x01][..], &v.to_le_bytes()].concat()).collect())
            }
            _ => return None,
        })
    }

    /// `_dnp3_read`: (IIN2, the objects).
    fn read(&self, data: &[u8]) -> (u8, Vec<u8>) {
        let Some(headers) = headers(data) else {
            return (0x04, vec![]);
        };
        let (mut flags, mut out) = (0, Vec::new());
        for Header { group, variation, range } in headers {
            let mut part = Vec::new();
            let everything = matches!(range, None | Some((0, _)));
            let groups: &[u8] = match (group, variation) {
                (0, _) => &[],
                // Class 0 is every static point; nothing waits in 1 to 3.
                (60, 1) => &[1, 10, 20, 30],
                (60, 2..=4) => &[],
                _ => &[group],
            };
            if group == 0 {
                let wanted: Vec<u8> = if variation == 254 && everything {
                    ATTRIBUTES.iter().map(|(v, _)| *v).collect()
                } else {
                    vec![variation]
                };
                for v in wanted {
                    match ATTRIBUTES.iter().find(|(known, _)| *known == v) {
                        Some((_, text)) if everything => {
                            part.extend_from_slice(&[0, v, 0, 0, 0, 1, text.len() as u8]);
                            part.extend_from_slice(text.as_bytes());
                        }
                        _ => flags |= 0x02,
                    }
                }
            }
            for g in groups {
                let Some((known, points)) = self.points(*g).filter(|(known, _)| group == 60 || [0, *known].contains(&variation))
                else {
                    flags |= 0x02;
                    continue;
                };
                let (low, high) = range.unwrap_or((0, points.len() as i64 - 1));
                if !(low <= high && high < points.len() as i64) {
                    flags |= 0x04;
                    continue;
                }
                part.extend_from_slice(&[*g, known, 0, low as u8, high as u8]);
                part.extend(points[low as usize..=high as usize].concat());
            }
            if out.len() + part.len() + 4 > MAX_APP {
                flags |= 0x04;
                break;
            }
            out.extend(part);
        }
        (flags, out)
    }

    /// `_dnp3_control`: a select (3), an operate (4), a direct operate (5, 6):
    /// (IIN2, the control blocks back, each with its status), and what moved.
    fn control(&mut self, function: u8, data: &[u8], sequence: u8) -> (u8, Vec<u8>, Vec<String>) {
        if data.len() < 5 || data[..2] != [0x0C, 0x01] || !matches!(data[2], 0x17 | 0x28) {
            return (if data.len() >= 3 { 0x02 } else { 0x04 }, vec![], vec![]);
        }
        let wide = if data[2] == 0x28 { 2 } else { 1 };
        let number = |b: &[u8]| b.iter().rev().fold(0usize, |n, b| n << 8 | usize::from(*b));
        let count = number(&data[3..3 + wide]);
        let (size, start) = (wide + 11, 3 + wide);
        if !(1..=BREAKERS).contains(&count) || data.len() != start + count * size {
            return (0x04, vec![], vec![]);
        }
        let now = self.clock.now();
        let held = self.selected.take();
        let chosen = held.is_some_and(|h| h.objects == data && now < h.until && h.sequence == sequence);
        let (mut out, mut good, mut moved) = (data[..start].to_vec(), true, Vec::new());
        for block in data[start..].chunks(size) {
            let point = number(&block[..wide]);
            // Trip or latch off opens, close or latch on closes.
            let to = match block[wide] {
                0x81 | 0x04 => Some(false),
                0x41 | 0x03 => Some(true),
                _ => None,
            };
            let mut status = 0;
            match (self.closed.get_mut(point), to) {
                (Some(_), Some(_)) if function == 4 && !chosen => status = 2,
                (Some(breaker), Some(to)) => {
                    if function != 3 {
                        *breaker = to;
                        self.operations = self.operations.wrapping_add(1);
                        moved.push(format!("breaker {point} {}", if to { "closed" } else { "open" }));
                    }
                }
                _ => status = 4,
            }
            good = good && status == 0;
            out.extend_from_slice(&block[..size - 1]);
            out.push(status);
        }
        if function == 3 && good {
            let until = now + SELECT_SECS;
            self.selected = Some(Select { objects: data.to_vec(), sequence: (sequence + 1) & 0x0F, until });
        }
        (if good { 0 } else { 0x04 }, out, moved)
    }

    /// `_dnp3_request`: the application answers to one request, the response
    /// and then any unsolicited, and what it was.
    fn request(&mut self, app: &[u8]) -> (Vec<Vec<u8>>, Answer) {
        let (sequence, function, data) = (app[0] & 0x0F, app[1], &app[2..]);
        let (mut flags, mut out, mut more) = (0, Vec::new(), Vec::new());
        let before = std::mem::take(&mut self.broadcast);
        let op = |what: &str| Answer::to(what, vec![]);
        let was = match function {
            0x01 => {
                (flags, out) = self.read(data);
                op("read")
            }
            0x02 => {
                match data {
                    [0x50, 0x01, 0x00, 0x07, 0x07, 0x00] => self.restarted = false,
                    // The time, which nothing here is stamped with.
                    [0x32, 0x01, 0x07, 0x01, time @ ..] if time.len() == 6 => {}
                    _ => flags = 0x02,
                }
                op("write")
            }
            0x03..=0x06 => {
                let moved;
                (flags, out, moved) = self.control(function, data, sequence);
                let was = op(["select", "operate", "direct operate", "direct operate, no answer"][usize::from(function) - 3]);
                if moved.is_empty() { was } else { was.changing(moved.join(", ")) }
            }
            0x0D | 0x0E => {
                self.restart();
                out = DELAY.to_vec();
                op(if function == 0x0D { "cold restart" } else { "warm restart" }).changing("restarted")
            }
            0x10 => op("initialize application"),
            0x11 | 0x12 => {
                self.running = function == 0x11;
                let (what, state) =
                    if self.running { ("start application", "running") } else { ("stop application", "stopped") };
                op(what).changing(format!("the application {state}"))
            }
            0x14 | 0x15 => {
                let on = function == 0x14;
                if on && !self.unsolicited {
                    let (_, values) = self.points(30).unwrap_or_default();
                    let report = |(n, v): (u8, Vec<u8>)| [&[0x20, 0x05, 0x17, 0x01, n][..], &v].concat();
                    more = (0..).zip(values).map(report).collect();
                }
                self.unsolicited = on;
                op(if on { "enable unsolicited" } else { "disable unsolicited" })
            }
            0x17 => {
                out = DELAY.to_vec();
                op("delay measurement")
            }
            0x18 => op("record current time"),
            _ => {
                flags = 0x01;
                op("a function it does not have, refused")
            }
        };
        let state = if self.restarted { 0x80 } else { 0 };
        let first = [&[0xC0 | sequence, 0x81, state | u8::from(before), flags][..], &out].concat();
        let count = more.len();
        // IIN1.2, class 2 events wait, until the last of them is out.
        let report = |(n, x): (usize, Vec<u8>)| {
            let wait = if n + 1 < count { 0x04 } else { 0 };
            [&[0xD0 | n as u8, 0x82, state | wait, 0][..], &x].concat()
        };
        let answers = std::iter::once(first).chain(more.into_iter().enumerate().map(report)).collect();
        (answers, was)
    }
}

/// The bytes a link frame of this length octet takes, checksums and all.
fn whole(length: u8) -> usize {
    let user = usize::from(length) - 5;
    10 + user + 2 * user.div_ceil(16)
}

impl Engine for Outstation {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let Some(head) = buf.get(..10) else {
            return Ok(None);
        };
        if head[..2] != [0x05, 0x64] || head[2] < 5 || dnp3_crc(&head[..8]) != head[8..] {
            return Err("not a DNP3 frame".to_string());
        }
        Ok(Some(whole(head[2])).filter(|n| buf.len() >= *n))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.frames += 1;
        if self.frames > MAX_FRAMES {
            return Answer::default().closing(format!("{MAX_FRAMES} frames"));
        }
        let (head, body) = message.split_at(10);
        let mut user = Vec::new();
        for block in body.chunks(18) {
            let (data, crc) = block.split_at(block.len().saturating_sub(2));
            if dnp3_crc(data) != crc {
                return Answer::default();
            }
            user.extend_from_slice(data);
        }
        let control = head[3];
        let (to, sender) = (u16::from_le_bytes([head[4], head[5]]), u16::from_le_bytes([head[6], head[7]]));
        let everyone = to >= 0xFFFD;
        // No master's request, or another station's.
        if control & 0xC0 != 0xC0 || !(everyone || to == ADDRESS) {
            return Answer::default();
        }
        let link = control & 0x0F;
        let mut out = Vec::new();
        if matches!(link, 0 | 2 | 3 | 9) && !everyone {
            out.push(frame(if link == 9 { 0x0B } else { 0x00 }, sender, &[]));
        }
        // One transport segment, one application fragment, no confirmation.
        let asked = matches!(link, 3 | 4)
            && matches!(user[..], [transport, control, function, ..]
                if transport & 0xC0 == 0xC0 && control & 0xC0 == 0xC0 && !matches!(function, 0x00 | 0x81 | 0x82));
        if !asked {
            let op = (!out.is_empty()).then(|| "a link request".to_string());
            return Answer { op, out, ..Answer::default() };
        }
        let (answers, was) = self.request(&user[1..]);
        if everyone {
            self.broadcast = true;
            return Answer { op: was.op.map(|op| format!("{op}, broadcast")), out, ..was };
        }
        if user[2] != 0x06 {
            let mut said = Vec::new();
            for app in answers {
                said.extend(frame(0x44, sender, &[&[0xC0 | self.seq][..], &app].concat()));
                self.seq = (self.seq + 1) & 0x3F;
            }
            out.push(said);
        }
        Answer { out, ..was }
    }

    fn patience(&self) -> Duration {
        if self.frames == 0 {
            CONNECT_IDLE
        } else {
            IDLE
        }
    }
}
