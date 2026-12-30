// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's Unitronics controller: the sinkhole's Vision
//! V570-57-T20B on port 20256 (sinkhole_responder.py,
//! `_PcomSession` and the `_pcom_*` functions), ported function for function,
//! so every reply is the responder's byte for byte
//! (tests/fixtures/sinkhole_pcom.txt).  One `Vision` per connection.
//!
//! In ASCII its identity, its unit number, its clock, the operands of `AREAS`
//! read and written, stop, run, reset and initialise; in binary its name and
//! operands read.  It says nothing to a wrong checksum, another unit's number
//! or a command, operand or count it has not, as a serial slave does.

use super::engine::{Answer, Engine};
use super::enip::water;
use super::Clock;
use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};
use std::collections::BTreeMap;
use std::time::Duration;

const CONNECT_IDLE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
const MAX_MESSAGES: u32 = 2000;
/// The longest message, either way.
const MAX: usize = 500;
/// Model, hardware, operating system, boot.
const IDENTITY: &[u8] = b"57T2  A00400965B00300101";
const NAME: &[u8] = b"SIGNALBENCH_WP1";
const UNIQUE: i64 = 0x0B7C_41D9;

/// Operands of one kind.
struct Area {
    /// The ASCII command that reads them, and the one that writes them.
    read: &'static str,
    write: &'static str,
    name: &'static str,
    count: usize,
    /// Bytes each; 1 is a bit.
    size: usize,
    /// The binary command's type.
    kind: u8,
}

const fn area(read: &'static str, write: &'static str, name: &'static str, count: usize, size: usize, kind: u8) -> Area {
    Area { read, write, name, count, size, kind }
}

const AREAS: [Area; 17] = [
    area("RB", "SB", "MB", 8192, 1, 1),
    area("GS", "SS", "SB", 512, 1, 2),
    area("RW", "SW", "MI", 4096, 2, 3),
    area("GF", "SF", "SI", 512, 2, 4),
    area("RNL", "SNL", "ML", 512, 4, 5),
    area("RNH", "SNH", "SL", 56, 4, 6),
    area("RNF", "SNF", "MF", 64, 4, 7),
    area("RE", "", "I", 544, 1, 9),
    area("RA", "SA", "O", 544, 1, 10),
    area("RT", "", "T", 384, 1, 11),
    area("RM", "", "C", 32, 1, 12),
    area("RND", "SND", "DW", 256, 4, 16),
    area("RNJ", "SNJ", "SDW", 64, 4, 17),
    area("GX", "", "C current", 32, 2, 18),
    area("GY", "", "C preset", 32, 2, 19),
    area("GT", "", "T current", 384, 4, 20),
    area("GP", "", "T preset", 384, 4, 21),
];

/// `-sum(bytes)`, 16 bits, little-endian: a binary message's checksum.
fn negated(bytes: &[u8]) -> [u8; 2] {
    let sum: u32 = bytes.iter().map(|b| u32::from(*b)).sum();
    (sum.wrapping_neg() as u16).to_le_bytes()
}

/// The sum of an ASCII message, two hex digits.
fn summed(bytes: &[u8]) -> String {
    format!("{:02X}", bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)))
}

fn hex_number(digits: &[u8]) -> usize {
    digits.iter().fold(0, |n, d| n << 4 | (*d as char).to_digit(16).unwrap_or(0) as usize)
}

/// `_pcom_frame`: a binary message from the controller.
fn frame(command: u8, detail: [u8; 6], data: &[u8]) -> Vec<u8> {
    let mut out = [&b"/_OPLC\xfe\x00\x01\x00\x00\x00"[..], &[command, 0], &detail].concat();
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&negated(&out));
    out.extend_from_slice(data);
    out.extend_from_slice(&negated(data));
    out.push(b'\\');
    out
}

/// One connection's controller.
pub(crate) struct Vision {
    clock: Clock,
    /// Since when it is stopped.
    stopped: Option<f64>,
    /// Its clock's offset from the time.
    offset: f64,
    /// Initialised: every operand 0 but the system's and the inputs.
    cleared: bool,
    /// Of each area written (its place in `AREAS`), the values and then one
    /// octet an operand, 1 where it was written.
    images: BTreeMap<usize, Vec<u8>>,
    messages: u32,
}

impl Vision {
    pub fn new(clock: Clock) -> Vision {
        Vision { clock, stopped: None, offset: 0.0, cleared: false, images: BTreeMap::new(), messages: 0 }
    }

    /// `_pcom_plant`: what the station's program has in the operand at `at` of
    /// the area read with `read`.
    fn program(&self, read: &str, at: usize) -> i64 {
        if self.cleared && !matches!(read, "GS" | "GF" | "RNJ" | "RE") {
            return 0;
        }
        let t = self.stopped.unwrap_or_else(|| self.clock.now());
        let now = water(t);
        let time = DateTime::from_timestamp(t.floor() as i64, 0).unwrap_or_default();
        let speed = |running: bool| if running { (10.0 * now.speed) as i64 } else { 0 };
        match (read, at) {
            ("RB", 0) | ("RE", 0) | ("GS", 1) => 1,
            ("RB", 1) | ("RA", 0) => i64::from(now.pumps[0]),
            ("RB", 2) | ("RA", 1) => i64::from(now.pumps[1]),
            ("RB", 10) => i64::from(now.level > 90.0),
            ("RB", 11) => i64::from(now.level < 30.0),
            ("GS", 3) => (t as i64).rem_euclid(2),
            ("RW", 0) => t as i64 & 0x7FFF,
            ("RW", 1) => (10.0 * now.level) as i64,
            ("RW", 2) => (100.0 * now.pressure) as i64,
            ("RW", 3) => (10.0 * now.flow) as i64,
            ("RW", 4) => speed(now.pumps[0]),
            ("RW", 5) => speed(now.pumps[1]),
            ("RW", 6) => (100.0 * now.chlorine) as i64,
            ("RW", 7) => (10.0 * now.temp) as i64,
            ("RW", 8) => 900,
            ("RW", 9) => 300,
            ("RW", 10) => 480,
            // The scan's time, ms.
            ("GF", 0) => 4,
            ("GF", 30) => i64::from(time.second()),
            ("GF", 31) => i64::from(100 * time.hour() + time.minute()),
            ("RNJ", 9) => UNIQUE,
            _ => 0,
        }
    }

    /// `_pcom_values`: operands of the area `of`, each as its big-endian bytes.
    fn values(&self, of: usize, addresses: impl Iterator<Item = usize>) -> Vec<Vec<u8>> {
        let Area { read, count, size, .. } = AREAS[of];
        let image = self.images.get(&of);
        let one = |a: usize| match image {
            Some(image) if image[count * size + a] != 0 => image[a * size..(a + 1) * size].to_vec(),
            _ => self.program(read, a).to_be_bytes()[8 - size..].to_vec(),
        };
        addresses.map(one).collect()
    }

    /// `_pcom_operands`: an ASCII read or write of operands: the answer's data
    /// and what it was, or None.
    fn operands(&mut self, command: &str) -> Option<(Vec<u8>, Answer)> {
        let of = AREAS.iter().position(|area| {
            let named = |code: &str| {
                !code.is_empty() && command.starts_with(code) && (code.len() == 3 || command.as_bytes()[1] != b'N')
            };
            named(area.read) || named(area.write)
        })?;
        let Area { read, name, count, size, .. } = AREAS[of];
        let rest = &command.as_bytes()[read.len()..];
        if rest.len() < 6 || !rest.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let (first, n, values) = (hex_number(&rest[..4]), hex_number(&rest[4..6]), &rest[6..]);
        let digits = if size == 1 { 1 } else { 2 * size };
        if n == 0 || first + n > count || 8 + n * digits > MAX {
            return None;
        }
        // A float's low word goes first.
        let turned = |v: &[u8]| if read == "RNF" { [&v[2..], &v[..2]].concat() } else { v.to_vec() };
        if command.starts_with(read) {
            if !values.is_empty() {
                return None;
            }
            let text = |v: Vec<u8>| {
                if size == 1 { v[0].to_string() } else { hex::encode_upper(turned(&v)) }
            };
            let got: String = self.values(of, first..first + n).into_iter().map(text).collect();
            return Some((got.into_bytes(), Answer::to(format!("read {name}"), vec![])));
        }
        if values.len() != n * digits || size == 1 && !values.iter().all(|v| matches!(v, b'0' | b'1')) {
            return None;
        }
        let data: Vec<u8> = if size == 1 {
            values.iter().map(|v| v - b'0').collect()
        } else {
            hex::decode(values).ok()?.chunks(size).flat_map(turned).collect()
        };
        let image = self.images.entry(of).or_insert_with(|| vec![0; count * (size + 1)]);
        image[first * size..(first + n) * size].copy_from_slice(&data);
        image[count * size + first..count * size + first + n].fill(1);
        let change = format!("{n} {name} written at {first}");
        Some((vec![], Answer::to(format!("write {name}"), vec![]).changing(change)))
    }

    /// `SC<ssmmhhwddmmyy>`: the time it sets, or None.
    fn time_of(command: &str) -> Option<DateTime<Utc>> {
        let digits = command.strip_prefix("SC").filter(|d| d.len() == 14 && d.bytes().all(|b| b.is_ascii_digit()))?;
        let two = |at: usize| digits.as_bytes()[at..at + 2].iter().fold(0u32, |n, d| 10 * n + u32::from(d - b'0'));
        let day = NaiveDate::from_ymd_opt(2000 + two(12) as i32, two(10), two(8))?;
        Some(day.and_hms_opt(two(4), two(2), two(0))?.and_utc())
    }

    /// `_pcom_ascii`: the answer to one ASCII message; None is not answered.
    fn ascii(&mut self, body: &[u8]) -> Option<(Vec<u8>, Answer)> {
        let text = std::str::from_utf8(body).ok().filter(|t| t.is_ascii() && t.len() >= 8)?;
        let (sent, end) = text.split_at(text.len() - 3);
        let said = end.strip_suffix('\r')?.to_ascii_uppercase();
        let command = sent.strip_prefix("/00")?;
        if said != summed(&body[1..body.len() - 3]) {
            return None;
        }
        let op = |what: &str| Answer::to(what, vec![]);
        let (data, was) = match command {
            "ID" => (IDENTITY.to_vec(), op("identity (ID)")),
            "UG" => (b"00".to_vec(), op("unit number (UG)")),
            "RC" => {
                let now = DateTime::from_timestamp((self.clock.now() + self.offset).floor() as i64, 0)?;
                let day = now.weekday().number_from_sunday();
                (format!("{}{day:02}{}", now.format("%S%M%H"), now.format("%d%m%y")).into_bytes(), op("read the clock"))
            }
            "CCS" => {
                self.stopped = self.stopped.or_else(|| Some(self.clock.now()));
                (vec![], op("stop (CCS)").changing("stopped"))
            }
            "CCR" | "CCE" | "CCI" => {
                self.stopped = None;
                let was = match command {
                    "CCR" => op("run (CCR)").changing("running"),
                    "CCE" => op("reset (CCE)").changing("reset"),
                    _ => {
                        self.images.clear();
                        self.cleared = true;
                        op("initialise (CCI)").changing("initialised")
                    }
                };
                (vec![], was)
            }
            _ => match Vision::time_of(command) {
                Some(time) => {
                    self.offset = time.timestamp() as f64 - self.clock.now();
                    (vec![], op("set the clock").changing("clock set"))
                }
                None => self.operands(command)?,
            },
        };
        let text = [&body[1..5], &data].concat();
        Some(([&b"/A"[..], &text, summed(&text).as_bytes(), b"\r"].concat(), was))
    }

    /// `_pcom_read_operands`: the values the binary command 0x4D asks for in
    /// `count` requests, or None.
    fn read_operands(&self, count: u16, mut data: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for _ in 0..count {
            let [low, high, kind, 0xFF, rest @ ..] = data else {
                return None;
            };
            let (n, in_a_row) = (usize::from(u16::from_le_bytes([*low, *high])), kind & 0x80 != 0);
            let of = AREAS.iter().position(|area| area.kind == kind & 0x7F)?;
            if !(1..=8 * MAX).contains(&n) {
                return None;
            }
            let (listed, rest) = rest.split_at_checked(if in_a_row { 2 } else { 2 * n })?;
            data = rest;
            let mut addresses: Vec<usize> =
                listed.chunks(2).map(|a| usize::from(u16::from_le_bytes([a[0], a[1]]))).collect();
            if in_a_row {
                addresses = (addresses[0]..addresses[0] + n).collect();
            }
            let Area { read, count, size, .. } = AREAS[of];
            let takes = if size == 1 { n.div_ceil(16) * 2 } else { n * size };
            if addresses.iter().any(|a| *a >= count) || 27 + out.len() + takes > MAX {
                return None;
            }
            let got = self.values(of, addresses.into_iter());
            if size == 1 {
                let mut bits = vec![0u8; takes];
                for (i, v) in got.iter().enumerate() {
                    bits[i >> 3] |= v[0] << (i & 7);
                }
                out.extend(bits);
            } else {
                for v in got {
                    // Low byte first; of a float the high word before the low.
                    out.extend(if read == "RNF" { vec![v[1], v[0], v[3], v[2]] } else { v.into_iter().rev().collect() });
                }
            }
        }
        data.is_empty().then_some(out)
    }

    /// `_pcom_binary`: the answer to one binary message; None is not answered.
    fn binary(&self, body: &[u8]) -> Option<(Vec<u8>, Answer)> {
        if body.len() < 27 || !body.starts_with(b"/_OPLC\x00\xfe") || !body.ends_with(b"\\") {
            return None;
        }
        let data = &body[24..body.len() - 3];
        if usize::from(u16::from_le_bytes([body[20], body[21]])) != data.len()
            || body[22..24] != negated(&body[..22])
            || body[body.len() - 3..body.len() - 1] != negated(data)
        {
            return None;
        }
        let op = |what: &str| Answer::to(what, vec![]);
        if body[12] == 0x0C {
            return Some((frame(0x8C, [0; 6], NAME), op("the controller's name")));
        }
        let asked = if body[12] == 0x4D {
            self.read_operands(u16::from_le_bytes([body[18], body[19]]), data)
        } else {
            None
        };
        Some(match asked {
            Some(data) => (frame(0xCD, [0, 0, 0, 0, body[18], body[19]], &data), op("read operands (binary)")),
            None => (frame(0xFF, [0; 6], &[]), op("a binary command it does not have, refused")),
        })
    }
}

impl Engine for Vision {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let Some(head) = buf.get(..6) else {
            return Ok(None);
        };
        let size = usize::from(u16::from_le_bytes([head[4], head[5]]));
        if !matches!(head[2], 0x65 | 0x66) || head[3] != 0 || !(8..=MAX).contains(&size) {
            return Err("not a PCOM/TCP header".to_string());
        }
        Ok(Some(6 + size).filter(|n| buf.len() >= *n))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.messages += 1;
        if self.messages > MAX_MESSAGES {
            return Answer::default().closing(format!("{MAX_MESSAGES} messages"));
        }
        let (head, body) = message.split_at(6);
        let answered = if head[2] == 0x65 { self.ascii(body) } else { self.binary(body) };
        let Some((reply, was)) = answered else {
            return Answer::default();
        };
        let mut out = head[..4].to_vec();
        out.extend_from_slice(&(reply.len() as u16).to_le_bytes());
        out.extend(reply);
        Answer { out: vec![out], ..was }
    }

    fn patience(&self) -> Duration {
        if self.messages == 0 {
            CONNECT_IDLE
        } else {
            IDLE
        }
    }
}
