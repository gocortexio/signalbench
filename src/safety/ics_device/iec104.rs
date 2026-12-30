// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's IEC 60870-5-104 station: the sinkhole's RTU560 on
//! port 2404 (sinkhole_responder.py, `_IecSession` and the
//! `_iec_*` functions), ported function for function, so every reply is the
//! responder's byte for byte (tests/fixtures/sinkhole_iec104.txt).  One `Rtu`
//! per connection, with its own switches, select and clock.
//!
//! Stations 1 and 2, and the points the published malware switches: double
//! commands 1250-1265 and 1101-1108 (Industroyer2), single commands 34-384 in
//! steps of 50 (LIGHTWORK) and 10, 11, 13, 14, 15 (Industroyer's search, in
//! which 12 does not exist), which want a select before the execute.  At a
//! connection's start every breaker is ON and every single output OFF.

use super::engine::{Answer, Engine};
use super::{wave, Clock};
use chrono::{DateTime, Datelike, TimeZone, Timelike, Utc};
use std::collections::BTreeMap;
use std::time::Duration;

const CONNECT_IDLE: Duration = Duration::from_secs(10);
const T1: Duration = Duration::from_secs(15);
const T3: Duration = Duration::from_secs(20);
/// I-frames sent and not yet acknowledged, and ASDUs waiting behind them.
const K: u16 = 12;
const MAX_QUEUE: usize = 48;
/// A select stands this long.
const SELECT_SECS: f64 = 30.0;
const BROADCAST: u16 = 0xFFFF;
const MEASURED: u32 = 2001;
const SUPERVISION: u32 = 1;
const SINGLE: u8 = 45;
const DOUBLE: u8 = 46;

/// The command type (45, 46) of a point, if the station has it.
fn point(station: u16, ioa: u32) -> Option<u8> {
    match (station, ioa) {
        (1, 10 | 11 | 13 | 14 | 15) => Some(SINGLE),
        (1, 34..=384) if ioa % 50 == 34 => Some(SINGLE),
        (1, 1250..=1265) | (2, 1101..=1108) => Some(DOUBLE),
        _ => None,
    }
}

/// The station's points of one command type, in order.
fn points(station: u16, kind: u8) -> Vec<u32> {
    (1..2000).filter(|ioa| point(station, *ioa) == Some(kind)).collect()
}

/// Whether the output must be selected before it is executed.
fn select_first(station: u16, ioa: u32) -> bool {
    station == 1 && ioa <= 15
}

/// The substation at the UTC time `t` with this share of its breakers closed
/// (`_grid_now`): busbar kV, amperes, MW, Mvar, Hz.
pub(crate) fn grid(t: f64, closed: f64) -> [f64; 5] {
    let demand = (14.0 + 5.0 * wave(t + 21600.0, 86400.0) + 0.6 * wave(t, 53.0) + 0.2 * wave(t, 7.1)) * closed;
    let volts = 20.4 + 0.15 * wave(t, 311.0) + 0.02 * wave(t, 11.0);
    let var = demand * 0.31;
    let amps = 1000.0 * (demand * demand + var * var).sqrt() / (1.7320508 * volts);
    [volts, amps, demand, var, 50.0 + 0.02 * wave(t, 37.0) + 0.005 * wave(t, 2.3)]
}

/// The UTC time `t` as a CP56Time2a.
fn cp56(t: f64) -> [u8; 7] {
    let at: DateTime<Utc> = Utc.timestamp_opt(t.floor() as i64, 0).single().unwrap_or_default();
    let ms = (at.second() * 1000 + ((t - t.floor()) * 1000.0) as u32) as u16;
    let [low, high] = ms.to_le_bytes();
    let day = at.day() as u8 | (at.weekday().number_from_monday() as u8) << 5;
    [low, high, at.minute() as u8, at.hour() as u8, day, at.month() as u8, (at.year() % 100) as u8]
}

/// The time of a CP56Time2a as UTC; None when it is no time.
fn cp56_read(b: &[u8]) -> Option<f64> {
    let [low, high, minute, hour, day, month, year] = *<&[u8; 7]>::try_from(b).ok()?;
    let ms = u32::from(u16::from_le_bytes([low, high]));
    if minute & 0x80 != 0 || ms > 59_999 || year & 0x7F > 99 {
        return None;
    }
    let (hour, minute) = (u32::from(hour & 0x1F), u32::from(minute & 0x3F));
    // As the responder's timegm: a 31 February is the 2nd or 3rd of March.
    let (day, month) = (u32::from(day & 0x1F), u32::from(month & 0x0F));
    if !(1..=31).contains(&day) || hour > 23 || minute > 59 {
        return None;
    }
    let first = Utc.with_ymd_and_hms(2000 + i32::from(year & 0x7F), month, 1, hour, minute, 0).single()?;
    Some(first.timestamp() as f64 + f64::from(day - 1) * 86_400.0 + f64::from(ms) / 1000.0)
}

/// An ASDU of (object address, value) items, originator address 0.
fn asdu(kind: u8, cause: u8, station: u16, items: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut a = vec![kind, items.len() as u8, cause, 0];
    a.extend_from_slice(&station.to_le_bytes());
    for (ioa, value) in items {
        a.extend_from_slice(&ioa.to_le_bytes()[..3]);
        a.extend_from_slice(value);
    }
    a
}

/// `a` with the cause `cause`.
fn reply(a: &[u8], cause: u8) -> Vec<u8> {
    let mut r = a.to_vec();
    r[2] = cause;
    r
}

struct Select {
    station: u16,
    ioa: u32,
    kind: u8,
    order: u8,
    until: f64,
}

/// One connection's RTU.
pub(crate) struct Rtu {
    clock: Clock,
    started: bool,
    talked: bool,
    testing: bool,
    ns: u16,
    nr: u16,
    acked: u16,
    /// ASDUs waiting for an acknowledgement.
    out: Vec<Vec<u8>>,
    /// The points it moved, and to what: configured ones only.
    moved: BTreeMap<(u16, u32), bool>,
    selected: Option<Select>,
    /// What the clock synchronisation set it off by.
    offset: f64,
}

impl Rtu {
    pub fn new(clock: Clock) -> Rtu {
        Rtu {
            clock,
            started: false,
            talked: false,
            testing: false,
            ns: 0,
            nr: 0,
            acked: 0,
            out: Vec::new(),
            moved: BTreeMap::new(),
            selected: None,
            offset: 0.0,
        }
    }

    fn on(&self, station: u16, ioa: u32) -> bool {
        self.moved.get(&(station, ioa)).copied().unwrap_or_else(|| point(station, ioa) == Some(DOUBLE))
    }

    /// `_iec_interrogated`: confirmed, the points, the measured values, the
    /// supervision word, terminated.
    fn interrogated(&self, station: u16, origin: u8) -> Vec<Vec<u8>> {
        let whole = |cause: u8| {
            let [low, high] = station.to_le_bytes();
            vec![100, 1, cause, origin, low, high, 0, 0, 0, 20]
        };
        let mut out = vec![whole(7)];
        for (command, kind, on, off) in [(DOUBLE, 3, 2, 1), (SINGLE, 1, 1, 0)] {
            let items: Vec<(u32, Vec<u8>)> = points(station, command)
                .into_iter()
                .map(|ioa| (ioa, vec![if self.on(station, ioa) { on } else { off }]))
                .collect();
            if !items.is_empty() {
                out.push(asdu(kind, 20, station, &items));
            }
        }
        let breakers = points(station, DOUBLE);
        let closed = breakers.iter().filter(|ioa| self.on(station, **ioa)).count() as f64 / breakers.len() as f64;
        let values = grid(self.clock.now() + 900.0 * f64::from(station), closed);
        let measured: Vec<(u32, Vec<u8>)> = (MEASURED..)
            .zip(values)
            .map(|(ioa, v)| (ioa, [&(v as f32).to_le_bytes()[..], &[0]].concat()))
            .collect();
        out.push(asdu(13, 20, station, &measured));
        // Bit 0 running, 1 and 2 both supplies present, 3 the clock was set.
        let state = if self.offset != 0.0 { 0x0F } else { 0x07 };
        out.push(asdu(7, 20, station, &[(SUPERVISION, vec![state, 0, 0, 0, 0])]));
        out.push(whole(10));
        out
    }

    /// `_iec_command`: a single or double command to a point the station has.
    fn command(&mut self, a: &[u8], station: u16, ioa: u32) -> (Vec<Vec<u8>>, Answer) {
        let (kind, cause, order, test) = (a[0], a[2] & 0x3F, a[9], a[2] & 0x80);
        let now = self.clock.now();
        let name = if kind == DOUBLE { "double command" } else { "single command" };
        let answer = |what: &str| Answer::to(format!("{name}, {what}"), vec![]);
        let chosen = self.selected.as_ref().is_some_and(|s| {
            (s.station, s.ioa, s.kind, s.order) == (station, ioa, kind, order & 0x7F) && now < s.until
        });
        if cause == 8 {
            if chosen {
                self.selected = None;
            }
            return (vec![reply(a, if chosen { 9 } else { 0x49 } | test)], answer("given up"));
        }
        let position = if kind == DOUBLE { order & 3 } else { 1 + (order & 1) };
        if !(1..=2).contains(&position) {
            return (vec![reply(a, 0x47 | test)], answer("refused"));
        }
        if order & 0x80 != 0 {
            self.selected = Some(Select { station, ioa, kind, order: order & 0x7F, until: now + SELECT_SECS });
            return (vec![reply(a, 7 | test)], answer("select"));
        }
        if select_first(station, ioa) && !chosen {
            return (vec![reply(a, 0x47 | test)], answer("refused"));
        }
        self.selected = None;
        let on = position == 2;
        let moves = on != self.on(station, ioa);
        let mut out = vec![reply(a, 7 | test)];
        let mut answer = answer("execute");
        if test == 0 {
            self.moved.insert((station, ioa), on);
            answer = answer.changing(format!("station {station} output {ioa} {}", if on { "ON" } else { "OFF" }));
            if moves {
                // Return information: type 31 for a double point, 30 a single.
                let (point, value) = if kind == DOUBLE { (31, position) } else { (30, u8::from(on)) };
                let mut item = vec![value];
                item.extend_from_slice(&cp56(now + self.offset));
                out.push(asdu(point, 11, station, &[(ioa, item)]));
            }
        }
        out.push(reply(a, 10 | test));
        (out, answer)
    }

    /// `_iec_request`: the ASDUs that answer one, and what it was; None for
    /// one that is malformed.
    fn request(&mut self, a: &[u8]) -> Option<(Vec<Vec<u8>>, Answer)> {
        if a.len() < 9 {
            return None;
        }
        let (kind, cause, test) = (a[0], a[2] & 0x3F, a[2] & 0x80);
        let station = u16::from_le_bytes([a[4], a[5]]);
        let ioa = u32::from_le_bytes([a[6], a[7], a[8], 0]);
        let refused = |what: u8| {
            let known = matches!(kind, SINGLE | DOUBLE | 100 | 103);
            let op = if known { format!("type {kind}, refused") } else { "an unknown type, refused".to_string() };
            Some((vec![reply(a, what | 0x40 | test)], Answer::to(op, vec![])))
        };
        let size = match kind {
            SINGLE | DOUBLE | 100 => 10,
            103 => 16,
            _ => return refused(44),
        };
        if a[1] != 1 || a.len() != size {
            return None;
        }
        if !matches!(cause, 6 | 8) {
            return refused(45);
        }
        let everyone = station == BROADCAST;
        if !matches!(station, 1 | 2) && !(everyone && kind > DOUBLE) {
            return refused(46);
        }
        if matches!(kind, SINGLE | DOUBLE) {
            if point(station, ioa) != Some(kind) {
                return refused(47);
            }
            return Some(self.command(a, station, ioa));
        }
        if ioa != 0 {
            return refused(47);
        }
        let stations: Vec<u16> = if everyone { vec![1, 2] } else { vec![station] };
        if kind == 100 {
            if cause == 8 || a[9] != 20 {
                return refused(if cause == 8 { 9 } else { 7 });
            }
            let op = if everyone { "interrogation of every station" } else { "interrogation of a station" };
            let out = stations.iter().flat_map(|n| self.interrogated(*n, a[3])).collect();
            return Some((out, Answer::to(op, vec![])));
        }
        let when = match cp56_read(&a[9..16]) {
            Some(when) if cause == 6 => when,
            _ => return refused(if cause == 8 { 9 } else { 7 }),
        };
        self.offset = when - self.clock.now();
        let out = stations
            .iter()
            .map(|n| [&[103, 1, 7 | test, a[3]], &n.to_le_bytes()[..], &a[6..]].concat())
            .collect();
        Some((out, Answer::to("clock synchronisation", vec![]).changing("the clock set")))
    }

    /// `_iec_acknowledged`: the client's N(R); false for what was never sent.
    /// One past the last is all of it: Industroyer's own count.
    fn acknowledged(&mut self, nr: u16) -> bool {
        let waiting = self.ns.wrapping_sub(self.acked) & 0x7FFF;
        let more = nr.wrapping_sub(self.acked) & 0x7FFF;
        if more > waiting + 1 {
            return false;
        }
        self.acked = (self.acked + more.min(waiting)) & 0x7FFF;
        true
    }

    /// `_iec_frames`: what may go now, in one write; an S-frame when an
    /// I-frame is to be acknowledged and none may go.
    fn frames(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while !self.out.is_empty() && self.ns.wrapping_sub(self.acked) & 0x7FFF < K {
            let a = self.out.remove(0);
            out.extend_from_slice(&[0x68, 4 + a.len() as u8]);
            out.extend_from_slice(&(self.ns << 1).to_le_bytes());
            out.extend_from_slice(&(self.nr << 1).to_le_bytes());
            out.extend_from_slice(&a);
            self.ns = (self.ns + 1) & 0x7FFF;
        }
        if out.is_empty() {
            out.extend_from_slice(&[0x68, 4, 1, 0]);
            out.extend_from_slice(&(self.nr << 1).to_le_bytes());
        }
        out
    }
}

/// An answer that only closes the connection.
fn close(why: &str) -> Answer {
    Answer::default().closing(why)
}

impl Engine for Rtu {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        match *buf {
            [head, ..] if head != 0x68 => Err("not an IEC 104 APDU".to_string()),
            [_, n, ..] if !(4..=253).contains(&n) => Err("not an IEC 104 APDU".to_string()),
            [_, n, ..] if buf.len() >= 2 + usize::from(n) => Ok(Some(2 + usize::from(n))),
            _ => Ok(None),
        }
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.talked = true;
        self.testing = false;
        let apdu = &message[2..];
        if apdu[0] & 3 == 3 {
            if apdu.len() != 4 {
                return close("malformed U-frame");
            }
            let (op, confirmed) = match apdu[0] {
                0x43 => ("TESTFR", 0x83),
                0x07 => ("STARTDT", 0x0B),
                0x13 => ("STOPDT", 0x23),
                // A confirmation: the TESTFR's.
                _ => return Answer::default(),
            };
            if confirmed != 0x83 {
                self.started = confirmed == 0x0B;
            }
            return Answer::to(op, vec![vec![0x68, 4, confirmed, 0, 0, 0]]);
        }
        if !self.acknowledged(u16::from_le_bytes([apdu[2], apdu[3]]) >> 1) {
            return close("N(R) past what was sent");
        }
        if apdu[0] & 1 == 1 {
            let out = if !self.out.is_empty() && self.started { vec![self.frames()] } else { vec![] };
            return Answer { out, ..Answer::default() };
        }
        if !self.started {
            return close("I-frame before STARTDT");
        }
        if u16::from_le_bytes([apdu[0], apdu[1]]) >> 1 != self.nr {
            return close("N(S) out of sequence");
        }
        self.nr = (self.nr + 1) & 0x7FFF;
        let Some((replies, answer)) = self.request(&apdu[4..]) else {
            return close("malformed ASDU");
        };
        self.out.extend(replies);
        if self.out.len() > MAX_QUEUE {
            return close("nothing acknowledged");
        }
        Answer { out: vec![self.frames()], ..answer }
    }

    fn patience(&self) -> Duration {
        match (self.talked, self.testing) {
            (false, _) => CONNECT_IDLE,
            (true, true) => T1,
            (true, false) => T3,
        }
    }

    /// t3 without a word: the station tests the connection; t1 later it closes.
    fn silence(&mut self) -> Option<Vec<u8>> {
        if !self.talked || self.testing {
            return None;
        }
        self.testing = true;
        Some(vec![0x68, 4, 0x43, 0, 0, 0])
    }
}
