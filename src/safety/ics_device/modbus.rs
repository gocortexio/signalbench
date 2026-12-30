// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's Modicon M580: the sinkhole's Modbus/TCP and UMAS
//! server (sinkhole_responder.py, `_MBSession` and the `_mb_*`
//! functions), ported function for function so that every reply is the
//! responder's byte for byte (src/safety/ics_device/goldens.rs).  Pure: one
//! `M580` per connection, request PDUs in, reply PDUs out; the network part
//! is in `super`.
//!
//! The identity is the sinkhole's: Schneider Electric BME P58 2040, firmware
//! v2.7, READ_ID naming the M580 then a BMX P34 2020, project "Project"
//! (Unity Pro V13.1, workstation OPS-ENG-02), CRCs 42fee10b / 55bbfd29; the
//! plant a water station's, a function of the time alone.  Behind unit 254 a
//! heating controller has registers of its own, 53248 to 54399 (`heating`).

use super::{py_floordiv, py_mod, wave, Clock};
use std::time::Duration;

/// Idle time, as the responder's (a scanner's trailing read gets an EOF).
pub const IDLE: Duration = Duration::from_secs(2);
pub const MAX_REQUESTS: u32 = 2000;
pub const MAX_LEN: usize = 254;
pub const MAX_UMAS_LEN: usize = 1022;
const BITS: usize = 512;
const WORDS: usize = 1024;
const UMAS_BLOCK_MAX: usize = 0x3F6;
/// The heating controller: its unit, and its registers.
const HEAT_UNIT: u8 = 254;
const HEAT_FIRST: usize = 53248;
const HEAT_WORDS: usize = 1152;

const VENDOR: &[u8] = b"Schneider Electric  ";
const PRODUCT: &[u8] = b"BME P58 2040";
const REVISION: &[u8] = b"v2.7";
const UMAS_ALSO: &[u8] = b"BMX P34 2020";
const UMAS_MODEL: &[u8] = b"BME P58 2040";
const CRC_A: &str = "42fee10b";
const CRC_B: &str = "55bbfd29";
const HASH: &str = "7da6ffdb485194751d01585a421271ca2480df183d8b4242904a7b8722106623";
const BUILD: &str = "0508000071000300";
const BUILT: &str = "0329160e030ae207";
const LOADED: &str = "0305130e030ae207";
const PROJECT: &[u8] = b"Project";
const UNITY: &[u8] = b"V13.1";
const STATION: &[u8] = b"OPS-ENG-02";

fn h(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(clean).expect("a hex table of the M580")
}

fn prefixed(name: &[u8]) -> String {
    let mut v = vec![name.len() as u8];
    v.extend_from_slice(name);
    hex::encode(v)
}

/// The UMAS answers that do not depend on the connection (`_mb_umas_tables`):
/// each is what follows `5A <key>`.
#[derive(Debug)]
pub struct Umas {
    init: Vec<u8>,
    id: Vec<u8>,
    proj00: Vec<u8>,
    proj01: Vec<u8>,
    proj04: Vec<u8>,
    plc: Vec<u8>,
    card: Vec<u8>,
    monitor_0b: Vec<u8>,
    monitor_07: Vec<u8>,
    check_01: Vec<u8>,
    check_07: Vec<u8>,
    blk13: Vec<u8>,
    blk14: Vec<u8>,
}

impl Umas {
    pub fn new() -> Umas {
        let model = prefixed(UMAS_MODEL);
        let also = prefixed(UMAS_ALSO);
        let mut proj04 = h(concat!(
            "fe098000000000002a0004000000a800000000002b00",
            "500000000002000000002a00840000000004000000002b",
            "00a00100000001000000002c"
        ));
        proj04.extend_from_slice(&[0u8; 53]);
        let blk13 = h(&format!(
            "0001000100000000000000000000000000000000{b}00{b}00{d}{d}06010c14\
             01010101010000000800000000003f00000000000000ff00080000000000ff{a}\
             {c}00000000{c}{c}030000000000000000000000c800000000000000a300000001\
             0000000000000000000000a300000000000000040000000000000000000000000000\
             00000000000000000000000000000000007000000007000000020000000100000000\
             000000010000009a01000000000000{b}00{l}{z}",
            a = CRC_A,
            b = BUILD,
            c = CRC_B,
            d = BUILT,
            l = LOADED,
            z = "00".repeat(22)
        ));
        let mut blk14 = vec![0u8; 0x534];
        blk14[0..0x18].copy_from_slice(&h("0001340508000200020002000200050002000b0002000200"));
        blk14[0x74] = 0x02;
        blk14[0x76..0x96].copy_from_slice(&h(HASH));
        blk14[0xA7] = 0x0A;
        blk14[0x100..0x100 + PROJECT.len()].copy_from_slice(PROJECT);
        blk14[0x110..0x110 + UNITY.len()].copy_from_slice(UNITY);
        blk14[0x117..0x117 + STATION.len()].copy_from_slice(STATION);
        Umas {
            init: h("fefd030006000032000000000000"),
            id: h(&format!(
                "fe063001070000000060020000040006010701000000\
                 00{model}0201010000000040000401000000007c02{also}"
            )),
            proj00: h(&format!(
                "fe{b}00{b}00{d}{d}0100000008{n}00",
                b = BUILD,
                d = BUILT,
                n = hex::encode(PROJECT)
            )),
            proj01: h(concat!(
                "fe00381214010201010107010100ff00ff00fff68f24",
                "00000000ff7f000000000000ffffffffffffffffffff1a",
                "00000000000000000000000000ff"
            )),
            proj04,
            plc: h(&format!(
                "fe02868006{a}{b}00000000{b}{b}03000000000000\
                 0000000000000000000000008000000000000000000000000001\
                 08040001010000fa00",
                a = CRC_A,
                b = CRC_B
            )),
            card: h(&format!("fe01000101a1000c{}00", hex::encode(b"BMXRMS004GPF"))),
            monitor_0b: h("fe0b000000100100280000"),
            monitor_07: h("fe07000000000000"),
            check_01: h("fe0100"),
            check_07: h("fe00010200"),
            blk13,
            blk14,
        }
    }
}

impl Default for Umas {
    fn default() -> Self {
        Umas::new()
    }
}

const PLANT_SINCE: f64 = 1_538_352_000.0;
const DUTY_SECS: f64 = 28800.0;
const FILL_SECS: f64 = 2600.0;
const DRAW_SECS: f64 = 2220.0;

/// The plant at the UTC time `t` (`_mb_plant`): %M0-%M511 as 64 bytes (bit 0
/// of byte 0 first), %MW0-%MW1023 as 2048 bytes big-endian.  Pure.
pub fn plant(t: f64) -> (Vec<u8>, Vec<u8>) {
    let run = (t - PLANT_SINCE).max(0.0);
    let days = py_floordiv(run, 86400.0) as i64;
    let hours = run / 3600.0;
    let slow = 2050.0 + 850.0 * wave(t + 21600.0, 86400.0);
    let demand = (slow + 90.0 * wave(t, 53.0) + 30.0 * wave(t, 7.1)) as i64;
    let k = py_floordiv(run, DUTY_SECS) as i64;
    let duty = k.rem_euclid(3) as usize;
    let mut pumps = [false; 3];
    pumps[duty] = true;
    if slow > 2400.0 {
        pumps[(duty + 1) % 3] = true;
    }
    let running = pumps.iter().filter(|p| **p).count() as i64;
    let speed = (450.0 + 0.21 * demand as f64 / running as f64) as i64;
    let speed = speed.min(1000);
    let ph = py_mod(run, FILL_SECS + DRAW_SECS);
    let fill = ph < FILL_SECS;
    let mut level = if fill {
        (450.0 + 400.0 * ph / FILL_SECS) as i64
    } else {
        (850.0 - 400.0 * (ph - FILL_SECS) / DRAW_SECS) as i64
    };
    level += (4.0 * wave(t, 11.0)) as i64;
    let inflow = if fill { (3800.0 + 150.0 * wave(t, 37.0)) as i64 } else { 0 };
    let suction = (150.0 + 0.35 * level as f64 + 6.0 * wave(t, 2.3)) as i64;
    let discharge = (4500.0 + 60.0 * wave(t, 3.7) + 25.0 * wave(t, 17.0)) as i64;
    let chlorine = (48.0 + 6.0 * wave(t, 1800.0) + 1.5 * wave(t, 13.0)) as i64;
    let temp = (128.0 + 25.0 * wave(t + 7_889_400.0, 31_557_600.0) + 6.0 * wave(t + 21600.0, 86400.0)) as i64;
    let run_hours: Vec<i64> = (0..3).map(|i| (hours * 0.43) as i64 + 3 * (2 - i)).collect();
    let starts: Vec<i64> = (0..3)
        .map(|i| (k - i + 3).div_euclid(3) + (days - i + 3).div_euclid(3))
        .collect();
    let b = |x: bool| i64::from(x);
    let status = 1
        | 1 << 1
        | b(pumps[0]) << 2
        | b(pumps[1]) << 3
        | b(pumps[2]) << 4
        | b(level > 900) << 8
        | b(level < 300) << 9
        | b(fill) << 10
        | 1 << 11
        | 1 << 15;
    let mut bits = vec![0u8; BITS / 8];
    bits[0] = (status & 0xFF) as u8;
    bits[1] = ((status >> 8) | ((t as i64).rem_euclid(2)) << 4) as u8;
    let mut words = vec![0i64; WORDS];
    let head = [
        (run as i64) & 0xFFFF,
        status,
        level,
        inflow,
        demand,
        suction,
        discharge,
        if pumps[0] { speed } else { 0 },
        if pumps[1] { speed } else { 0 },
        if pumps[2] { speed } else { 0 },
        chlorine,
        temp,
    ];
    words[..12].copy_from_slice(&head);
    for (at, dint) in [(12usize, (hours * 205.0) as i64), (14, run_hours[0]), (16, run_hours[1]), (18, run_hours[2])] {
        words[at] = dint & 0xFFFF;
        words[at + 1] = (dint >> 16) & 0xFFFF;
    }
    for (i, n) in starts.iter().enumerate() {
        words[20 + i] = n & 0xFFFF;
    }
    words[30..35].copy_from_slice(&[900, 300, 4500, duty as i64 + 1, 2400]);
    let packed: Vec<u8> = words.iter().flat_map(|w| (*w as u16).to_be_bytes()).collect();
    (bits, packed)
}

/// The heating controller's registers at the UTC time `t` (`_mb_heat_plant`),
/// big-endian.  53370-53374 supply, return, outdoor and hot water temperature
/// (0.1 degC) and the circuit's pressure (0.01 bar), 53760-53769 the heating
/// curve's set points, 53882 regulation on, 54272-54277 the day's schedule.
fn heat_plant(t: f64) -> Vec<u8> {
    let outdoor = -40.0 + 60.0 * wave(t + 21600.0, 86400.0) + 90.0 * wave(t + 7_889_400.0, 31_557_600.0);
    let supply = (700.0 - 1.1 * outdoor).clamp(400.0, 950.0) + 6.0 * wave(t, 41.0);
    let mut words = vec![0i64; HEAT_WORDS];
    words[122..127].copy_from_slice(&[
        supply as i64,
        (0.62 * supply + 3.0 * wave(t, 67.0)) as i64,
        outdoor as i64,
        (550.0 + 8.0 * wave(t, 89.0)) as i64,
        (420.0 + 5.0 * wave(t, 13.0)) as i64,
    ]);
    words[634] = 1;
    for (word, set_point) in words[512..522].iter_mut().zip((455..=950).rev().step_by(55)) {
        *word = set_point;
    }
    words[1024..1030].copy_from_slice(&[530, 830, 1130, 1300, 1630, 2230]);
    words.iter().flat_map(|w| (*w as u16).to_be_bytes()).collect()
}

fn exception(func: u8, code: u8) -> Vec<u8> {
    vec![func | 0x80, code]
}

/// One connection's M580 (`_MBSession`): its run mode and when it stopped,
/// its UMAS reservation key, and from its first write one image of each
/// area it wrote (values, then a mask).
#[derive(Debug)]
pub struct M580<'t> {
    umas: &'t Umas,
    clock: Clock,
    stopped: Option<f64>,
    key: u8,
    key_draw: u8,
    pub requests: u32,
    bits: Option<Vec<u8>>,
    words: Option<Vec<u8>>,
    heat: Option<Vec<u8>>,
    /// What the last request was, for the device's report.
    pub last_op: Option<String>,
    /// A state change the last request made.
    pub last_change: Option<String>,
}

fn word(pdu: &[u8], at: usize) -> usize {
    pdu.get(at..at + 2).map_or(0, |w| usize::from(u16::from_be_bytes([w[0], w[1]])))
}

fn function_name(func: u8) -> Option<&'static str> {
    Some(match func {
        0x01 => "read coils (%M)",
        0x02 => "read discrete inputs (%M)",
        0x03 => "read holding registers (%MW)",
        0x04 => "read input registers (%MW)",
        0x05 => "write coil (%M)",
        0x06 => "write register (%MW)",
        0x0F => "write coils (%M)",
        0x10 => "write registers (%MW)",
        0x17 => "read/write registers (%MW)",
        _ => return None,
    })
}

fn umas_name(sub: u8) -> String {
    match sub {
        0x01 => "INIT_COMM".into(),
        0x02 => "READ_ID".into(),
        0x03 => "READ_PROJECT_INFO".into(),
        0x04 => "READ_PLC_INFO".into(),
        0x06 => "READ_CARD_INFO".into(),
        0x0A => "REPEAT".into(),
        0x10 => "TAKE_RESERVATION".into(),
        0x11 => "RELEASE_RESERVATION".into(),
        0x12 => "KEEP_ALIVE".into(),
        0x20 => "READ_MEMORY_BLOCK".into(),
        0x40 => "START_PLC".into(),
        0x41 => "STOP_PLC".into(),
        0x50 => "MONITOR_PLC".into(),
        0x58 => "CHECK_PLC".into(),
        s => format!("{s:#04x}"),
    }
}

impl<'t> M580<'t> {
    /// A fresh connection's M580: in RUN, no reservation, nothing written.
    /// `key_draw` is the reservation key it gives (1-255, random as the
    /// responder's).
    pub fn new(umas: &'t Umas, clock: Clock, key_draw: u8) -> M580<'t> {
        M580 {
            umas,
            clock,
            stopped: None,
            key: 0,
            key_draw: key_draw.max(1),
            requests: 0,
            bits: None,
            words: None,
            heat: None,
            last_op: None,
            last_change: None,
        }
    }

    pub fn random_key() -> u8 {
        1 + rand::random_range(0u8..255)
    }

    /// An MBAP header: the length of what follows the unit, or why the
    /// connection is closed (`_mb_serve`).
    pub fn header_length(head: &[u8; 7]) -> Result<usize, String> {
        let proto = u16::from_be_bytes([head[2], head[3]]);
        let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
        if proto != 0 || !(2..=MAX_UMAS_LEN).contains(&length) {
            return Err(format!("bogus MBAP proto={proto} len={length}"));
        }
        Ok(length)
    }

    /// Whether a frame of `length` may carry function `func`.
    pub fn length_allowed(func: u8, length: usize) -> Result<(), String> {
        if func != 0x5A && length > MAX_LEN {
            return Err(format!("MBAP len={length} for function {func:#04x}"));
        }
        Ok(())
    }

    /// The whole reply frame to one request: the request's transaction,
    /// protocol and unit, the reply's length, the reply PDU.
    pub fn frame(head: &[u8; 7], reply: &[u8]) -> Vec<u8> {
        let mut v = head[0..4].to_vec();
        v.extend_from_slice(&((reply.len() + 1) as u16).to_be_bytes());
        v.push(head[6]);
        v.extend_from_slice(reply);
        v
    }

    fn plant_now(&self) -> (Vec<u8>, Vec<u8>) {
        plant(self.stopped.unwrap_or_else(|| self.clock.now()))
    }

    fn read_bits(&self, start: usize, count: usize) -> Vec<u8> {
        let plant = self.plant_now().0;
        let mut out = vec![0u8; count.div_ceil(8)];
        let half = BITS / 8;
        for i in 0..count {
            let a = start + i;
            let (byte, bit) = (a >> 3, 1u8 << (a & 7));
            let src = match &self.bits {
                Some(w) if w[half + byte] & bit != 0 => w.as_slice(),
                _ => plant.as_slice(),
            };
            if src[byte] & bit != 0 {
                out[i >> 3] |= 1 << (i & 7);
            }
        }
        out
    }

    fn read_words(&self, start: usize, count: usize) -> Vec<u8> {
        let plant = self.plant_now().1;
        let mut out = plant[2 * start..2 * (start + count)].to_vec();
        if let Some(w) = &self.words {
            let mask = 2 * WORDS;
            for i in 0..count {
                let a = start + i;
                if (w[mask + (a >> 3)] >> (a & 7)) & 1 != 0 {
                    out[2 * i..2 * i + 2].copy_from_slice(&w[2 * a..2 * a + 2]);
                }
            }
        }
        out
    }

    fn write_bits(&mut self, start: usize, values: &[bool]) {
        let half = BITS / 8;
        let w = self.bits.get_or_insert_with(|| vec![0u8; 2 * half]);
        for (i, v) in values.iter().enumerate() {
            let a = start + i;
            let (byte, bit) = (a >> 3, 1u8 << (a & 7));
            w[byte] = (w[byte] & !bit) | if *v { bit } else { 0 };
            w[half + byte] |= bit;
        }
    }

    fn write_words(&mut self, start: usize, data: &[u8]) {
        let mask = 2 * WORDS;
        let w = self.words.get_or_insert_with(|| vec![0u8; mask + WORDS / 8]);
        for i in 0..data.len() / 2 {
            let a = start + i;
            w[2 * a..2 * a + 2].copy_from_slice(&data[2 * i..2 * i + 2]);
            w[mask + (a >> 3)] |= 1 << (a & 7);
        }
    }

    fn device_id(&self, pdu: &[u8]) -> Vec<u8> {
        if pdu.len() != 4 {
            return exception(0x2B, 0x03);
        }
        let (code, first) = (pdu[2], pdu[3]);
        let objects: [(u8, &[u8]); 3] = [(0x00, VENDOR), (0x01, PRODUCT), (0x02, REVISION)];
        let pos = objects.iter().position(|(i, _)| *i == first);
        let chosen: Vec<(u8, &[u8])> = match code {
            0x04 => match pos {
                Some(p) => vec![objects[p]],
                None => return exception(0x2B, 0x02),
            },
            0x01..=0x03 => objects[pos.unwrap_or(0)..].to_vec(),
            _ => return exception(0x2B, 0x03),
        };
        let mut out = vec![0x2B, 0x0E, code, 0x81, 0x00, 0x00, chosen.len() as u8];
        for (oid, value) in chosen {
            out.push(oid);
            out.push(value.len() as u8);
            out.extend_from_slice(value);
        }
        out
    }

    /// `_mb_heating`: the heating controller's reply to a read or write of its
    /// registers, the range wholly inside; None for anything else, which the
    /// CPU then answers.
    fn heating(&mut self, pdu: &[u8]) -> Option<Vec<u8>> {
        let func = *pdu.first()?;
        if !matches!(func, 0x03 | 0x04 | 0x06 | 0x10) || pdu.len() < 5 {
            return None;
        }
        let first = word(pdu, 1).checked_sub(HEAT_FIRST)?;
        let count = if func == 0x06 { 1 } else { word(pdu, 3) };
        let several = func == 0x10;
        let whole = if several { 6 + 2 * count } else { 5 };
        if first + count > HEAT_WORDS
            || !(1..=if several { 0x7B } else { 125 }).contains(&count)
            || pdu.len() != whole
            || several && usize::from(pdu[5]) != 2 * count
        {
            return None;
        }
        let name = function_name(func)?.trim_end_matches(" (%MW)");
        let what = format!("FC {func:02X} {name} of the heating controller");
        self.last_op = Some(what.clone());
        let mask = 2 * HEAT_WORDS;
        if matches!(func, 0x03 | 0x04) {
            let plant = heat_plant(self.clock.now());
            let mut out = vec![func, 2 * count as u8];
            for a in first..first + count {
                let src = match &self.heat {
                    Some(w) if (w[mask + (a >> 3)] >> (a & 7)) & 1 != 0 => w,
                    _ => &plant,
                };
                out.extend_from_slice(&src[2 * a..2 * a + 2]);
            }
            return Some(out);
        }
        let data = if several { &pdu[6..] } else { &pdu[3..5] };
        let w = self.heat.get_or_insert_with(|| vec![0u8; mask + HEAT_WORDS / 8]);
        w[2 * first..2 * (first + count)].copy_from_slice(data);
        for a in first..first + count {
            w[mask + (a >> 3)] |= 1 << (a & 7);
        }
        self.last_change = Some(format!("{what} at {}", first + HEAT_FIRST));
        Some(pdu[..5].to_vec())
    }

    /// `_mb_standard`: reads and writes of %M and %MW, or None for any other
    /// function.
    fn standard(&mut self, pdu: &[u8]) -> Option<Vec<u8>> {
        let func = pdu[0];
        let name = function_name(func)?;
        let n = pdu.len();
        match func {
            0x01..=0x04 => {
                let bits = func <= 0x02;
                let (limit, size) = if bits { (2000, BITS) } else { (125, WORDS) };
                if n != 5 || !(1..=limit).contains(&word(pdu, 3)) {
                    return Some(exception(func, 0x03));
                }
                let (start, count) = (word(pdu, 1), word(pdu, 3));
                if start + count > size {
                    return Some(exception(func, 0x02));
                }
                let data = if bits { self.read_bits(start, count) } else { self.read_words(start, count) };
                self.last_op = Some(format!("FC {func:02X} {name}"));
                let mut out = vec![func, data.len() as u8];
                out.extend_from_slice(&data);
                return Some(out);
            }
            0x05 | 0x06 => {
                if n != 5 || (func == 0x05 && pdu[3..5] != [0xFF, 0x00] && pdu[3..5] != [0x00, 0x00]) {
                    return Some(exception(func, 0x03));
                }
                if word(pdu, 1) >= if func == 0x05 { BITS } else { WORDS } {
                    return Some(exception(func, 0x02));
                }
                if func == 0x05 {
                    self.write_bits(word(pdu, 1), &[pdu[3] == 0xFF]);
                } else {
                    let v = pdu[3..5].to_vec();
                    self.write_words(word(pdu, 1), &v);
                }
            }
            0x0F | 0x10 => {
                let bits = func == 0x0F;
                let (limit, size) = if bits { (0x7B0, BITS) } else { (0x7B, WORDS) };
                if n < 6 {
                    return Some(exception(func, 0x03));
                }
                let (start, count, nbytes) = (word(pdu, 1), word(pdu, 3), usize::from(pdu[5]));
                let want = if bits { count.div_ceil(8) } else { 2 * count };
                if !(1..=limit).contains(&count) || nbytes != want || n != 6 + nbytes {
                    return Some(exception(func, 0x03));
                }
                if start + count > size {
                    return Some(exception(func, 0x02));
                }
                if bits {
                    let values: Vec<bool> = (0..count).map(|i| (pdu[6 + (i >> 3)] >> (i & 7)) & 1 == 1).collect();
                    self.write_bits(start, &values);
                } else {
                    let v = pdu[6..6 + nbytes].to_vec();
                    self.write_words(start, &v);
                }
            }
            _ => {
                // 0x17: write, then read
                if n < 10 {
                    return Some(exception(func, 0x03));
                }
                let (rstart, rcount, wstart, wcount, nbytes) =
                    (word(pdu, 1), word(pdu, 3), word(pdu, 5), word(pdu, 7), usize::from(pdu[9]));
                if !(1..=0x7D).contains(&rcount) || !(1..=0x79).contains(&wcount) || nbytes != 2 * wcount || n != 10 + nbytes
                {
                    return Some(exception(func, 0x03));
                }
                if rstart + rcount > WORDS || wstart + wcount > WORDS {
                    return Some(exception(func, 0x02));
                }
                let v = pdu[10..10 + nbytes].to_vec();
                self.write_words(wstart, &v);
                let data = self.read_words(rstart, rcount);
                self.last_op = Some(format!("FC {func:02X} {name}"));
                self.last_change = Some(format!("FC {func:02X} {wcount} register(s) from %MW{wstart}"));
                let mut out = vec![func, data.len() as u8];
                out.extend_from_slice(&data);
                return Some(out);
            }
        }
        self.last_op = Some(format!("FC {func:02X} {name}"));
        self.last_change = Some(format!("FC {func:02X} {name} at {}", word(pdu, 1)));
        Some(pdu[..5].to_vec())
    }

    fn umas(&mut self, pdu: &[u8]) -> Vec<u8> {
        if pdu.len() < 3 {
            return exception(0x5A, 0x03);
        }
        let (key, sub, data) = (pdu[1], pdu[2], &pdu[3..]);
        let t = self.umas;
        let mut change = None;
        let reply: Option<Vec<u8>> = match sub {
            0x01 => Some(t.init.clone()),
            0x02 => Some(t.id.clone()),
            0x03 => match data.first() {
                Some(0x00) => Some(t.proj00.clone()),
                Some(0x01) => Some(t.proj01.clone()),
                Some(0x04) => Some(t.proj04.clone()),
                _ => None,
            },
            0x04 => {
                let mut r = t.plc.clone();
                if self.key != 0 {
                    r[2] |= 0x08;
                }
                Some(r)
            }
            0x06 => Some(t.card.clone()),
            0x0A => {
                let mut r = vec![0xFE];
                r.extend_from_slice(data);
                Some(r)
            }
            0x10 => {
                if data.len() >= 5 && usize::from(data[4]) == data.len() - 5 && data[4] != 0 {
                    if self.key == 0 {
                        self.key = self.key_draw;
                        change = Some("UMAS reservation taken".to_string());
                    }
                    Some(vec![0xFE, self.key])
                } else {
                    None
                }
            }
            0x11 | 0x12 | 0x40 | 0x41 => {
                if self.key != 0 && key == self.key {
                    match sub {
                        0x11 => {
                            self.key = 0;
                            change = Some("UMAS reservation released".to_string());
                        }
                        0x41 if self.stopped.is_none() => {
                            self.stopped = Some(self.clock.now());
                            change = Some("UMAS STOP_PLC (RUN -> STOP)".to_string());
                        }
                        0x40 if self.stopped.is_some() => {
                            self.stopped = None;
                            change = Some("UMAS START_PLC (STOP -> RUN)".to_string());
                        }
                        _ => {}
                    }
                    Some(vec![0xFE])
                } else {
                    None
                }
            }
            0x20 if data.len() == 9 => {
                let block = match u16::from_le_bytes([data[1], data[2]]) {
                    0x13 => Some(&t.blk13),
                    0x14 => Some(&t.blk14),
                    _ => None,
                };
                let at = u32::from_le_bytes([data[3], data[4], data[5], data[6]]) as usize;
                let n = usize::from(u16::from_le_bytes([data[7], data[8]]));
                match block {
                    Some(b) if n <= UMAS_BLOCK_MAX && at.checked_add(n).is_some_and(|e| e <= b.len()) => {
                        let mut r = vec![0xFE, 0x00, data[7], data[8]];
                        r.extend_from_slice(&b[at..at + n]);
                        Some(r)
                    }
                    _ => None,
                }
            }
            0x50 => match data {
                [0x15, 0x00, 0x01, 0x0B] => Some(t.monitor_0b.clone()),
                [0x15, 0x00, 0x01, 0x07] => Some(t.monitor_07.clone()),
                _ => None,
            },
            0x58 => match data.first() {
                Some(0x01) => Some(t.check_01.clone()),
                Some(0x07) => Some(t.check_07.clone()),
                _ => None,
            },
            _ => None,
        };
        let name = umas_name(sub);
        let mut out = vec![0x5A, key];
        match reply {
            None => {
                self.last_op = Some(format!("UMAS {name} (refused: FD)"));
                out.extend_from_slice(&[0xFD, 0x01]);
            }
            Some(r) => {
                self.last_op = Some(format!("UMAS {name}"));
                out.extend_from_slice(&r);
            }
        }
        self.last_change = change;
        out
    }

    /// `_mb_pdu`: the reply PDU to one request PDU to `unit` (never empty).
    pub fn on_pdu(&mut self, unit: u8, pdu: &[u8]) -> Vec<u8> {
        self.last_op = None;
        self.last_change = None;
        let func = match pdu.first() {
            Some(f) => *f,
            None => return exception(0x00, 0x01),
        };
        let reply = if func == 0x5A {
            self.umas(pdu)
        } else if func == 0x2B && pdu.get(1) == Some(&0x0E) {
            let r = self.device_id(pdu);
            self.last_op = Some(format!(
                "FC 2B/0E Read Device Identification (code {})",
                pdu.get(2).map_or("-".to_string(), |c| c.to_string())
            ));
            r
        } else if pdu == [0x11] {
            self.last_op = Some("FC 11 Report Server ID".to_string());
            let running = if self.stopped.is_none() { 0xFF } else { 0x00 };
            return [&[0x11, 2 + PRODUCT.len() as u8, 0x01, running][..], PRODUCT].concat();
        } else if pdu == [0x08, 0x00, 0x01, 0x00, 0x00] || pdu == [0x08, 0x00, 0x0A, 0x00, 0x00] {
            let what = if pdu[2] == 1 { "restart communications" } else { "clear counters" };
            self.last_op = Some(format!("FC 08 {what}: echoed, nothing done"));
            return pdu.to_vec();
        } else {
            let heating = if unit == HEAT_UNIT { self.heating(pdu) } else { None };
            match heating.or_else(|| self.standard(pdu)) {
                Some(r) => r,
                None => {
                    self.last_op = Some(format!("FC {func:02X} (exception 01)"));
                    return exception(func, 0x01);
                }
            }
        };
        if reply.len() == 2 && reply[0] == func | 0x80 {
            let what = self.last_op.take().unwrap_or_else(|| format!("FC {func:02X}"));
            self.last_op = Some(format!("{what} (exception {:02})", reply[1]));
            self.last_change = None;
        }
        reply
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both length limits, on either side of each (rc faults mb-no-mbap-bound,
    /// mb-no-func-bound): only UMAS (function 5A) may be longer than a
    /// Modbus PDU, and nothing longer than a UMAS one.
    #[test]
    fn a_frame_longer_than_its_function_allows_is_refused() {
        let head = |proto: u16, length: usize| {
            let (p, l) = (proto.to_be_bytes(), u16::try_from(length).unwrap().to_be_bytes());
            [0, 1, p[0], p[1], l[0], l[1], 1]
        };
        assert_eq!((MAX_LEN, MAX_UMAS_LEN), (254, 1022));
        for length in [2, 254, 255, 1022] {
            assert_eq!(M580::header_length(&head(0, length)), Ok(length));
        }
        for length in [0, 1, 1023, 65535] {
            let e = M580::header_length(&head(0, length)).unwrap_err();
            assert_eq!(e, format!("bogus MBAP proto=0 len={length}"));
        }
        assert!(M580::header_length(&head(1, 6)).is_err());
        assert!(M580::length_allowed(0x10, 254).is_ok() && M580::length_allowed(0x5A, 1022).is_ok());
        for func in [0x03, 0x10, 0x2B] {
            let e = M580::length_allowed(func, 255).unwrap_err();
            assert_eq!(e, format!("MBAP len=255 for function {func:#04x}"));
        }
    }

    #[test]
    fn hostile_pdus_are_answered_never_panic() {
        let umas = Umas::new();
        let mut seed = 0x2545_f491_u32;
        let mut m = M580::new(&umas, Clock::Fixed(1_766_491_200.25), 0x5c);
        for n in 0..20_000 {
            let len = 1 + n % 40;
            let mut b: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            b[0] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0F, 0x10, 0x17, 0x2B, 0x5A, 0x11, 0x08][n % 13];
            if n % 3 == 0 && b.len() > 2 {
                // Where the heating controller's registers are.
                b[1] = 0xD0 | b[1] & 0x07;
            }
            let r = m.on_pdu([1, HEAT_UNIT][n / 13 % 2], &b);
            assert!(!r.is_empty());
        }
    }
}
