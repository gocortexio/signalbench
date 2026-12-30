// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Modbus/TCP and Schneider's UMAS (function code 0x5A), as a Modbus master
//! and Unity Pro send them: the frames (pure builders), their parsers (every
//! length checked: a hostile reply is an error, never a panic) and `Mb`, a
//! session over a `Wire`.
//!
//! The bytes are the real ones (todo/plc-true/ref-modbus.md): the standard
//! functions as the specification frames them (U5's captures), Read Device
//! Identification as U3's master sends it, UMAS as U2's Unity Pro (and
//! nuclei's Modicon templates) send it.  START and STOP have no public
//! capture: `5a <key> 40|41 ff 00` follows public UMAS write-ups and is
//! UNCONFIRMED (the PLC branch's M580 reads only the key).

use super::wire::{Kind, Transcript, Wire};
use crate::safety::ics_target::StateChange;
use std::time::Duration;

/// The unit a Modbus master addresses (U3's), and UMAS's (U1, U2).
pub const UNIT: u8 = 0x01;
pub const UMAS_UNIT: u8 = 0x00;
/// The largest MBAP length read: a UMAS frame of 1022 bytes and a margin.
const MAX_MBAP_LEN: usize = 1100;
/// Late replies (to earlier transactions) skipped while waiting for one.
const MAX_LATE: usize = 8;

/// A Modbus/TCP ADU: transaction, protocol 0, length, unit, PDU.
pub fn adu(txn: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let mut v = txn.to_be_bytes().to_vec();
    v.extend_from_slice(&[0x00, 0x00]);
    v.extend_from_slice(&((pdu.len() + 1) as u16).to_be_bytes());
    v.push(unit);
    v.extend_from_slice(pdu);
    v
}

/// FC 01-04: read `count` coils, inputs or registers from `start`.
pub fn read_request(fc: u8, start: u16, count: u16) -> Vec<u8> {
    let mut v = vec![fc];
    v.extend_from_slice(&start.to_be_bytes());
    v.extend_from_slice(&count.to_be_bytes());
    v
}

/// FC 05: one coil on (FF00) or off (0000).
pub fn write_coil(addr: u16, on: bool) -> Vec<u8> {
    let mut v = vec![0x05];
    v.extend_from_slice(&addr.to_be_bytes());
    v.extend_from_slice(if on { &[0xFF, 0x00] } else { &[0x00, 0x00] });
    v
}

/// FC 06: one holding register.
pub fn write_register(addr: u16, value: u16) -> Vec<u8> {
    let mut v = vec![0x06];
    v.extend_from_slice(&addr.to_be_bytes());
    v.extend_from_slice(&value.to_be_bytes());
    v
}

/// FC 0F: coils from `start`, packed as Modbus packs them (the first in the
/// low bit of the first byte).
pub fn write_coils(start: u16, bits: &[bool]) -> Vec<u8> {
    let mut packed = vec![0u8; bits.len().div_ceil(8)];
    for (i, &on) in bits.iter().enumerate() {
        if on {
            packed[i / 8] |= 1 << (i % 8);
        }
    }
    let mut v = vec![0x0F];
    v.extend_from_slice(&start.to_be_bytes());
    v.extend_from_slice(&(bits.len() as u16).to_be_bytes());
    v.push(packed.len() as u8);
    v.extend_from_slice(&packed);
    v
}

/// FC 10: holding registers from `start`.
pub fn write_registers(start: u16, values: &[u16]) -> Vec<u8> {
    let mut v = vec![0x10];
    v.extend_from_slice(&start.to_be_bytes());
    v.extend_from_slice(&(values.len() as u16).to_be_bytes());
    v.push((values.len() * 2) as u8);
    for value in values {
        v.extend_from_slice(&value.to_be_bytes());
    }
    v
}

/// FC 2B/0E Read Device Identification.
pub fn device_id(code: u8, object: u8) -> Vec<u8> {
    vec![0x2B, 0x0E, code, object]
}

/// A UMAS request: 5A, the session key, the function, its data.
pub fn umas(key: u8, function: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![0x5A, key, function];
    v.extend_from_slice(data);
    v
}

/// TAKE_PLC_RESERVATION: two bytes of the client's, 00 00, the station name.
pub fn reserve_data(client: [u8; 2], station: &[u8]) -> Vec<u8> {
    let mut v = client.to_vec();
    v.extend_from_slice(&[0x00, 0x00, station.len() as u8]);
    v.extend_from_slice(station);
    v
}

/// READ_MEMORY_BLOCK: 00, the block (LE), the offset (LE), the length (LE).
pub fn memory_block_data(block: u16, offset: u32, length: u16) -> Vec<u8> {
    let mut v = vec![0x00];
    v.extend_from_slice(&block.to_le_bytes());
    v.extend_from_slice(&offset.to_le_bytes());
    v.extend_from_slice(&length.to_le_bytes());
    v
}

/// A Modbus exception's meaning.
pub fn exception_name(code: u8) -> &'static str {
    match code {
        0x01 => "Illegal Function",
        0x02 => "Illegal Data Address",
        0x03 => "Illegal Data Value",
        0x04 => "Server Device Failure",
        0x05 => "Acknowledge",
        0x06 => "Server Device Busy",
        0x0A => "Gateway Path Unavailable",
        0x0B => "Gateway Target Device Failed to Respond",
        _ => "an exception",
    }
}

/// "exception 02 (Illegal Data Address)".
pub fn exception_text(code: u8) -> String {
    format!("exception {code:02} ({})", exception_name(code))
}

/// The exception a reply to `fc` carries, if it is one.
pub fn exception(reply: &[u8], fc: u8) -> Option<u8> {
    match reply {
        [f, code] if *f == fc | 0x80 => Some(*code),
        _ => None,
    }
}

/// The registers of an FC 03/04 reply, or its exception.
pub fn parse_words(reply: &[u8], fc: u8, count: u16) -> Result<Result<Vec<u16>, u8>, String> {
    if let Some(code) = exception(reply, fc) {
        return Ok(Err(code));
    }
    match reply {
        [f, n, rest @ ..] if *f == fc && usize::from(*n) == rest.len() && rest.len() == 2 * usize::from(count) => {
            Ok(Ok((0..rest.len() / 2)
                .filter_map(|k| rest.get(2 * k..2 * k + 2).map(|w| u16::from_be_bytes([w[0], w[1]])))
                .collect()))
        }
        _ => Err(format!(
            "an FC {fc:02X} reply that does not frame {count} registers: {}",
            hex::encode(reply)
        )),
    }
}

/// The bits of an FC 01/02 reply, or its exception.
pub fn parse_bits(reply: &[u8], fc: u8, count: u16) -> Result<Result<Vec<bool>, u8>, String> {
    if let Some(code) = exception(reply, fc) {
        return Ok(Err(code));
    }
    match reply {
        [f, n, rest @ ..] if *f == fc && usize::from(*n) == rest.len() && rest.len() == usize::from(count).div_ceil(8) => {
            Ok(Ok((0..usize::from(count))
                .map(|i| rest.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 == 1))
                .collect()))
        }
        _ => Err(format!(
            "an FC {fc:02X} reply that does not frame {count} bits: {}",
            hex::encode(reply)
        )),
    }
}

/// A write's reply: FC 05/06 echo the request, FC 0F/10 give its start and
/// count; or the exception.
pub fn parse_write(reply: &[u8], request: &[u8]) -> Result<Result<(), u8>, String> {
    let fc = *request.first().ok_or("an empty request")?;
    match exception(reply, fc) {
        // Exception 05 (Acknowledge) is no refusal: the device has taken the
        // write and will carry it out later, so it is not known either way.
        Some(0x05) => {
            return Err(format!(
                "an FC {fc:02X} reply of {}: the write taken, to be carried out later",
                exception_text(0x05)
            ));
        }
        Some(code) => return Ok(Err(code)),
        None => {}
    }
    let want = match fc {
        0x05 | 0x06 => request,
        _ => request.get(..5).ok_or("a short request")?,
    };
    if reply == want {
        Ok(Ok(()))
    } else {
        Err(format!("an FC {fc:02X} reply that does not confirm the write: {}", hex::encode(reply)))
    }
}

/// Read Device Identification's answer: conformity and objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceId {
    pub conformity: u8,
    pub objects: Vec<(u8, String)>,
}

impl DeviceId {
    pub fn object(&self, id: u8) -> Option<&str> {
        self.objects.iter().find(|(i, _)| *i == id).map(|(_, v)| v.as_str())
    }
}

/// A value as printable text ('?' for anything else), kept as sent.
fn printable(b: &[u8]) -> String {
    b.iter()
        .map(|&c| if (0x20..0x7F).contains(&c) { char::from(c) } else { '?' })
        .collect()
}

pub fn parse_device_id(reply: &[u8]) -> Result<Result<DeviceId, u8>, String> {
    if let Some(code) = exception(reply, 0x2B) {
        return Ok(Err(code));
    }
    if reply.get(..2) != Some(&[0x2B, 0x0E][..]) || reply.len() < 7 {
        return Err(format!("not a Read Device Identification answer: {}", hex::encode(reply)));
    }
    let conformity = reply[3];
    let count = usize::from(reply[6]);
    let mut objects = Vec::new();
    let mut at = 7;
    for _ in 0..count {
        let id = *reply.get(at).ok_or("an object past the answer")?;
        let len = usize::from(*reply.get(at + 1).ok_or("an object past the answer")?);
        let value = reply.get(at + 2..at + 2 + len).ok_or("an object past the answer")?;
        objects.push((id, printable(value)));
        at += 2 + len;
    }
    Ok(Ok(DeviceId { conformity, objects }))
}

/// Printable runs of at least `min` characters in `b` (at most 16, each at
/// most 64 characters): the names a binary answer carries.
pub fn strings(b: &[u8], min: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = Vec::new();
    for &c in b.iter().chain(std::iter::once(&0u8)) {
        if (0x20..0x7F).contains(&c) {
            run.push(c);
        } else {
            let text = printable(&run);
            let text = text.trim();
            if text.len() >= min && out.len() < 16 {
                out.push(text.chars().take(64).collect());
            }
            run.clear();
        }
    }
    out
}

/// A length-prefixed name at `at` of a UMAS answer, NUL-terminated within.
pub fn prefixed_name(b: &[u8], at: usize) -> Option<String> {
    let len = usize::from(*b.get(at)?);
    let raw = b.get(at + 1..at + 1 + len)?;
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    Some(printable(raw.get(..end)?))
}

/// A UMAS project time (U2's 8 bytes: a byte, seconds, minutes, hours, day,
/// month, the year little-endian): "2018-10-03 14:22:41".
pub fn umas_time(b: &[u8]) -> Option<String> {
    let b = b.get(..8)?;
    let year = u16::from_le_bytes([b[6], b[7]]);
    if b[1] > 59 || b[2] > 59 || b[3] > 23 || !(1..=31).contains(&b[4]) || !(1..=12).contains(&b[5]) {
        return None;
    }
    Some(format!("{year}-{:02}-{:02} {:02}:{:02}:{:02}", b[5], b[4], b[3], b[2], b[1]))
}

/// The bit addresses that are set, as text: "%M0, %M2-%M5".
pub fn set_bits(prefix: &str, start: u16, bits: &[bool]) -> String {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for (i, &on) in bits.iter().enumerate() {
        if !on {
            continue;
        }
        match runs.last_mut() {
            Some((_, end)) if *end + 1 == i => *end = i,
            _ => runs.push((i, i)),
        }
    }
    if runs.is_empty() {
        return "none".into();
    }
    let base = usize::from(start);
    let shown: Vec<String> = runs
        .iter()
        .map(|&(a, b)| {
            if a == b {
                format!("{prefix}{}", base + a)
            } else {
                format!("{prefix}{}-{prefix}{}", base + a, base + b)
            }
        })
        .collect();
    shown.join(", ")
}

/// A Modbus session over a `Wire`: transactions counting up from `first`.
pub struct Mb<'a, W: Wire> {
    wire: &'a mut W,
    pub t: &'a mut Transcript,
    step: Duration,
    first: u16,
    txn: u16,
}

fn io(what: &str, e: std::io::Error) -> String {
    format!("{what}: {e}")
}

impl<'a, W: Wire> Mb<'a, W> {
    pub fn new(wire: &'a mut W, t: &'a mut Transcript, step: Duration, first_txn: u16) -> Mb<'a, W> {
        Mb {
            wire,
            t,
            step,
            first: first_txn,
            txn: first_txn,
        }
    }

    /// On a connection whose requests before were numbered from `first`: a
    /// late reply to one of them is skipped too.
    pub fn after(mut self, first: u16) -> Mb<'a, W> {
        self.first = first.min(self.txn);
        self
    }

    /// Send one request PDU to `unit`; the reply PDU (function code and data).
    /// A late reply to an earlier transaction (whose own wait ran out) is
    /// skipped; any other reply that is not this one's is an error.
    pub async fn ask(&mut self, kind: Kind, unit: u8, what: &str, pdu: &[u8]) -> Result<Vec<u8>, String> {
        let txn = self.txn;
        self.txn = self.txn.wrapping_add(1);
        let frame = adu(txn, unit, pdu);
        self.wire.may_send().map_err(|e| io(what, e))?;
        self.t.sent_as(kind, what, &frame);
        self.wire.put(kind, &frame, self.step).await.map_err(|e| io(what, e))?;
        for _ in 0..MAX_LATE {
            let (rtxn, runit, body) = self.reply(what).await?;
            if rtxn == txn && runit == unit {
                return Ok(body);
            }
            let back = txn.wrapping_sub(rtxn);
            if back == 0 || back > txn.wrapping_sub(self.first) {
                return Err(format!(
                    "{what}: a reply for transaction {rtxn:#06x} unit {runit}, not {txn:#06x} unit {unit}"
                ));
            }
            self.t.note(format!("(a late reply to transaction {rtxn:#06x}, skipped)"));
        }
        Err(format!("{what}: no reply among {MAX_LATE} late ones"))
    }

    /// One Modbus/TCP reply: its transaction, unit and PDU, logged.
    async fn reply(&mut self, what: &str) -> Result<(u16, u8, Vec<u8>), String> {
        let mut head = [0u8; 7];
        self.wire.take(&mut head, self.step).await.map_err(|e| io(what, e))?;
        let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
        if head[2..4] != [0, 0] || !(2..=MAX_MBAP_LEN).contains(&len) {
            return Err(format!("{what}: not a Modbus/TCP reply: {}", hex::encode(head)));
        }
        let mut body = vec![0u8; len - 1];
        self.wire.take(&mut body, self.step).await.map_err(|e| io(what, e))?;
        let mut whole = head.to_vec();
        whole.extend_from_slice(&body);
        let rtxn = u16::from_be_bytes([head[0], head[1]]);
        let label = match body.first() {
            Some(f) if f & 0x80 != 0 => format!(
                "reply to {what}: {}",
                exception_text(body.get(1).copied().unwrap_or(0))
            ),
            _ => format!("reply to {what}"),
        };
        self.t.got(&label, &whole);
        Ok((rtxn, head[6], body))
    }

    /// FC 03 or 04: registers, or the exception.
    pub async fn words(&mut self, fc: u8, start: u16, count: u16) -> Result<Result<Vec<u16>, u8>, String> {
        let what = format!(
            "FC {fc:02X} read {} %MW{start}-%MW{}",
            if fc == 0x04 { "input registers" } else { "holding registers" },
            start as u32 + count as u32 - 1
        );
        let reply = self.ask(Kind::Read, UNIT, &what, &read_request(fc, start, count)).await?;
        parse_words(&reply, fc, count)
    }

    /// FC 01 or 02: bits, or the exception.
    pub async fn bits(&mut self, fc: u8, start: u16, count: u16) -> Result<Result<Vec<bool>, u8>, String> {
        let what = format!(
            "FC {fc:02X} read {} %M{start}-%M{}",
            if fc == 0x02 { "discrete inputs" } else { "coils" },
            start as u32 + count as u32 - 1
        );
        let reply = self.ask(Kind::Read, UNIT, &what, &read_request(fc, start, count)).await?;
        parse_bits(&reply, fc, count)
    }

    /// A write (FC 05, 06, 0F, 10), labelled Write: Ok, or the exception.
    pub async fn write(&mut self, what: &str, request: &[u8]) -> Result<Result<(), u8>, String> {
        let reply = self
            .ask(Kind::Change(StateChange::Write), UNIT, what, request)
            .await?;
        parse_write(&reply, request)
    }

    /// A UMAS request: what follows `5a <key> fe`, or the FD code.
    pub async fn umas(&mut self, kind: Kind, key: u8, function: u8, data: &[u8], what: &str) -> Result<Result<Vec<u8>, u8>, String> {
        let reply = self.ask(kind, UMAS_UNIT, what, &umas(key, function, data)).await?;
        if let Some(code) = exception(&reply, 0x5A) {
            return Err(format!("{what}: {} -- the device speaks no UMAS", exception_text(code)));
        }
        match reply.as_slice() {
            [0x5A, k, 0xFE, rest @ ..] if *k == key => Ok(Ok(rest.to_vec())),
            [0x5A, k, 0xFD, code, ..] if *k == key => Ok(Err(*code)),
            _ => Err(format!("{what}: not a UMAS answer: {}", hex::encode(&reply))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    #[test]
    fn standard_requests_are_the_specifications_frames() {
        // U5's captures (other devices; the frames are the specification's).
        assert_eq!(adu(0xc24c, 0xff, &read_request(0x01, 0, 1)), h("c24c00000006ff0100000001"));
        assert_eq!(adu(0x0003, 0x04, &read_request(0x02, 1, 1)), h("000300000006040200010001"));
        assert_eq!(adu(0x000c, 0xff, &read_request(0x03, 0x64, 0x64)), h("000c00000006ff0300640064"));
        assert_eq!(adu(0x000b, 0xff, &read_request(0x04, 0, 0x64)), h("000b00000006ff0400000064"));
        assert_eq!(adu(0xc24b, 0xff, &write_coil(1, true)), h("c24b00000006ff050001ff00"));
        assert_eq!(adu(0x0001, 0xff, &write_register(0x64, 0)), h("000100000006ff0600640000"));
        assert_eq!(
            adu(0x000d, 0x07, &write_coils(1, &[true, false, false, true])),
            h("000d00000008070f000100040109")
        );
        assert_eq!(
            adu(0x000e, 0x07, &write_registers(1, &[0xaa, 0xbb, 0xcc, 0xdd])),
            h("000e0000000f0710000100040800aa00bb00cc00dd")
        );
        assert_eq!(adu(0x000f, 0x02, &[0x11]), h("000f000000020211"));
        // U3's master: Read Device Identification, code 01.
        assert_eq!(adu(0x0007, 0x01, &device_id(0x01, 0x00)), h("000700000005012b0e0100"));
    }

    #[test]
    fn umas_requests_are_unitys_and_nucleis() {
        assert_eq!(adu(0x0001, 0, &umas(0, 0x02, &[])), h("000100000004005a0002"));
        assert_eq!(adu(0xccb3, 0, &umas(0, 0x01, &[0x00])), h("ccb300000005005a000100"));
        assert_eq!(adu(0xccb5, 0, &umas(0, 0x03, &[0x00])), h("ccb500000005005a000300"));
        assert_eq!(adu(0xccb8, 0, &umas(0, 0x04, &[])), h("ccb800000004005a0004"));
        assert_eq!(
            adu(0x000f, 0, &umas(0, 0x20, &memory_block_data(0x14, 0x64, 0xf6))),
            h("000f0000000d005a002000140064000000f600")
        );
        assert_eq!(
            adu(0xccc3, 0, &umas(0, 0x10, &reserve_data([0x8c, 0x22], b"ENG-WKSTN1"))),
            h("ccc300000013005a00108c2200000a454e472d574b53544e31")
        );
        assert_eq!(adu(0xccc7, 0, &umas(0x50, 0x12, &[])), h("ccc700000004005a5012"));
    }

    #[test]
    fn replies_parse_to_what_the_device_said() {
        // U3's M340 and the M580 by substitution (ref-modbus 2.1, 2.2).
        let m340 = h("2b0e018100000300145363686e656964657220456c6563747269632020010c424d58205033342032303230020476322e39");
        let id = parse_device_id(&m340).unwrap().unwrap();
        assert_eq!(id.conformity, 0x81);
        assert_eq!(id.object(0), Some("Schneider Electric  "));
        assert_eq!(id.object(1), Some("BMX P34 2020"));
        assert_eq!(id.object(2), Some("v2.9"));
        let m580 = h("2b0e028100000300145363686e656964657220456c6563747269632020010c424d45205035382032303430020476322e39");
        assert_eq!(parse_device_id(&m580).unwrap().unwrap().object(1), Some("BME P58 2040"));
        assert_eq!(parse_device_id(&h("ab02")).unwrap(), Err(0x02));
        assert!(parse_device_id(&h("2b0e0181000003 0014 5363")).is_err());
        // FC 03 / 01 / 05 / 10 and exceptions.
        assert_eq!(parse_words(&h("0304 0384 012c"), 0x03, 2).unwrap(), Ok(vec![900, 300]));
        assert_eq!(parse_words(&h("8302"), 0x03, 1).unwrap(), Err(0x02));
        assert!(parse_words(&h("0304 0384"), 0x03, 2).is_err());
        assert_eq!(parse_bits(&h("010109"), 0x01, 4).unwrap(), Ok(vec![true, false, false, true]));
        assert_eq!(parse_bits(&h("9101"), 0x11, 1).unwrap(), Err(0x01));
        let coil = write_coil(100, true);
        assert_eq!(parse_write(&coil, &coil).unwrap(), Ok(()));
        let regs = write_registers(30, &[0x5342, 0x4943]);
        assert_eq!(parse_write(&h("10001e0002"), &regs).unwrap(), Ok(()));
        assert_eq!(parse_write(&h("9003"), &regs).unwrap(), Err(0x03));
        assert!(parse_write(&h("10001e0003"), &regs).is_err());
        // Exception 05 (Acknowledge): taken for later, no refusal.
        assert_eq!(
            parse_write(&h("8605"), &write_register(32, 0x5342)).unwrap_err(),
            "an FC 06 reply of exception 05 (Acknowledge): the write taken, to be carried out later"
        );
        assert!(parse_write(&h("8505"), &coil).is_err());
        assert_eq!(parse_write(&h("8506"), &coil).unwrap(), Err(0x06));
        // U2's UMAS answers (after 5a 00 fe): READ_ID's name at +22, INIT_COMM's
        // frame size, PROJECT_INFO's name and times.
        let read_id = h("063001070000000060020000040006010701000000000d424d58205033342032303330320201010000000040000401000000007c02");
        assert_eq!(prefixed_name(&read_id, 22).as_deref(), Some("BMX P34 20302"));
        let init = h("fd030006000032000000000000");
        assert_eq!(u16::from_le_bytes([init[0], init[1]]), 0x03fd);
        let project = h("050800002e00020000050800002e000200000335300d0a05e1070335300d0a05e107010000000850726f6a65637400");
        assert_eq!(prefixed_name(&project, 38).as_deref(), Some("Project"));
        assert_eq!(umas_time(&project[18..26]).as_deref(), Some("2017-05-10 13:48:53"));
        assert_eq!(strings(b"\x00\x01Project\x00\x00V13.1\x00OPS-ENG-02\x07", 3), vec!["Project", "V13.1", "OPS-ENG-02"]);
        assert_eq!(set_bits("%M", 0, &[true, false, true, true, true, false]), "%M0, %M2-%M4");
        assert_eq!(set_bits("%M", 100, &[false]), "none");
    }

    #[test]
    fn hostile_bytes_are_errors_never_panics() {
        let mut seed = 0x2545_f491_u32;
        for n in 0..4000usize {
            let b: Vec<u8> = (0..n % 61)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    (seed & 0xFF) as u8
                })
                .collect();
            let _ = parse_words(&b, 0x03, (n % 9) as u16);
            let _ = parse_bits(&b, 0x01, (n % 19) as u16);
            let _ = parse_write(&b, &write_registers(0, &[1, 2]));
            let _ = parse_write(&b, &[]);
            let _ = parse_device_id(&b);
            let mut d = vec![0x2B, 0x0E];
            d.extend_from_slice(&b);
            let _ = parse_device_id(&d);
            let _ = prefixed_name(&b, n % 40);
            let _ = umas_time(&b);
            let _ = strings(&b, 3);
        }
    }
}
