// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! MMS (ISO 9506) over ISO-on-TCP, port 102, as IEC 61850 uses it: the
//! requests, byte for byte ot_lab.py's (`mms_*`), and a session
//! that numbers them and reads the answers (every length checked: a hostile
//! one is an error, never a panic).
//!
//! The Connection Request is the one in ESET's Industroyer paper (figure 12),
//! which asks for TSAP 00 01, every IEC 61850 server's own; the Initiate is
//! Nmap's iec61850-mms script's, too.

use super::flow::Call;
use super::s7::{parse_cc, tpkt, MAX_TPKT};
use super::wire::{Kind, Wire};
use crate::safety::ics_target::StateChange;

/// The COTP Connection Request, a whole TPKT.
pub const CONNECT: [u8; 22] = [
    0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xC1, 0x02, 0x00, 0x00, 0xC2, 0x02, 0x00,
    0x01, 0xC0, 0x01, 0x0A,
];

/// ISO session CONNECT, presentation and ACSE with the MMS initiate request in
/// them, a whole TPKT.
pub const INITIATE: [u8; 211] = [
    0x03, 0x00, 0x00, 0xD3, 0x02, 0xF0, 0x80, 0x0D, 0xCA, 0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14,
    0x02, 0x00, 0x02, 0x33, 0x02, 0x00, 0x01, 0x34, 0x02, 0x00, 0x01, 0xC1, 0xB4, 0x31, 0x81, 0xB1, 0xA0, 0x03,
    0x80, 0x01, 0x01, 0xA2, 0x81, 0xA9, 0x81, 0x04, 0x00, 0x00, 0x00, 0x01, 0x82, 0x04, 0x00, 0x00, 0x00, 0x01,
    0xA4, 0x23, 0x30, 0x0F, 0x02, 0x01, 0x01, 0x06, 0x04, 0x52, 0x01, 0x00, 0x01, 0x30, 0x04, 0x06, 0x02, 0x51,
    0x01, 0x30, 0x10, 0x02, 0x01, 0x03, 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x01, 0x30, 0x04, 0x06, 0x02, 0x51,
    0x01, 0x61, 0x76, 0x30, 0x74, 0x02, 0x01, 0x01, 0xA0, 0x6F, 0x60, 0x6D, 0xA1, 0x07, 0x06, 0x05, 0x28, 0xCA,
    0x22, 0x02, 0x03, 0xA2, 0x07, 0x06, 0x05, 0x29, 0x01, 0x87, 0x67, 0x01, 0xA3, 0x03, 0x02, 0x01, 0x0C, 0xA4,
    0x03, 0x02, 0x01, 0x00, 0xA5, 0x03, 0x02, 0x01, 0x00, 0xA6, 0x06, 0x06, 0x04, 0x29, 0x01, 0x87, 0x67, 0xA7,
    0x03, 0x02, 0x01, 0x0C, 0xA8, 0x03, 0x02, 0x01, 0x00, 0xA9, 0x03, 0x02, 0x01, 0x00, 0xBE, 0x33, 0x28, 0x31,
    0x06, 0x02, 0x51, 0x01, 0x02, 0x01, 0x03, 0xA0, 0x28, 0xA8, 0x26, 0x80, 0x03, 0x00, 0xFD, 0xE8, 0x81, 0x01,
    0x0A, 0x82, 0x01, 0x0A, 0x83, 0x01, 0x05, 0xA4, 0x16, 0x80, 0x01, 0x01, 0x81, 0x03, 0x05, 0xF1, 0x00, 0x82,
    0x0C, 0x03, 0xEE, 0x1C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xED, 0x18,
];

/// Session: give tokens, then data transfer.
const DATA: [u8; 4] = [0x01, 0x00, 0x01, 0x00];

/// The services: a list of names, a read, a write.
const NAMES: u8 = 0xA1;
const READ: u8 = 0xA4;
const WRITE: u8 = 0xA5;

/// The data TPDUs one answer may come in.
const MAX_PARTS: usize = 64;

/// A BER element of `parts`, its length as ot_lab.py writes it.
fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let mut element = vec![tag];
    if content.len() < 0x80 {
        element.push(content.len() as u8);
    } else {
        element.push(0x82);
        element.extend_from_slice(&(content.len() as u16).to_be_bytes());
    }
    element.extend(content);
    element
}

/// The BER elements `data` is made of: (tag, content) each.
fn elements(mut data: &[u8]) -> Result<Vec<(u8, &[u8])>, String> {
    let bad = || "a BER element that does not frame its content".to_string();
    let mut all = Vec::new();
    while let [tag, first, rest @ ..] = data {
        let (size, rest) = match (first, rest) {
            (0..=0x7F, _) => (usize::from(*first), rest),
            (0x81, [n, rest @ ..]) => (usize::from(*n), rest),
            (0x82, [high, low, rest @ ..]) => (usize::from(u16::from_be_bytes([*high, *low])), rest),
            _ => return Err(bad()),
        };
        let (content, tail) = rest.split_at_checked(size).ok_or_else(bad)?;
        all.push((*tag, content));
        data = tail;
    }
    if data.is_empty() { Ok(all) } else { Err(bad()) }
}

/// The content of the first element of `data` tagged `tag`.
fn inside(data: &[u8], tag: u8) -> Result<&[u8], String> {
    let found = elements(data)?.into_iter().find(|(t, _)| *t == tag);
    found.map(|(_, content)| content).ok_or_else(|| format!("no element 0x{tag:02X} in {}", hex::encode(data)))
}

/// A confirmed request: `service` as number `invoke`, a whole TPKT.
fn request(invoke: u8, service: &[u8]) -> Vec<u8> {
    let mms = tlv(0xA0, &[&tlv(0x02, &[&[invoke]]), service]);
    let ppdu = tlv(0x61, &[&tlv(0x30, &[&[0x02, 0x01, 0x03], &tlv(0xA0, &[&mms])])]);
    tpkt(&[&[0x02, 0xF0, 0x80], &DATA[..], &ppdu].concat())
}

/// The variable `item` of `domain`, as the one in a list.
fn variable(domain: &str, item: &str) -> Vec<u8> {
    let name = tlv(0xA1, &[&tlv(0x1A, &[domain.as_bytes()]), &tlv(0x1A, &[item.as_bytes()])]);
    tlv(0xA0, &[&tlv(0x30, &[&tlv(0xA0, &[&name])])])
}

/// getNameList: the domains, IEC 61850's logical devices.
fn domains() -> Vec<u8> {
    tlv(NAMES, &[&tlv(0xA0, &[&[0x80, 0x01, 0x09]]), &tlv(0xA1, &[&[0x80, 0x00]])])
}

/// getNameList: the variables in `domain`.
fn names(domain: &str) -> Vec<u8> {
    let scope = tlv(0xA1, &[&tlv(0x81, &[domain.as_bytes()])]);
    tlv(NAMES, &[&tlv(0xA0, &[&[0x80, 0x01, 0x00]]), &scope])
}

fn read(domain: &str, item: &str) -> Vec<u8> {
    tlv(READ, &[&tlv(0xA1, &[&variable(domain, item)])])
}

fn write(domain: &str, item: &str, value: &[u8]) -> Vec<u8> {
    tlv(WRITE, &[&variable(domain, item), &tlv(0xA0, &[value])])
}

/// The value of a switch's Oper: ctlVal (`close` it, else open), the origin
/// (3, remote control), ctlNum 1, the time `at` (UTC, seconds), no test, no
/// check.
pub fn order(close: bool, at: u32) -> Vec<u8> {
    let time = [&[0x91, 0x08], &at.to_be_bytes()[..], &[0, 0, 0, 0x0A]].concat();
    tlv(
        0xA2,
        &[
            &[0x83, 0x01, u8::from(close)],
            &tlv(0xA2, &[&[0x85, 0x01, 0x03, 0x89, 0x00]]),
            &[0x86, 0x01, 0x01],
            &time,
            &[0x83, 0x01, 0x00],
            &[0x84, 0x02, 0x06, 0x00],
        ],
    )
}

/// The content of the confirmed response in the session PDU `spdu`: to the
/// request `invoke`, for `service`.  Refused by the server, or anything else:
/// Err.
fn confirmed(spdu: &[u8], invoke: u8, service: u8) -> Result<Vec<u8>, String> {
    let ppdu = spdu.strip_prefix(&DATA).ok_or_else(|| format!("not an MMS answer: {}", hex::encode(spdu)))?;
    let mms = inside(inside(inside(ppdu, 0x61)?, 0x30)?, 0xA0)?;
    let whole = elements(mms)?;
    let &[(kind, content)] = &whole[..] else {
        return Err(format!("not one MMS answer: {}", hex::encode(mms)));
    };
    match (kind, &elements(content)?[..]) {
        (0xA1, [(0x02, number), (tag, body)]) if *number == [invoke] && *tag == service => Ok(body.to_vec()),
        (0xA2, _) => Err(format!("refused by the server (a confirmed error, {})", hex::encode(content))),
        (0xA4, _) => Err(format!("rejected by the server ({})", hex::encode(content))),
        _ => Err(format!("an answer to something else: {}", hex::encode(mms))),
    }
}

/// One MMS association.
pub struct Mms<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
    /// The next request's number.
    invoke: u8,
}

impl<'c, 'r, W: Wire> Mms<'c, 'r, W> {
    /// Connect (COTP) and open the association (Initiate).
    pub async fn open(call: &'c mut Call<'r, W>) -> Result<Mms<'c, 'r, W>, String> {
        call.send(Kind::Read, "COTP Connection Request, called TSAP 00 01", &CONNECT).await?;
        let mut mms = Mms { call, invoke: 1 };
        let confirm = mms.tpkt().await?;
        parse_cc(&confirm)?;
        mms.call.got("COTP Connection Confirm", &confirm);
        mms.call.send(Kind::Read, "MMS initiate request", &INITIATE).await?;
        let accept = mms.message("MMS initiate response").await?;
        // ISO session ACCEPT, and ACSE's result in it: accepted.
        if accept.first() != Some(&0x0E) || !accept.windows(5).any(|w| w == [0xA2, 0x03, 0x02, 0x01, 0x00]) {
            return Err(format!("the MMS association was not accepted: {}", hex::encode(accept)));
        }
        Ok(mms)
    }

    /// The names in `service`'s answer (`domains`, `names`).
    async fn list(&mut self, what: &str, service: &[u8]) -> Result<Vec<String>, String> {
        let answer = self.ask(Kind::Read, what, service).await?;
        let found = inside(&answer, 0xA0).and_then(elements).map_err(|e| format!("{what}: {e}"))?;
        found
            .iter()
            .map(|(tag, name)| {
                let text = Some(name).filter(|n| *tag == 0x1A && n.iter().all(u8::is_ascii_graphic));
                let text = text.ok_or_else(|| format!("{what}: a name that is none: {}", hex::encode(name)))?;
                Ok(String::from_utf8_lossy(text).into_owned())
            })
            .collect()
    }

    /// The server's domains.
    pub async fn domains(&mut self) -> Result<Vec<String>, String> {
        self.list("getNameList: the domains", &domains()).await
    }

    /// The variables in `domain`.
    pub async fn names(&mut self, domain: &str) -> Result<Vec<String>, String> {
        self.list(&format!("getNameList: the names in {domain}"), &names(domain)).await
    }

    /// The value of `domain`'s `item`, as MMS Data.
    pub async fn read(&mut self, domain: &str, item: &str) -> Result<Vec<u8>, String> {
        let what = format!("read {domain}/{item}");
        let answer = self.ask(Kind::Read, &what, &read(domain, item)).await?;
        let value = inside(&answer, 0xA1).map_err(|e| format!("{what}: {e}"))?;
        match elements(value).map_err(|e| format!("{what}: {e}"))?[..] {
            [(0x80, error)] => Err(format!("{what}: refused (data access error {})", hex::encode(error))),
            [_] => Ok(value.to_vec()),
            _ => Err(format!("{what}: not one value: {}", hex::encode(value))),
        }
    }

    /// Operate a switch: write `value` (`order`) to `item`, its Oper; `to` is
    /// what it does, for the log.
    pub async fn operate(&mut self, domain: &str, item: &str, to: &str, value: &[u8]) -> Result<(), String> {
        let what = format!("write {domain}/{item} ({to})");
        let kind = Kind::Change(StateChange::Operate);
        match self.ask(kind, &what, &write(domain, item, value)).await?[..] {
            [0x81, 0x00] => Ok(()),
            ref other => Err(format!("{what}: refused ({})", hex::encode(other))),
        }
    }

    /// Send `service` as the next request and read its answer.
    async fn ask(&mut self, kind: Kind, what: &str, service: &[u8]) -> Result<Vec<u8>, String> {
        let invoke = self.invoke;
        self.invoke = invoke.wrapping_add(1);
        self.call.send(kind, what, &request(invoke, service)).await?;
        let spdu = self.message(&format!("MMS answer {invoke}")).await?;
        confirmed(&spdu, invoke, service[0]).map_err(|e| format!("{what}: {e}"))
    }

    /// One TPKT, whole.
    async fn tpkt(&mut self) -> Result<Vec<u8>, String> {
        let mut frame = self.call.read(4).await?;
        let size = usize::from(u16::from_be_bytes([frame[2], frame[3]]));
        if frame[0] != 0x03 || !(7..=MAX_TPKT).contains(&size) {
            return Err(format!("the answer is not a TPKT: {}", hex::encode(frame)));
        }
        frame.extend(self.call.read(size - 4).await?);
        Ok(frame)
    }

    /// One session PDU, put together from its COTP data TPDUs, and logged.
    async fn message(&mut self, what: &str) -> Result<Vec<u8>, String> {
        let (mut spdu, mut raw) = (Vec::new(), Vec::new());
        for _ in 0..MAX_PARTS {
            let frame = self.tpkt().await?;
            if frame[4..6] != [0x02, 0xF0] {
                return Err(format!("not COTP data: {}", hex::encode(frame)));
            }
            spdu.extend_from_slice(&frame[7..]);
            raw.extend_from_slice(&frame);
            if frame[6] & 0x80 != 0 {
                self.call.got(what, &raw);
                return Ok(spdu);
            }
        }
        Err(format!("an answer of more than {MAX_PARTS} parts"))
    }
}
