// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's IEC 61850 server: the sinkhole's feeder relay on port
//! 102 (sinkhole_responder.py, the `_mms_*` functions), ported
//! function for function, so every reply is the responder's byte for byte
//! (tests/fixtures/sinkhole_mms.txt).  One `Relay` per connection, with its
//! own three switches.
//!
//! A GE Multilin F60 with one logical device, SBENCH_F60CTRL: LLN0, MMXU1 and
//! the switch controllers CSWI1 to CSWI3, all closed when a connection
//! starts.  It answers Initiate, Conclude, Status, Identify, GetNameList, Read
//! and the Write of CSWIn$CO$Pos$Oper, whose order it takes at once.  A
//! Connection Request for another TSAP than 00 01 is closed: what is asked
//! for there is an S7 CPU, which this device is not.

use super::engine::{Answer, Engine};
use super::iec104::grid;
use super::{s7, Clock};
use std::collections::BTreeMap;
use std::time::Duration;

const TSAP: [u8; 2] = [0x00, 0x01];
/// The longest PDU put together from data TPDUs, and the variables in one
/// Read or Write.
const MAX_PDU: usize = 4096;
const MAX_ITEMS: usize = 16;
const DOMAIN: &[u8] = b"SBENCH_F60CTRL";
const SWITCHES: usize = 3;
/// The contexts a client proposes: 1 ACSE, 3 MMS.
const CONTEXTS: [&[u8]; 2] = [
    &[0x02, 0x01, 0x01, 0x06, 0x04, 0x52, 0x01, 0x00, 0x01],
    &[0x02, 0x01, 0x03, 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x01],
];
/// Session: give tokens, data transfer.
const DATA: [u8; 4] = [0x01, 0x00, 0x01, 0x00];

/// `_der`.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n @ 0..=0x7F => v.push(n as u8),
        n @ 0x80..=0xFF => v.extend_from_slice(&[0x81, n as u8]),
        n => {
            v.push(0x82);
            v.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    v.extend_from_slice(content);
    v
}

/// `_mms_items`: (tag, content) of the TLVs `data` is made of; a two-byte tag
/// is read as one number.
fn items(data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let lead = if rest[0] & 0x1F == 0x1F { Some(rest[0]) } else { None };
        if lead.is_some() {
            rest = &rest[1..];
        }
        let (size, body) = match *rest {
            [_, n @ 0..=0x7F, ..] => (usize::from(n), &rest[2..]),
            [_, 0x81, n, ..] => (usize::from(n), &rest[3..]),
            [_, 0x82, high, low, ..] => (usize::from(u16::from_be_bytes([high, low])), &rest[4..]),
            _ => return None,
        };
        let (content, tail) = body.split_at_checked(size)?;
        out.push((lead.map_or(0, |lead| u16::from(lead) << 8) | u16::from(rest[0]), content));
        rest = tail;
    }
    Some(out)
}

/// `_mms_one`: the content of the one TLV `data` is, tagged `tag`.
fn one(data: &[u8], tag: u16) -> Option<&[u8]> {
    match items(data)?[..] {
        [(t, content)] if t == tag => Some(content),
        _ => None,
    }
}

/// The content of the last TLV tagged `tag`.
fn last<'a>(parts: &[(u16, &'a [u8])], tag: u16) -> Option<&'a [u8]> {
    parts.iter().rfind(|(t, _)| *t == tag).map(|(_, content)| *content)
}

/// `_mms_variables`: the (domain, name) pairs of a listOfVariable's content.
fn variables(data: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut out = Vec::new();
    for (tag, item) in items(data)? {
        if tag != 0x30 || out.len() >= MAX_ITEMS {
            return None;
        }
        match items(one(one(item, 0xA0)?, 0xA1)?)?[..] {
            [(0x1A, domain), (0x1A, name)] => out.push((domain, name)),
            _ => return None,
        }
    }
    Some(out)
}

/// `_mms_accept`: the session ACCEPT with the presentation, ACSE and MMS
/// initiate answers in it.
fn accept() -> Vec<u8> {
    let context = der(0x30, &[0x80, 0x01, 0x00, 0x81, 0x02, 0x51, 0x01]);
    let detail = [
        &[0x80, 0x01, 0x01, 0x81, 0x03, 0x05, 0xF1, 0x00, 0x82, 0x0C, 0x03, 0xEE, 0x1C][..],
        &[0, 0, 0, 0, 0, 0, 0, 0xED, 0x18],
    ]
    .concat();
    let limits = [0x80, 0x03, 0x00, 0xFD, 0xE8, 0x81, 0x01, 0x05, 0x82, 0x01, 0x05, 0x83, 0x01, 0x05];
    let initiate = der(0xA9, &[&limits[..], &der(0xA4, &detail)].concat());
    let external = [&[0x06, 0x02, 0x51, 0x01, 0x02, 0x01, 0x03][..], &der(0xA0, &initiate)].concat();
    let result = [
        &[0xA1, 0x07, 0x06, 0x05, 0x28, 0xCA, 0x22, 0x02, 0x03, 0xA2, 0x03, 0x02, 0x01, 0x00][..],
        &[0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00],
    ]
    .concat();
    let aare = der(0x61, &[result, der(0xBE, &der(0x28, &external))].concat());
    let user = der(0x61, &der(0x30, &[&[0x02, 0x01, 0x01][..], &der(0xA0, &aare)].concat()));
    let answer = [&[0x83, 0x04, 0, 0, 0, 1][..], &der(0xA5, &[&context[..], &context].concat()), &user].concat();
    let present = der(0x31, &[&[0xA0, 0x03, 0x80, 0x01, 0x01][..], &der(0xA2, &answer)].concat());
    let head = [0x05, 0x06, 0x13, 0x01, 0x00, 0x16, 0x01, 0x02, 0x14, 0x02, 0x00, 0x02, 0x34, 0x02, 0x00, 0x01];
    let body = [&head[..], &[0xC1, present.len() as u8], &present].concat();
    [&[0x0E, body.len() as u8][..], &body].concat()
}

/// `_mms_tree`: each name and the names directly under it, none for a value.
fn tree() -> BTreeMap<String, Vec<String>> {
    let mut leaves: Vec<String> = ["stVal", "q", "t"].iter().map(|x| format!("LLN0$ST$Mod${x}")).collect();
    leaves.extend(["mag$f", "q", "t"].iter().map(|x| format!("MMXU1$MX$TotW${x}")));
    for n in 1..=SWITCHES {
        let of = ["CF$Pos$ctlModel", "CO$Pos$Oper", "CO$Pos$SBO", "ST$Pos$stVal", "ST$Pos$q", "ST$Pos$t"];
        leaves.extend(of.iter().map(|x| format!("CSWI{n}${x}")));
    }
    let mut tree: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for leaf in leaves {
        let parts: Vec<&str> = leaf.split('$').collect();
        for i in 1..=parts.len() {
            let name = parts[..i].join("$");
            tree.entry(name.clone()).or_default();
            let above = tree.entry(parts[..i - 1].join("$")).or_default();
            if !above.contains(&name) {
                above.push(name);
            }
        }
    }
    // What the names of one part were put under.
    tree.remove("");
    tree
}

/// `_mms_order`: (on, test) of an Oper structure.
fn order(data: &[u8]) -> Option<(bool, bool)> {
    let parts = items(one(data, 0xA2)?)?;
    let tags: Vec<u16> = parts.iter().map(|(tag, _)| *tag).collect();
    if tags != [0x83, 0xA2, 0x86, 0x91, 0x83, 0x84] {
        return None;
    }
    match (parts[0].1, parts[4].1) {
        ([on], [test]) => Some((*on != 0, *test != 0)),
        _ => None,
    }
}

/// `_mms_error`: a confirmed error of the access class.
fn error(invoke: &[u8], code: u8) -> Vec<u8> {
    let class = der(0xA2, &der(0xA0, &[0x87, 0x01, code]));
    der(0xA2, &[der(0x80, invoke), class].concat())
}

/// One connection's relay.
pub(crate) struct Relay {
    clock: Clock,
    tree: BTreeMap<String, Vec<String>>,
    /// The TPDU size agreed; None before the Connection Confirm.
    limit: Option<usize>,
    /// Whether the association is open.
    open: bool,
    /// The parts of a PDU that has not ended.
    pending: Vec<u8>,
    tpkts: u32,
    /// The switches' positions, true closed.
    on: [bool; SWITCHES],
}

fn close(why: &str) -> Answer {
    Answer::default().closing(why)
}

impl Relay {
    pub fn new(clock: Clock) -> Relay {
        Relay { clock, tree: tree(), limit: None, open: false, pending: vec![], tpkts: 0, on: [true; SWITCHES] }
    }

    /// `_mms_value`: a name's value as MMS Data.
    fn value(&self, name: &str, t: f64) -> Vec<u8> {
        let under = self.tree.get(name).map(Vec::as_slice).unwrap_or_default();
        if !under.is_empty() {
            return der(0xA2, &under.iter().map(|x| self.value(x, t)).collect::<Vec<_>>().concat());
        }
        let node = name.split('$').next().unwrap_or_default();
        let closed = node.strip_prefix("CSWI").and_then(|n| n.parse::<usize>().ok());
        let closed = closed.and_then(|n| self.on.get(n.wrapping_sub(1))).copied().unwrap_or(false);
        match name.rsplit('$').next().unwrap_or_default() {
            "f" => {
                let share = self.on.iter().filter(|on| **on).count() as f64 / SWITCHES as f64;
                [&[0x87, 0x05, 0x08][..], &(grid(t, share)[2] as f32).to_be_bytes()].concat()
            }
            "q" => vec![0x84, 0x03, 0x03, 0x00, 0x00],
            "t" => [&[0x91, 0x08][..], &(t as u32).to_be_bytes(), &[0, 0, 0, 0x0A]].concat(),
            "SBO" => vec![0x8A, 0x00],
            "ctlModel" => vec![0x85, 0x01, 0x01],
            _ if node == "LLN0" => vec![0x85, 0x01, 0x01],
            "stVal" => vec![0x84, 0x02, 0x06, if closed { 0x80 } else { 0x40 }],
            _ => {
                let origin = [0xA2, 0x05, 0x85, 0x01, 0x00, 0x89, 0x00, 0x86, 0x01, 0x00];
                let rest = [0x83, 0x01, 0x00, 0x84, 0x02, 0x06, 0x00];
                der(0xA2, &[&[0x83, 0x01, u8::from(closed)][..], &origin, &[0x91, 0x08], &[0; 8], &rest].concat())
            }
        }
    }

    /// Whether the relay has `domain`'s `name`.
    fn has(&self, domain: &[u8], name: &[u8]) -> Option<&str> {
        let name = std::str::from_utf8(name).ok().filter(|_| domain == DOMAIN)?;
        self.tree.get_key_value(name).map(|(name, _)| name.as_str())
    }

    /// `_mms_names`: GetNameList.
    fn names(&self, invoke: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let parts = items(body)?;
        let kind = one(last(&parts, 0xA0)?, 0x80)?;
        let (scope, given) = match items(last(&parts, 0xA1)?)?[..] {
            [only] => only,
            _ => return None,
        };
        if scope == 0x81 && given != DOMAIN {
            return Some(error(invoke, 2));
        }
        let mut names: Vec<&[u8]> = match (kind, scope) {
            ([0x09], 0x80) => vec![DOMAIN],
            ([0x00], 0x81) => self.tree.keys().map(String::as_bytes).collect(),
            _ => vec![],
        };
        if let Some(after) = last(&parts, 0x82) {
            let Some(at) = names.iter().position(|name| *name == after) else {
                return Some(error(invoke, 2));
            };
            names.drain(..=at);
        }
        let list: Vec<Vec<u8>> = names.iter().map(|name| der(0x1A, name)).collect();
        let answer = [&der(0xA0, &list.concat())[..], &[0x81, 0x01, 0x00]].concat();
        Some(der(0xA1, &[der(0x02, invoke), der(0xA1, &answer)].concat()))
    }

    /// `_mms_write`: one result a variable; what moved.
    fn write(&mut self, body: &[u8]) -> Option<(Vec<u8>, Vec<String>)> {
        let (names, values) = match items(body)?[..] {
            [(0xA0, names), (0xA0, values)] => (variables(names)?, items(values)?),
            _ => return None,
        };
        if names.is_empty() || values.len() != names.len() {
            return None;
        }
        let (mut out, mut moved) = (Vec::new(), Vec::new());
        for ((domain, name), (tag, value)) in names.into_iter().zip(values) {
            let error = match self.has(domain, name).map(|name| name.strip_suffix("$CO$Pos$Oper")) {
                None => 10,
                Some(None) => 3,
                Some(Some(node)) => {
                    let switch = node.trim_start_matches("CSWI").parse::<usize>().unwrap_or(1);
                    match u8::try_from(tag).ok().and_then(|tag| order(&der(tag, value))) {
                        None => 7,
                        Some((on, test)) => {
                            if !test {
                                self.on[(switch - 1) % SWITCHES] = on;
                                moved.push(format!("switch {switch} {}", if on { "closed" } else { "open" }));
                            }
                            0
                        }
                    }
                }
            };
            out.extend_from_slice(if error == 0 { &[0x81, 0x00] } else { &[0x80, 0x01] });
            if error != 0 {
                out.push(error);
            }
        }
        Some((out, moved))
    }

    /// `_mms_request`: the MMS PDU that answers one (none: nothing asked for
    /// one) and what it was; None to close.
    fn request(&mut self, pdu: &[u8]) -> Option<(Vec<u8>, Answer)> {
        let op = |what: &str| Answer::to(format!("MMS {what}"), vec![]);
        let (tag, content) = *items(pdu)?.first()?;
        match tag {
            0x8B => return Some((vec![0x8C, 0x00], op("conclude"))),
            0xA0 => {}
            _ => return Some((vec![], Answer::default())),
        }
        let (invoke, service, body) = match items(content)?[..] {
            [(0x02, invoke), (service, body)] if (1..=4).contains(&invoke.len()) => (invoke, service, body),
            _ => return None,
        };
        let (answer, was) = match service {
            0xA1 => return Some((self.names(invoke, body)?, op("getNameList"))),
            0x80 => (vec![0xA0, 0x06, 0x80, 0x01, 0x00, 0x81, 0x01, 0x00], op("status")),
            0x82 => {
                let who = [der(0x80, b"GE Multilin"), der(0x81, b"F60"), der(0x82, b"7.20")].concat();
                (der(0xA2, &who), op("identify"))
            }
            0xA4 => {
                let asked = variables(one(last(&items(body)?, 0xA1)?, 0xA0)?)?;
                if asked.is_empty() {
                    return None;
                }
                let now = self.clock.now();
                let value = |(domain, name): (&[u8], &[u8])| match self.has(domain, name) {
                    Some(name) => self.value(name, now),
                    None => vec![0x80, 0x01, 0x0A],
                };
                let values: Vec<Vec<u8>> = asked.into_iter().map(value).collect();
                (der(0xA4, &der(0xA1, &values.concat())), op("read"))
            }
            0xA5 => {
                let (results, moved) = self.write(body)?;
                let was = op("write");
                let was = if moved.is_empty() { was } else { was.changing(moved.join(", ")) };
                (der(0xA5, &results), was)
            }
            _ => {
                let reject = [&der(0x80, invoke)[..], &[0x81, 0x01, 0x01]].concat();
                return Some((der(0xA4, &reject), op("service it does not have, rejected")));
            }
        };
        Some((der(0xA1, &[der(0x02, invoke), answer].concat()), was))
    }

    /// `_mms_spdu`: the session PDU that answers one, and what it was; None to
    /// close.
    fn session(&mut self, spdu: &[u8]) -> Option<(Vec<u8>, Answer)> {
        if !self.open {
            let proposed = CONTEXTS.iter().all(|c| spdu.windows(c.len()).any(|w| w == *c));
            if spdu[0] != 0x0D || !proposed {
                return None;
            }
            self.open = true;
            return Some((accept(), Answer::to("MMS initiate", vec![])));
        }
        let ppdu = spdu.strip_prefix(&DATA)?;
        let mms = match items(one(one(ppdu, 0x61)?, 0x30)?)?[..] {
            [(0x02, [0x03]), (0xA0, mms)] => mms,
            _ => return None,
        };
        let (reply, was) = self.request(mms)?;
        if reply.is_empty() {
            return Some((reply, was));
        }
        let list = [&[0x02, 0x01, 0x03][..], &der(0xA0, &reply)].concat();
        Some(([&DATA[..], &der(0x61, &der(0x30, &list))].concat(), was))
    }

    /// The Connection Request.
    fn connect(&mut self, tpdu: &[u8]) -> Answer {
        let Some((src, size, calling, called)) = s7::cotp_request(tpdu) else {
            return close("not a COTP Connection Request");
        };
        if called.as_deref() != Some(&TSAP) {
            return close("a Connection Request for another TSAP than 00 01");
        }
        self.limit = Some(size.map_or(s7::DEFAULT_TPDU, |code| 1 << code));
        Answer::to("COTP connection", vec![s7::confirm(&src, size, calling.as_deref(), &TSAP)])
    }
}

impl Engine for Relay {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let most = self.limit.map_or(s7::MAX_CR, |limit| 4 + limit);
        match *buf {
            [version, ..] if version != 0x03 => Err("not a TPKT".to_string()),
            [_, _, high, low, ..] => {
                let size = usize::from(u16::from_be_bytes([high, low]));
                if !(7..=most).contains(&size) {
                    return Err(format!("a TPKT of {size} bytes"));
                }
                Ok(Some(size).filter(|n| buf.len() >= *n))
            }
            _ => Ok(None),
        }
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        let Some(limit) = self.limit else {
            return self.connect(&message[4..]);
        };
        self.tpkts += 1;
        if self.tpkts > s7::MAX_TPKTS {
            return close("too many TPKTs");
        }
        let [0x02, 0xF0, end, part @ ..] = &message[4..] else {
            return close("not a COTP data TPDU");
        };
        if self.pending.len() + part.len() > MAX_PDU {
            return close("a PDU of too many bytes");
        }
        self.pending.extend_from_slice(part);
        if end & 0x80 == 0 || self.pending.is_empty() {
            return Answer::default();
        }
        let spdu = std::mem::take(&mut self.pending);
        match self.session(&spdu) {
            Some((reply, was)) if reply.is_empty() => was,
            Some((reply, was)) => Answer { out: vec![s7::frames(&reply, limit)], ..was },
            None if !self.open || spdu.starts_with(&DATA) => close("malformed MMS"),
            None => close("MMS released"),
        }
    }

    fn patience(&self) -> Duration {
        if self.limit.is_some() {
            s7::IDLE
        } else {
            s7::CONNECT_IDLE
        }
    }
}
