// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's MQTT broker: the sinkhole's on port 1883
//! (sinkhole_responder.py, the `_mqtt_*` functions), ported
//! function for function, so every reply is the responder's byte for byte
//! (tests/fixtures/sinkhole_mqtt.txt).
//!
//! It lets in two kinds of client: one with IOCONTROL's name and password,
//! which are cut from its own number, and `ot-lab-check`, T1071.005-MQTT's.
//! Any other is not authorised (return code 5).  It passes nothing on: what is
//! published is read and dropped.  A client gets messages from the broker
//! alone: "ok" on `ot-lab/check`, and, if it connected as IOCONTROL does, that
//! malware's two orders, once.  Anything malformed closes the connection.

use super::engine::{Answer, Engine};
use std::time::Duration;

const CONNECT_IDLE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
const MAX_MESSAGES: u32 = 2000;
/// The longest packet, the longest topic, and the topics of one SUBSCRIBE.
const MAX: usize = 4096;
const MAX_TOPIC: usize = 256;
const MAX_FILTERS: usize = 16;
/// `_MQTT_CHECK_CLIENT`: the one client let in without a name and a password.
const CHECK_CLIENT: &[u8] = b"ot-lab-check";
const CHECK: &[u8] = b"ot-lab/check";
/// What IOCONTROL's server says to it: say what you are, and check that a
/// command runs.
const ORDERS: [&[u8]; 2] = [b"0", b"1"];

/// One connection's broker.
#[derive(Default)]
pub(crate) struct Broker {
    /// How long its client may be silent, once it has connected.
    idle: Option<Duration>,
    /// The topic an IOCONTROL client's orders are owed on.
    orders: Option<Vec<u8>>,
    packets: u32,
}

/// `_mqtt_packet`.
fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let size = body.len();
    let mut out = vec![kind];
    if size < 128 {
        out.push(size as u8);
    } else {
        out.extend_from_slice(&[(size & 0x7F) as u8 | 0x80, (size >> 7) as u8]);
    }
    out.extend_from_slice(body);
    out
}

/// A message on `topic`, of quality 0.
fn message(topic: &[u8], text: &[u8]) -> Vec<u8> {
    packet(0x30, &[&(topic.len() as u16).to_be_bytes()[..], topic, text].concat())
}

/// Where a packet's body begins and how long it is; None while its length has
/// not all come.
fn framed(buf: &[u8]) -> Result<Option<(usize, usize)>, String> {
    let mut size = 0;
    for at in 1..=4 {
        let Some(digit) = buf.get(at) else { return Ok(None) };
        size |= usize::from(digit & 0x7F) << (7 * (at - 1));
        if *digit < 0x80 {
            return if size > MAX { Err(format!("a packet past {MAX} bytes")) } else { Ok(Some((at + 1, size))) };
        }
    }
    Err("a length of more than four bytes".to_string())
}

/// `_mqtt_field`: the counted field `body` starts with, taken off it.
fn field<'b>(body: &mut &'b [u8]) -> Result<&'b [u8], String> {
    let parts = body.split_at_checked(2).and_then(|(size, rest)| {
        rest.split_at_checked(usize::from(u16::from_be_bytes([size[0], size[1]])))
    });
    let (field, rest) = parts.ok_or("a field past the packet's end")?;
    *body = rest;
    Ok(field)
}

/// `_mqtt_text`: the same for a string, UTF-8 without a NUL.
fn text<'b>(body: &mut &'b [u8]) -> Result<&'b [u8], String> {
    let field = field(body)?;
    if field.contains(&0) || std::str::from_utf8(field).is_err() {
        return Err("a string that is not UTF-8".to_string());
    }
    Ok(field)
}

/// `_mqtt_topic`: a topic's name, or (`wild`) a subscription's filter.
fn topic(text: &[u8], wild: bool) -> Result<(), String> {
    let special = |c: &u8| matches!(c, b'+' | b'#');
    let levels: Vec<&[u8]> = text.split(|c| *c == b'/').collect();
    let good = (1..=MAX_TOPIC).contains(&text.len())
        && (wild || !text.iter().any(special))
        && !levels[..levels.len() - 1].iter().any(|level| level.contains(&b'#'))
        && levels.iter().all(|level| level.len() < 2 || !level.iter().any(special));
    if good { Ok(()) } else { Err("a topic no broker takes".to_string()) }
}

/// `_MQTT_IOCONTROL`: a UUID, as text.
fn is_uuid(text: &[u8]) -> bool {
    text.len() == 36
        && text.iter().enumerate().all(|(at, c)| match at {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

impl Broker {
    pub fn new() -> Broker {
        Broker::default()
    }

    /// `_mqtt_connect`: the return code.
    fn connect(&mut self, mut body: &[u8]) -> Result<u8, String> {
        let name = text(&mut body)?;
        let head = body.split_at_checked(4).filter(|_| matches!(name, b"MQTT" | b"MQIsdp"));
        let ([level, flags, high, low], rest) = head.ok_or("not an MQTT CONNECT")? else {
            return Err("not an MQTT CONNECT".to_string());
        };
        body = rest;
        let (level, flags, keep) = (*level, *flags, u16::from_be_bytes([*high, *low]));
        if (name, level) != (b"MQTT", 4) && (name, level) != (b"MQIsdp", 3) {
            return Ok(1);
        }
        let will = flags & 0x04 != 0;
        if flags & 0x01 != 0 || flags & 0x18 == 0x18 || !will && flags & 0x38 != 0 || flags & 0xC0 == 0x40 {
            return Err("connect flags".to_string());
        }
        let client = text(&mut body)?;
        if will {
            topic(text(&mut body)?, false)?;
            field(&mut body)?;
        }
        let user = if flags & 0x80 != 0 { text(&mut body)? } else { b"" };
        let password = if flags & 0x40 != 0 { field(&mut body)? } else { b"" };
        if client.is_empty() && (level == 3 || flags & 0x02 == 0) {
            return Ok(2);
        }
        if is_uuid(client) && user == &client[2..8] && password == &client[12..30] {
            self.orders = Some([client, b"/push"].concat());
        } else if client != CHECK_CLIENT {
            return Ok(5);
        }
        let keep = Duration::from_millis(1500 * u64::from(keep));
        self.idle = Some(if keep.is_zero() { IDLE } else { keep.min(IDLE) });
        Ok(0)
    }

    /// `_mqtt_publish`: the acknowledgement a PUBLISH is owed.
    fn publish(&self, kind: u8, mut body: &[u8]) -> Result<Vec<u8>, String> {
        topic(text(&mut body)?, false)?;
        let quality = kind >> 1 & 3;
        if quality == 0 {
            return Ok(vec![]);
        }
        match body {
            [0, 0, ..] | [] | [_] => Err("a PUBLISH's quality or number".to_string()),
            [high, low, ..] if quality < 3 => Ok(packet(if quality == 1 { 0x40 } else { 0x50 }, &[*high, *low])),
            _ => Err("a PUBLISH's quality or number".to_string()),
        }
    }

    /// `_mqtt_subscribe`, of SUBSCRIBE and (`more` false) UNSUBSCRIBE.
    fn subscribe(&mut self, body: &[u8], more: bool) -> Result<Vec<u8>, String> {
        let (number, mut rest) = body.split_at(body.len().min(2));
        let (mut topics, mut granted) = (Vec::new(), Vec::new());
        let mut cut = false;
        while !rest.is_empty() {
            let name = text(&mut rest)?;
            topic(name, true)?;
            topics.push(name);
            if more {
                match rest.split_first() {
                    Some((quality, after)) => {
                        granted.push(*quality);
                        rest = after;
                    }
                    None => cut = true,
                }
            }
        }
        if topics.is_empty()
            || topics.len() > MAX_FILTERS
            || number == [0, 0]
            || cut
            || granted.iter().any(|quality| *quality > 2)
        {
            return Err("a list of topics".to_string());
        }
        if !more {
            return Ok(packet(0xB0, number));
        }
        let mut out = packet(0x90, &[number, &granted].concat());
        if topics.contains(&CHECK) {
            out.extend(message(CHECK, b"ok"));
        }
        if let Some(own) = self.orders.take_if(|own| topics.contains(&own.as_slice())) {
            out.extend(ORDERS.iter().flat_map(|order| message(&own, order)));
        }
        Ok(out)
    }

    fn packet(&mut self, buf: &[u8]) -> Result<Answer, String> {
        let kind = buf[0];
        let body = framed(buf)?.and_then(|(at, _)| buf.get(at..)).unwrap_or_default();
        Ok(match (kind, body.len()) {
            (0x10, _) => {
                let code = self.connect(body)?;
                let what = if self.orders.is_some() { "MQTT CONNECT as IOCONTROL does" } else { "MQTT CONNECT" };
                let answer = Answer::to(what, vec![packet(0x20, &[0, code])]);
                if code == 0 { answer } else { answer.closing(format!("refused with return code {code}")) }
            }
            (0x30..=0x3F, _) => {
                let out = self.publish(kind, body)?;
                Answer::to("MQTT PUBLISH, dropped", if out.is_empty() { vec![] } else { vec![out] })
            }
            (0x82 | 0xA2, _) => {
                let what = if kind == 0x82 { "MQTT SUBSCRIBE" } else { "MQTT UNSUBSCRIBE" };
                Answer::to(what, vec![self.subscribe(body, kind == 0x82)?])
            }
            (0x62, 2) => Answer { out: vec![packet(0x70, body)], ..Answer::default() },
            (0x40 | 0x50 | 0x70, 2) => Answer::default(),
            (0xC0, 0) => Answer::to("MQTT PINGREQ", vec![packet(0xD0, b"")]),
            (0xE0, 0) => Answer::to("MQTT DISCONNECT", vec![]).closing("disconnected"),
            _ => return Err("a packet no client sends".to_string()),
        })
    }
}

impl Engine for Broker {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let Some(kind) = buf.first() else { return Ok(None) };
        if (*kind == 0x10) != self.idle.is_none() {
            return Err("malformed: a CONNECT first, and only one".to_string());
        }
        let whole = framed(buf).map_err(|why| format!("malformed: {why}"))?.map(|(at, size)| at + size);
        Ok(whole.filter(|n| buf.len() >= *n))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.packets += 1;
        match self.packet(message) {
            Ok(answer) if self.packets < MAX_MESSAGES => answer,
            Ok(answer) => answer.closing(format!("{MAX_MESSAGES} packets")),
            Err(why) => Answer::default().closing(format!("malformed: {why}")),
        }
    }

    fn patience(&self) -> Duration {
        self.idle.unwrap_or(CONNECT_IDLE)
    }
}
