// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! MQTT 3.1.1 over TCP 1883 as a client speaks it: the packets, byte for byte
//! ot_lab.py's (`mqtt`, `mqtt_str`), and a session of messages of
//! quality 0.  A packet is its type, its length in groups of seven bits, and
//! its fields, each string with its size before it.

use super::flow::Call;
use super::wire::{Kind, Wire};
use crate::safety::ics_target::StateChange;

/// The packets sent and read.
const CONNECT: u8 = 0x10;
const CONNACK: u8 = 0x20;
const PUBLISH: u8 = 0x30;
const SUBSCRIBE: u8 = 0x82;
const SUBACK: u8 = 0x90;
const PINGREQ: u8 = 0xC0;
const PINGRESP: u8 = 0xD0;
const DISCONNECT: u8 = 0xE0;
/// Of CONNECT: a session of its own, and a name and a password.
const CLEAN: u8 = 0x02;
const LOGIN: u8 = 0xC0;
/// Seconds between two packets that a broker is to allow.
const KEEP_ALIVE: u16 = 60;
/// The longest packet read.
const MAX: usize = 4096;

fn string(text: &str) -> Vec<u8> {
    [&(text.len() as u16).to_be_bytes()[..], text.as_bytes()].concat()
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    let mut size = body.len();
    loop {
        out.push((size & 0x7F) as u8 | if size > 0x7F { 0x80 } else { 0 });
        size >>= 7;
        if size == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// A connection to a broker.
pub struct Mqtt<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
}

impl<'c, 'r, W: Wire> Mqtt<'c, 'r, W> {
    pub fn on(call: &'c mut Call<'r, W>) -> Mqtt<'c, 'r, W> {
        Mqtt { call }
    }

    /// The broker's next packet, which must be of type `kind` (`what`, for
    /// the log): its body.
    async fn read(&mut self, kind: u8, what: &str) -> Result<Vec<u8>, String> {
        let mut head = self.call.read(1).await?;
        let mut size = 0;
        for shift in [0, 7, 14] {
            head.extend(self.call.read(1).await?);
            let digit = head[head.len() - 1];
            size |= usize::from(digit & 0x7F) << shift;
            if digit & 0x80 == 0 {
                break;
            }
        }
        if head[0] != kind || head[head.len() - 1] & 0x80 != 0 || size > MAX {
            return Err(format!("not an MQTT {what}: {}", hex::encode(head)));
        }
        let body = if size > 0 { self.call.read(size).await? } else { vec![] };
        self.call.got(what, &[&head[..], &body].concat());
        Ok(body)
    }

    /// Connect as `client`, with a name and a password if there are any.
    pub async fn connect(&mut self, client: &str, login: Option<(&str, &str)>) -> Result<(), String> {
        let mut body = string("MQTT");
        body.extend_from_slice(&[4, CLEAN | if login.is_some() { LOGIN } else { 0 }]);
        body.extend_from_slice(&KEEP_ALIVE.to_be_bytes());
        body.extend(string(client));
        if let Some((name, password)) = login {
            body.extend(string(name));
            body.extend(string(password));
        }
        self.call.send(Kind::Read, &format!("MQTT CONNECT as {client}"), &packet(CONNECT, &body)).await?;
        match self.read(CONNACK, "CONNACK").await?[..] {
            [_, 0] => Ok(()),
            [_, code] => Err(format!("MQTT CONNECT: refused with return code {code}")),
            _ => Err("MQTT CONNECT: not the answer to it".to_string()),
        }
    }

    pub async fn subscribe(&mut self, topic: &str) -> Result<(), String> {
        let number = [0, 1];
        let what = format!("MQTT SUBSCRIBE to {topic}");
        let body = [&number[..], &string(topic), &[0]].concat();
        self.call.send(Kind::Read, &what, &packet(SUBSCRIBE, &body)).await?;
        let answer = self.read(SUBACK, "SUBACK").await?;
        if answer == [0, 1, 0] { Ok(()) } else { Err(format!("{what}: refused: {}", hex::encode(answer))) }
    }

    /// The next message, which must be on `topic`: what it says.
    pub async fn message(&mut self, topic: &str) -> Result<Vec<u8>, String> {
        let body = self.read(PUBLISH, "PUBLISH").await?;
        let text = body.strip_prefix(string(topic).as_slice());
        text.map(<[u8]>::to_vec).ok_or_else(|| format!("a message that is not on {topic}: {}", hex::encode(&body)))
    }

    pub async fn publish(&mut self, topic: &str, text: &str) -> Result<(), String> {
        let packet = packet(PUBLISH, &[&string(topic)[..], text.as_bytes()].concat());
        self.call.send(Kind::Change(StateChange::Write), &format!("MQTT PUBLISH on {topic}"), &packet).await
    }

    /// A ping: its answer shows that everything before it arrived.
    pub async fn ping(&mut self) -> Result<(), String> {
        self.call.send(Kind::Read, "MQTT PINGREQ", &packet(PINGREQ, &[])).await?;
        self.read(PINGRESP, "PINGRESP").await.map(|_| ())
    }

    pub async fn disconnect(&mut self) -> Result<(), String> {
        self.call.send(Kind::Read, "MQTT DISCONNECT", &packet(DISCONNECT, &[])).await
    }
}
