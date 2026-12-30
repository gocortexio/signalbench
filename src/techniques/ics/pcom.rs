// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! PCOM, Unitronics' protocol, over TCP 20256 as VisiLogic speaks it: the
//! frames, byte for byte ot_lab.py's (`pcom_ascii`,
//! `pcom_binary`), and a session that numbers its requests from 1.  An ASCII
//! message is `/`, the unit, a command, its checksum; a binary one has the
//! command in a header.  Both are answered with the request's number.

use super::flow::Call;
use super::wire::{Kind, Wire};

/// The kinds of message, as PCOM/TCP's header names them.
const ASCII: u8 = 0x65;
const BINARY: u8 = 0x66;
/// The unit asked, and the longest answer read.
const UNIT: &str = "00";
const MAX: usize = 1024;
/// The binary command that asks for the controller's name; an answer's is
/// 0x80 more.
const NAME: u8 = 0x0C;

/// PCOM/TCP's header and `body`.
fn message(number: u16, kind: u8, body: &[u8]) -> Vec<u8> {
    let mut v = number.to_be_bytes().to_vec();
    v.extend_from_slice(&[kind, 0]);
    v.extend_from_slice(&(body.len() as u16).to_le_bytes());
    v.extend_from_slice(body);
    v
}

/// The ASCII checksum: the sum of what is between the start and it.
fn summed(text: &[u8]) -> String {
    format!("{:02X}", text.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)))
}

/// The binary checksum: 16 bits, what is missing to 0x10000.
fn negated(bytes: &[u8]) -> [u8; 2] {
    let sum: u16 = bytes.iter().fold(0, |sum, b| sum.wrapping_add(u16::from(*b)));
    sum.wrapping_neg().to_le_bytes()
}

/// An ASCII request to unit 0.
pub fn ascii(number: u16, command: &str) -> Vec<u8> {
    let text = [UNIT, command].concat();
    let sum = summed(text.as_bytes());
    message(number, ASCII, format!("/{text}{sum}\r").as_bytes())
}

/// A binary request with no data.
pub fn binary(number: u16, command: u8) -> Vec<u8> {
    let mut body = b"/_OPLC\x00\xfe\x01\x00\x00\x00".to_vec();
    body.push(command);
    body.extend_from_slice(&[0; 9]);
    let sum = negated(&body);
    body.extend_from_slice(&sum);
    body.extend_from_slice(&negated(&[]));
    body.push(b'\\');
    message(number, BINARY, &body)
}

/// Printable text, or its bytes.
fn shown(text: &[u8]) -> String {
    if text.iter().all(|c| matches!(c, 0x20..=0x7E)) {
        String::from_utf8_lossy(text).trim_end().to_string()
    } else {
        hex::encode(text)
    }
}

/// A connection to a controller.
pub struct Pcom<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
    number: u16,
}

impl<'c, 'r, W: Wire> Pcom<'c, 'r, W> {
    pub fn on(call: &'c mut Call<'r, W>) -> Pcom<'c, 'r, W> {
        Pcom { call, number: 0 }
    }

    /// The body of the answer to request `number` of `kind`.
    async fn answer(&mut self, what: &str, kind: u8) -> Result<Vec<u8>, String> {
        let head = self.call.read(6).await?;
        let size = usize::from(u16::from_le_bytes([head[4], head[5]]));
        if head[..2] != self.number.to_be_bytes() || head[2..4] != [kind, 0] || !(6..=MAX).contains(&size) {
            return Err(format!("{what}: the answer is not PCOM's to it: {}", hex::encode(head)));
        }
        let body = self.call.read(size).await?;
        self.call.got(&format!("answer to {what}"), &[&head[..], &body].concat());
        Ok(body)
    }

    /// Send the ASCII `command` and read the answer to it: what follows the
    /// command's two letters.
    pub async fn ask(&mut self, kind: Kind, what: &str, command: &str) -> Result<String, String> {
        self.number += 1;
        self.call.send(kind, what, &ascii(self.number, command)).await?;
        let body = self.answer(what, ASCII).await?;
        // "/A", the unit, two letters, the data, the checksum.
        let start = ["/A", UNIT, command.get(..2).unwrap_or(command)].concat();
        let end = body.len().saturating_sub(3);
        let data = body.get(..end).and_then(|text| text.strip_prefix(start.as_bytes()));
        match data {
            Some(data) if body[end..] == *format!("{}\r", summed(&body[2..end])).as_bytes() => Ok(shown(data)),
            _ => Err(format!("{what}: not the answer to it: {}", shown(&body))),
        }
    }

    /// The controller's name, asked for in binary.
    pub async fn name(&mut self, what: &str) -> Result<String, String> {
        self.number += 1;
        self.call.send(Kind::Read, what, &binary(self.number, NAME)).await?;
        let body = self.answer(what, BINARY).await?;
        let data = body.get(24..body.len().saturating_sub(3)).unwrap_or_default();
        let good = body.starts_with(b"/_OPLC\xfe\x00")
            && body.ends_with(b"\\")
            && body.get(12) == Some(&(NAME | 0x80))
            && body.get(20..22) == Some(&(data.len() as u16).to_le_bytes())
            && body.get(22..24) == Some(&negated(&body[..22]))
            && body.get(24 + data.len()..body.len() - 1) == Some(&negated(data));
        if good {
            Ok(shown(data))
        } else {
            Err(format!("{what}: not the answer to it: {}", hex::encode(body)))
        }
    }
}
