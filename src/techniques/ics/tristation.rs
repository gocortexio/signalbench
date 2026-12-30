// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TriStation, the protocol of Triconex safety controllers, over UDP 1502: the
//! datagrams, byte for byte ot_lab.py's (`ts_command`,
//! `TS_STEPS`), and a session that numbers its commands from 1.  A datagram is
//! a type, a 0, its data's length, the data and a CRC-16; a command's data are
//! a direction, a 0, the function, its number, two octets of 0, a sum, the
//! length again and what the function needs.  An answer has the command's
//! number and a code of its own.
//!
//! UDP may lose a datagram: each is sent up to three times, as the reference
//! does, and an answer to an earlier one that comes late is passed over.

use super::flow::Call;
use super::wire::{Kind, Wire};
use crate::safety::ics_target::StateChange;
use std::time::Duration;

/// The types of datagram.
const CONNECT: u8 = 0x01;
const CONNECTED: u8 = 0x02;
const COMMAND: u8 = 0x05;
/// The longest answer's data.
const MAX: usize = 1024;
/// How often a datagram is sent, how long each answer is waited for at most,
/// and how many late ones are passed over.
const TRIES: u32 = 3;
const WAIT: Duration = Duration::from_secs(2);
const LATE: u32 = 20;
/// Where a status has the project's name, and its longest.
const NAME_AT: usize = 66;
const NAME_SIZE: usize = 32;

/// A command: what it is, for the guard and the log, its function and the code
/// of its answer, and its data.
pub struct Order {
    pub kind: Kind,
    pub what: &'static str,
    function: u8,
    answer: u8,
    data: &'static [u8],
}

const fn command(kind: Kind, what: &'static str, function: u8, answer: u8, data: &'static [u8]) -> Order {
    Order { kind, what, function, answer, data }
}

const DOWNLOAD: Kind = Kind::Change(StateChange::Download);

pub const STATUS: Order = command(Kind::Read, "get control program status", 0x13, 0x6C, b"");
pub const ATTACH: Order = command(Kind::Change(StateChange::Reserve), "attach", 0x0D, 0x6A, b"");
pub const CHASSIS: Order = command(Kind::Read, "get chassis status", 0x18, 0x77, b"");
/// The project's name.
pub const START_CHANGE: Order = command(DOWNLOAD, "start download change", 0x01, 0x66, b"OTLAB\0\0\0");
/// Plain text where a program would be.
pub const ALLOCATE: Order =
    command(DOWNLOAD, "allocate program (plain text)", 0x37, 0x99, b"OTLAB-TEST: this is not a program");
pub const END_CHANGE: Order = command(DOWNLOAD, "end download change", 0x0B, 0x67, b"");
pub const HALT: Order = command(Kind::Change(StateChange::Stop), "halt program", 0x15, 0x6E, b"");
pub const RUN: Order = command(Kind::Change(StateChange::Start), "run program", 0x14, 0x6D, b"");

/// TriStation's CRC-16 (0xA001), low octet first.
fn crc(data: &[u8]) -> [u8; 2] {
    let mut crc = 0u16;
    for b in data {
        crc ^= u16::from(*b);
        for _ in 0..8 {
            crc = crc >> 1 ^ if crc & 1 == 1 { 0xA001 } else { 0 };
        }
    }
    crc.to_le_bytes()
}

/// A datagram of type `kind` with `data`.
fn datagram(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0];
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&crc(&out));
    out
}

/// `function` with `data`, as command `number`.
fn request(function: u8, number: u8, data: &[u8]) -> Vec<u8> {
    let size = (10 + data.len() as u16).to_le_bytes();
    let head = [0, 0, function, number, 0, 0];
    let counted = head.iter().chain(&size).chain(data).map(|b| u16::from(*b));
    let sum = counted.fold(u16::from_le_bytes(size), u16::wrapping_add);
    datagram(COMMAND, &[&head[..], &sum.to_le_bytes(), &size, data].concat())
}

/// A flow to a controller.
pub struct TriStation<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
    number: u8,
    wait: Duration,
}

impl<'c, 'r, W: Wire> TriStation<'c, 'r, W> {
    /// On `call`, each answer waited for `step` or `WAIT`, whichever is less.
    pub fn on(call: &'c mut Call<'r, W>, step: Duration) -> TriStation<'c, 'r, W> {
        TriStation { call, number: 0, wait: step.min(WAIT) }
    }

    /// The next datagram, whole: its type and its data.  Ok(Err(why)): none
    /// came.
    async fn next(&mut self, what: &str) -> Result<Result<(u8, Vec<u8>), String>, String> {
        let mut whole = match self.call.read_within(4, self.wait).await {
            Ok(head) => head,
            Err(why) => return Ok(Err(why)),
        };
        let size = usize::from(u16::from_le_bytes([whole[2], whole[3]]));
        if size > MAX {
            return Err(format!("{what}: the answer is not TriStation's: {}", hex::encode(whole)));
        }
        whole.extend(self.call.read_within(size + 2, self.wait).await?);
        self.call.got(&format!("answer to {what}"), &whole);
        let (body, sum) = whole.split_at(whole.len() - 2);
        if crc(body) != sum {
            return Err(format!("{what}: an answer with a wrong checksum: {}", hex::encode(&whole)));
        }
        Ok(Ok((body[0], body[4..].to_vec())))
    }

    /// Send `bytes` until something that is no late answer (`late`) comes for
    /// it: that.
    async fn exchange(
        &mut self,
        kind: Kind,
        what: &str,
        bytes: &[u8],
        late: impl Fn(u8, &[u8]) -> bool,
    ) -> Result<(u8, Vec<u8>), String> {
        let mut silent = String::new();
        for _ in 0..TRIES {
            self.call.send(kind, what, bytes).await?;
            for _ in 0..=LATE {
                match self.next(what).await? {
                    Ok((kind, data)) if late(kind, &data) => continue,
                    Ok(answer) => return Ok(answer),
                    Err(why) => silent = why,
                }
                break;
            }
        }
        Err(silent)
    }

    /// The connection request, answered.
    pub async fn connect(&mut self) -> Result<(), String> {
        let what = "TriStation connection request";
        // It has no number: an answer to an earlier one is as good.
        match self.exchange(Kind::Read, what, &datagram(CONNECT, &[]), |_, _| false).await? {
            (CONNECTED, _) => Ok(()),
            (kind, data) => Err(format!("{what}: not the answer to it: type {kind:#04x} {}", hex::encode(data))),
        }
    }

    /// `command`, and the data of its answer.
    pub async fn ask(&mut self, command: &Order) -> Result<Vec<u8>, String> {
        self.number = self.number.wrapping_add(1);
        let (number, what) = (self.number, format!("TriStation 0x{:02X} {}", command.function, command.what));
        let bytes = request(command.function, number, command.data);
        // A connection's answer, or another command's.
        let late = |kind: u8, data: &[u8]| kind == CONNECTED || data.get(3).is_some_and(|n| *n != number);
        match self.exchange(command.kind, &what, &bytes, late).await? {
            (COMMAND, data) if data.len() >= 10 && data[..3] == [1, 0, command.answer] => Ok(data[10..].to_vec()),
            (kind, data) => Err(format!("{what}: refused, or not the answer to it: type {kind:#04x} {}", hex::encode(data))),
        }
    }

    /// The control program's status: the project's name.
    pub async fn status(&mut self) -> Result<String, String> {
        let status = self.ask(&STATUS).await?;
        let name = status.get(NAME_AT..).ok_or("a status too short for the project's name")?;
        let name: Vec<u8> = name.iter().take(NAME_SIZE).take_while(|c| **c != 0).copied().collect();
        if name.is_empty() || !name.iter().all(|c| matches!(c, 0x20..=0x7E)) {
            return Err(format!("a status with no project's name: {}", hex::encode(name)));
        }
        Ok(String::from_utf8_lossy(&name).into_owned())
    }
}
