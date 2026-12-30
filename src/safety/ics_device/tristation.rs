// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's Triconex safety controller, on UDP 1502.  The sinkhole
//! has none (its UDP never leaves a private network), so this answers as
//! ot_lab.py's own server does (`ts_answer`), whose frames are
//! those of Nozomi's public dissector and decoy controller
//! (tests/fixtures/ot_lab_answers.txt): a connection request, and the eight
//! commands of `COMMANDS`, each with its reply code.  Of the 178 octets of a
//! status only what those give is filled in: a fixed head and the project's
//! name.
//!
//! What it is sent as a program is counted and dropped, never kept or run.  A
//! datagram that is not TriStation's, or a function it has not, gets silence.

use super::engine::{Answer, Engine};
use crate::safety::ics_target::frames::tristation_crc;

const CONNECT: u8 = 0x01;
const CONNECTED: u8 = 0x02;
const COMMAND: u8 = 0x05;
const STATUS: u8 = 0x13;
/// The status's first octets, its length, and where the project's name is.
const STATUS_HEAD: [u8; 9] = [1, 0, 0, 0, 0x0D, 0, 1, 1, 1];
const STATUS_SIZE: usize = 178;
const NAME_AT: usize = 66;
const NAME: &[u8] = b"SIGNALBENCH_SIS1";

/// A function, its reply code, what it is, and what it changes.
struct Command {
    function: u8,
    reply: u8,
    name: &'static str,
    change: &'static str,
}

const fn command(function: u8, reply: u8, name: &'static str, change: &'static str) -> Command {
    Command { function, reply, name, change }
}

const COMMANDS: [Command; 8] = [
    command(0x01, 0x66, "start download change", "download change started"),
    command(0x0B, 0x67, "end download change", "download change ended"),
    command(0x0D, 0x6A, "attach", "attached"),
    command(STATUS, 0x6C, "get control program status", ""),
    command(0x14, 0x6D, "run program", "program running"),
    command(0x15, 0x6E, "halt program", "program halted"),
    command(0x18, 0x77, "get chassis status", ""),
    command(0x37, 0x99, "allocate program", "program allocated"),
];

/// A datagram of type `kind`: its data's length, the data, the checksum.
fn datagram(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0];
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(&tristation_crc(&out));
    out
}

/// The controller's reply `code` to command `number`.
fn reply(code: u8, number: u8, body: &[u8]) -> Vec<u8> {
    let head = [1, 0, code, number, 0, 0];
    let size = (head.len() + 4 + body.len()) as u16;
    let counted = size.to_le_bytes();
    let bytes = head.iter().chain(&counted).chain(body).map(|b| u16::from(*b));
    let sum = bytes.fold(size, u16::wrapping_add);
    datagram(COMMAND, &[&head[..], &sum.to_le_bytes(), &counted, body].concat())
}

fn status() -> Vec<u8> {
    let mut body = vec![0; STATUS_SIZE];
    body[..STATUS_HEAD.len()].copy_from_slice(&STATUS_HEAD);
    body[NAME_AT..NAME_AT + NAME.len()].copy_from_slice(NAME);
    body
}

/// One flow's controller.  It answers any command at any time, as the server
/// it is after does.
pub(crate) struct Tricon;

impl Tricon {
    pub fn new() -> Tricon {
        Tricon
    }
}

impl Engine for Tricon {
    /// A datagram is a message, whole and with its checksum right.
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let whole = buf.split_last_chunk::<2>().is_some_and(|(body, crc)| {
            body.len() >= 4
                && tristation_crc(body) == *crc
                && usize::from(u16::from_le_bytes([body[2], body[3]])) == body.len() - 4
        });
        if whole { Ok(Some(buf.len())) } else { Err("not a TriStation datagram".to_string()) }
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        match message {
            [CONNECT, ..] => Answer::to("connection request", vec![datagram(CONNECTED, &[])]),
            [COMMAND, _, _, _, _, _, function, number, rest @ ..] if message.len() >= 16 => {
                let Some(command) = COMMANDS.iter().find(|command| command.function == *function) else {
                    return Answer::default();
                };
                let body = if *function == STATUS { status() } else { vec![] };
                let answer = Answer::to(command.name, vec![reply(command.reply, *number, &body)]);
                // The rest of its head is 6 octets, its checksum 2.
                match (command.change, rest.len().saturating_sub(8)) {
                    ("", _) => answer,
                    (change, 0) => answer.changing(change),
                    (change, more) => answer.changing(format!("{change} ({more} octets, dropped)")),
                }
            }
            _ => Answer::default(),
        }
    }
}
