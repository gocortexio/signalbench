// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! DNP3 (IEEE 1815) over TCP 20000 as a master speaks it: the frames, byte
//! for byte ot_lab.py's (`dnp3_frame`), and a session that reads
//! the outstation's (every checksum verified).  A request is one link frame,
//! one transport segment and one application fragment; so is each answer read.

use super::flow::Call;
use super::wire::{Kind, Wire};

/// The master's address, the outstation's, and everyone's.
const MASTER: u16 = 1;
pub const OUTSTATION: u16 = 10;
pub const EVERYONE: u16 = 0xFFFF;

/// The functions the techniques use.
pub const READ: u8 = 0x01;
pub const WRITE: u8 = 0x02;
pub const DIRECT_OPERATE: u8 = 0x05;
pub const COLD_RESTART: u8 = 0x0D;
pub const WARM_RESTART: u8 = 0x0E;
pub const STOP_APPLICATION: u8 = 0x12;
pub const ENABLE_UNSOLICITED: u8 = 0x14;
pub const DISABLE_UNSOLICITED: u8 = 0x15;

/// The outstation's own: a response, an unsolicited one.
const RESPONSE: u8 = 0x81;
const UNSOLICITED: u8 = 0x82;

/// Unsolicited reports read before the answer to a request.
const MAX_REPORTS: usize = 32;

/// In the first octet of the internal indications: a broadcast came, the
/// device has restarted; in the second: no such function, no such point.
pub const BROADCAST_CAME: u8 = 0x01;
pub const RESTARTED: u8 = 0x80;
pub const NO_FUNCTION: u8 = 0x01;
pub const NO_POINT: u8 = 0x04;

/// `block` with its checksum behind it.
fn with_crc(block: &[u8]) -> Vec<u8> {
    let mut crc = 0u16;
    for b in block {
        crc ^= u16::from(*b);
        for _ in 0..8 {
            crc = crc >> 1 ^ if crc & 1 == 1 { 0xA6BC } else { 0 };
        }
    }
    [block, &(!crc).to_le_bytes()].concat()
}

/// A request to the outstation `to`: `function` with `objects`, as number
/// `sequence`.
pub fn request(to: u16, sequence: u8, function: u8, objects: &[u8]) -> Vec<u8> {
    // Transport: the first segment and the last, number 0; application: the
    // same of its fragment.
    let user = [&[0xC0, 0xC0 | sequence & 0x0F, function], objects].concat();
    let mut head = vec![0x05, 0x64, 5 + user.len() as u8, 0xC4];
    head.extend_from_slice(&to.to_le_bytes());
    head.extend_from_slice(&MASTER.to_le_bytes());
    user.chunks(16).fold(with_crc(&head), |mut frame, block| {
        frame.extend(with_crc(block));
        frame
    })
}

/// What the outstation says.
#[derive(Debug)]
pub struct Response {
    control: u8,
    function: u8,
    /// The internal indications.
    pub iin: [u8; 2],
    pub objects: Vec<u8>,
}

/// A connection to an outstation.
pub struct Dnp3<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
    /// An earlier request was not answered: its answer may come yet.
    late: bool,
}

impl<'c, 'r, W: Wire> Dnp3<'c, 'r, W> {
    pub fn on(call: &'c mut Call<'r, W>) -> Dnp3<'c, 'r, W> {
        Dnp3 { call, late: false }
    }

    /// On a connection where a request was not answered: an answer to another
    /// than the one asked is skipped.
    pub fn after_a_failure(call: &'c mut Call<'r, W>) -> Dnp3<'c, 'r, W> {
        Dnp3 { call, late: true }
    }

    /// Send `function` with `objects` (`what`, for the log) and read the
    /// response to it, whose second indications must be `expected`: 0, or the
    /// refusal of what the outstation does not have.
    pub async fn ask(
        &mut self,
        kind: Kind,
        what: &str,
        (sequence, function): (u8, u8),
        objects: &[u8],
        expected: u8,
    ) -> Result<Response, String> {
        self.call.send(kind, what, &request(OUTSTATION, sequence, function, objects)).await?;
        for _ in 0..MAX_REPORTS {
            let answer = self.response().await?;
            if answer.function == UNSOLICITED {
                continue;
            }
            let ours = answer.function == RESPONSE && answer.control & 0x0F == sequence & 0x0F;
            if !ours && self.late {
                continue;
            }
            if !ours {
                return Err(format!("{what}: an answer to something else: {answer:?}"));
            }
            return match answer.iin[1] {
                iin if iin == expected => Ok(answer),
                0 => Err(format!("{what}: accepted, not refused")),
                iin => Err(format!("{what}: refused (IIN2 {iin:#04x})")),
            };
        }
        Err(format!("{what}: more than {MAX_REPORTS} unsolicited reports and no answer"))
    }

    /// Send `function` to every outstation: nothing answers that.
    pub async fn broadcast(&mut self, kind: Kind, what: &str, function: u8, objects: &[u8]) -> Result<(), String> {
        self.call.send(kind, what, &request(EVERYONE, 0, function, objects)).await
    }

    /// The next message, which must be an unsolicited report.
    pub async fn unsolicited(&mut self) -> Result<Response, String> {
        let report = self.response().await?;
        if report.function == UNSOLICITED {
            Ok(report)
        } else {
            Err(format!("not an unsolicited report: {report:?}"))
        }
    }

    /// One frame of the outstation's, whole.
    async fn response(&mut self) -> Result<Response, String> {
        let mut raw = self.call.read(10).await?;
        let bad = |raw: &[u8]| format!("the answer is not DNP3: {}", hex::encode(raw));
        let size = usize::from(raw[2]).saturating_sub(5);
        let ours = raw[4..6] == MASTER.to_le_bytes() && raw[6..8] == OUTSTATION.to_le_bytes();
        // Transport, application control, function, two of indications.
        if raw[..2] != [0x05, 0x64] || with_crc(&raw[..8]) != raw || !ours || size < 5 {
            return Err(bad(&raw));
        }
        let mut user = Vec::new();
        while user.len() < size {
            let part = (size - user.len()).min(16);
            let block = self.call.read(part + 2).await?;
            raw.extend_from_slice(&block);
            if with_crc(&block[..part]) != block {
                return Err(format!("a wrong DNP3 checksum: {}", hex::encode(raw)));
            }
            user.extend_from_slice(&block[..part]);
        }
        // The first and the last of both.
        if user[0] & 0xC0 != 0xC0 || user[1] & 0xC0 != 0xC0 {
            return Err(format!("a DNP3 answer in parts: {}", hex::encode(raw)));
        }
        let what = if user[2] == UNSOLICITED { "unsolicited report" } else { "response" };
        self.call.got(&format!("DNP3 {what}, IIN {:02x}{:02x}", user[3], user[4]), &raw);
        Ok(Response { control: user[1], function: user[2], iin: [user[3], user[4]], objects: user[5..].to_vec() })
    }
}
