// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! IEC 60870-5-104 (TCP 2404) as the techniques speak it: the APDUs, byte for
//! byte ot_lab.py's (`iec_u`, `iec_i`, `asdu`, `iec_time`), and a
//! session that numbers them and reads the answers.  No Siemens, ABB or other
//! vendor's extension: the types and causes are the standard's own.

use super::flow::Call;
use super::wire::{Kind, Wire};
use crate::safety::ics_target::StateChange;
use chrono::{DateTime, Datelike, Local, Timelike};
use std::time::Duration;

/// The U-frames' control bytes; each is confirmed by the same one with the
/// confirmation bit instead (`confirmed`).
pub const TESTFR: u8 = 0x43;
pub const STARTDT: u8 = 0x07;
#[allow(dead_code)] // no technique uses it yet
pub const STOPDT: u8 = 0x13;

/// Every station: the broadcast common address.
pub const EVERY_STATION: u16 = 0xFFFF;

/// The types: single and double command, station interrogation, clock
/// synchronisation.
pub const SINGLE: u8 = 45;
pub const DOUBLE: u8 = 46;
pub const INTERROGATION: u8 = 100;
pub const CLOCK: u8 = 103;

/// Causes of transmission: activation, its confirmation, its termination.
pub const ACT: u8 = 6;
pub const CON: u8 = 7;
pub const TERM: u8 = 10;

/// In a command's qualifier: select, not execute.
pub const SELECT: u8 = 0x80;

/// The most answers one request is read for.
const MAX_ANSWERS: usize = 50;

/// How long nothing may come before `rest` takes it that nothing more will.
const QUIET: Duration = Duration::from_millis(500);

const fn confirmed(code: u8) -> u8 {
    match code {
        TESTFR => 0x83,
        STARTDT => 0x0B,
        _ => 0x23,
    }
}

const fn u_name(code: u8) -> &'static str {
    match code {
        TESTFR => "TESTFR",
        STARTDT => "STARTDT",
        _ => "STOPDT",
    }
}

/// A U-frame.
pub fn u_frame(code: u8) -> Vec<u8> {
    vec![0x68, 4, code, 0, 0, 0]
}

/// An I-frame: `asdu` as number `ns`, acknowledging `nr` of the other end's.
pub fn i_frame(ns: u16, nr: u16, asdu: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x68, 4 + asdu.len() as u8];
    frame.extend_from_slice(&(ns << 1).to_le_bytes());
    frame.extend_from_slice(&(nr << 1).to_le_bytes());
    frame.extend_from_slice(asdu);
    frame
}

/// An S-frame: `nr` of the other end's I-frames received.
pub fn s_frame(nr: u16) -> Vec<u8> {
    let [low, high] = (nr << 1).to_le_bytes();
    vec![0x68, 4, 1, 0, low, high]
}

/// An ASDU with one object, cause activation.
pub fn asdu(kind: u8, station: u16, ioa: u32, value: &[u8]) -> Vec<u8> {
    let mut a = vec![kind, 1, ACT, 0];
    a.extend_from_slice(&station.to_le_bytes());
    a.extend_from_slice(&ioa.to_le_bytes()[..3]);
    a.extend_from_slice(value);
    a
}

/// A CP56Time2a: `at`'s own clock time, as a master sets it.
pub fn time(at: DateTime<Local>) -> [u8; 7] {
    let [low, high] = ((at.second() * 1000 + at.timestamp_subsec_millis().min(999)) as u16).to_le_bytes();
    let day = at.day() as u8 | (at.weekday().number_from_monday() as u8) << 5;
    [low, high, at.minute() as u8, at.hour() as u8, day, at.month() as u8, (at.year() % 100) as u8]
}

/// A general interrogation of `station`.
pub fn interrogation(station: u16) -> Vec<u8> {
    asdu(INTERROGATION, station, 0, &[20])
}

/// The clock of `station` set to `at`.
pub fn clock(station: u16, at: DateTime<Local>) -> Vec<u8> {
    asdu(CLOCK, station, 0, &time(at))
}

/// The single and double points an interrogation's answers hold: (object
/// address, value).
pub fn points(answers: &[Vec<u8>]) -> Vec<(u32, u8)> {
    let of = |a: &Vec<u8>| -> Vec<(u32, u8)> {
        match a[..] {
            [1 | 3, count, 20, ..] if count & 0x80 == 0 => (0..usize::from(count))
                .filter_map(|k| a.get(6 + 4 * k..10 + 4 * k))
                .map(|item| (u32::from_le_bytes([item[0], item[1], item[2], 0]), item[3]))
                .collect(),
            _ => Vec::new(),
        }
    };
    answers.iter().flat_map(of).collect()
}

/// Whether `answer` is one to `asked`: its type, its object, its station (any,
/// when every one was asked), and the order of a command.
fn mirrors(asked: &[u8], answer: &[u8]) -> bool {
    let everyone = asked[4..6] == EVERY_STATION.to_le_bytes();
    let ordered = !matches!(asked[0], SINGLE | DOUBLE) || answer[9..] == asked[9..];
    answer[0] == asked[0] && (everyone || answer[4..6] == asked[4..6]) && answer[6..9] == asked[6..9] && ordered
}

/// One connection to a controlled station, its sequence numbers kept.
pub struct Iec104<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
    /// I-frames sent, and received.
    pub ns: u16,
    pub nr: u16,
}

impl<'c, 'r, W: Wire> Iec104<'c, 'r, W> {
    pub fn on(call: &'c mut Call<'r, W>) -> Iec104<'c, 'r, W> {
        Iec104 { call, ns: 0, nr: 0 }
    }

    /// Send the U-frame `code` and read its confirmation.
    pub async fn control(&mut self, code: u8) -> Result<(), String> {
        let name = u_name(code);
        self.call.send(Kind::Read, &format!("{name} act"), &u_frame(code)).await?;
        let answer = self.frame().await?;
        if answer[..] != u_frame(confirmed(code)) {
            return Err(format!("{name} was not confirmed: {}", hex::encode(answer)));
        }
        self.call.got(&format!("{name} con"), &answer);
        Ok(())
    }

    /// Acknowledge by itself, as Industroyer does after a select's answer:
    /// one more than was received (ESET's figure 10).  Nothing answers it.
    pub async fn acknowledge_one_more(&mut self) -> Result<(), String> {
        let what = format!("S-frame acknowledging {}, one more than received", self.nr.wrapping_add(1));
        self.call.tell(Kind::Read, &what, &s_frame(self.nr.wrapping_add(1))).await
    }

    /// Send `asdu` (`what`, for the log) and read answers up to the one to it
    /// with the cause `last`: all of them, each an ASDU.  Refused by the
    /// station: Err.
    pub async fn ask(&mut self, kind: Kind, what: &str, asdu: &[u8], last: u8) -> Result<Vec<Vec<u8>>, String> {
        self.put(kind, what, asdu, last).await?
    }

    /// `ask`, with the station's refusal (a negative confirmation) apart from
    /// every other failure: the inner Err.
    async fn put(&mut self, kind: Kind, what: &str, asdu: &[u8], last: u8) -> Result<Result<Vec<Vec<u8>>, String>, String> {
        self.call.send(kind, what, &i_frame(self.ns, self.nr, asdu)).await?;
        self.ns = self.ns.wrapping_add(1);
        let mut answers = Vec::new();
        while answers.len() < MAX_ANSWERS {
            let frame = self.frame().await?;
            // Else an S-frame, or a U-frame of the station's own.
            let Some(answer) = self.data(&frame).map_err(|e| format!("{what}: {e}"))? else { continue };
            let (kind, cause) = (answer[0], answer[2] & 0x3F);
            if answer[2] & 0x40 != 0 {
                return Ok(Err(format!("{what}: refused (type {kind}, cause {cause}, negative)")));
            }
            let done = cause == last && mirrors(asdu, &answer);
            answers.push(answer);
            if done {
                return Ok(Ok(answers));
            }
        }
        Err(format!("{what}: more than {MAX_ANSWERS} answers"))
    }

    /// What else comes until nothing does: the other stations' answers to a
    /// request to all of them, each by itself, with nothing to say which is
    /// the last.
    pub async fn rest(&mut self) -> Vec<Vec<u8>> {
        let mut answers = Vec::new();
        while answers.len() < MAX_ANSWERS {
            let Ok(mut frame) = self.call.read_within(2, QUIET).await else { break };
            if !self.whole(&mut frame).await.is_ok_and(|()| self.data(&frame).map(|a| answers.extend(a)).is_ok()) {
                break;
            }
        }
        answers
    }

    /// The ASDU of an I-frame, counted and logged; None of any other.
    fn data(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, String> {
        if frame[2] & 1 == 1 {
            return Ok(None);
        }
        let answer = match frame.get(6..) {
            Some(a) if a.len() >= 9 => a.to_vec(),
            _ => return Err(format!("an answer without its data: {}", hex::encode(frame))),
        };
        self.nr = self.nr.wrapping_add(1);
        self.call.got(&format!("type {} cause {}", answer[0], answer[2] & 0x3F), frame);
        Ok(Some(answer))
    }

    /// A single (`SINGLE`) or double (`DOUBLE`) command: `order` with SELECT
    /// is confirmed, an execute is confirmed and terminated.
    pub async fn command(&mut self, kind: u8, station: u16, ioa: u32, order: u8) -> Result<(), String> {
        self.offer(kind, station, ioa, order).await?.map_or(Ok(()), Err)
    }

    /// A `command` the station may refuse, as one for an output it does not
    /// have: its refusal, if it does.
    pub async fn offer(&mut self, kind: u8, station: u16, ioa: u32, order: u8) -> Result<Option<String>, String> {
        let name = if kind == DOUBLE { "C_DC_NA_1" } else { "C_SC_NA_1" };
        let (step, last) = if order & SELECT != 0 { ("select", CON) } else { ("execute", TERM) };
        let what = format!("{name} {step} station {station} output {ioa} order {:#04x}", order);
        let asdu = asdu(kind, station, ioa, &[order]);
        Ok(self.put(Kind::Change(StateChange::Operate), &what, &asdu, last).await?.err())
    }

    /// One APDU, whole.
    async fn frame(&mut self) -> Result<Vec<u8>, String> {
        let mut frame = self.call.read(2).await?;
        self.whole(&mut frame).await?;
        Ok(frame)
    }

    /// The rest of the APDU whose first two bytes `frame` is.
    async fn whole(&mut self, frame: &mut Vec<u8>) -> Result<(), String> {
        if frame[0] != 0x68 || !(4..=253).contains(&frame[1]) {
            return Err(format!("the answer is not IEC 104: {}", hex::encode(frame)));
        }
        frame.extend(self.call.read(usize::from(frame[1])).await?);
        Ok(())
    }
}
