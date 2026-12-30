// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! S7comm over ISO-on-TCP (RFC 1006 TPKT, ISO 8073 class 0 COTP), as Snap7's
//! client, TIA Portal and STEP 7 send it: the frames (pure builders), their
//! parsers (every length checked, nothing indexed past it: a hostile reply is
//! an error, never a panic) and `S7`, a session over a `Wire`.
//!
//! The bytes are the real ones (todo/plc-true/ref-s7.md): the Connection
//! Request is Snap7's ISO_CR (the guard's test COTP_CR), Setup Communication
//! nuclei's and Snap7's (PDU 480), the SZL, Read Var, Write Var, PLC STOP,
//! restart and upload jobs Snap7's (gymgit snap7_s300_everything, "G1"), the
//! warm restart and the download exchange TIA Portal's (G2h, G2o), the block
//! functions Snap7's.

use super::wire::{Kind, Transcript, Wire};
use crate::safety::ics_target::StateChange;
use std::time::Duration;

/// The largest TPKT read: the TPDU size proposed (1024) and its header.
pub const MAX_TPKT: usize = 4 + 1024;
/// The largest S7 PDU reassembled from COTP data TPDUs.
const MAX_PDU_BYTES: usize = 65536;
/// Data TPDUs of one PDU, unsolicited PDUs skipped before a reply, fragments
/// of one userdata reply, parts of one upload: at most these.
const MAX_PARTS: usize = 128;
const MAX_PUSHES: usize = 8;
const MAX_FRAGMENTS: usize = 32;
const MAX_UPLOAD_PARTS: usize = 512;

// Read Var / Write Var areas.
pub const AREA_I: u8 = 0x81;
pub const AREA_Q: u8 = 0x82;
pub const AREA_M: u8 = 0x83;
pub const AREA_DB: u8 = 0x84;
pub const AREA_C: u8 = 0x1C;
pub const AREA_T: u8 = 0x1D;
// Item transport sizes.
pub const BIT: u8 = 0x01;
pub const BYTE: u8 = 0x02;
pub const WORD: u8 = 0x04;
pub const INT: u8 = 0x05;
pub const DWORD: u8 = 0x06;
pub const REAL: u8 = 0x08;
pub const COUNTER: u8 = 0x1C;
pub const TIMER: u8 = 0x1D;
// Block types as the block functions name them (ASCII '8', 'E', 'C', 'A', 'B', 'D', 'F').
pub const BLOCK_OB: u8 = 0x38;
pub const BLOCK_FB: u8 = 0x45;
pub const BLOCK_FC: u8 = 0x43;
pub const BLOCK_DB: u8 = 0x41;
pub const BLOCK_SDB: u8 = 0x42;
pub const BLOCK_SFC: u8 = 0x44;
pub const BLOCK_SFB: u8 = 0x46;
/// Sub-block types, as file names carry them ("_" + two hex digits).
pub const SUB_OB: u8 = 0x08;
pub const SUB_DB: u8 = 0x0A;

/// Snap7's COTP Connection Request: source reference 0x0001, TPDU size 1024,
/// calling TSAP 0x0100 (a PG), called TSAP 0x0102 (rack 0, slot 2).
pub const COTP_CR: [u8; 22] = [
    0x03, 0x00, 0x00, 0x16, 0x11, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00, 0xC0, 0x01, 0x0A, 0xC1, 0x02, 0x01, 0x00,
    0xC2, 0x02, 0x01, 0x02,
];

pub fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?).map(|x| u16::from_be_bytes([x[0], x[1]]))
}

pub fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}

/// Printable text of a fixed field: up to its first NUL, trailing blanks
/// dropped, anything unprintable shown as '?'.
pub fn field_text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s: String = b
        .get(..end)
        .unwrap_or(&[])
        .iter()
        .map(|&c| if (0x20..0x7F).contains(&c) { char::from(c) } else { '?' })
        .collect();
    s.trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

pub fn tpkt(tpdu: &[u8]) -> Vec<u8> {
    let mut v = vec![0x03, 0x00];
    v.extend_from_slice(&((tpdu.len() + 4) as u16).to_be_bytes());
    v.extend_from_slice(tpdu);
    v
}

/// An S7 PDU in one COTP data TPDU (EOT set).
pub fn dt(s7: &[u8]) -> Vec<u8> {
    let mut t = vec![0x02, 0xF0, 0x80];
    t.extend_from_slice(s7);
    tpkt(&t)
}

fn pdu(rosctr: u8, pdu_ref: u16, param: &[u8], data: &[u8], error: Option<u16>) -> Vec<u8> {
    let mut s = vec![0x32, rosctr, 0x00, 0x00];
    s.extend_from_slice(&pdu_ref.to_be_bytes());
    s.extend_from_slice(&(param.len() as u16).to_be_bytes());
    s.extend_from_slice(&(data.len() as u16).to_be_bytes());
    if let Some(e) = error {
        s.extend_from_slice(&e.to_be_bytes());
    }
    s.extend_from_slice(param);
    s.extend_from_slice(data);
    dt(&s)
}

/// A job (ROSCTR 1).
pub fn job(pdu_ref: u16, param: &[u8], data: &[u8]) -> Vec<u8> {
    pdu(0x01, pdu_ref, param, data, None)
}

/// An Ack_Data (ROSCTR 3, no error): a PG's answer to the CPU's own job.
pub fn ack_data(pdu_ref: u16, param: &[u8], data: &[u8]) -> Vec<u8> {
    pdu(0x03, pdu_ref, param, data, Some(0))
}

/// A userdata request with the 8-byte parameter clients send first.
pub fn userdata(pdu_ref: u16, group: u8, sub: u8, data: &[u8]) -> Vec<u8> {
    let param = [0x00, 0x01, 0x12, 0x04, 0x11, 0x40 | group, sub, 0x00];
    pdu(0x07, pdu_ref, &param, data, None)
}

/// A password (security function 1), hidden the CPU's own way: each octet
/// with 0x55 and the one two before it, as sent, exclusive-ored in.
pub fn password(pdu_ref: u16, word: &[u8; 8]) -> Vec<u8> {
    let mut data = vec![0xFF, 0x09, 0x00, 0x08];
    for (n, c) in word.iter().enumerate() {
        let before = if n > 1 { data[data.len() - 2] } else { 0 };
        data.push(c ^ 0x55 ^ before);
    }
    userdata(pdu_ref, 5, 1, &data)
}

/// The follow-on request for a fragmented userdata reply (Snap7's SZL_NEXT):
/// the 12-byte parameter with the reply's sequence number, no data.
pub fn userdata_next(pdu_ref: u16, group: u8, sub: u8, seq: u8) -> Vec<u8> {
    let param = [0x00, 0x01, 0x12, 0x08, 0x12, 0x40 | group, sub, seq, 0x00, 0x00, 0x00, 0x00];
    pdu(0x07, pdu_ref, &param, &[0x0A, 0x00, 0x00, 0x00], None)
}

/// Setup Communication: AmQ 1/1, PDU 480 (nuclei's and Snap7's).
pub fn setup(pdu_ref: u16) -> Vec<u8> {
    job(pdu_ref, &[0xF0, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0xE0], &[])
}

/// Read SZL (CPU functions, group 4, subfunction 1).
pub fn szl_read(pdu_ref: u16, id: u16, index: u16) -> Vec<u8> {
    let mut d = vec![0xFF, 0x09, 0x00, 0x04];
    d.extend_from_slice(&id.to_be_bytes());
    d.extend_from_slice(&index.to_be_bytes());
    userdata(pdu_ref, 4, 1, &d)
}

/// Block functions: the count of every type.
pub fn block_count(pdu_ref: u16) -> Vec<u8> {
    userdata(pdu_ref, 3, 1, &[0x0A, 0x00, 0x00, 0x00])
}

/// Block functions: the blocks of one type.
pub fn block_list(pdu_ref: u16, block_type: u8) -> Vec<u8> {
    userdata(pdu_ref, 3, 2, &[0xFF, 0x09, 0x00, 0x02, 0x30, block_type])
}

/// Block functions: one block's information (header and footer).
pub fn block_info(pdu_ref: u16, block_type: u8, number: u16) -> Vec<u8> {
    let mut d = vec![0xFF, 0x09, 0x00, 0x08, 0x30, block_type];
    d.extend_from_slice(format!("{number:05}").as_bytes());
    d.push(b'A');
    userdata(pdu_ref, 3, 3, &d)
}

/// One Read Var / Write Var address (S7ANY).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    pub tsize: u8,
    pub count: u16,
    pub db: u16,
    pub area: u8,
    /// The byte (for timers and counters: the element number).
    pub byte: u32,
    pub bit: u8,
}

impl Item {
    pub const fn new(area: u8, tsize: u8, byte: u32) -> Item {
        Item {
            tsize,
            count: 1,
            db: 0,
            area,
            byte,
            bit: 0,
        }
    }

    pub const fn db(db: u16, tsize: u8, byte: u32) -> Item {
        Item {
            tsize,
            count: 1,
            db,
            area: AREA_DB,
            byte,
            bit: 0,
        }
    }

    pub const fn bit(area: u8, byte: u32, bit: u8) -> Item {
        Item {
            tsize: BIT,
            count: 1,
            db: 0,
            area,
            byte,
            bit,
        }
    }

    pub const fn bytes(area: u8, byte: u32, count: u16) -> Item {
        Item {
            tsize: BYTE,
            count,
            db: 0,
            area,
            byte,
            bit: 0,
        }
    }

    pub fn spec(&self) -> [u8; 12] {
        let address = if matches!(self.area, AREA_T | AREA_C) {
            self.byte
        } else {
            self.byte * 8 + u32::from(self.bit & 7)
        };
        let c = self.count.to_be_bytes();
        let d = self.db.to_be_bytes();
        let a = address.to_be_bytes();
        [0x12, 0x0A, 0x10, self.tsize, c[0], c[1], d[0], d[1], self.area, a[1], a[2], a[3]]
    }

    /// The STEP 7 address (English mnemonics): DB1.DBD8, MB100, Q1.0, IB0-IB15, T0, C0.
    pub fn label(&self) -> String {
        let width = match self.tsize {
            BIT => "X",
            BYTE => "B",
            WORD | INT => "W",
            _ => "D",
        };
        let last = self.byte + u32::from(self.count.max(1)) - 1;
        match self.area {
            AREA_T => format!("T{}", self.byte),
            AREA_C => format!("C{}", self.byte),
            AREA_DB if self.tsize == BIT => format!("DB{}.DBX{}.{}", self.db, self.byte, self.bit),
            AREA_DB if self.count > 1 && self.tsize == BYTE => {
                format!("DB{}.DBB{}-DBB{last}", self.db, self.byte)
            }
            AREA_DB => format!("DB{}.DB{width}{}", self.db, self.byte),
            area => {
                let p = match area {
                    AREA_I => "I",
                    AREA_Q => "Q",
                    AREA_M => "M",
                    _ => "?",
                };
                if self.tsize == BIT {
                    format!("{p}{}.{}", self.byte, self.bit)
                } else if self.count > 1 && self.tsize == BYTE {
                    format!("{p}B{}-{p}B{last}", self.byte)
                } else {
                    format!("{p}{width}{}", self.byte)
                }
            }
        }
    }
}

/// A Write Var data item: its transport size (0x03 BIT, 0x04 BYTE/WORD/DWORD,
/// 0x07 REAL) and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteData {
    pub tsize: u8,
    pub bytes: Vec<u8>,
}

impl WriteData {
    pub fn bit(on: bool) -> WriteData {
        WriteData {
            tsize: 0x03,
            bytes: vec![u8::from(on)],
        }
    }

    pub fn bytes(bytes: &[u8]) -> WriteData {
        WriteData {
            tsize: 0x04,
            bytes: bytes.to_vec(),
        }
    }

    fn encode(&self) -> Vec<u8> {
        let length = match self.tsize {
            0x03 => 1,
            0x04 | 0x05 => self.bytes.len() * 8,
            _ => self.bytes.len(),
        };
        let mut v = vec![0x00, self.tsize];
        v.extend_from_slice(&(length as u16).to_be_bytes());
        v.extend_from_slice(&self.bytes);
        v
    }
}

pub fn read_var(pdu_ref: u16, items: &[Item]) -> Vec<u8> {
    let mut param = vec![0x04, items.len() as u8];
    for item in items {
        param.extend_from_slice(&item.spec());
    }
    job(pdu_ref, &param, &[])
}

pub fn write_var(pdu_ref: u16, items: &[(Item, WriteData)]) -> Vec<u8> {
    let mut param = vec![0x05, items.len() as u8];
    let mut data = Vec::new();
    for (k, (item, value)) in items.iter().enumerate() {
        param.extend_from_slice(&item.spec());
        let encoded = value.encode();
        data.extend_from_slice(&encoded);
        if value.bytes.len() % 2 == 1 && k + 1 < items.len() {
            data.push(0x00);
        }
    }
    job(pdu_ref, &param, &data)
}

/// PLC STOP (P_PROGRAM), as Snap7, STEP 7 and TIA send it.
pub fn plc_stop(pdu_ref: u16) -> Vec<u8> {
    job(pdu_ref, b"\x29\x00\x00\x00\x00\x00\x09P_PROGRAM", &[])
}

/// A PI service: the parameter block and the service name.
pub fn pi(pdu_ref: u16, service: &[u8], block: &[u8]) -> Vec<u8> {
    let mut param = vec![0x28, 0, 0, 0, 0, 0, 0, 0xFD];
    param.extend_from_slice(&(block.len() as u16).to_be_bytes());
    param.extend_from_slice(block);
    param.push(service.len() as u8);
    param.extend_from_slice(service);
    job(pdu_ref, &param, &[])
}

/// PI P_PROGRAM: TIA's warm restart (no argument) or Snap7's cold start ("C ").
pub fn restart(pdu_ref: u16, cold: bool) -> Vec<u8> {
    pi(pdu_ref, b"P_PROGRAM", if cold { b"C " } else { b"" })
}

/// PI _INSE or _DELE of one block: its file name without the "_".
pub fn pi_block(pdu_ref: u16, service: &[u8], file: &[u8; 9]) -> Vec<u8> {
    let mut block = vec![0x01, 0x00];
    block.extend_from_slice(file.get(1..).unwrap_or(&[]));
    pi(pdu_ref, service, &block)
}

/// A block's file name: "_", its sub-block type in two hex digits, its number
/// in five digits, the file system (A active, P passive).
pub fn file(sub: u8, number: u16, system: u8) -> [u8; 9] {
    let text = format!("_{sub:02X}{number:05}");
    let mut out = [0u8; 9];
    for (o, c) in out.iter_mut().zip(text.bytes()) {
        *o = c;
    }
    out[8] = system;
    out
}

pub fn upload_start(pdu_ref: u16, file: &[u8; 9]) -> Vec<u8> {
    let mut param = vec![0x1D, 0, 0, 0, 0, 0, 0, 0, 0x09];
    param.extend_from_slice(file);
    job(pdu_ref, &param, &[])
}

pub fn upload_part(pdu_ref: u16, id: u32) -> Vec<u8> {
    let mut param = vec![0x1E, 0, 0, 0];
    param.extend_from_slice(&id.to_be_bytes());
    job(pdu_ref, &param, &[])
}

pub fn upload_end(pdu_ref: u16, id: u32) -> Vec<u8> {
    let mut param = vec![0x1F, 0, 0, 0];
    param.extend_from_slice(&id.to_be_bytes());
    job(pdu_ref, &param, &[])
}

/// Request download (0x1A) of a passive block with its load and MC7 lengths,
/// as TIA writes it.
pub fn request_download(pdu_ref: u16, file: &[u8; 9], load: u32, mc7: u32) -> Vec<u8> {
    let mut param = vec![0x1A, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0x09];
    param.extend_from_slice(file);
    param.push(0x0D);
    param.extend_from_slice(format!("1{:06}{:06}", load % 1_000_000, mc7 % 1_000_000).as_bytes());
    job(pdu_ref, &param, &[])
}

/// The PG's answer to the CPU's job 0x1B: one part of the block.
pub fn download_part(cpu_ref: u16, more: bool, part: &[u8]) -> Vec<u8> {
    let mut data = (part.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&[0x00, 0xFB]);
    data.extend_from_slice(part);
    ack_data(cpu_ref, &[0x1B, u8::from(more)], &data)
}

/// The PG's answer to the CPU's job 0x1C (the download ends).
pub fn download_end(cpu_ref: u16) -> Vec<u8> {
    ack_data(cpu_ref, &[0x1C], &[])
}

/// The benign data block Program Download sends: DB `number`, 32 data bytes
/// ("SIGNALBENCH T0843 BENIGN DB <n>", NUL-padded), in the load-memory form
/// a PG downloads -- the 36-byte header (DB, its load length, `now` as both
/// timestamps, MC7 length 32 and no other section) and the 36-byte footer
/// (author SBENCH, family ICS, name T0843, version 0.1, checksum 0x5342
/// "SB": ours, not a real PG's) -- 104 bytes.  A real DB also carries its
/// interface; the CPU on 102 does not need one.
pub fn benign_db(number: u16, now: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let mut data = format!("SIGNALBENCH T0843 BENIGN DB {number}").into_bytes();
    data.resize(32, 0);
    let load = (36 + data.len() + 36) as u32;
    let stamp = block_stamp(now);
    let mut out = vec![0x70, 0x70, 0x01, 0x01, 0x05, SUB_DB];
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&load.to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&stamp);
    out.extend_from_slice(&stamp);
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&data);
    for name in [&b"SBENCH"[..], b"ICS", b"T0843"] {
        let mut field = name.to_vec();
        field.resize(8, 0);
        out.extend_from_slice(&field);
    }
    out.extend_from_slice(&[0x01, 0x00, 0x53, 0x42]);
    out.extend_from_slice(&[0; 8]);
    out
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// The TPDU size a Connection Confirm agrees (a whole TPKT), or why it is none.
pub fn parse_cc(tpkt: &[u8]) -> Result<usize, String> {
    let li = usize::from(*tpkt.get(4).ok_or("a TPKT with no COTP")?);
    if tpkt.get(5).map(|c| c & 0xF0) != Some(0xD0) {
        return Err(format!("not a COTP Connection Confirm: {}", hex::encode(tpkt)));
    }
    let end = (5 + li).min(tpkt.len());
    let mut at = 11;
    let mut size = 128;
    while at + 2 <= end {
        let code = tpkt[at];
        let len = usize::from(tpkt[at + 1]);
        if code == 0xC0 && len == 1 {
            if let Some(&c) = tpkt.get(at + 2) {
                if (7..=13).contains(&c) {
                    size = 1usize << c;
                }
            }
        }
        at += 2 + len;
    }
    Ok(size)
}

/// One S7 PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S7Pdu {
    pub rosctr: u8,
    pub pdu_ref: u16,
    pub error: u16,
    pub param: Vec<u8>,
    pub data: Vec<u8>,
}

pub fn parse_pdu(b: &[u8]) -> Result<S7Pdu, String> {
    if b.first() != Some(&0x32) {
        return Err(format!("not S7comm: {}", super::wire::hex_shown(b)));
    }
    let rosctr = *b.get(1).ok_or("a short S7 header")?;
    let head = if matches!(rosctr, 2 | 3) { 12 } else { 10 };
    let pdu_ref = be16(b, 4).ok_or("a short S7 header")?;
    let plen = usize::from(be16(b, 6).ok_or("a short S7 header")?);
    let dlen = usize::from(be16(b, 8).ok_or("a short S7 header")?);
    let error = if head == 12 { be16(b, 10).ok_or("a short S7 header")? } else { 0 };
    if head + plen + dlen != b.len() {
        return Err(format!(
            "an S7 PDU of {} bytes whose header says {}",
            b.len(),
            head + plen + dlen
        ));
    }
    Ok(S7Pdu {
        rosctr,
        pdu_ref,
        error,
        param: b.get(head..head + plen).unwrap_or(&[]).to_vec(),
        data: b.get(head + plen..).unwrap_or(&[]).to_vec(),
    })
}

/// The CPU's answer to block information or PI _DELE of a block it does
/// not have.
pub const NO_SUCH_BLOCK: u16 = 0xD209;

/// What an S7 error code means, where the responder or Snap7 names it.
pub fn error_name(code: u16) -> &'static str {
    match code {
        0x0000 => "no error",
        0x8104 => "function not implemented",
        0x8301 => "too big or too many",
        0x8401 => "a service out of sequence",
        0x8402 => "already in the requested mode",
        0x8500 => "longer than the PDU",
        0xD201 => "a file name the CPU does not take",
        0xD202 => "a parameter the CPU does not take",
        0xD209 => "no such block",
        0xD20C => "the block cannot be uploaded (not found)",
        0xD20E => "no block of that type",
        0xD240 => "a transfer already running",
        0xD402 => "the information function is not available",
        0xD602 => "wrong password",
        0xD605 => "no password is configured",
        _ => "an error",
    }
}

/// An error code as text: "0xd209 (no such block)".
pub fn error_text(code: u16) -> String {
    format!("{code:#06x} ({})", error_name(code))
}

/// The answer `p` to the request `what` of function `func`: Ok(Ok) its
/// acknowledgement (Ack_Data of `func` with no error), Ok(Err) the CPU's
/// error code (the request refused), and Err an answer that is neither --
/// an Ack or a userdata PDU, or Ack_Data of another function or with no
/// parameter, with no error code.  That says nothing of whether the
/// request was carried out, so a state change answered so is as good as
/// one whose answer was lost (its restore is sent all the same), never a
/// refusal.
pub fn acked(p: &S7Pdu, func: u8, what: &str) -> Result<Result<(), u16>, String> {
    if p.error != 0 {
        Ok(Err(p.error))
    } else if p.rosctr == 3 && p.param.first() == Some(&func) {
        Ok(Ok(()))
    } else {
        let param = match p.param.len() {
            0 => "none".to_string(),
            1..=8 => hex::encode(&p.param),
            _ => format!("{}..", hex::encode(p.param.get(..8).unwrap_or(&[]))),
        };
        Err(format!(
            "{what}: an answer neither acknowledging it nor refusing it (ROSCTR {}, no error code, parameter {param})",
            p.rosctr
        ))
    }
}

/// A userdata reply: its group and subfunction, sequence number, whether
/// more follows, the error, the return code and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ud {
    pub group: u8,
    pub sub: u8,
    pub seq: u8,
    pub more: bool,
    pub error: u16,
    pub rc: u8,
    pub payload: Vec<u8>,
}

pub fn parse_ud(p: &S7Pdu) -> Result<Ud, String> {
    let q = &p.param;
    if p.rosctr != 7 || q.len() != 12 || q.get(..3) != Some(&[0x00, 0x01, 0x12][..]) {
        return Err("not a userdata response".into());
    }
    let rc = *p.data.first().ok_or("a userdata response with no data")?;
    let len = usize::from(be16(&p.data, 2).ok_or("a userdata response with no data header")?);
    let payload = p
        .data
        .get(4..4 + len)
        .ok_or("userdata whose length passes its end")?
        .to_vec();
    Ok(Ud {
        group: q[5] & 0x0F,
        sub: q[6],
        seq: q[7],
        more: q[9] != 0,
        error: be16(q, 10).unwrap_or(0),
        rc,
        payload,
    })
}

/// The userdata reply `p`, which must answer function `group`/`sub`.
pub fn ud_for(p: &S7Pdu, group: u8, sub: u8, what: &str) -> Result<Ud, String> {
    let ud = parse_ud(p).map_err(|e| format!("{what}: {e}"))?;
    if (ud.group, ud.sub) != (group, sub) {
        return Err(format!(
            "{what}: a userdata answer for group {} subfunction {:#04x}",
            ud.group, ud.sub
        ));
    }
    Ok(ud)
}

/// A system status list (SZL) as read: its ID, index, record size and records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Szl {
    pub id: u16,
    pub index: u16,
    pub size: usize,
    pub records: Vec<Vec<u8>>,
}

impl Szl {
    /// The record whose first word (its index) is `index`.
    pub fn record(&self, index: u16) -> Option<&[u8]> {
        self.records
            .iter()
            .find(|r| be16(r, 0) == Some(index))
            .map(|r| r.as_slice())
    }
}

pub fn parse_szl(payload: &[u8]) -> Result<Szl, String> {
    let id = be16(payload, 0).ok_or("an SZL answer with no header")?;
    let index = be16(payload, 2).ok_or("an SZL answer with no header")?;
    let size = usize::from(be16(payload, 4).ok_or("an SZL answer with no header")?);
    let count = usize::from(be16(payload, 6).ok_or("an SZL answer with no header")?);
    let body = payload.get(8..).unwrap_or(&[]);
    if size == 0 && count > 0 {
        return Err("SZL records of no length".into());
    }
    if size * count > body.len() {
        return Err(format!(
            "SZL {id:#06x}: {count} records of {size} bytes, but {} bytes",
            body.len()
        ));
    }
    let records = (0..count)
        .filter_map(|k| body.get(k * size..(k + 1) * size).map(|r| r.to_vec()))
        .collect();
    Ok(Szl {
        id,
        index,
        size,
        records,
    })
}

/// One Read Var item as answered: its return code (0xFF: the value is
/// there), its transport size and bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Value {
    pub rc: u8,
    pub bytes: Vec<u8>,
}

impl Value {
    pub fn ok(&self) -> bool {
        self.rc == 0xFF
    }
}

pub fn parse_read(p: &S7Pdu, count: usize) -> Result<Vec<Value>, String> {
    if p.rosctr != 3 || p.error != 0 {
        return Err(format!("Read Var refused: {}", error_text(p.error)));
    }
    if p.param.first() != Some(&0x04) || p.param.get(1).map(|&n| usize::from(n)) != Some(count) {
        return Err("a Read Var answer for other items".into());
    }
    let d = &p.data;
    let mut out = Vec::with_capacity(count);
    let mut at = 0;
    for k in 0..count {
        let rc = *d.get(at).ok_or("a Read Var answer shorter than its items")?;
        let tsize = *d.get(at + 1).ok_or("a Read Var answer shorter than its items")?;
        let len = usize::from(be16(d, at + 2).ok_or("a Read Var answer shorter than its items")?);
        let size = if matches!(tsize, 0x03..=0x05) { len.div_ceil(8) } else { len };
        let bytes = d
            .get(at + 4..at + 4 + size)
            .ok_or("a Read Var item past the end")?
            .to_vec();
        at += 4 + size;
        if size % 2 == 1 && k + 1 < count {
            at += 1;
        }
        out.push(Value { rc, bytes });
    }
    Ok(out)
}

pub fn parse_write(p: &S7Pdu, count: usize) -> Result<Vec<u8>, String> {
    if p.rosctr != 3 || p.error != 0 {
        return Err(format!("Write Var refused: {}", error_text(p.error)));
    }
    if p.param.first() != Some(&0x05) || p.data.len() != count {
        return Err("a Write Var answer for other items".into());
    }
    Ok(p.data.clone())
}

/// What an item return code means.
pub fn item_code(rc: u8) -> &'static str {
    match rc {
        0xFF => "kept",
        0x03 => "access denied",
        0x05 => "address out of range",
        0x06 => "transport size not supported",
        0x07 => "data size mismatch",
        0x0A => "object does not exist",
        _ => "refused",
    }
}

/// An S7 DATE_AND_TIME (8 BCD bytes): "2026-12-22 11:16:24.123".
pub fn date_and_time(b: &[u8]) -> Option<String> {
    let d = |x: u8| -> Option<u32> {
        if x >> 4 > 9 || x & 0x0F > 9 {
            None
        } else {
            Some(u32::from(x >> 4) * 10 + u32::from(x & 0x0F))
        }
    };
    let b = b.get(..8)?;
    let year = d(b[0])?;
    let year = if year >= 90 { 1900 + year } else { 2000 + year };
    let ms = d(b[6])? * 10 + u32::from(b[7] >> 4);
    if b[7] >> 4 > 9 {
        return None;
    }
    Some(format!(
        "{year}-{:02}-{:02} {:02}:{:02}:{:02}.{ms:03}",
        d(b[1])?,
        d(b[2])?,
        d(b[3])?,
        d(b[4])?,
        d(b[5])?
    ))
}

/// A block timestamp (milliseconds since midnight, days since 1984-01-01).
pub fn block_time(b: &[u8]) -> Option<String> {
    let ms = be32(b, 0)?;
    let days = be16(b, 4)?;
    let date = chrono::NaiveDate::from_ymd_opt(1984, 1, 1)?.checked_add_days(chrono::Days::new(u64::from(days)))?;
    let time = chrono::NaiveTime::from_num_seconds_from_midnight_opt(ms / 1000, (ms % 1000) * 1_000_000)?;
    Some(format!("{} {}", date, time.format("%H:%M:%S%.3f")))
}

/// A block timestamp of `now`.
pub fn block_stamp(now: chrono::DateTime<chrono::Utc>) -> [u8; 6] {
    use chrono::Timelike;
    let ms = now.num_seconds_from_midnight() * 1000 + now.timestamp_subsec_millis().min(999);
    let epoch = chrono::NaiveDate::from_ymd_opt(1984, 1, 1).expect("1984-01-01 is a date");
    let days = (now.date_naive() - epoch).num_days().clamp(0, 0xFFFF) as u16;
    let m = ms.to_be_bytes();
    let d = days.to_be_bytes();
    [m[0], m[1], m[2], m[3], d[0], d[1]]
}

/// A block's language, as its header gives it.
pub fn language(code: u8) -> &'static str {
    match code {
        0x01 => "STL",
        0x02 => "LAD",
        0x03 => "FBD",
        0x04 => "SCL",
        0x05 => "DB",
        0x06 => "GRAPH",
        0x07 => "SDB",
        0x08 => "CPU-DB",
        0x11 => "SDB (after reset)",
        0x12 => "SDB (routing)",
        _ => "unknown",
    }
}

/// What a block's 36-byte header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub language: u8,
    pub sub_type: u8,
    pub number: u16,
    pub load: u32,
    pub code_time: Option<String>,
    pub mc7: u16,
}

pub fn parse_block_header(h: &[u8]) -> Result<BlockHeader, String> {
    if h.get(..2) != Some(&[0x70, 0x70][..]) || h.len() < 36 {
        return Err("not a block header (no 0x7070)".into());
    }
    Ok(BlockHeader {
        language: h[4],
        sub_type: h[5],
        number: be16(h, 6).unwrap_or(0),
        load: be32(h, 8).unwrap_or(0),
        code_time: h.get(16..22).and_then(block_time),
        mc7: be16(h, 34).unwrap_or(0),
    })
}

/// Block information (group 3, subfunction 3): the header, and the footer's
/// author, family and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockInfo {
    pub header: BlockHeader,
    pub author: String,
    pub family: String,
    pub name: String,
}

pub fn parse_block_info(payload: &[u8]) -> Result<BlockInfo, String> {
    let header = parse_block_header(payload.get(6..42).ok_or("a block information record shorter than 78")?)?;
    let foot = payload.get(42..78).ok_or("a block information record shorter than 78")?;
    Ok(BlockInfo {
        header,
        author: field_text(&foot[0..8]),
        family: field_text(&foot[8..16]),
        name: field_text(&foot[16..24]),
    })
}

/// The block counts (group 3, subfunction 1): (type, count) seven times.
pub fn parse_block_counts(payload: &[u8]) -> Vec<(u8, u16)> {
    (0..payload.len() / 4)
        .filter_map(|k| match payload.get(4 * k..4 * k + 4) {
            Some(&[0x30, t, hi, lo]) => Some((t, u16::from_be_bytes([hi, lo]))),
            _ => None,
        })
        .collect()
}

/// A list of blocks (group 3, subfunction 2): (number, flags, language).
pub fn parse_block_list(payload: &[u8]) -> Vec<(u16, u8, u8)> {
    (0..payload.len() / 4)
        .filter_map(|k| match payload.get(4 * k..4 * k + 4) {
            Some(&[hi, lo, flags, lang]) => Some((u16::from_be_bytes([hi, lo]), flags, lang)),
            _ => None,
        })
        .collect()
}

pub fn block_type_name(t: u8) -> &'static str {
    match t {
        BLOCK_OB => "OB",
        BLOCK_FB => "FB",
        BLOCK_FC => "FC",
        BLOCK_DB => "DB",
        BLOCK_SDB => "SDB",
        BLOCK_SFC => "SFC",
        BLOCK_SFB => "SFB",
        _ => "?",
    }
}

/// The CPU's operating mode from SZL 0x0424's bzu_id.
pub fn mode_name(bzu: u8) -> &'static str {
    match bzu & 0x0F {
        0x08 | 0x09 => "RUN",
        0x01..=0x04 => "STOP",
        0x05..=0x07 => "STARTUP",
        0x0A => "HOLD",
        0x0D => "DEFECTIVE",
        _ => "unknown",
    }
}

/// SZL 0x0424's record: the event, the mode and the CPU clock in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mode {
    pub event: u16,
    pub bzu: u8,
    pub clock: Option<String>,
}

impl Mode {
    pub fn name(&self) -> &'static str {
        mode_name(self.bzu)
    }

    pub fn describe(&self) -> String {
        format!("{} (SZL 0x0424 event {:#06x}, mode {:#04x})", self.name(), self.event, self.bzu)
    }
}

pub fn parse_mode(szl: &Szl) -> Result<Mode, String> {
    let r = szl.records.first().ok_or("SZL 0x0424 with no record")?;
    Ok(Mode {
        event: be16(r, 0).ok_or("a short SZL 0x0424 record")?,
        bzu: *r.get(3).ok_or("a short SZL 0x0424 record")?,
        clock: r.get(12..20).and_then(date_and_time),
    })
}

/// A diagnostic event's name, for the few a mode change logs.
pub fn event_name(event: u16) -> &'static str {
    match event {
        0x4301 => "STOP -> STARTUP",
        0x4302 => "STARTUP -> RUN",
        0x4304 => "STOP by a PG",
        0x1381 => "manual warm restart request",
        0x1385 => "manual cold restart request",
        _ => "event",
    }
}

/// A diagnostic buffer entry (SZL 0x00A0): the event and its time.
pub fn parse_diag(record: &[u8]) -> Option<(u16, Option<String>)> {
    Some((be16(record, 0)?, record.get(12..20).and_then(date_and_time)))
}

/// An S5TIME word as seconds: "119 s", "4.5 s".
pub fn s5time(w: u16) -> Option<String> {
    let digits = bcd3(w)?;
    let ms = u32::from(digits) * [10, 100, 1000, 10_000][usize::from((w >> 12) & 3)];
    Some(if ms % 1000 == 0 {
        format!("{} s", ms / 1000)
    } else {
        format!("{}.{:03} s", ms / 1000, ms % 1000)
    })
}

/// Three BCD digits of a word (a counter's value).
pub fn bcd3(w: u16) -> Option<u16> {
    let n = [(w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF];
    if n.iter().any(|&x| x > 9) {
        None
    } else {
        Some(n[0] * 100 + n[1] * 10 + n[2])
    }
}

/// A Read Var value as text, by the item's transport size.
pub fn show(item: &Item, v: &Value) -> String {
    if !v.ok() {
        return format!("item error {:#04x} ({})", v.rc, item_code(v.rc));
    }
    let b = &v.bytes;
    let word = be16(b, 0);
    match item.tsize {
        BIT => b.first().map(|x| (x & 1).to_string()),
        BYTE if item.count > 1 => Some(hex::encode(b)),
        BYTE => b.first().map(|x| format!("{x:#04x}")),
        WORD => word.map(|w| format!("{w:#06x}")),
        INT => word.map(|w| (w as i16).to_string()),
        DWORD => be32(b, 0).map(|d| d.to_string()),
        REAL => be32(b, 0).map(|d| format!("{:.2}", f32::from_bits(d))),
        TIMER => word.and_then(s5time),
        COUNTER => word.and_then(bcd3).map(|c| c.to_string()),
        _ => Some(hex::encode(b)),
    }
    .unwrap_or_else(|| format!("unreadable ({})", hex::encode(b)))
}

// ---------------------------------------------------------------------------
// The session
// ---------------------------------------------------------------------------

/// An S7comm session over a `Wire`: the COTP connection and Setup
/// Communication made by `open`, PDU references counting up from 1
/// (little-endian on the wire, as real clients count them; big-endian by
/// `open_as_published`).
pub struct S7<'a, W: Wire> {
    wire: &'a mut W,
    pub t: &'a mut Transcript,
    step: Duration,
    next: u16,
    /// PDU references big-endian on the wire.
    big: bool,
    /// The PDU size the CPU agreed.
    pub pdu: u16,
}

fn io(what: &str, e: std::io::Error) -> String {
    format!("{what}: {e}")
}

impl<'a, W: Wire> S7<'a, W> {
    /// Connect (COTP CR -> CC) and set up (Setup Communication).
    pub async fn open(wire: &'a mut W, t: &'a mut Transcript, step: Duration) -> Result<S7<'a, W>, String> {
        S7::open_with(wire, t, step, false).await
    }

    /// The same with the references big-endian: 00 01, 00 02, as the
    /// published attacks' are sent (ot_lab.py).
    pub async fn open_as_published(
        wire: &'a mut W,
        t: &'a mut Transcript,
        step: Duration,
    ) -> Result<S7<'a, W>, String> {
        S7::open_with(wire, t, step, true).await
    }

    async fn open_with(
        wire: &'a mut W,
        t: &'a mut Transcript,
        step: Duration,
        big: bool,
    ) -> Result<S7<'a, W>, String> {
        let mut s = S7 {
            wire,
            t,
            step,
            next: 1,
            big,
            pdu: 240,
        };
        s.wire.may_send().map_err(|e| io("COTP Connection Request", e))?;
        s.t.sent("COTP Connection Request (calling TSAP 0100, called 0102, TPDU 1024)", &COTP_CR);
        s.wire
            .put(Kind::Read, &COTP_CR, step)
            .await
            .map_err(|e| io("COTP Connection Request", e))?;
        let cc = s.tpkt().await.map_err(|e| format!("COTP Connection Confirm: {e}"))?;
        let tpdu = parse_cc(&cc)?;
        s.t.got(&format!("COTP Connection Confirm (TPDU {tpdu})"), &cc);
        let p = s.ask(Kind::Read, "Setup Communication (AmQ 1/1, PDU 480)", setup).await?;
        if acked(&p, 0xF0, "Setup Communication") != Ok(Ok(())) || p.param.len() != 8 {
            return Err(format!("Setup Communication refused: {}", error_text(p.error)));
        }
        s.pdu = be16(&p.param, 6).unwrap_or(240).max(64);
        s.t.note(format!("Setup Communication: PDU {}", s.pdu));
        Ok(s)
    }

    /// The next PDU reference: a count from 1, little-endian on the wire as
    /// Snap7's and TIA Portal's are (G1's `18 00`, `19 00`; G2h's `77 00`).
    fn take_ref(&mut self) -> u16 {
        let r = self.next;
        self.next = if self.next == u16::MAX { 1 } else { self.next + 1 };
        self.reference(r)
    }

    /// Reference number `n` as `pdu` writes it, and back.
    fn reference(&self, n: u16) -> u16 {
        if self.big {
            n
        } else {
            n.swap_bytes()
        }
    }

    /// Whether reference `seen` is one this session used before `r` (both as
    /// they go on the wire: counts from 1).
    fn earlier(&self, seen: u16, r: u16) -> bool {
        (1..self.reference(r)).contains(&self.reference(seen))
    }

    async fn tpkt(&mut self) -> Result<Vec<u8>, String> {
        let mut head = [0u8; 4];
        self.wire.take(&mut head, self.step).await.map_err(|e| io("TPKT", e))?;
        if head[0] != 0x03 || head[1] != 0x00 {
            return Err(format!("not a TPKT: {}", hex::encode(head)));
        }
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if !(7..=MAX_TPKT).contains(&len) {
            return Err(format!("a TPKT of {len} bytes"));
        }
        let mut body = vec![0u8; len - 4];
        self.wire.take(&mut body, self.step).await.map_err(|e| io("TPKT", e))?;
        let mut whole = head.to_vec();
        whole.extend_from_slice(&body);
        Ok(whole)
    }

    /// The next S7 PDU, reassembled from COTP data TPDUs.
    async fn next_pdu(&mut self) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for _ in 0..MAX_PARTS {
            let f = self.tpkt().await?;
            match (f.get(4), f.get(5)) {
                (Some(2), Some(0xF0)) => {}
                (_, Some(c)) if c & 0xF0 == 0x80 => return Err("the CPU sent a COTP Disconnect Request".into()),
                _ => return Err(format!("not COTP data: {}", hex::encode(&f))),
            }
            let eot = f.get(6).is_some_and(|n| n & 0x80 != 0);
            out.extend_from_slice(f.get(7..).unwrap_or(&[]));
            if out.len() > MAX_PDU_BYTES {
                return Err(format!("an S7 PDU past {MAX_PDU_BYTES} bytes"));
            }
            if eot && !out.is_empty() {
                return Ok(out);
            }
        }
        Err("an S7 PDU in too many COTP parts".into())
    }

    /// The reply to the request with reference `r`; pushes are skipped.
    async fn reply(&mut self, r: u16, what: &str) -> Result<S7Pdu, String> {
        for _ in 0..=MAX_PUSHES {
            let raw = self.next_pdu().await.map_err(|e| format!("{what}: {e}"))?;
            let p = parse_pdu(&raw).map_err(|e| format!("{what}: {e}"))?;
            if p.pdu_ref == r && p.rosctr != 1 {
                let label = match (p.rosctr, p.error) {
                    (7, _) => format!("userdata answer to {what}"),
                    (2, 0) => format!("Ack to {what}"),
                    (_, 0) => format!("Ack_Data to {what}"),
                    (_, e) => format!("{} to {what}: {}", if p.rosctr == 2 { "Ack" } else { "Ack_Data" }, error_text(e)),
                };
                self.t.got(&label, &raw);
                return Ok(p);
            }
            if p.rosctr == 7 && p.pdu_ref == 0 {
                self.t.got("an unsolicited userdata PDU (a push), skipped", &raw);
                continue;
            }
            if matches!(p.rosctr, 2 | 3) && self.earlier(p.pdu_ref, r) {
                // The answer to a request whose own wait ran out: what it
                // says was already reported as lost.
                self.t.got("a late reply to an earlier request, skipped", &raw);
                continue;
            }
            self.t.got("an unexpected PDU", &raw);
            return Err(format!(
                "{what}: a PDU with reference {:#06x} (ROSCTR {}), not the reply to {r:#06x}",
                p.pdu_ref, p.rosctr
            ));
        }
        Err(format!("{what}: no reply among {MAX_PUSHES} unsolicited PDUs"))
    }

    /// Send the request `build` makes with the next reference; its reply.
    pub async fn ask(&mut self, kind: Kind, what: &str, build: impl FnOnce(u16) -> Vec<u8>) -> Result<S7Pdu, String> {
        let r = self.take_ref();
        let bytes = build(r);
        self.wire.may_send().map_err(|e| io(what, e))?;
        self.t.sent_as(kind, what, &bytes);
        self.wire.put(kind, &bytes, self.step).await.map_err(|e| io(what, e))?;
        self.reply(r, what).await
    }

    /// The CPU's own job (ROSCTR 1), as it starts a download step.
    async fn cpu_job(&mut self, what: &str) -> Result<S7Pdu, String> {
        for _ in 0..=MAX_PUSHES {
            let raw = self.next_pdu().await.map_err(|e| format!("{what}: {e}"))?;
            let p = parse_pdu(&raw).map_err(|e| format!("{what}: {e}"))?;
            if p.rosctr == 1 {
                self.t.got(what, &raw);
                return Ok(p);
            }
            if p.rosctr == 7 && p.pdu_ref == 0 {
                self.t.got("an unsolicited userdata PDU (a push), skipped", &raw);
                continue;
            }
            self.t.got("an unexpected PDU", &raw);
            return Err(format!("{what}: ROSCTR {} where the CPU's job was expected", p.rosctr));
        }
        Err(format!("{what}: no job among {MAX_PUSHES} unsolicited PDUs"))
    }

    /// The records of an SZL that its first answer holds whole, asked for once:
    /// the published attacks' reads (ot_lab.py), which ask for no more.
    pub async fn szl_first(&mut self, id: u16, index: u16) -> Result<Szl, String> {
        let what = format!("Read SZL {id:#06x} index {index:#06x}");
        let p = self.ask(Kind::Read, &what, |r| szl_read(r, id, index)).await?;
        let ud = ud_for(&p, 4, 1, &what)?;
        if ud.error != 0 || ud.rc != 0xFF {
            return Err(format!("{what}: {}", error_text(ud.error)));
        }
        let mut payload = ud.payload.clone();
        if let (true, Some(size), Some(count)) = (ud.more, be16(&payload, 4), be16(&payload, 6)) {
            let whole = (payload.len() - 8) / usize::from(size).max(1);
            let whole = u16::try_from(whole).unwrap_or(u16::MAX).min(count);
            payload[6..8].copy_from_slice(&whole.to_be_bytes());
        }
        let szl = parse_szl(&payload).map_err(|e| format!("{what}: {e}"))?;
        if szl.id != id {
            return Err(format!("{what}: the answer is SZL {:#06x}", szl.id));
        }
        Ok(szl)
    }

    /// Read an SZL whole, following every fragment.
    pub async fn szl(&mut self, id: u16, index: u16) -> Result<Szl, String> {
        let what = format!("Read SZL {id:#06x} index {index:#06x}");
        let p = self.ask(Kind::Read, &what, |r| szl_read(r, id, index)).await?;
        let mut ud = ud_for(&p, 4, 1, &what)?;
        let mut payload = Vec::new();
        for _ in 0..MAX_FRAGMENTS {
            if ud.error != 0 || ud.rc != 0xFF {
                return Err(format!("{what}: {}", error_text(ud.error)));
            }
            payload.extend_from_slice(&ud.payload);
            if !ud.more {
                let szl = parse_szl(&payload).map_err(|e| format!("{what}: {e}"))?;
                if szl.id != id {
                    return Err(format!("{what}: the answer is SZL {:#06x}", szl.id));
                }
                self.t.note(format!(
                    "SZL {id:#06x}: {} record(s) of {} bytes (index {:#06x})",
                    szl.records.len(),
                    szl.size,
                    szl.index
                ));
                return Ok(szl);
            }
            let seq = ud.seq;
            let p = self
                .ask(Kind::Read, &format!("{what} (follow-on)"), |r| userdata_next(r, 4, 1, seq))
                .await?;
            ud = ud_for(&p, 4, 1, &what)?;
        }
        Err(format!("{what}: more than {MAX_FRAGMENTS} fragments"))
    }

    /// Block counts of every type.
    pub async fn block_counts(&mut self) -> Result<Vec<(u8, u16)>, String> {
        let what = "List blocks (the count of each type)";
        let p = self.ask(Kind::Read, what, block_count).await?;
        let ud = ud_for(&p, 3, 1, what)?;
        if ud.error != 0 || ud.rc != 0xFF {
            return Err(format!("List blocks: {}", error_text(ud.error)));
        }
        Ok(parse_block_counts(&ud.payload))
    }

    /// The blocks of one type (empty when the CPU has none: 0xD20E).
    pub async fn block_list(&mut self, block_type: u8) -> Result<Vec<(u16, u8, u8)>, String> {
        let what = format!("List blocks of type {}", block_type_name(block_type));
        let p = self.ask(Kind::Read, &what, |r| block_list(r, block_type)).await?;
        let mut ud = ud_for(&p, 3, 2, &what)?;
        let mut payload = Vec::new();
        for _ in 0..MAX_FRAGMENTS {
            if ud.error == 0xD20E {
                return Ok(Vec::new());
            }
            if ud.error != 0 || ud.rc != 0xFF {
                return Err(format!("{what}: {}", error_text(ud.error)));
            }
            payload.extend_from_slice(&ud.payload);
            if !ud.more {
                return Ok(parse_block_list(&payload));
            }
            let seq = ud.seq;
            let p = self
                .ask(Kind::Read, &format!("{what} (follow-on)"), |r| userdata_next(r, 3, 2, seq))
                .await?;
            ud = ud_for(&p, 3, 2, &what)?;
        }
        Err(format!("{what}: more than {MAX_FRAGMENTS} fragments"))
    }

    /// One block's information, or the CPU's error for it.
    pub async fn block_info(&mut self, block_type: u8, number: u16) -> Result<Result<BlockInfo, u16>, String> {
        let what = format!("Block information of {}{number}", block_type_name(block_type));
        let p = self.ask(Kind::Read, &what, |r| block_info(r, block_type, number)).await?;
        let ud = ud_for(&p, 3, 3, &what)?;
        if ud.error != 0 || ud.rc != 0xFF {
            return Ok(Err(ud.error));
        }
        parse_block_info(&ud.payload).map(Ok)
    }

    pub async fn read(&mut self, items: &[Item]) -> Result<Vec<Value>, String> {
        let labels: Vec<String> = items.iter().map(Item::label).collect();
        let what = format!("Read Var {}", labels.join(", "));
        let p = self.ask(Kind::Read, &what, |r| read_var(r, items)).await?;
        parse_read(&p, items.len())
    }

    /// Write Var (a state change, labelled Write): each item's return code.
    pub async fn write(&mut self, items: &[(Item, WriteData)]) -> Result<Vec<u8>, String> {
        let labels: Vec<String> = items
            .iter()
            .map(|(i, v)| format!("{} := {}", i.label(), hex::encode(&v.bytes)))
            .collect();
        let what = format!("Write Var {}", labels.join(", "));
        let p = self
            .ask(Kind::Change(StateChange::Write), &what, |r| write_var(r, items))
            .await?;
        parse_write(&p, items.len())
    }

    /// The CPU's mode now.
    pub async fn mode(&mut self) -> Result<Mode, String> {
        let szl = self.szl(0x0424, 0x0000).await?;
        parse_mode(&szl)
    }

    /// PLC STOP: Ok, or the CPU's error (0x8402: already in STOP); Err when
    /// its answer is lost or neither acknowledges nor refuses it (the CPU may
    /// be stopped).
    pub async fn stop(&mut self) -> Result<Result<(), u16>, String> {
        let what = "PLC STOP (P_PROGRAM)";
        let p = self.ask(Kind::Change(StateChange::Stop), what, plc_stop).await?;
        acked(&p, 0x29, what)
    }

    /// PI P_PROGRAM, warm (TIA's) or cold ("C ", Snap7's).
    pub async fn restart(&mut self, cold: bool) -> Result<Result<(), u16>, String> {
        let what = if cold {
            "PI P_PROGRAM \"C \" (cold restart)"
        } else {
            "PI P_PROGRAM (warm restart)"
        };
        let p = self
            .ask(Kind::Change(StateChange::Start), what, |r| restart(r, cold))
            .await?;
        acked(&p, 0x28, what)
    }

    /// Upload a block whole (start, every part, end): its load-memory image.
    pub async fn upload(&mut self, file: &[u8; 9]) -> Result<Vec<u8>, String> {
        let name = String::from_utf8_lossy(file).into_owned();
        let up = Kind::Change(StateChange::Upload);
        let what = format!("Start upload of {name}");
        let p = self.ask(up, &what, |r| upload_start(r, file)).await?;
        acked(&p, 0x1D, &what)?.map_err(|e| format!("start upload of {name}: {}", error_text(e)))?;
        // 1d 00 01 00 <id u32> <length's digits> <the load length in ASCII>
        let id = be32(&p.param, 4).ok_or("a start-upload answer with no upload id")?;
        let digits = usize::from(*p.param.get(8).unwrap_or(&0));
        let length: Option<usize> = p
            .param
            .get(9..9 + digits)
            .and_then(|d| std::str::from_utf8(d).ok())
            .and_then(|d| d.parse().ok());
        let length = length.ok_or("a start-upload answer with no length")?;
        self.t.note(format!("Upload of {name}: id {id}, {length} bytes"));
        let mut image = Vec::new();
        for _ in 0..MAX_UPLOAD_PARTS {
            let what = format!("Upload of {name}");
            let p = self.ask(up, &what, |r| upload_part(r, id)).await?;
            acked(&p, 0x1E, &what)?.map_err(|e| format!("upload of {name}: {}", error_text(e)))?;
            let n = usize::from(be16(&p.data, 0).ok_or("an upload part with no length")?);
            if p.data.get(2..4) != Some(&[0x00, 0xFB][..]) {
                return Err("an upload part that is not an octet string".into());
            }
            let part = p.data.get(4..4 + n).ok_or("an upload part past its end")?;
            image.extend_from_slice(part);
            if image.len() > length.max(MAX_PDU_BYTES) {
                return Err(format!("an upload past its {length} bytes"));
            }
            if p.param.get(1) != Some(&1) {
                let what = format!("End upload of {name}");
                let p = self.ask(up, &what, |r| upload_end(r, id)).await?;
                acked(&p, 0x1F, &what)?.map_err(|e| format!("end upload of {name}: {}", error_text(e)))?;
                return Ok(image);
            }
        }
        Err(format!("an upload of more than {MAX_UPLOAD_PARTS} parts"))
    }

    /// Download a block whole, as TIA does: request download, then the
    /// CPU's job 0x1B answered with the block (as many parts as the PDU
    /// needs), its job 0x1C acknowledged.  The block is then passive (not
    /// yet inserted).  Each frame is labelled Download.  Ok(Err) is the
    /// CPU refusing the request download with its error code (nothing
    /// changed); Err is a download broken off after it began, or a request
    /// download whose answer is lost or neither acknowledges nor refuses it
    /// (a passive copy may be left).
    pub async fn download(&mut self, file: &[u8; 9], image: &[u8], mc7: u32) -> Result<Result<(), u16>, String> {
        let name = String::from_utf8_lossy(file).into_owned();
        let dl = Kind::Change(StateChange::Download);
        let what = format!("Request download of {name}");
        let p = self
            .ask(dl, &what, |r| request_download(r, file, image.len() as u32, mc7))
            .await?;
        if let Err(code) = acked(&p, 0x1A, &what)? {
            return Ok(Err(code));
        }
        let room = usize::from(self.pdu).saturating_sub(18).clamp(16, 222);
        let mut at = 0;
        for _ in 0..MAX_UPLOAD_PARTS {
            let job = self.cpu_job(&format!("the CPU's job for {name}")).await?;
            match job.param.first() {
                Some(0x1B) => {
                    let end = (at + room).min(image.len());
                    let part = image.get(at..end).unwrap_or(&[]);
                    let more = end < image.len();
                    let bytes = download_part(job.pdu_ref, more, part);
                    self.t
                        .sent_as(dl, &format!("Ack_Data 1B: {} bytes of {name}", part.len()), &bytes);
                    self.wire
                        .put(dl, &bytes, self.step)
                        .await
                        .map_err(|e| io("download part", e))?;
                    at = end;
                }
                Some(0x1C) => {
                    let bytes = download_end(job.pdu_ref);
                    self.t.sent_as(dl, "Ack_Data 1C: the download ends", &bytes);
                    self.wire
                        .put(dl, &bytes, self.step)
                        .await
                        .map_err(|e| io("download end", e))?;
                    return if at == image.len() {
                        Ok(Ok(()))
                    } else {
                        Err(format!("the CPU ended the download after {at} of {} bytes", image.len()))
                    };
                }
                _ => return Err(format!("the CPU's job {} is not a download step", hex::encode(&job.param))),
            }
        }
        Err("a download of too many parts".into())
    }

    /// PI _INSE or _DELE of one block (labelled Download): Ok, or the CPU's
    /// error; Err when its answer is lost or neither acknowledges nor
    /// refuses it (the block may have been inserted or deleted).
    pub async fn pi_block(&mut self, service: &[u8], file: &[u8; 9]) -> Result<Result<(), u16>, String> {
        let what = format!(
            "PI {} of {}",
            String::from_utf8_lossy(service),
            String::from_utf8_lossy(file)
        );
        let p = self
            .ask(Kind::Change(StateChange::Download), &what, |r| pi_block(r, service, file))
            .await?;
        acked(&p, 0x28, &what)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    // The PLC branch's goldens (c2_traffic_test.py) and ref-s7.md's bytes.
    const NUCLEI_SETUP: &str = "0300001902f08032010000000000080000f0000001000101e0";
    const NUCLEI_SZL: &str = "0300002102f080320700000000000800080001120411440100ff09000400110001";
    const GOLDEN_SZL_0011: &str = "0300009902f080320700000000000c007c000112081284010100000000ff090078\
        00110000001c0004\
        000136455337203331352d32454831342d304142302000c000030001\
        000636455337203331352d32454831342d304142302000c000030001\
        0007202020202020202020202020202020202020202000c056030207\
        0081426f6f74204c6f61646572202020202020202020000041200909";
    const G1_WRITE_REAL: &str = "0300002702f080320100001800000e00080501120a100800010000830000800007000479e9f642";
    const G1_READ_REAL: &str = "0300001f02f080320100001900000e00000401120a10080001000083000080";
    const G1_STOP: &str = "0300002102f080320100001c000010000029000000000009505f50524f4752414d";
    const G1_COLD: &str = "0300002702f080320100001f000016000028000000000000fd0002432009505f50524f4752414d";
    const G2H_WARM: &str = "0300002502f0803201000091000014000028000000000000fd000009505f50524f4752414d";
    const G1_UPLOAD_START: &str = "0300002302f080320100000800001200001d00000000000000095f3042303030303041";
    const G1_UPLOAD_PART: &str = "0300001902f080320100000900000800001e00000000000007";
    const G1_UPLOAD_END: &str = "0300001902f080320100000a00000800001f00000000000007";
    const G2H_REQUEST: &str =
        "0300003102f080320100007700002000001a00010000000000095f30423030303037500d31303030303934303030303232";
    const G2H_INSE: &str =
        "0300002b02f080320100007800001a000028000000000000fd000a01003042303030303750055f494e5345";
    const G2H_DELE: &str =
        "0300002b02f080320100007400001a000028000000000000fd000a01003042303230303041055f44454c45";
    const SDB7: &str = "70700302070b00070000005e80000000051272582dce04ef6d80122c0000000000000016161300001c00008000800000000a04b00040012c000053544550203720232020202020202020202020202020202000001d983152481400000000";

    #[test]
    fn the_session_frames_are_snap7s_and_nucleis() {
        assert_eq!(COTP_CR.to_vec(), h("0300001611e00000000100c0010ac1020100c2020102"));
        assert_eq!(setup(0), h(NUCLEI_SETUP));
        assert_eq!(szl_read(0, 0x0011, 0x0001), h(NUCLEI_SZL));
        assert_eq!(
            userdata_next(0x0600, 4, 1, 1),
            h("0300002102f080320700000600000c0004000112081244010100000000 0a000000")
        );
        assert_eq!(
            parse_cc(&h("0300001611d00001000300c0010ac1020100c2020102")).unwrap(),
            1024
        );
        assert_eq!(parse_cc(&h("0300000b06d00001000300")).unwrap(), 128);
        assert!(parse_cc(&h("0300000702f080")).is_err());
    }

    #[test]
    fn jobs_are_g1s_and_g2hs_byte_for_byte() {
        let md16 = Item::new(AREA_M, REAL, 16);
        let real = WriteData {
            tsize: 0x07,
            bytes: vec![0x79, 0xe9, 0xf6, 0x42],
        };
        assert_eq!(write_var(0x1800, &[(md16, real)]), h(G1_WRITE_REAL));
        assert_eq!(read_var(0x1900, &[md16]), h(G1_READ_REAL));
        assert_eq!(plc_stop(0x1c00), h(G1_STOP));
        assert_eq!(restart(0x1f00, true), h(G1_COLD));
        assert_eq!(restart(0x9100, false), h(G2H_WARM));
        assert_eq!(file(0x0B, 0, b'A'), *b"_0B00000A");
        assert_eq!(file(SUB_OB, 1, b'A'), *b"_0800001A");
        assert_eq!(upload_start(0x0800, &file(0x0B, 0, b'A')), h(G1_UPLOAD_START));
        assert_eq!(upload_part(0x0900, 7), h(G1_UPLOAD_PART));
        assert_eq!(upload_end(0x0a00, 7), h(G1_UPLOAD_END));
        assert_eq!(request_download(0x7700, &file(0x0B, 7, b'P'), 94, 22), h(G2H_REQUEST));
        assert_eq!(pi_block(0x7800, b"_INSE", &file(0x0B, 7, b'P')), h(G2H_INSE));
        assert_eq!(pi_block(0x7400, b"_DELE", &file(0x0B, 2000, b'A')), h(G2H_DELE));
        // The PG's answers to the CPU's jobs (G2h lines 4 and 6, G2o's first part).
        let sdb7 = h(SDB7);
        let mut want = h("0300007702f08032030000c1000002006200001b00005e00fb");
        want.extend_from_slice(&sdb7);
        assert_eq!(download_part(0xc100, false, &sdb7), want);
        assert_eq!(download_end(0xc300), h("0300001402f08032030000c3000001000000001c"));
        let part = download_part(0xbb00, true, &[0u8; 222]);
        assert_eq!(&part[..25], &h("030000f702f08032030000bb00000200e200001b0100de00fb")[..]);
    }

    #[test]
    fn the_block_functions_are_snap7s() {
        assert_eq!(block_count(1), h("0300001d02f08032070000000100080004000112041143010 00a000000"));
        assert_eq!(block_list(2, BLOCK_SDB), h("0300001f02f08032070000000200080006000112041143020 0ff0900023042"));
        assert_eq!(
            block_info(4, BLOCK_SDB, 0),
            h("0300002502f0803207000000040008000c0001120411430300ff090008304230303030304 1")
        );
    }

    #[test]
    fn items_and_their_labels() {
        assert_eq!(Item::bit(AREA_Q, 1, 0).spec(), [0x12, 0x0A, 0x10, 0x01, 0, 1, 0, 0, 0x82, 0, 0, 8]);
        assert_eq!(Item::new(AREA_T, TIMER, 0).spec(), [0x12, 0x0A, 0x10, 0x1D, 0, 1, 0, 0, 0x1D, 0, 0, 0]);
        assert_eq!(Item::db(1, DWORD, 48).spec(), [0x12, 0x0A, 0x10, 0x06, 0, 1, 0, 1, 0x84, 0, 1, 0x80]);
        assert_eq!(Item::db(1, REAL, 8).label(), "DB1.DBD8");
        assert_eq!(Item::db(1, WORD, 0).label(), "DB1.DBW0");
        assert_eq!(Item::bytes(AREA_I, 0, 16).label(), "IB0-IB15");
        assert_eq!(Item::bit(AREA_Q, 1, 0).label(), "Q1.0");
        assert_eq!(Item::new(AREA_M, BYTE, 100).label(), "MB100");
        assert_eq!(Item::new(AREA_M, INT, 102).label(), "MW102");
        assert_eq!(Item::new(AREA_C, COUNTER, 0).label(), "C0");
        // A BIT then a BYTE: the BIT's data is padded to even, the last is not.
        let two = write_var(1, &[(Item::bit(AREA_Q, 1, 0), WriteData::bit(true)), (Item::new(AREA_Q, BYTE, 2), WriteData::bytes(&[0x53]))]);
        assert!(two.ends_with(&h("0003000101 00 0004000853")), "{}", hex::encode(&two));
    }

    #[test]
    fn replies_parse_to_what_the_cpu_said() {
        // The CPU's SZL 0x0011 (the PLC branch's golden), through the PDU and userdata parsers.
        let frame = h(GOLDEN_SZL_0011);
        let p = parse_pdu(&frame[7..]).unwrap();
        let ud = parse_ud(&p).unwrap();
        assert_eq!((ud.group, ud.sub, ud.seq, ud.more, ud.error, ud.rc), (4, 1, 1, false, 0, 0xFF));
        let szl = parse_szl(&ud.payload).unwrap();
        assert_eq!((szl.id, szl.size, szl.records.len()), (0x0011, 28, 4));
        assert_eq!(field_text(&szl.record(1).unwrap()[2..22]), "6ES7 315-2EH14-0AB0");
        assert_eq!(&szl.record(7).unwrap()[24..28], &[0x56, 0x03, 0x02, 0x07]);
        // G1's write answer and G1's read back.
        let w = parse_pdu(&h("3203 0000 1800 0002 0001 0000 0501 ff")).unwrap();
        assert_eq!(parse_write(&w, 1).unwrap(), vec![0xFF]);
        let r = parse_pdu(&h("3203 0000 1900 0002 0008 0000 0401 ff070004 00000000")).unwrap();
        let v = parse_read(&r, 1).unwrap();
        assert_eq!(v[0].bytes, vec![0, 0, 0, 0]);
        assert_eq!(show(&Item::new(AREA_M, REAL, 16), &v[0]), "0.00");
        // W's 8-item read: BIT, REAL, DWORD, WORD, BIT, BIT, TIMER, COUNTER.
        let w8 = parse_pdu(&h(
            "3203000000010002003400000408ff0300010100ff070004aabbccddff040020feadbeefff040010babeff0300010000ff0300010100ff0900022497ff0900020011",
        ))
        .unwrap();
        let v = parse_read(&w8, 8).unwrap();
        assert_eq!(v.len(), 8);
        assert_eq!(v[3].bytes, vec![0xba, 0xbe]);
        assert_eq!(show(&Item::new(AREA_T, TIMER, 0), &v[6]), "497 s");
        assert_eq!(show(&Item::new(AREA_C, COUNTER, 0), &v[7]), "11");
        // An item error, and a refused job.
        let missing = parse_pdu(&h("3203000000020002000400000401 0a000000")).unwrap();
        assert_eq!(parse_read(&missing, 1).unwrap()[0].rc, 0x0A);
        let refused = parse_pdu(&h("320200000015000000 00d20c")).unwrap();
        assert_eq!(acked(&refused, 0x1D, "Start upload"), Ok(Err(0xD20C)));
        // STOP's and the restart's answers (G1).
        assert_eq!(acked(&parse_pdu(&h("3203 0000 1c00 0001 0000 0000 29")).unwrap(), 0x29, "PLC STOP"), Ok(Ok(())));
        assert_eq!(acked(&parse_pdu(&h("3203 0000 1f00 0001 0000 0000 28")).unwrap(), 0x28, "PI"), Ok(Ok(())));
    }

    #[test]
    fn an_answer_that_neither_acknowledges_nor_refuses_is_no_refusal() {
        // The CPU's error code, in an Ack or an Ack_Data: refused.
        assert_eq!(acked(&parse_pdu(&h("3202 0000 1c00 0000 0000 8104")).unwrap(), 0x29, "PLC STOP"), Ok(Err(0x8104)));
        assert_eq!(acked(&parse_pdu(&h("3203 0000 1c00 0001 0000 8402 29")).unwrap(), 0x29, "PLC STOP"), Ok(Err(0x8402)));
        // With our reference but no error code and no acknowledgement: not
        // known either way -- an error-free Ack, Ack_Data of another function
        // or with no parameter, a userdata PDU (whose header has no error).
        for (pdu, shown) in [
            ("3202 0000 1c00 0000 0000 0000", "ROSCTR 2, no error code, parameter none"),
            ("3203 0000 1c00 0001 0000 0000 28", "ROSCTR 3, no error code, parameter 28"),
            ("3203 0000 1c00 0000 0000 0000", "ROSCTR 3, no error code, parameter none"),
            ("3203 0000 1c00 000a 0000 0000 2800 0000 0000 0000 0001", "ROSCTR 3, no error code, parameter 2800000000000000.."),
            ("3207 0000 1c00 000c 0004 0001 1208 1284 0101 0000 0000 0a000000", "ROSCTR 7, no error code, parameter 0001120812840101.."),
        ] {
            let p = parse_pdu(&h(pdu)).unwrap();
            let e = acked(&p, 0x29, "PLC STOP (P_PROGRAM)").unwrap_err();
            assert_eq!(
                e,
                format!("PLC STOP (P_PROGRAM): an answer neither acknowledging it nor refusing it ({shown})"),
                "{pdu}"
            );
        }
    }

    #[test]
    fn the_mode_and_the_diagnostic_buffer() {
        // M1: the real 315 in STOP after a PG's STOP.
        let stop = parse_szl(&h("04240000001400 01510bff03c7000000001077101512101547088875")).unwrap();
        let m = parse_mode(&stop).unwrap();
        assert_eq!((m.event, m.bzu, m.name()), (0x510B, 0x03, "STOP"));
        assert_eq!(m.clock.as_deref(), Some("2015-12-10 15:47:08.887"));
        let run = parse_szl(&h("04240000001400015144ff08000000000000000026122211162412 34")).unwrap();
        assert_eq!(parse_mode(&run).unwrap().name(), "RUN");
        assert_eq!(parse_diag(&h("4302ff68c700000008147714 2612221116241234")).unwrap().0, 0x4302);
        assert_eq!(event_name(0x1381), "manual warm restart request");
        assert_eq!(date_and_time(&h("26122211162412f4")), None);
    }

    #[test]
    fn blocks_parse_from_their_records() {
        let counts = parse_block_counts(&h("30380001304500003043000030410001304200083044004d3046000f"));
        assert_eq!(counts[0], (BLOCK_OB, 1));
        assert_eq!(counts[4], (BLOCK_SDB, 8));
        assert_eq!(parse_block_list(&h("00012203")), vec![(1, 0x22, 0x03)]);
        // A block information record: 01 00 00 4a 22 00, SDB 7's header and footer.
        let sdb7 = h(SDB7);
        let mut rec = h("0100004a2200");
        rec.extend_from_slice(&sdb7[..36]);
        rec.extend_from_slice(&sdb7[sdb7.len() - 36..]);
        let info = parse_block_info(&rec).unwrap();
        assert_eq!((info.header.sub_type, info.header.number, info.header.load, info.header.mc7), (0x0b, 7, 94, 22));
        assert_eq!(info.author, "STEP 7 #");
        assert!(info.header.code_time.unwrap().starts_with("2016-"));
        assert_eq!(block_time(&h("0000000a0000")).as_deref(), Some("1984-01-01 00:00:00.010"));
        let stamp = block_stamp(chrono::DateTime::from_timestamp(1_394_640_408, 645_000_000).unwrap());
        assert_eq!(block_time(&stamp).as_deref(), Some("2014-03-12 16:06:48.645"));
    }

    #[test]
    fn the_benign_db_is_a_block_the_cpu_takes() {
        let now = chrono::DateTime::from_timestamp(1_766_402_184, 0).unwrap();
        let db = benign_db(99, now);
        assert_eq!(db.len(), 104);
        let head = parse_block_header(&db).unwrap();
        assert_eq!((head.language, head.sub_type, head.number, head.load, head.mc7), (0x05, SUB_DB, 99, 104, 32));
        // The responder's check of a downloaded block: 72 + SBB + ADD + MC7 = load.
        let sections: u32 = [28, 30, 34].iter().map(|&i| u32::from(be16(&db, i).unwrap())).sum();
        assert_eq!(72 + sections, head.load);
        assert_eq!(&db[36..66], b"SIGNALBENCH T0843 BENIGN DB 99");
        let mut rec = h("0100004a2200");
        rec.extend_from_slice(&db[..36]);
        rec.extend_from_slice(&db[68..]);
        let info = parse_block_info(&rec).unwrap();
        assert_eq!((info.author.as_str(), info.family.as_str(), info.name.as_str()), ("SBENCH", "ICS", "T0843"));
        assert_eq!(head.code_time.as_deref(), Some("2025-12-22 11:16:24.000"));
    }

    #[test]
    fn hostile_bytes_are_errors_never_panics() {
        let mut seed = 0x9e37_79b9_u32;
        for n in 0..4000usize {
            let len = n % 97;
            let b: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    (seed & 0xFF) as u8
                })
                .collect();
            let _ = parse_cc(&b);
            let _ = parse_szl(&b);
            let _ = parse_block_info(&b);
            let _ = parse_block_header(&b);
            let _ = date_and_time(&b);
            let _ = block_time(&b);
            if let Ok(p) = parse_pdu(&b) {
                let _ = parse_ud(&p);
                let _ = parse_read(&p, n % 5);
                let _ = parse_write(&p, n % 5);
            }
            let mut pdu = vec![0x32, [1u8, 2, 3, 7][n % 4]];
            pdu.extend_from_slice(&b);
            if let Ok(p) = parse_pdu(&pdu) {
                let _ = parse_ud(&p);
                let _ = parse_read(&p, n % 9);
            }
        }
        // A userdata length past its data, an SZL claiming more records than it holds.
        let p = parse_pdu(&h("320700000001000c0006 000112081284010100000000 ff090010 0011")).unwrap();
        assert!(parse_ud(&p).is_err());
        assert!(parse_szl(&h("0011000000 1c0004 0001")).is_err());
    }
}
