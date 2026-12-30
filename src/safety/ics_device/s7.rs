// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's S7 CPU: the sinkhole's SIMATIC S7-300 CPU 315-2
//! PN/DP (sinkhole_responder.py, `_S7Session` and the `_s7_*`
//! functions), ported function for function so that every reply is the
//! responder's byte for byte (src/safety/ics_device/goldens.rs holds the
//! responder's own answers).  Pure: TPKTs in, bytes out, one `Cpu` per
//! connection; the network part is in `super`.
//!
//! The identity is the sinkhole's: 6ES7 315-2EH14-0AB0, hardware 3,
//! firmware V3.2.7, boot loader A32.9.9, station SIMATIC 300(1), serial
//! S C-E6U582172011, memory card MMC 2E95C7D4, protection level 1, the real
//! 315's blocks (OB1, DB1, the SDBs).  Everything a connection writes,
//! stops, sets or downloads is that connection's CPU alone, each part
//! capped as the responder caps it.

use super::{py_floordiv, py_mod, wave, Clock};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

// Limits (the responder's).
pub const MAX_TPKTS: u32 = 2000;
pub const MAX_CR: usize = 4 + 256;
const MAX_TPDU_CODE: u8 = 0x0A;
pub(super) const DEFAULT_TPDU: usize = 128;
const MAX_REASSEMBLY: usize = 1024;
const MAX_PDU: usize = 240;
const MIN_PDU: usize = 64;
const MAX_AMQ: u16 = 2;
const SRC_REF: [u8; 2] = [0x00, 0x03];
const UD_NO_DATA: [u8; 4] = [0x0A, 0x00, 0x00, 0x00];
const IMAGE_PAGE: usize = 64;
const IMAGE_PAGES: usize = 64;
const DIAG_MAX: usize = 10;
const MAX_DOWNLOADS: u32 = 16;
const MAX_BLOCK: u32 = 65536;
pub const DOWNLOAD_SECS: Duration = Duration::from_secs(10);
const UPLOAD_ID: u32 = 7;
const RETENTIVE_MB: usize = 16;
const RUN: u8 = 0x08;
const STOP: u8 = 0x04;
/// Idle before the Connection Request (the responder's REQUEST_TIMEOUT) and after it.
pub const CONNECT_IDLE: Duration = Duration::from_secs(10);
pub const IDLE: Duration = Duration::from_secs(30);
/// The close: what the client still sends is read for this long, at most LINGER_BYTES.
pub const LINGER: Duration = Duration::from_secs(1);
pub const LINGER_BYTES: usize = 65536;

// The CPU.
const MLFB: &[u8; 20] = b"6ES7 315-2EH14-0AB0 ";
const MODULE_TYPE: &[u8] = b"CPU 315-2 PN/DP";
const STATION: &[u8] = b"SIMATIC 300(1)";
const MODULE_NAME: &[u8] = b"CPU 315-2 PN/DP";
const COPYRIGHT: &[u8] = b"Original Siemens Equipment";
const SERIAL: &[u8] = b"S C-E6U582172011";
const MMC_SERIAL: &[u8] = b"MMC 2E95C7D4";
const HW_VERSION: (u16, u16) = (0x0003, 0x0001);
const FW_VERSION: (u16, u16) = (0x5603, 0x0207);
const BOOT_VERSION: (u16, u16) = (0x4120, 0x0909);

fn h(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(clean).expect("a hex table of the S7 CPU")
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?).map(|x| u16::from_be_bytes([x[0], x[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
}

fn pad(value: &[u8], size: usize) -> Vec<u8> {
    let mut v = value.to_vec();
    v.resize(size, 0);
    v
}

fn bcd(n: u32) -> u8 {
    (((n / 10) << 4) | (n % 10)) as u8
}

/// An S7 DATE_AND_TIME of the UTC time `t` (`_s7_date_time`).
pub fn date_time(t: f64) -> [u8; 8] {
    use chrono::{Datelike, Timelike};
    let secs = t.floor() as i64;
    let tm = chrono::DateTime::from_timestamp(secs, 0).unwrap_or_default();
    let ms = ((py_mod(t, 1.0) * 1000.0) as i64).rem_euclid(1000) as u32;
    let wday = tm.weekday().num_days_from_monday();
    [
        bcd(tm.year().rem_euclid(100) as u32),
        bcd(tm.month()),
        bcd(tm.day()),
        bcd(tm.hour()),
        bcd(tm.minute()),
        bcd(tm.second()),
        bcd(ms / 10),
        ((ms % 10) << 4 | ((wday + 1) % 7 + 1)) as u8,
    ]
}

fn records(rows: &[(u16, Vec<u8>)]) -> Recs {
    rows.iter()
        .map(|(i, body)| {
            let mut r = i.to_be_bytes().to_vec();
            r.extend_from_slice(body);
            (*i, r)
        })
        .collect()
}

fn ident(text: &[u8], bgtyp: u16, v: (u16, u16)) -> Vec<u8> {
    let mut r = text.to_vec();
    r.extend_from_slice(&bgtyp.to_be_bytes());
    r.extend_from_slice(&v.0.to_be_bytes());
    r.extend_from_slice(&v.1.to_be_bytes());
    r
}

fn leds(stopped: bool) -> Recs {
    [0x0001u16, 0x0004, 0x0005, 0x0006, 0x000B, 0x000C, 0x0015]
        .iter()
        .map(|&led| {
            let on = match led {
                0x0004 => u8::from(!stopped),
                0x0005 => u8::from(stopped),
                _ => 0,
            };
            let mut r = led.to_be_bytes().to_vec();
            r.extend_from_slice(&[on, 0]);
            (led, r)
        })
        .collect()
}

const DIAG_STOP: &str = "4304ff840000000000000000";
const DIAG_RESTART: [(&str, f64); 3] = [
    ("4301ff46c772430408147714", -0.098),
    ("13811b64c772430408147714", -0.001),
    ("4302ff68c700000008147714", 0.0),
];
const DIAG: [(&str, f64); 4] = [
    ("4302ff68c700000008147714", 0.0),
    ("13811b64c772430408147714", -0.001),
    ("4301ff46c772430408147714", -0.098),
    ("4304ff840000000000000000", -0.233),
];
const STOP_0424: &str = "510bff03c700000000107710";

const SZL_IDS: &str = "0000 0F00 0002 0011 0111 0F11 0012 0112 0F12 0013 0113 0014 0F14 0015 \
    0115 0017 0117 0F17 0018 0118 0F18 0019 0F19 001A 0F1A 001B 0F1B 001C \
    011C 0F1C 0021 0A21 0F21 0222 0023 0F23 0024 0124 0424 0524 0025 0125 \
    0225 0F25 0131 0132 0232 0036 0136 0F36 0037 0137 0F37 0038 0138 0238 \
    0F38 0139 003A 0F3A 0074 0174 0F74 0591 0A91 0C91 0D91 0092 0292 0692 \
    0F92 0094 0194 0294 0694 0794 0F94 0095 0195 0F95 0696 0C96 0C97 0D97 \
    019A 029A 0F9A 0C9B 009C 019C 029C 039C 0F9C 00A0 01A0 0FA0 00B1 00B2 \
    00B3 00B4 01B5 02B5 03B5 04B5 05B5 06B5 07B5 08B5 01B6 02B6 03B6 04B6";

/// SZL 0x0132 and 0x0232, index 4 (`_S7_PROTECTION`): level 1, which asks for no
/// password, and one configured all the same.
const PROTECTION_HEAD: &str = "0004 0001 0001 0001 0002 0000 0000 5656 3c81 d24e 7b19 a6f0 0200 0001";

fn protection_start() -> Vec<u8> {
    let mut p = h(PROTECTION_HEAD);
    p.extend_from_slice(&[0u8; 12]);
    p
}

/// SZL records: (index, the record).
type Recs = Vec<(u16, Vec<u8>)>;
/// An SZL list: its ID, its record length (LENTHDR), its records.
type List = (u16, usize, Recs);

/// The tables that do not depend on the connection (the responder's module
/// constants), RUN since `run_since`.
#[derive(Debug)]
pub struct Tables {
    run_since: f64,
    szl_ids: Vec<u16>,
    whole: Vec<List>,
    indexed: Vec<List>,
    headers: Vec<u16>,
    start_diag: Vec<Vec<u8>>,
    stop_shown: f64,
    program: Vec<(Key, Rec)>,
}

/// A block: its list type and its number.  The number is a file name's (five
/// digits, up to 99999), as the responder keeps it (`int(name[3:8])`): a
/// name above 65535 names no block, as on the CPU, never block n % 65536.
/// Every block the program holds has a 16-bit number (its header's).
type Key = (u8, u32);

/// A block's record: its 36-byte header and footer, its load length, and
/// the bytes between them (None: an image no capture holds, never uploaded;
/// empty: a downloaded block's, not kept -- zeros).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rec {
    head: Vec<u8>,
    foot: Vec<u8>,
    load: u32,
    body: Option<Vec<u8>>,
}

const BLOCK_TYPES: [u8; 7] = [0x38, 0x45, 0x43, 0x41, 0x42, 0x44, 0x46];

fn subblock(list_type: u8) -> Option<u8> {
    match list_type {
        0x38 => Some(0x08),
        0x45 => Some(0x0E),
        0x43 => Some(0x0C),
        0x41 => Some(0x0A),
        0x42 => Some(0x0B),
        0x44 => Some(0x0D),
        0x46 => Some(0x0F),
        _ => None,
    }
}

fn list_type(sub: u8) -> Option<u8> {
    BLOCK_TYPES.iter().copied().find(|&t| subblock(t) == Some(sub))
}

const USER_TYPES: [u8; 5] = [0x08, 0x0A, 0x0B, 0x0C, 0x0E];

fn stamp(y: i32, mo: u32, d: u32, hh: u32, mm: u32, ss: u32, ms: u32) -> Vec<u8> {
    let date = chrono::NaiveDate::from_ymd_opt(y, mo, d).expect("a block date");
    let epoch = chrono::NaiveDate::from_ymd_opt(1984, 1, 1).expect("1984-01-01");
    let msd = ((hh * 60 + mm) * 60 + ss) * 1000 + ms;
    let days = (date - epoch).num_days() as u16;
    let mut v = msd.to_be_bytes().to_vec();
    v.extend_from_slice(&days.to_be_bytes());
    v
}

fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(hay.len());
    let mut i = 0;
    while i < hay.len() {
        if !from.is_empty() && hay[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(hay[i]);
            i += 1;
        }
    }
    out
}

/// The user program (`_s7_program_tables`): the real 315's images, our
/// project's timestamps in them.
fn program_tables() -> Vec<(Key, Rec)> {
    let hw = stamp(2014, 3, 11, 16, 20, 5, 312);
    let ob1 = stamp(2014, 3, 12, 10, 6, 48, 645);
    let db1 = stamp(2014, 3, 12, 9, 41, 22, 104);
    let real_hw = h("051272582dce");
    enum Parts {
        Whole(&'static str),
        Ends(&'static str, &'static str),
    }
    // (the block, our timestamp, the lab's it replaces, the image)
    type Image = (Key, Vec<u8>, Vec<u8>, Parts);
    let images: Vec<Image> = vec![
        ((0x38, 1), ob1, h("04d1d4e02dce"), Parts::Whole(concat!(
            "70700101030800010000014c0000000004d1d4e02dce03a1638321a7001c0014",
            "001a00d4ba00ba008100ff9800081202681e1b04681d682c681cffe0bf00ff98",
            "00081a0468061b08681d682c681cffe0bf00ff98002b100341600018fb7cfb79",
            "0002fe6f00141a0c7e57000a1a087e570012380342a000007e570030380342a0",
            "00007e570038fe0b840000007501fe6b00147e5300481b107e52004c13027e53",
            "004e1b14fb7c100400008000416000141067100941600019fb7cfb790001fe6f",
            "00150060001441500000300303e87e560002fe0b84000000fb760000fe6b0015",
            "7e5200061302fb7c100a00008000b00080788178927865000100001400000002",
            "05020502050205020502050505050505050e0520050086004200040006000000",
            "030003000d001700000000000000000000000000000000000000000000000000",
            "010059350000000000000000"))),
        ((0x41, 1), db1, h("03af74372d70"), Parts::Whole(concat!(
            "70700101050a0001000000d80000000003af74372d7003af74372d7000380000",
            "0000005800000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000005010031",
            "0000001104170404010406040804060406040604060406040604060406040604",
            "0604060406040604060406040604060406040604000000000000000000000000",
            "000000000000000000000000010076e60000000000000000"))),
        ((0x42, 0), hw.clone(), real_hw.clone(), Parts::Whole(concat!(
            "70700302070b0000000000d880000000051272582dce04ef6d80122c00000000",
            "000000901c031001010100001f0202040001210500140000019f003c01900027",
            "741553494d415449432033303028312900000000000000000000435055203331",
            "352d3220504e2f44500000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000535445502037202320202020",
            "2020202020202020202020200000d1cc3152481400000000"))),
        ((0x42, 1), hw.clone(), real_hw.clone(), Parts::Ends(
            "70700302070b0001000002a880000000051272582dce04ef6d80122c0000023c00000024",
            "53544550203720232020202020202020202020202020202000005bb13152481400000000")),
        ((0x42, 2), hw.clone(), real_hw.clone(), Parts::Ends(
            "70700302110b00020000007080000000051272582dce04ef6d80122c0000000000000028",
            "53544550203720232020202020202020202020202020202000004e173152481400000000")),
        ((0x42, 3), hw.clone(), real_hw.clone(), Parts::Whole(concat!(
            "70700302070b00030000007a80000000051272582dce04ef6d80122c00000000",
            "00000032000407fc28202200000097c5000407fd28202200000097c5000307fe",
            "282022000001a7c4000207ff282022000000c4c0000153544550203720232020",
            "20202020202020202020202020200000aeb93152481400000000"))),
        ((0x42, 4), hw.clone(), real_hw.clone(), Parts::Whole(concat!(
            "70700302070b0004000000aa80000000051272582dce04ef6d80122c00000000",
            "0000006203000008003a0054040c000000020000051272582dce000100020000",
            "051272582dce000300020000051272582dce000700020000051272582dce020c",
            "07d000020100051272582dce03e800020200051272582dce010c000400020000",
            "051272582dce5354455020372023202020202020202020202020202020200000",
            "5a1c3152481400000000"))),
        ((0x42, 7), hw.clone(), real_hw.clone(), Parts::Whole(concat!(
            "70700302070b00070000005e80000000051272582dce04ef6d80122c00000000",
            "00000016161300001c00008000800000000a04b00040012c0000535445502037",
            "20232020202020202020202020202020202000001d983152481400000000"))),
        ((0x42, 2000), hw.clone(), real_hw.clone(), Parts::Whole(concat!(
            "70700302070b07d0000001d480000000051272582dce04ef6d80122c0000000e",
            "0000017e0e0cc4c0000103000201fe00000001230000002c004c000000000000",
            "001000f2000000fa00fe0000015e016e01520203019f00140190000c00002700",
            "051f020000000003000407ff0000000001322020202020202020202020202020",
            "2020202020202020202020202020202020200000000000000000000000000000",
            "00000000000000000000000000000000000000000014003c0190000000003e36",
            "0000000000000000000000000000000000000081800000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000080000000000000004",
            "00410060ff0000ff00000000ffff00000000ff01000002020000000a0036010e",
            "0000000000ff0000010e00000000000000000000000000000200010202020202",
            "000f04060014003c019000000000000000000000000000000000000000000000",
            "00000010ff000000ffff01000000000000000010000000000203ff0101010201",
            "000000010c560d00000d00000000000053544550203720232020202020202020",
            "20202020202020200400d6ee3152481400000000"))),
        ((0x42, 1000), hw, real_hw, Parts::Ends(
            "70700302070b03e80000019280000000051272582dce04ef6d80122c000000000000014a",
            "5354455020372023202020202020202020202020202020200000f4213152481400000000")),
    ];
    images
        .into_iter()
        .map(|(key, ours, theirs, parts)| {
            let (head, foot, body) = match parts {
                Parts::Whole(hexs) => {
                    let image = replace_all(&h(hexs), &theirs, &ours);
                    let n = image.len();
                    (image[..36].to_vec(), image[n - 36..].to_vec(), Some(image[36..n - 36].to_vec()))
                }
                Parts::Ends(head, foot) => (replace_all(&h(head), &theirs, &ours), h(foot), None),
            };
            let load = be32(&head, 8).unwrap_or(0);
            (key, Rec { head, foot, load, body })
        })
        .collect()
}

const SFC: [u16; 77] = [
    0, 1, 2, 3, 4, 5, 6, 7, 11, 12, 13, 14, 15, 17, 18, 19, 20, 21, 22, 23, 24, 28, 29, 30, 31, 32, 33, 34, 36, 37,
    38, 39, 40, 41, 42, 43, 44, 46, 47, 49, 50, 51, 52, 102, 55, 56, 57, 58, 59, 64, 65, 66, 67, 68, 69, 70, 71, 72,
    73, 74, 81, 82, 83, 84, 99, 101, 103, 105, 106, 107, 108, 109, 112, 113, 114, 126, 127,
];
const SFB: [u16; 15] = [0, 1, 2, 3, 4, 5, 32, 52, 53, 54, 73, 74, 75, 81, 104];

impl Tables {
    pub fn new(run_since: f64) -> Tables {
        let szl_ids: Vec<u16> = SZL_IDS
            .split_whitespace()
            .filter_map(|x| u16::from_str_radix(x, 16).ok())
            .collect();
        let szl_0011 = records(&[
            (0x0001, ident(MLFB, 0x00C0, HW_VERSION)),
            (0x0006, ident(MLFB, 0x00C0, HW_VERSION)),
            (0x0007, ident(&[b' '; 20], 0x00C0, FW_VERSION)),
            (0x0081, ident(&pad_space(b"Boot Loader", 20), 0x0000, BOOT_VERSION)),
        ]);
        let mut rec9 = h("002A F600 0001");
        rec9.resize(32, 0);
        let szl_001c = records(&[
            (0x0001, [pad(STATION, 24), vec![0; 8]].concat()),
            (0x0002, [pad(MODULE_NAME, 24), vec![0; 8]].concat()),
            (0x0003, vec![0; 32]),
            (0x0004, [pad(COPYRIGHT, 26), vec![0; 6]].concat()),
            (0x0005, [pad(SERIAL, 24), vec![0; 8]].concat()),
            (0x0007, pad(MODULE_TYPE, 32)),
            (0x0008, pad(MMC_SERIAL, 32)),
            (0x0009, rec9),
            (0x000A, vec![0; 32]),
            (0x000B, vec![0; 32]),
        ]);
        let start_diag: Vec<Vec<u8>> = DIAG
            .iter()
            .map(|(e, dt)| [h(e), date_time(run_since + dt).to_vec()].concat())
            .collect();
        let diag_records: Recs = start_diag.iter().map(|r| (0, r.clone())).collect();
        let mut szl_0424 = h("5144 ff 08");
        szl_0424.resize(20, 0);
        let szl_0015: Recs = [
            "0800001603d10000fffe",
            "0a003e8103d10000fffe",
            "0b00042203d10000fffe",
            "0c001f4003d10000fffe",
            "0e001f4003d10000fffe",
        ]
        .iter()
        .map(|r| {
            let b = h(r);
            (be16(&b, 0).unwrap_or(0), b)
        })
        .collect();
        let szl_0000: Recs = szl_ids.iter().map(|&i| (i, i.to_be_bytes().to_vec())).collect();
        let whole = vec![
            (0x0000, 2, szl_0000),
            (0x0011, 28, szl_0011),
            (0x001C, 34, szl_001c),
            (0x0015, 10, szl_0015),
            (0x0019, 4, leds(false)),
            (0x0074, 4, leds(false)),
            (0x0124, 20, diag_records[..1].to_vec()),
            (0x0424, 20, vec![(0, szl_0424)]),
            (0x00A0, 20, diag_records),
        ];
        let mut c1 = h("0001 00f0 0010 00b71b00 0002dc6c 05f5e100");
        c1.resize(40, 0);
        let c2 = h("0002 befd 4f00 0000 0000 0800 0000 3c01 0800 0000 7d00 0005 030f 0000 0800 000c 000a 0000 0001 0000");
        let mut c3 = h("0003 7ffc 8301 00f0 0010 0001 0209");
        c3.resize(40, 0);
        let mut c4 = h("0004 fe01 6241 6300 1e00 1010 1004 0200 0002 0002");
        c4.resize(40, 0);
        let mut t2 = h("0002 0000 0000 0000 000e 0000 0000 0601 08");
        t2.resize(40, 0);
        let indexed = vec![
            (0x0131, 40, vec![(1, c1), (2, c2), (3, c3), (4, c4)]),
            (0x0132, 40, vec![(2, t2), (4, protection_start())]),
            (0x0232, 40, vec![(4, protection_start())]),
            (0x0D91, 16, vec![(0, h("0000 0200 7fff 00c0 00c0 0000 b402 0011"))]),
            (
                0x0591,
                16,
                vec![(
                    0,
                    h("0000 0201 07ff c4c0 c4c0 0000 b402 0011 \
                       0000 0202 07fe a7c4 a7c4 0000 b402 0011 \
                       0000 0203 07fd 97c5 97c5 0000 b402 0011 \
                       0000 0204 07fc 97c5 97c5 0000 b402 0011"),
                )],
            ),
        ];
        let headers = szl_ids
            .iter()
            .copied()
            .filter(|i| i & 0xFF00 == 0x0F00 && whole.iter().any(|(w, _, _)| *w == (i & 0xFF)))
            .collect();
        Tables {
            run_since,
            szl_ids,
            whole,
            indexed,
            headers,
            start_diag,
            stop_shown: run_since + DIAG[3].1,
            program: program_tables(),
        }
    }

    pub fn run_since(&self) -> f64 {
        self.run_since
    }

    fn whole(&self, id: u16) -> Option<&List> {
        self.whole.iter().find(|(w, _, _)| *w == id)
    }

    fn start_block(&self, key: Key) -> Option<&Rec> {
        self.program.iter().find(|(k, _)| *k == key).map(|(_, r)| r)
    }

    fn in_start(&self, key: Key) -> bool {
        self.program.iter().any(|(k, _)| *k == key)
    }

    /// The 112 SZL IDs the firmware lists (for the consistency test).
    pub fn szl_ids(&self) -> &[u16] {
        &self.szl_ids
    }
}

fn pad_space(v: &[u8], n: usize) -> Vec<u8> {
    let mut out = v.to_vec();
    out.resize(n, b' ');
    out
}

/// The plant at the UTC time `t` (`_s7_plant`): I, Q, M, the timers and
/// counters (two bytes each) and DB1.  Pure.
#[derive(Debug, Clone)]
pub struct Plant {
    pub i: [u8; 128],
    pub q: [u8; 128],
    pub m: Vec<u8>,
    pub timers: Vec<u8>,
    pub counters: Vec<u8>,
    pub db1: Vec<u8>,
}

const PLANT_SINCE: f64 = 1_394_496_000.0;
const PLANT_FILL: f64 = 510.0;
const PLANT_DRAW: f64 = 696.0;

fn bcd3(n: i64) -> u16 {
    let n = n.rem_euclid(1000) as u16;
    ((n / 100) << 8) | ((n / 10 % 10) << 4) | (n % 10)
}

pub fn plant(t: f64) -> Plant {
    let run = (t - PLANT_SINCE).max(0.0);
    let cycle = PLANT_FILL + PLANT_DRAW;
    let k = py_floordiv(run, cycle) as i64;
    let ph = py_mod(run, cycle);
    let pump = ph < PLANT_FILL;
    let duty2 = k.rem_euclid(2) == 1;
    let mut level = if pump {
        24.0 + 58.0 * ph / PLANT_FILL
    } else {
        82.0 - 58.0 * (ph - PLANT_FILL) / PLANT_DRAW
    };
    level += 0.3 * wave(t, 7.3) + 0.12 * wave(t, 2.9);
    let inflow = if pump {
        (42500.0 + 900.0 * wave(t, 41.0) + 250.0 * wave(t, 6.1)) as i64
    } else {
        0
    };
    let outflow = (18000.0 + 2500.0 * wave(t, 86400.0) + 600.0 * wave(t, 23.7) + 180.0 * wave(t, 4.3)) as i64;
    let pressure = (3100.0 + if pump { 550.0 } else { 0.0 } + 40.0 * wave(t, 1.9) + 25.0 * wave(t, 13.0)) as i64;
    let temp = (145.0 + 30.0 * wave(t + 21600.0, 86400.0) + 2.0 * wave(t, 300.0)) as i64;
    let (high, low) = (level > 80.0, level < 25.0);
    let (p1, p2) = (pump && !duty2, pump && duty2);
    let half_up = (k + 1).div_euclid(2) as f64;
    let half = k.div_euclid(2) as f64;
    let run1 = half_up * PLANT_FILL + if !duty2 { ph.min(PLANT_FILL) } else { 0.0 };
    let run2 = half * PLANT_FILL + if duty2 { ph.min(PLANT_FILL) } else { 0.0 };
    let starts = k + 1;
    let b = |x: bool| u32::from(x);
    let status = 1 | b(p1) << 1 | b(p2) << 2 | b(high) << 3 | b(low) << 4 | b(pump) << 5 | 1 << 6 | 1 << 8;
    let mut db1 = Vec::with_capacity(88);
    db1.extend_from_slice(&(status as u16).to_be_bytes());
    db1.extend_from_slice(&[1, 0]);
    db1.extend_from_slice(&(((run1 + run2) * 42500.0 / 3600.0) as i64 as u32).to_be_bytes());
    db1.extend_from_slice(&(level as f32).to_be_bytes());
    for v in [
        inflow,
        outflow,
        pressure,
        temp,
        (starts + 1).div_euclid(2),
        starts.div_euclid(2),
        run1 as i64,
        run2 as i64,
        py_floordiv(run, 3600.0) as i64,
        820,
        240,
    ] {
        db1.extend_from_slice(&(v as u32).to_be_bytes());
    }
    db1.extend_from_slice(&[0u8; 32]);
    let mut i = [0u8; 128];
    i[0] = (b(p1) | b(p2) << 1 | b(high) << 2 | b(low) << 3 | 1 << 4 | 1 << 5 | b(pump) << 6 | 1 << 7) as u8;
    i[1] = 0x03;
    let mut q = [0u8; 128];
    q[0] = (b(p1) | b(p2) << 1 | b(pump) << 2 | 1 << 3 | 1 << 5) as u8;
    let mut m = vec![0u8; 2048];
    m[100] = (1 | b(pump) << 1 | b(duty2) << 2 | b(high) << 3 | b(low) << 4) as u8;
    let scan = (4.0 + wave(t, 3.1).round_ties_even()) as i64;
    m[102..104].copy_from_slice(&(scan as i16).to_be_bytes());
    m[104..108].copy_from_slice(&(starts as i32).to_be_bytes());
    let mut timers = vec![0u8; 512];
    let whole_t = t as i64;
    timers[0..2].copy_from_slice(&(0x2000 | bcd3(119 - whole_t.rem_euclid(120))).to_be_bytes());
    if pump {
        timers[2..4].copy_from_slice(&(0x3000 | bcd3(py_floordiv(PLANT_FILL - ph, 10.0) as i64)).to_be_bytes());
    }
    let mut counters = vec![0u8; 512];
    counters[0..2].copy_from_slice(&bcd3(starts.rem_euclid(1000)).to_be_bytes());
    Plant {
        i,
        q,
        m,
        timers,
        counters,
        db1,
    }
}

impl Plant {
    fn area(&self, key: AreaKey) -> &[u8] {
        match key {
            AreaKey::Area(0x81) => &self.i,
            AreaKey::Area(0x82) => &self.q,
            AreaKey::Area(0x83) => &self.m,
            AreaKey::Area(0x1D) => &self.timers,
            AreaKey::Area(0x1C) => &self.counters,
            AreaKey::Db(1) => &self.db1,
            _ => &[],
        }
    }
}

/// An area as Read Var and Write Var address it (`key` in the responder):
/// I, Q, M, the timers, the counters, or a DB by its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AreaKey {
    Area(u8),
    Db(u16),
}

// Item transport sizes: bytes per element, and the reply's size and whether
// its length counts bits.
fn element(tsize: u8) -> Option<usize> {
    match tsize {
        0x01..=0x03 => Some(1),
        0x04 | 0x05 => Some(2),
        0x06..=0x08 => Some(4),
        0x1C | 0x1D => Some(2),
        _ => None,
    }
}

fn reply_size(tsize: u8) -> (u8, bool) {
    match tsize {
        0x01 => (0x03, true),
        0x02 => (0x04, true),
        0x03 => (0x09, false),
        0x04 => (0x04, true),
        0x05 => (0x05, true),
        0x06 => (0x04, true),
        0x07 => (0x05, true),
        0x08 => (0x07, false),
        _ => (0x09, false),
    }
}

/// One Read Var / Write Var item as this CPU answers it: the return code,
/// the reply's transport size, its bytes, whether its length counts bits,
/// the area, the byte offset in it and the bit.
#[derive(Debug, Clone, Copy)]
struct Resolved {
    rc: u8,
    code: u8,
    nbytes: usize,
    bits: bool,
    key: Option<AreaKey>,
    at: usize,
    bit: u8,
}

/// A download in flight (`s.dl`).
#[derive(Debug, Clone)]
struct Download {
    key: Key,
    file: Vec<u8>,
    load: u32,
    got: u32,
    head: Vec<u8>,
    foot: Vec<u8>,
    job_wire: u16,
    deadline: Instant,
    which: u8,
    mc7: u32,
}

#[derive(Debug, Clone)]
struct Pending {
    group: u8,
    sub: u8,
    seq: u8,
    dur: u8,
    payload: Vec<u8>,
    at: usize,
    room: usize,
}

/// A map that keeps insertion order, as Python's dict (the program's blocks
/// a connection changed, the downloaded blocks not yet inserted).
#[derive(Debug, Clone)]
struct Ordered<V> {
    items: Vec<(Key, V)>,
}

impl<V> Default for Ordered<V> {
    fn default() -> Self {
        Ordered { items: Vec::new() }
    }
}

impl<V: Clone> Ordered<V> {
    fn get(&self, key: Key) -> Option<&V> {
        self.items.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }
    fn contains(&self, key: Key) -> bool {
        self.items.iter().any(|(k, _)| *k == key)
    }
    fn set(&mut self, key: Key, value: V) {
        match self.items.iter_mut().find(|(k, _)| *k == key) {
            Some(slot) => slot.1 = value,
            None => self.items.push((key, value)),
        }
    }
    fn remove(&mut self, key: Key) -> Option<V> {
        let at = self.items.iter().position(|(k, _)| *k == key)?;
        Some(self.items.remove(at).1)
    }
    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// One connection's CPU (`_S7Session`) and what the device counts of it.
#[derive(Debug)]
pub struct Cpu<'t> {
    tables: &'t Tables,
    clock: Clock,
    tpdu: Option<usize>,
    pdu: usize,
    set_up: bool,
    seq: u8,
    dur: u8,
    pending: Option<Pending>,
    why: Option<String>,
    mode: u8,
    frozen: Option<f64>,
    clock_offset: f64,
    events: u8,
    diag: Vec<Vec<u8>>,
    image: std::collections::BTreeMap<(AreaKey, usize), Vec<u8>>,
    blocks: Ordered<Option<Rec>>,
    passive: Ordered<Rec>,
    downloads: u32,
    up: Option<(Rec, u32)>,
    dl: Option<Download>,
    job_ref: u16,
    extra: Vec<Vec<u8>>,
    jobs: u64,
    reassembly: Vec<u8>,
    /// What the last request was, for the device's report (a constant label).
    pub last_op: Option<String>,
    /// A state change the last request made (STOP, a restart, a write ...).
    pub last_change: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn ud(r: u16, group: u8, sub: u8, seq: u8, data: &[u8], error: u16, dur: u8, last: u8) -> Vec<u8> {
    let mut param = vec![0x00, 0x01, 0x12, 0x08, 0x12, 0x80 | group, sub, seq, dur, last];
    param.extend_from_slice(&error.to_be_bytes());
    let mut s = vec![0x32, 0x07, 0x00, 0x00];
    s.extend_from_slice(&r.to_be_bytes());
    s.extend_from_slice(&(param.len() as u16).to_be_bytes());
    s.extend_from_slice(&(data.len() as u16).to_be_bytes());
    s.extend_from_slice(&param);
    s.extend_from_slice(data);
    s
}

fn ud_ok(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0xFF, 0x09];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn ack(r: u16, error: u16) -> Vec<u8> {
    let mut s = vec![0x32, 0x02, 0x00, 0x00];
    s.extend_from_slice(&r.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0]);
    s.extend_from_slice(&error.to_be_bytes());
    s
}

fn ack_data(r: u16, param: &[u8], data: &[u8], error: u16) -> Vec<u8> {
    let mut s = vec![0x32, 0x03, 0x00, 0x00];
    s.extend_from_slice(&r.to_be_bytes());
    s.extend_from_slice(&(param.len() as u16).to_be_bytes());
    s.extend_from_slice(&(data.len() as u16).to_be_bytes());
    s.extend_from_slice(&error.to_be_bytes());
    s.extend_from_slice(param);
    s.extend_from_slice(data);
    s
}

/// An S7 PDU as COTP DT TPDUs in TPKTs, cut to the TPDU size (`_s7_frames`).
pub(super) fn frames(pdu: &[u8], tpdu: usize) -> Vec<u8> {
    let room = tpdu.saturating_sub(3).max(1);
    let mut out = Vec::new();
    let mut at = 0;
    while at < pdu.len() {
        let end = (at + room).min(pdu.len());
        let part = &pdu[at..end];
        out.extend_from_slice(&[0x03, 0x00]);
        out.extend_from_slice(&((7 + part.len()) as u16).to_be_bytes());
        out.extend_from_slice(&[0x02, 0xF0, if at + room >= pdu.len() { 0x80 } else { 0x00 }]);
        out.extend_from_slice(part);
        at = end;
    }
    out
}

fn digits(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(u8::is_ascii_digit)
}

fn number(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |n, d| n.saturating_mul(10).saturating_add(u32::from(d - b'0')))
}

/// Python's int(text, 16) for the two characters of a file name's sub-block
/// type: surrounding whitespace and one sign allowed.
fn py_hex(b: &[u8]) -> Option<i64> {
    let ws = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | 0x1C..=0x1F);
    let start = b.iter().position(|c| !ws(c))?;
    let end = b.iter().rposition(|c| !ws(c))? + 1;
    let mut s = &b[start..end];
    let neg = match s.first() {
        Some(b'-') => {
            s = &s[1..];
            true
        }
        Some(b'+') => {
            s = &s[1..];
            false
        }
        _ => false,
    };
    if s.is_empty() || !s.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let v = i64::from_str_radix(std::str::from_utf8(s).ok()?, 16).ok()?;
    Some(if neg { -v } else { v })
}

/// ((list type, number), file system) of a block file name (`_s7_file`).
fn file(name: &[u8], systems: &[u8], user: bool) -> Option<(Key, u8)> {
    if name.len() != 9 || name[0] != b'_' || !digits(&name[3..8]) || !systems.contains(&name[8]) {
        return None;
    }
    if !name[1..3].is_ascii() {
        return None;
    }
    let sub = py_hex(&name[1..3])?;
    let sub = u8::try_from(sub).ok()?;
    let t = list_type(sub)?;
    if user && !USER_TYPES.contains(&sub) {
        return None;
    }
    Some(((t, number(&name[3..8])), name[8]))
}

fn pi_request(param: &[u8]) -> Option<(&[u8], &[u8])> {
    if param.len() < 11 || param[7] != 0xFD {
        return None;
    }
    let size = usize::from(be16(param, 8)?);
    let at = 10 + size;
    if at >= param.len() || at + 1 + usize::from(param[at]) != param.len() {
        return None;
    }
    Some((&param[10..at], &param[at + 1..]))
}

type Files = Vec<(Key, u8)>;

fn pi_blocks(block: &[u8]) -> Option<Files> {
    if block.len() < 10 || block[1] != 0 || block.len() != 2 + 8 * usize::from(block[0]) {
        return None;
    }
    let mut out = Vec::new();
    for chunk in block[2..].chunks(8) {
        let mut name = vec![b'_'];
        name.extend_from_slice(chunk);
        out.push(file(&name, b"AP", true)?);
    }
    Some(out)
}

/// The jobs a TIS 0x0E or 0x0F request names (`_s7_tis_jobs`).
fn tis_jobs(sub: u8, data: &[u8]) -> Vec<(u8, u8)> {
    if data.len() < 30
        || data[..2] != [0xFF, 0x09]
        || data[4..6] != [0x00, 0x14]
        || usize::from(be16(data, 6).unwrap_or(0)) != data.len() - 28
    {
        return vec![];
    }
    let mut tail = &data[28..];
    if sub == 0x0F {
        if usize::from(be16(tail, 0).unwrap_or(0)) * 2 != tail.len() - 2 {
            return vec![];
        }
        tail = &tail[2..];
    } else if tail.len() != 2 {
        return vec![];
    }
    (0..tail.len() / 2).map(|k| (tail[2 * k], tail[2 * k + 1])).collect()
}

fn job_bit(sub: u8, number: u8) -> Option<u32> {
    if ((0x01..=0x0C).contains(&sub) || sub == 0x13) && (number == 1 || number == 2) {
        Some(u32::from(sub) * 2 + u32::from(number) - 1)
    } else {
        None
    }
}

/// The UTC time a set-clock request gives (`_s7_set_clock`).
fn set_clock(data: &[u8]) -> Option<f64> {
    if data.len() != 14 || data[..4] != [0xFF, 0x09, 0x00, 0x0A] {
        return None;
    }
    let b = &data[4..];
    if b[2..9].iter().any(|x| (x >> 4) > 9 || (x & 0x0F) > 9) || b[9] >> 4 > 9 {
        return None;
    }
    let d = |x: u8| u32::from(x >> 4) * 10 + u32::from(x & 0x0F);
    let yy = d(b[2]);
    let year = yy as i32 + if yy >= 90 { 1900 } else { 2000 };
    let when = chrono::NaiveDate::from_ymd_opt(year, d(b[3]), d(b[4]))?.and_hms_opt(d(b[5]), d(b[6]), d(b[7]))?;
    Some(when.and_utc().timestamp() as f64 + f64::from(d(b[8]) * 10 + u32::from(b[9] >> 4)) / 1000.0)
}

impl<'t> Cpu<'t> {
    /// A fresh connection's CPU: in RUN, nothing written; the data unit
    /// reference counting from `dur_start` and the CPU's own job references
    /// from `job_ref` (both random, as a real CPU's).
    pub fn new(tables: &'t Tables, clock: Clock, dur_start: u8, job_ref: u16) -> Cpu<'t> {
        Cpu {
            tables,
            clock,
            tpdu: None,
            pdu: MAX_PDU,
            set_up: false,
            seq: 1,
            dur: dur_start,
            pending: None,
            why: None,
            mode: RUN,
            frozen: None,
            clock_offset: 0.0,
            events: 0,
            diag: Vec::new(),
            image: Default::default(),
            blocks: Ordered::default(),
            passive: Ordered::default(),
            downloads: 0,
            up: None,
            dl: None,
            job_ref,
            extra: Vec::new(),
            jobs: 0,
            reassembly: Vec::new(),
            last_op: None,
            last_change: None,
        }
    }

    /// Random start values, as `_S7Session` draws them.
    pub fn random_starts() -> (u8, u16) {
        let dur = rand::random_range(0u8..255);
        let job = 1 + 2 * rand::random_range(0u16..0x100);
        (dur, job)
    }

    /// The largest TPKT read next: a Connection Request's before the
    /// Confirm, then the TPDU size agreed.
    pub fn max_tpkt(&self) -> usize {
        match self.tpdu {
            None => MAX_CR,
            Some(t) => 4 + t,
        }
    }

    pub fn connected(&self) -> bool {
        self.tpdu.is_some()
    }

    /// When the CPU's own download job stops waiting for its answer.
    pub fn download_deadline(&self) -> Option<Instant> {
        self.dl.as_ref().map(|d| d.deadline)
    }

    fn now(&self) -> f64 {
        self.clock.now() + self.clock_offset
    }

    fn op(&mut self, what: impl Into<String>) {
        self.last_op = Some(what.into());
    }

    fn change(&mut self, what: impl Into<String>) {
        self.last_change = Some(what.into());
    }

    /// One whole TPKT (`_s7_serve`'s body): the bytes to send (perhaps none),
    /// or why the connection is closed.
    pub fn on_tpkt(&mut self, tpkt: &[u8]) -> Result<Vec<u8>, String> {
        self.last_op = None;
        self.last_change = None;
        let tpdu = tpkt.get(4..).unwrap_or(&[]);
        if tpdu.len() < 3 {
            return Err(format!("TPKT length {}", tpkt.len()));
        }
        let kind = tpdu[1] & 0xF0;
        if self.tpdu.is_none() {
            let cr = if kind == 0xE0 { parse_cr(tpdu) } else { None };
            let (src, code, calling, called) = match cr {
                Some(cr) => cr,
                None => {
                    return Err(if kind == 0xE0 {
                        "COTP Connection Request refused".to_string()
                    } else {
                        format!("COTP TPDU {kind:#04x} before a Connection Request")
                    })
                }
            };
            let cc = confirm(&src, code, calling.as_deref(), &called);
            self.tpdu = Some(match code {
                None => DEFAULT_TPDU,
                Some(c) => 1usize << c,
            });
            self.op("COTP Connection Request");
            return Ok(cc);
        }
        if kind == 0xF0 && tpdu[0] != 0x02 {
            return Err(format!("COTP DT with LI {}", tpdu[0]));
        }
        if kind != 0xF0 {
            return Err(match kind {
                0x80 => "COTP Disconnect Request".to_string(),
                0xC0 => "COTP Disconnect Confirm".to_string(),
                0xD0 => "COTP Connection Confirm".to_string(),
                0xE0 => "COTP second Connection Request".to_string(),
                0x70 => "COTP TPDU Error".to_string(),
                k => format!("COTP TPDU {k:#04x}"),
            });
        }
        if self.reassembly.len() + tpkt.len() - 7 > MAX_REASSEMBLY {
            return Err(format!("reassembly past {MAX_REASSEMBLY} bytes"));
        }
        self.reassembly.extend_from_slice(&tpdu[3..]);
        if tpdu[2] & 0x80 == 0 || self.reassembly.is_empty() {
            return Ok(Vec::new());
        }
        let pdu = std::mem::take(&mut self.reassembly);
        let reply = match self.on_pdu(&pdu) {
            Some(r) => r,
            None => return Err(self.why.take().unwrap_or_else(|| "malformed S7 PDU".to_string())),
        };
        let mut out = vec![reply];
        out.append(&mut self.extra);
        let tpdu_size = self.tpdu.unwrap_or(DEFAULT_TPDU);
        Ok(out.iter().filter(|x| !x.is_empty()).flat_map(|x| frames(x, tpdu_size)).collect())
    }

    fn bad(&mut self, why: &str) -> Option<Vec<u8>> {
        self.why = Some(why.to_string());
        None
    }

    /// `_s7_pdu`: the reply to one S7 PDU (empty for none), None to close.
    fn on_pdu(&mut self, pdu: &[u8]) -> Option<Vec<u8>> {
        match pdu.first() {
            Some(0x32) => {}
            Some(0x72) => return self.bad("S7comm-plus"),
            _ => return self.bad("not S7comm"),
        }
        if pdu.len() < 10 {
            return self.bad("short S7 header");
        }
        let rosctr = pdu[1];
        if rosctr == 0x02 || rosctr == 0x03 {
            let ours = self.dl.as_ref().map(|d| d.job_wire);
            if pdu.len() >= 12 && ours.is_some() && be16(pdu, 4) == ours {
                return self.download_answer(pdu);
            }
            self.op("an Ack from the client, ignored");
            return Some(Vec::new());
        }
        let plen = usize::from(be16(pdu, 6)?);
        let dlen = usize::from(be16(pdu, 8)?);
        if (rosctr != 0x01 && rosctr != 0x07) || 10 + plen + dlen != pdu.len() || plen == 0 {
            return self.bad("malformed S7 header");
        }
        let r = be16(pdu, 4)?;
        let param = &pdu[10..10 + plen];
        let data = &pdu[10 + plen..];
        if !self.set_up && (rosctr != 0x01 || param[0] != 0xF0) {
            return self.bad("request before Setup Communication");
        }
        if self.set_up && pdu.len() > self.pdu {
            self.op("a request longer than the PDU (0x8500)");
            return Some(ack(r, 0x8500));
        }
        let (param, data) = (param.to_vec(), data.to_vec());
        if rosctr == 0x01 {
            self.job(r, &param, &data)
        } else {
            self.userdata(r, &param, &data)
        }
    }

    fn job(&mut self, r: u16, param: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        match param[0] {
            0xF0 => {
                if param.len() != 8 || !data.is_empty() {
                    return self.bad("malformed Setup Communication");
                }
                let calling = be16(param, 2)?;
                let called = be16(param, 4)?;
                let asked = usize::from(be16(param, 6)?);
                let pdu = asked.min(MAX_PDU);
                if pdu < MIN_PDU {
                    return self.bad("PDU below 64");
                }
                let amq = (calling.clamp(1, MAX_AMQ), called.clamp(1, MAX_AMQ));
                self.set_up = true;
                self.pdu = pdu;
                self.pending = None;
                self.up = None;
                self.dl = None;
                self.op("Setup Communication");
                let mut p = vec![0xF0, 0x00];
                p.extend_from_slice(&amq.0.to_be_bytes());
                p.extend_from_slice(&amq.1.to_be_bytes());
                p.extend_from_slice(&(pdu as u16).to_be_bytes());
                Some(ack_data(r, &p, &[], 0))
            }
            0x04 => self.read_var(r, param),
            0x05 => self.write_var(r, param, data),
            0x29 => Some(self.plc_stop(r, param)),
            0x28 => Some(self.pi(r, param)),
            0x1A => Some(self.request_download(r, param)),
            0x1B | 0x1C => {
                self.op("a CPU job from the client (0x8401)");
                Some(ack(r, 0x8401))
            }
            0x1D..=0x1F => Some(self.upload(r, param[0], param)),
            f => {
                self.op(format!("job function {f:#04x} (0x8104)"));
                Some(ack(r, 0x8104))
            }
        }
    }

    // --- Read Var / Write Var ---------------------------------------------

    fn items(param: &[u8]) -> Option<Vec<Vec<u8>>> {
        if param.len() < 2 {
            return None;
        }
        let count = usize::from(param[1]);
        let mut items = Vec::new();
        let mut pos = 2;
        for k in 0..count {
            if pos + 2 > param.len() || param[pos] != 0x12 {
                return None;
            }
            let mut end = pos + 2 + usize::from(param[pos + 1]);
            if end > param.len() {
                return None;
            }
            items.push(param[pos..end].to_vec());
            if (end - pos) % 2 == 1 && k < count - 1 {
                end += 1;
            }
            pos = end;
        }
        (pos == param.len()).then_some(items)
    }

    fn db_size(&self, num: u16) -> Option<usize> {
        self.block((0x41, u32::from(num))).map(|rec| usize::from(be16(&rec.head, 34).unwrap_or(0)))
    }

    /// One item as this CPU answers it (`_s7_resolve`).
    fn resolve(&self, item: &[u8]) -> Resolved {
        let bad = |rc: u8| Resolved { rc, code: 0, nbytes: 0, bits: false, key: None, at: 0, bit: 0 };
        if item.len() != 12 || item[1] != 0x0A || item[2] != 0x10 {
            return bad(0x05);
        }
        let tsize = item[3];
        let count = usize::from(be16(item, 4).unwrap_or(0));
        let db = be16(item, 6).unwrap_or(0);
        let area = item[8];
        let addr = (usize::from(item[9]) << 16) | (usize::from(item[10]) << 8) | usize::from(item[11]);
        let elem = match element(tsize) {
            Some(e) => e,
            None => return bad(0x06),
        };
        if count == 0 {
            return bad(0x05);
        }
        if area == 0x1C || area == 0x1D {
            if tsize != area {
                return bad(0x06);
            }
            if addr + count > 256 {
                return bad(0x05);
            }
            return Resolved { rc: 0xFF, code: 0x09, nbytes: 2 * count, bits: false, key: Some(AreaKey::Area(area)), at: 2 * addr, bit: 0 };
        }
        if tsize == 0x1C || tsize == 0x1D {
            return bad(0x06);
        }
        if tsize == 0x01 && count != 1 {
            return bad(0x07);
        }
        let (size, key) = if area == 0x84 || area == 0x85 {
            match self.db_size(db) {
                Some(s) => (s, AreaKey::Db(db)),
                None => return bad(0x0A),
            }
        } else {
            match area {
                0x81 | 0x82 => (128, AreaKey::Area(area)),
                0x83 => (2048, AreaKey::Area(area)),
                _ => return bad(0x05),
            }
        };
        let nbytes = count * elem;
        if (addr >> 3) + nbytes > size {
            return bad(0x05);
        }
        let (code, bits) = reply_size(tsize);
        Resolved { rc: 0xFF, code, nbytes, bits, key: Some(key), at: addr >> 3, bit: (addr & 7) as u8 }
    }

    fn plant_now(&self) -> Plant {
        plant(self.frozen.unwrap_or_else(|| self.clock.now()))
    }

    fn values(&self, plant: &Plant, key: AreaKey, at: usize, n: usize) -> Vec<u8> {
        let base = plant.area(key);
        let mut out: Vec<u8> = base.get(at..).unwrap_or(&[]).iter().take(n).copied().collect();
        out.resize(n, 0);
        if !self.image.is_empty() {
            for (i, byte) in out.iter_mut().enumerate() {
                if let Some(page) = self.image.get(&(key, (at + i) / IMAGE_PAGE)) {
                    let o = (at + i) % IMAGE_PAGE;
                    let mask = page[IMAGE_PAGE + o];
                    *byte = (*byte & !mask) | (page[o] & mask);
                }
            }
        }
        out
    }

    fn store(&mut self, key: AreaKey, at: usize, value: &[u8], mask: &[u8]) -> bool {
        if value.is_empty() {
            return true;
        }
        let first = at / IMAGE_PAGE;
        let last = (at + value.len() - 1) / IMAGE_PAGE;
        let new = (first..=last).filter(|p| !self.image.contains_key(&(key, *p))).count();
        if self.image.len() + new > IMAGE_PAGES {
            return false;
        }
        for (i, (v, m)) in value.iter().zip(mask).enumerate() {
            let page = self.image.entry((key, (at + i) / IMAGE_PAGE)).or_insert_with(|| vec![0u8; 2 * IMAGE_PAGE]);
            let o = (at + i) % IMAGE_PAGE;
            page[o] = (page[o] & !m) | (v & m);
            page[IMAGE_PAGE + o] |= m;
        }
        true
    }

    fn forget(&mut self, key: AreaKey) {
        self.image.retain(|(k, _), _| *k != key);
    }

    fn read_var(&mut self, r: u16, param: &[u8]) -> Option<Vec<u8>> {
        let items = match Self::items(param) {
            Some(i) => i,
            None => return self.bad("malformed Read Var"),
        };
        if items.is_empty() {
            self.op("Read Var of no items (0x8104)");
            return Some(ack(r, 0x8104));
        }
        let mut data = Vec::new();
        let mut room = self.pdu as i64 - 14;
        let plant = self.plant_now();
        for (k, item) in items.iter().enumerate() {
            let Resolved { rc, code, nbytes, bits, key, at, bit } = self.resolve(item);
            let part = if rc != 0xFF {
                vec![rc, 0, 0, 0]
            } else if 4 + nbytes as i64 > room {
                self.op("Read Var past the PDU (0x8500)");
                return Some(ack(r, 0x8500));
            } else {
                let mut value = match key {
                    Some(key) => self.values(&plant, key, at, nbytes),
                    None => vec![0; nbytes],
                };
                if code == 0x03 {
                    value = vec![(value.first().copied().unwrap_or(0) >> bit) & 1];
                }
                let length = if code == 0x03 {
                    1
                } else if bits {
                    nbytes * 8
                } else {
                    nbytes
                };
                let mut part = vec![0xFF, code];
                part.extend_from_slice(&(length as u16).to_be_bytes());
                let odd = value.len() % 2 == 1;
                part.extend_from_slice(&value);
                if odd && k < items.len() - 1 {
                    part.push(0);
                }
                part
            };
            room -= part.len() as i64;
            if room < 0 {
                self.op("Read Var past the PDU (0x8500)");
                return Some(ack(r, 0x8500));
            }
            data.extend_from_slice(&part);
        }
        self.op(format!("Read Var ({} items)", items.len()));
        Some(ack_data(r, &[0x04, items.len() as u8], &data, 0))
    }

    fn write_var(&mut self, r: u16, param: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let items = match Self::items(param) {
            Some(i) => i,
            None => return self.bad("malformed Write Var"),
        };
        if items.is_empty() {
            self.op("Write Var of no items (0x8104)");
            return Some(ack(r, 0x8104));
        }
        let mut codes = Vec::new();
        let mut pos = 0usize;
        for (k, item) in items.iter().enumerate() {
            let Resolved { rc, code, nbytes, key, at, bit, .. } = self.resolve(item);
            let last = k == items.len() - 1;
            // `_s7_data_item`
            let value: Option<(u8, Vec<u8>)> = if pos + 4 > data.len() {
                pos = data.len();
                None
            } else {
                let tsize = data[pos + 1];
                let n = usize::from(be16(data, pos + 2).unwrap_or(0));
                let size = if (0x03..=0x05).contains(&tsize) { n.div_ceil(8) } else { n };
                let end = pos + 4 + size;
                if end > data.len() {
                    pos = data.len();
                    None
                } else {
                    let v = (tsize, data[pos + 4..end].to_vec());
                    pos = end + if last { 0 } else { size % 2 };
                    Some(v)
                }
            };
            let rc = if rc != 0xFF {
                rc
            } else if matches!(key, Some(AreaKey::Area(0x1C)) | Some(AreaKey::Area(0x1D))) {
                0x03
            } else {
                match (value, key) {
                    (Some((vt, v)), Some(key)) if (code == 0x03) == (vt == 0x03) && v.len() == nbytes => {
                        let kept = if code == 0x03 {
                            self.store(key, at, &[(v[0] & 1) << bit], &[1 << bit])
                        } else {
                            self.store(key, at, &v, &vec![0xFF; nbytes])
                        };
                        if kept {
                            0xFF
                        } else {
                            0x03
                        }
                    }
                    _ => 0x07,
                }
            };
            codes.push(rc);
        }
        let kept = codes.iter().filter(|c| **c == 0xFF).count();
        self.op(format!("Write Var ({} items)", items.len()));
        if kept > 0 {
            self.change(format!("Write Var ({kept} of {} items kept)", items.len()));
        }
        Some(ack_data(r, &[0x05, items.len() as u8], &codes, 0))
    }

    // --- run state -----------------------------------------------------------

    fn diag_add(&mut self, entries: &[Vec<u8>]) {
        let mut d: Vec<Vec<u8>> = entries.iter().rev().cloned().collect();
        d.append(&mut self.diag);
        d.truncate(DIAG_MAX);
        self.diag = d;
    }

    fn push(&mut self, mode: u8, entries: &[Vec<u8>]) {
        if self.events & 0x02 != 0 {
            for entry in entries {
                let mut s = vec![0x32, 0x07, 0, 0, 0, 0, 0, 8, 0, 24];
                s.extend_from_slice(&[0x00, 0x01, 0x12, 0x04, 0x11, 0x04, 0x03, 0x00]);
                s.extend_from_slice(&ud_ok(entry));
                self.extra.push(s);
            }
        }
        if self.events & 0x01 != 0 {
            let mut s = vec![0x32, 0x07, 0, 0, 0, 0, 0, 8, 0, 0];
            s.extend_from_slice(&[0x01, 0x00, 0x10, 0x10, 0x00, 0x00, mode, 0x00]);
            self.extra.push(s);
        }
    }

    fn plc_stop(&mut self, r: u16, param: &[u8]) -> Vec<u8> {
        if param.len() != 16 || param[6] != 9 || &param[7..16] != b"P_PROGRAM" {
            self.op("PLC STOP of another program (0xD202)");
            return ack_data(r, &[0x29, 0x02], &[], 0xD202);
        }
        if self.mode == STOP {
            self.op("PLC STOP in STOP (0x8402)");
            return ack_data(r, &[0x29, 0x07], &[], 0x8402);
        }
        self.mode = STOP;
        self.frozen = Some(self.clock.now());
        let entry = [h(DIAG_STOP), date_time(self.now()).to_vec()].concat();
        self.diag_add(std::slice::from_ref(&entry));
        self.push(0x00, &[entry]);
        self.op("PLC STOP");
        self.change("PLC STOP (RUN -> STOP)");
        ack_data(r, &[0x29], &[], 0)
    }

    fn restart_memory(&mut self) {
        let keys: Vec<(AreaKey, usize)> = self
            .image
            .keys()
            .copied()
            .filter(|(k, p)| {
                matches!(k, AreaKey::Area(0x81) | AreaKey::Area(0x82))
                    || (*k == AreaKey::Area(0x83) && (p + 1) * IMAGE_PAGE > RETENTIVE_MB)
            })
            .collect();
        for key in keys {
            if let Some(page) = self.image.get_mut(&key) {
                let lo = if key.0 == AreaKey::Area(0x83) {
                    RETENTIVE_MB.saturating_sub(key.1 * IMAGE_PAGE)
                } else {
                    0
                };
                for b in &mut page[lo..IMAGE_PAGE] {
                    *b = 0;
                }
                for b in &mut page[IMAGE_PAGE + lo..] {
                    *b = 0;
                }
                if page[IMAGE_PAGE..].iter().all(|b| *b == 0) {
                    self.image.remove(&key);
                }
            }
        }
    }

    fn restart(&mut self, r: u16, block: &[u8]) -> Vec<u8> {
        if !block.is_empty() && block != b"C " {
            self.op("PI P_PROGRAM with another argument (0xD202)");
            return ack_data(r, &[0x28, 0x02], &[], 0xD202);
        }
        let how = if block.is_empty() { "warm restart" } else { "\"C \" (run as a warm restart)" };
        if self.mode == RUN {
            self.op(format!("PI P_PROGRAM {how} in RUN (0x8402)"));
            return ack_data(r, &[0x28, 0x03], &[], 0x8402);
        }
        let t0 = self.now() + 0.118;
        let entries: Vec<Vec<u8>> = DIAG_RESTART
            .iter()
            .map(|(e, dt)| [h(e), date_time(t0 + dt).to_vec()].concat())
            .collect();
        self.diag_add(&entries);
        self.mode = RUN;
        self.frozen = None;
        self.restart_memory();
        self.push(0x02, &entries);
        self.op(format!("PI P_PROGRAM {how}"));
        self.change(format!("PI P_PROGRAM {how} (STOP -> RUN)"));
        ack_data(r, &[0x28], &[], 0)
    }

    fn pi(&mut self, r: u16, param: &[u8]) -> Vec<u8> {
        let (block, name) = match pi_request(param) {
            Some((b, n)) => (b.to_vec(), n.to_vec()),
            None => {
                self.op("PI service, malformed (0xD202)");
                return ack_data(r, &[0x28, 0x02], &[], 0xD202);
            }
        };
        if name == b"P_PROGRAM" {
            return self.restart(r, &block);
        }
        if name == b"_MODU" || name == b"_GARB" {
            self.op(format!("PI {}", String::from_utf8_lossy(&name)));
            return ack_data(r, &[0x28], &[], 0);
        }
        if name != b"_INSE" && name != b"_DELE" {
            self.op("PI service the CPU does not know (0x8104)");
            return ack_data(r, &[0x28, 0x02], &[], 0x8104);
        }
        let inse = name == b"_INSE";
        let label = if inse { "PI _INSE" } else { "PI _DELE" };
        let files = match pi_blocks(&block) {
            Some(f) => f,
            None => {
                self.op(format!("{label}, malformed (0xD202)"));
                return ack_data(r, &[0x28, 0x02], &[], 0xD202);
            }
        };
        let mut seen: Vec<Key> = files.iter().map(|(k, _)| *k).collect();
        seen.sort();
        seen.dedup();
        if seen.len() != files.len() {
            self.op(format!("{label}, a block named twice (0xD202)"));
            return ack_data(r, &[0x28, 0x02], &[], 0xD202);
        }
        let view: Vec<Key> = self.program().into_iter().map(|(k, _)| k).collect();
        for (key, system) in &files {
            let have = if inse || *system == b'P' {
                self.passive.contains(*key)
            } else {
                view.contains(key)
            };
            if !have {
                self.op(format!("{label} of a block the CPU does not have (0xD209)"));
                return ack_data(r, &[0x28, 0x02], &[], 0xD209);
            }
        }
        for (key, system) in &files {
            if inse {
                if let Some(rec) = self.passive.remove(*key) {
                    self.blocks.set(*key, Some(rec));
                }
            } else if *system == b'P' {
                self.passive.remove(*key);
                continue;
            } else if self.tables.in_start(*key) {
                self.blocks.set(*key, None);
            } else {
                self.blocks.remove(*key);
            }
            if let (0x41, Ok(n)) = (key.0, u16::try_from(key.1)) {
                self.forget(AreaKey::Db(n));
            }
        }
        let names: Vec<String> = files
            .iter()
            .map(|((t, n), s)| format!("{}{n}{}", type_name(*t), if !inse && *s == b'P' { " (passive)" } else { "" }))
            .collect();
        self.op(label);
        self.change(format!("{label} {}", names.join(" ")));
        ack_data(r, &[0x28], &[], 0)
    }

    // --- the program -------------------------------------------------------

    fn program(&self) -> Vec<(Key, Rec)> {
        if self.blocks.is_empty() {
            return self.tables.program.clone();
        }
        let mut out = Vec::new();
        for (key, rec) in &self.tables.program {
            match self.blocks.get(*key) {
                Some(Some(changed)) => out.push((*key, changed.clone())),
                Some(None) => {}
                None => out.push((*key, rec.clone())),
            }
        }
        for (key, rec) in &self.blocks.items {
            if let Some(rec) = rec {
                if !self.tables.in_start(*key) {
                    out.push((*key, rec.clone()));
                }
            }
        }
        out
    }

    fn block(&self, key: Key) -> Option<Rec> {
        if let Some(changed) = self.blocks.get(key) {
            return changed.clone();
        }
        self.tables.start_block(key).cloned()
    }

    fn block_lists(&self) -> (Vec<(u8, Vec<u8>)>, Vec<u8>) {
        let mut lists: Vec<(u8, Vec<u8>)> = BLOCK_TYPES.iter().map(|t| (*t, Vec::new())).collect();
        for ((t, num), rec) in self.program() {
            if let Some((_, l)) = lists.iter_mut().find(|(lt, _)| *lt == t) {
                l.extend_from_slice(&(num as u16).to_be_bytes());
                l.extend_from_slice(&[0x22, rec.head.get(4).copied().unwrap_or(0)]);
            }
        }
        for (t, fixed) in [(0x44u8, &SFC[..]), (0x46, &SFB[..])] {
            if let Some((_, l)) = lists.iter_mut().find(|(lt, _)| *lt == t) {
                l.clear();
                for n in fixed {
                    l.extend_from_slice(&n.to_be_bytes());
                    l.extend_from_slice(&[0x42, 0x01]);
                }
            }
        }
        let mut counts = Vec::new();
        for (t, l) in &lists {
            counts.extend_from_slice(&[0x30, *t]);
            counts.extend_from_slice(&((l.len() / 4) as u16).to_be_bytes());
        }
        (lists, counts)
    }

    fn protection(&self) -> Vec<u8> {
        let start = protection_start();
        if self.blocks.is_empty() {
            return start;
        }
        let mut items: Vec<&(Key, Option<Rec>)> = self.blocks.items.iter().collect();
        items.sort_by_key(|(k, _)| *k);
        let mut text = b"s7-awp ".to_vec();
        for ((t, n), rec) in items {
            text.push(*t);
            text.extend_from_slice(&(*n as u16).to_be_bytes());
            match rec {
                Some(rec) => {
                    text.extend_from_slice(&rec.head);
                    text.extend_from_slice(&rec.foot);
                }
                None => text.push(b'-'),
            }
        }
        let digest = Sha256::digest(&text);
        let mut out = start[..20].to_vec();
        out.extend_from_slice(&digest[..4]);
        out.extend_from_slice(&start[24..]);
        out
    }

    fn block_info(rec: &Rec) -> Vec<u8> {
        let mut v = vec![0x01, 0x00, 0x00, 0x4A, 0x22, 0x00];
        v.extend_from_slice(&rec.head);
        v.extend_from_slice(&rec.foot);
        v
    }

    fn block_slice(rec: &Rec, mut at: u32, n: u32) -> Vec<u8> {
        let load = rec.load;
        let end = load.min(at.saturating_add(n));
        let mut out = Vec::new();
        while at < end {
            let take: Vec<u8> = if at < 36 {
                rec.head.get(at as usize..36.min(end) as usize).unwrap_or(&[]).to_vec()
            } else if at >= load.saturating_sub(36) {
                let base = load - 36;
                rec.foot.get((at - base) as usize..(end - base) as usize).unwrap_or(&[]).to_vec()
            } else {
                let stop = end.min(load - 36);
                match &rec.body {
                    Some(body) if !body.is_empty() && body.len() as u32 == load - 72 => {
                        body.get((at - 36) as usize..(stop - 36) as usize).unwrap_or(&[]).to_vec()
                    }
                    _ => vec![0; (stop - at) as usize],
                }
            };
            if take.is_empty() {
                break;
            }
            at += take.len() as u32;
            out.extend_from_slice(&take);
        }
        out
    }

    fn upload(&mut self, r: u16, func: u8, param: &[u8]) -> Vec<u8> {
        let id = UPLOAD_ID.to_be_bytes();
        if func == 0x1D {
            let f = if param.len() == 18 && param[8] == 9 {
                file(&param[9..18], b"A", false)
            } else {
                None
            };
            let f = match f {
                Some(f) => f,
                None => {
                    self.op("Start upload of a file name the CPU does not take (0xD201)");
                    return ack(r, 0xD201);
                }
            };
            let rec = if f.0 .0 != 0x44 && f.0 .0 != 0x46 { self.block(f.0) } else { None };
            let rec = match rec {
                Some(rec) if rec.body.is_some() => rec,
                _ => {
                    self.op("Start upload of a block that cannot be uploaded (0xD20C)");
                    return ack(r, 0xD20C);
                }
            };
            let load = rec.load;
            self.up = Some((rec, 0));
            self.op(format!("Start upload of {}{}", type_name(f.0 .0), f.0 .1));
            let mut p = vec![0x1D, 0x00, 0x01, 0x00];
            p.extend_from_slice(&id);
            p.push(0x07);
            p.extend_from_slice(format!("{load:07}").as_bytes());
            return ack_data(r, &p, &[], 0);
        }
        if param.len() != 8 || self.up.is_none() || param[4..8] != id {
            self.op("Upload out of sequence (0x8401)");
            return ack(r, 0x8401);
        }
        if func == 0x1F {
            self.up = None;
            self.op("End upload");
            return ack_data(r, &[0x1F], &[], 0);
        }
        let (rec, at) = match &self.up {
            Some((rec, at)) => (rec.clone(), *at),
            None => return ack(r, 0x8401),
        };
        if at >= rec.load {
            self.op("Upload past the block (0x8401)");
            return ack(r, 0x8401);
        }
        let part = Self::block_slice(&rec, at, (self.pdu as u32).saturating_sub(18));
        let now_at = at + part.len() as u32;
        let more = now_at < rec.load;
        self.up = Some((rec, now_at));
        let mut data = (part.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&[0x00, 0xFB]);
        data.extend_from_slice(&part);
        self.op("Upload (a part)");
        ack_data(r, &[0x1E, u8::from(more)], &data, 0)
    }

    fn cpu_job(&mut self, func: u8) {
        let v = self.job_ref;
        self.job_ref = v.wrapping_add(2);
        let wire = v.swap_bytes();
        let file = match self.dl.as_mut() {
            Some(dl) => {
                dl.job_wire = wire;
                dl.deadline = Instant::now() + DOWNLOAD_SECS;
                dl.file.clone()
            }
            None => return,
        };
        let mut param = vec![func, 0, 0, 0, 0, 0, 0, 0, 0x09];
        param.extend_from_slice(&file);
        let mut s = vec![0x32, 0x01, 0x00, 0x00];
        s.extend_from_slice(&wire.to_be_bytes());
        s.extend_from_slice(&(param.len() as u16).to_be_bytes());
        s.extend_from_slice(&[0, 0]);
        s.extend_from_slice(&param);
        self.extra.push(s);
    }

    fn request_download(&mut self, r: u16, param: &[u8]) -> Vec<u8> {
        if self.dl.is_some() {
            self.op("Request download while one runs (0xD240)");
            return ack(r, 0xD240);
        }
        if param.len() != 32 || param[8] != 9 || param[18] != 13 {
            self.op("Request download, malformed (0xD202)");
            return ack(r, 0xD202);
        }
        let f = match file(&param[9..18], b"P", true) {
            Some(f) => f,
            None => {
                self.op("Request download of a file name the CPU does not take (0xD201)");
                return ack(r, 0xD201);
            }
        };
        let sizes = &param[19..32];
        if !digits(sizes) || sizes[0] != b'1' {
            self.op("Request download, its lengths (0xD202)");
            return ack(r, 0xD202);
        }
        let load = number(&sizes[1..7]);
        let mc7 = number(&sizes[7..13]);
        if load < 72 || mc7 > load - 72 {
            self.op("Request download, its lengths (0xD202)");
            return ack(r, 0xD202);
        }
        if load > MAX_BLOCK || self.downloads >= MAX_DOWNLOADS {
            self.op("Request download past the CPU's limits (0x8301)");
            return ack(r, 0x8301);
        }
        self.downloads += 1;
        self.dl = Some(Download {
            key: f.0,
            file: param[9..18].to_vec(),
            load,
            got: 0,
            head: Vec::new(),
            foot: Vec::new(),
            job_wire: 0,
            deadline: Instant::now() + DOWNLOAD_SECS,
            which: 0x1B,
            mc7,
        });
        self.cpu_job(0x1B);
        self.op(format!("Request download of {}{}", type_name(f.0 .0), f.0 .1));
        ack_data(r, &[0x1A], &[], 0)
    }

    fn give_up(&mut self, why: &str) -> Option<Vec<u8>> {
        self.dl = None;
        self.bad(why)
    }

    fn download_answer(&mut self, pdu: &[u8]) -> Option<Vec<u8>> {
        let plen = usize::from(be16(pdu, 6)?);
        let dlen = usize::from(be16(pdu, 8)?);
        if pdu.len() < 12 || 12 + plen + dlen != pdu.len() {
            return self.give_up("malformed download answer");
        }
        let param = pdu[12..12 + plen].to_vec();
        let data = pdu[12 + plen..].to_vec();
        if pdu[1] == 0x02 || pdu[10..12] != [0, 0] {
            self.dl = None;
            self.op("the client gave the download up");
            return Some(Vec::new());
        }
        let mut dl = self.dl.take()?;
        if dl.which == 0x1C {
            if param != [0x1C] || !data.is_empty() {
                return self.give_up("malformed end of download");
            }
            let key = dl.key;
            self.passive.set(
                key,
                Rec {
                    head: dl.head,
                    foot: dl.foot,
                    load: dl.load,
                    body: Some(Vec::new()),
                },
            );
            self.op("Download ended (Ack_Data 1C)");
            self.change(format!("downloaded {}{} (passive, not yet inserted)", type_name(key.0), key.1));
            return Some(Vec::new());
        }
        let n: i64 = if data.len() >= 4 { i64::from(be16(&data, 0)?) } else { -1 };
        if param.len() != 2
            || param[0] != 0x1B
            || param[1] > 1
            || data.len() < 4
            || data[2..4] != [0x00, 0xFB]
            || n < 1
            || 4 + n as usize != data.len()
            || u64::from(dl.got) + n as u64 > u64::from(dl.load)
        {
            return self.give_up("malformed download part");
        }
        let part = &data[4..];
        if dl.got < 36 {
            let want = 36 - dl.got as usize;
            dl.head.extend_from_slice(&part[..want.min(part.len())]);
        }
        let mut foot = dl.foot.clone();
        foot.extend_from_slice(part);
        let keep = foot.len().saturating_sub(36);
        dl.foot = foot[keep..].to_vec();
        dl.got += n as u32;
        self.op("Download block (Ack_Data 1B)");
        if param[1] == 1 {
            if dl.got >= dl.load {
                return self.give_up("download past its length");
            }
            self.dl = Some(dl);
            self.cpu_job(0x1B);
            return Some(Vec::new());
        }
        let head = &dl.head;
        let sections: u32 = [28usize, 30, 34].iter().map(|&i| u32::from(be16(head, i).unwrap_or(0))).sum();
        if dl.got != dl.load
            || head.get(..2) != Some(&[0x70, 0x70][..])
            || head.get(5).and_then(|s| list_type(*s)) != Some(dl.key.0)
            || be16(head, 6).map(u32::from) != Some(dl.key.1)
            || be32(head, 8) != Some(dl.load)
            || be16(head, 34).map(u32::from) != Some(dl.mc7)
            || 72 + sections != dl.load
        {
            return self.give_up("downloaded block is not the one named");
        }
        dl.which = 0x1C;
        self.dl = Some(dl);
        self.cpu_job(0x1C);
        Some(Vec::new())
    }

    // --- userdata ----------------------------------------------------------

    fn fragment(&mut self, r: u16, group: u8, sub: u8, seq: u8, payload: Vec<u8>, room: usize) -> Vec<u8> {
        if payload.len() <= room {
            return ud(r, group, sub, seq, &ud_ok(&payload), 0, 0, 0);
        }
        self.dur = self.dur % 255 + 1;
        let first = ud(r, group, sub, seq, &ud_ok(&payload[..room]), 0, self.dur, 1);
        self.pending = Some(Pending {
            group,
            sub,
            seq,
            dur: self.dur,
            payload,
            at: room,
            room,
        });
        first
    }

    fn next_fragment(&mut self, r: u16) -> Vec<u8> {
        let p = match self.pending.take() {
            Some(p) => p,
            None => return ud(r, 0, 0, 0, &UD_NO_DATA, 0x8104, 0, 0),
        };
        let more = p.at + p.room < p.payload.len();
        let end = (p.at + p.room).min(p.payload.len());
        let reply = ud(
            r,
            p.group,
            p.sub,
            p.seq,
            &ud_ok(&p.payload[p.at.min(end)..end]),
            0,
            p.dur,
            u8::from(more),
        );
        if more {
            self.pending = Some(Pending { at: p.at + p.room, ..p });
        }
        reply
    }

    fn live_lists(&self) -> Option<Vec<List>> {
        if self.diag.is_empty() && self.mode == RUN {
            return None;
        }
        let led = leds(self.mode != RUN);
        let mut diag: Vec<Vec<u8>> = self.diag.clone();
        diag.extend(self.tables.start_diag.iter().cloned());
        diag.truncate(DIAG_MAX);
        Some(vec![
            (0x0019, 4, led.clone()),
            (0x0074, 4, led),
            (0x0124, 20, vec![(0, diag[0].clone())]),
            (0x00A0, 20, diag.into_iter().map(|r| (0, r)).collect()),
        ])
    }

    fn szl_head(id: u16, index: u16, size: usize, n: usize) -> Vec<u8> {
        let mut v = id.to_be_bytes().to_vec();
        v.extend_from_slice(&index.to_be_bytes());
        v.extend_from_slice(&(size as u16).to_be_bytes());
        v.extend_from_slice(&(n as u16).to_be_bytes());
        v
    }

    /// `_s7_szl`: the data of the answer to SZL (id, index), or None (D402).
    fn szl(&self, id: u16, index: u16) -> Option<Vec<u8>> {
        let t = self.tables;
        if id == 0x0424 {
            let mut v = Self::szl_head(id, 0, 20, 1);
            if self.mode == STOP {
                v.extend_from_slice(&h(STOP_0424));
                v.extend_from_slice(&date_time(t.stop_shown));
            } else {
                let mut rec = h("5144 ff 08");
                rec.resize(12, 0);
                v.extend_from_slice(&rec);
                v.extend_from_slice(&date_time(self.now()));
            }
            return Some(v);
        }
        if (id == 0x0132 || id == 0x0232) && index == 4 {
            let mut v = Self::szl_head(id, 4, 40, 1);
            v.extend_from_slice(&self.protection());
            return Some(v);
        }
        if let Some(live) = self.live_lists() {
            if let Some((_, size, recs)) = live.iter().find(|(l, _, _)| *l == id) {
                let mut v = Self::szl_head(id, 0, *size, recs.len());
                for (_, r) in recs {
                    v.extend_from_slice(r);
                }
                return Some(v);
            }
            if id & 0xFF00 == 0x0F00 {
                if let Some((_, size, recs)) = live.iter().find(|(l, _, _)| *l == (id & 0xFF)) {
                    return Some(Self::szl_head(id, 0, *size, recs.len()));
                }
            }
            if id == 0x0174 {
                let leds = &live.iter().find(|(l, _, _)| *l == 0x0074)?.2;
                return leds.iter().find(|(i, _)| *i == index).map(|(_, rec)| {
                    let mut v = Self::szl_head(id, index, 4, 1);
                    v.extend_from_slice(rec);
                    v
                });
            }
        }
        if let Some((_, size, recs)) = t.whole(id) {
            let mut v = Self::szl_head(id, 0, *size, recs.len());
            for (_, r) in recs {
                v.extend_from_slice(r);
            }
            return Some(v);
        }
        if t.headers.contains(&id) {
            let (_, size, recs) = t.whole(id & 0xFF)?;
            return Some(Self::szl_head(id, 0, *size, recs.len()));
        }
        let one = match id {
            0x0111 => Some(0x0011),
            0x011C => Some(0x001C),
            0x0174 => Some(0x0074),
            _ => None,
        };
        if let Some(base) = one {
            let (_, size, recs) = t.whole(base)?;
            return recs.iter().find(|(i, _)| *i == index).map(|(_, rec)| {
                let mut v = Self::szl_head(id, index, *size, 1);
                v.extend_from_slice(rec);
                v
            });
        }
        if let Some((_, size, by_index)) = t.indexed.iter().find(|(i, _, _)| *i == id) {
            if let Some((_, recs)) = by_index.iter().find(|(i, _)| *i == index) {
                let mut v = Self::szl_head(id, index, *size, recs.len() / size);
                v.extend_from_slice(recs);
                return Some(v);
            }
        }
        None
    }

    fn userdata(&mut self, r: u16, param: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        if !(param.len() == 8 || param.len() == 12)
            || param[..3] != [0x00, 0x01, 0x12]
            || usize::from(param[3]) != param.len() - 4
            || !(param[4] == 0x11 || param[4] == 0x12)
        {
            return self.bad("malformed userdata parameter");
        }
        let (kind, group, sub) = (param[5] & 0xF0, param[5] & 0x0F, param[6]);
        if kind == 0x80 {
            self.op("a userdata answer from the client, ignored");
            return Some(Vec::new());
        }
        if kind != 0x40 || data.len() < 4 || 4 + usize::from(be16(data, 2)?) != data.len() {
            return self.bad("malformed userdata request");
        }
        if let Some(p) = &self.pending {
            if param.len() == 12 && data == UD_NO_DATA && (group, sub) == (p.group, p.sub) {
                self.op(match group {
                    4 => "Read SZL (follow-on)",
                    3 => "List blocks (follow-on)",
                    _ => "userdata follow-on",
                });
                return Some(self.next_fragment(r));
            }
        }
        self.pending = None;
        let seq = self.seq;
        match group {
            4 => {
                if sub == 0x01 {
                    if (param.len() == 12 && data == UD_NO_DATA) || data.len() != 8 || data[..4] != [0xFF, 0x09, 0x00, 0x04]
                    {
                        self.op("Read SZL, malformed (0xD402)");
                        return Some(ud(r, 4, sub, seq, &UD_NO_DATA, 0xD402, 0, 0));
                    }
                    let id = be16(data, 4)?;
                    let index = be16(data, 6)?;
                    self.op(format!("Read SZL {id:#06x}"));
                    return Some(match self.szl(id, index) {
                        None => ud(r, 4, sub, seq, &UD_NO_DATA, 0xD402, 0, 0),
                        Some(payload) => {
                            let room = self.pdu - 26;
                            self.fragment(r, 4, sub, seq, payload, room)
                        }
                    });
                }
                if sub == 0x02 {
                    if data.len() == 14 && data[..4] == [0xFF, 0x09, 0x00, 0x0A] {
                        self.events = data[4];
                    }
                    self.seq = 3 - self.seq;
                    self.op("message service: register for events");
                    return Some(ud(r, 4, sub, seq, &ud_ok(&[0x02, 0x00]), 0, 0, 0));
                }
                if (0x03..=0x16).contains(&sub) {
                    self.op(format!("CPU function {sub:#04x} (0xD402)"));
                    return Some(ud(r, 4, sub, seq, &UD_NO_DATA, 0xD402, 0, 0));
                }
            }
            3 => {
                let (lists, counts) = self.block_lists();
                if sub == 0x01 {
                    self.op("List blocks (the count of each type)");
                    return Some(ud(r, 3, sub, 0, &ud_ok(&counts), 0, 0, 0));
                }
                if sub == 0x02 {
                    self.op("List blocks of a type");
                    let listing = if data.len() == 6 && data[..5] == [0xFF, 0x09, 0x00, 0x02, 0x30] {
                        lists.iter().find(|(t, _)| *t == data[5]).map(|(_, l)| l.clone())
                    } else {
                        None
                    };
                    return Some(match listing {
                        Some(l) if !l.is_empty() => {
                            let room = (self.pdu - 32) / 4 * 4;
                            self.fragment(r, 3, sub, 1, l, room)
                        }
                        _ => ud(r, 3, sub, 1, &UD_NO_DATA, 0xD20E, 0, 0),
                    });
                }
                if sub == 0x03 {
                    self.op("Block information");
                    let mut record = None;
                    if data.len() == 12
                        && data[..5] == [0xFF, 0x09, 0x00, 0x08, 0x30]
                        && digits(&data[6..11])
                        && data[5] != 0x44
                        && data[5] != 0x46
                    {
                        record = self.block((data[5], number(&data[6..11])));
                    }
                    return Some(match record {
                        None => ud(r, 3, sub, 0, &UD_NO_DATA, 0xD209, 0, 0),
                        Some(rec) => {
                            let room = self.pdu - 26;
                            self.fragment(r, 3, sub, 0, Self::block_info(&rec), room)
                        }
                    });
                }
                self.op(format!("block function {sub:#04x} (0x8104)"));
                return Some(ud(r, group, sub, 0, &UD_NO_DATA, 0x8104, 0, 0));
            }
            7 => {
                if sub == 0x01 || sub == 0x03 {
                    self.op("Read clock");
                    let mut d = vec![0x00, 0x19];
                    d.extend_from_slice(&date_time(self.now()));
                    return Some(ud(r, 7, sub, seq, &ud_ok(&d), 0, 0, 0));
                }
                if sub == 0x02 || sub == 0x04 {
                    return Some(match set_clock(data) {
                        None => {
                            self.op("Set clock, no time (0xDC01)");
                            ud(r, 7, sub, seq, &UD_NO_DATA, 0xDC01, 0, 0)
                        }
                        Some(when) => {
                            self.clock_offset = when - self.clock.now();
                            self.op("Set clock");
                            self.change("Set clock");
                            ud(r, 7, sub, seq, &UD_NO_DATA, 0, 0, 0)
                        }
                    });
                }
            }
            5 => {
                if sub == 0x01 {
                    // A guess, whatever it is: the protection record
                    // (PROTECTION_HEAD) says that a password is configured.
                    self.op("Password, refused (0xD602)");
                    return Some(ud(r, 5, sub, seq, &UD_NO_DATA, 0xD602, 0, 0));
                }
                if sub == 0x02 {
                    self.op("Cancel password");
                    return Some(ud(r, 5, sub, seq, &UD_NO_DATA, 0, 0, 0));
                }
            }
            1 => {
                if sub == 0x10 {
                    self.op("test function 0x10");
                    let mut d = vec![0x00, 0x04, 0x00, 0x04, 0x01, 0x00, 0x00, 0x01, 0x10, seq];
                    d.extend_from_slice(&[0, 0]);
                    return Some(ud(r, 1, sub, seq, &ud_ok(&d), 0, 0, 0));
                }
                if sub == 0x0E || sub == 0x0F {
                    self.op(format!("test function {sub:#04x}"));
                    let bits: Vec<Option<u32>> = tis_jobs(sub, data).iter().map(|(j, n)| job_bit(*j, *n)).collect();
                    if bits.is_empty() || bits.iter().any(|b| b.is_none_or(|b| self.jobs >> b & 1 == 0)) {
                        return Some(ud(r, 1, sub, seq, &UD_NO_DATA, 0xD0A5, 0, 0));
                    }
                    if sub == 0x0F {
                        for b in bits.into_iter().flatten() {
                            self.jobs &= !(1u64 << b);
                        }
                    }
                    return Some(ud(r, 1, sub, seq, &UD_NO_DATA, 0, 0, 0));
                }
                if sub == 0x0D || sub == 0x11 || sub == 0x12 {
                    self.op(format!("test function {sub:#04x} (0xD0A5)"));
                    return Some(ud(r, 1, sub, seq, &UD_NO_DATA, 0xD0A5, 0, 0));
                }
                if (0x01..=0x13).contains(&sub) || sub == 0x16 {
                    if let Some(b) = job_bit(sub, seq) {
                        self.jobs |= 1u64 << b;
                    }
                    self.op(format!("test function {sub:#04x}"));
                    return Some(ud(r, 1, sub, seq, &UD_NO_DATA, 0, 0, 0));
                }
            }
            2 => {
                self.op("cyclic data (refused)");
                return Some(ud(r, 2, sub, seq, &UD_NO_DATA, if sub == 0x01 { 0xD805 } else { 0xD802 }, 0, 0));
            }
            _ => {}
        }
        self.op(format!("userdata group {group} subfunction {sub:#04x} (0x8104)"));
        Some(ud(r, group, sub, seq, &UD_NO_DATA, 0x8104, 0, 0))
    }
}

fn type_name(t: u8) -> &'static str {
    match t {
        0x38 => "OB",
        0x45 => "FB",
        0x43 => "FC",
        0x41 => "DB",
        0x42 => "SDB",
        0x44 => "SFC",
        0x46 => "SFB",
        _ => "block ",
    }
}

/// Of a Connection Request: the client's source reference, the TPDU size code
/// to confirm, the calling TSAP and the called one.
type Cr<Called> = ([u8; 2], Option<u8>, Option<Vec<u8>>, Called);

/// `_cotp_request`: what a well-formed Connection Request asks for.
pub(super) fn cotp_request(tpdu: &[u8]) -> Option<Cr<Option<Vec<u8>>>> {
    if tpdu.len() < 7 || usize::from(tpdu[0]) + 1 != tpdu.len() || tpdu[1] & 0xF0 != 0xE0 {
        return None;
    }
    let mut params: Vec<(u8, &[u8])> = Vec::new();
    let mut pos = 7;
    while pos < tpdu.len() {
        if pos + 2 > tpdu.len() {
            return None;
        }
        let end = pos + 2 + usize::from(tpdu[pos + 1]);
        if end > tpdu.len() {
            return None;
        }
        if !params.iter().any(|(c, _)| *c == tpdu[pos]) {
            params.push((tpdu[pos], &tpdu[pos + 2..end]));
        }
        pos = end;
    }
    let get = |code: u8| params.iter().find(|(c, _)| *c == code).map(|(_, v)| *v);
    let size = match get(0xC0) {
        None => None,
        Some(s) if s.len() == 1 && (0x07..=0x0D).contains(&s[0]) => Some(s[0].min(MAX_TPDU_CODE)),
        Some(_) => return None,
    };
    let calling = match get(0xC1) {
        None => None,
        Some(c) if (1..=16).contains(&c.len()) => Some(c.to_vec()),
        Some(_) => return None,
    };
    Some(([tpdu[4], tpdu[5]], size, calling, get(0xC2).map(<[u8]>::to_vec)))
}

/// `_s7_parse_cr`: `cotp_request`'s result for a request the CPU takes: rack 0
/// slot 2 is the called TSAP.
fn parse_cr(tpdu: &[u8]) -> Option<Cr<[u8; 2]>> {
    let (src, size, calling, called) = cotp_request(tpdu)?;
    match called?[..] {
        [kind @ 0x01..=0x10, 0x02] => Some((src, size, calling, [kind, 0x02])),
        _ => None,
    }
}

/// `_s7_confirm`: the Connection Confirm, a whole TPKT.
pub(super) fn confirm(src: &[u8; 2], size: Option<u8>, calling: Option<&[u8]>, called: &[u8; 2]) -> Vec<u8> {
    let mut params = Vec::new();
    if let Some(s) = size {
        params.extend_from_slice(&[0xC0, 0x01, s]);
    }
    if let Some(c) = calling {
        params.push(0xC1);
        params.push(c.len() as u8);
        params.extend_from_slice(c);
    }
    params.extend_from_slice(&[0xC2, 0x02, called[0], called[1]]);
    let mut tpdu = vec![(6 + params.len()) as u8, 0xD0, src[0], src[1], SRC_REF[0], SRC_REF[1], 0x00];
    tpdu.extend_from_slice(&params);
    let mut v = vec![0x03, 0x00];
    v.extend_from_slice(&((4 + tpdu.len()) as u16).to_be_bytes());
    v.extend_from_slice(&tpdu);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_agree_with_one_another_as_the_responder_checks_at_import() {
        let t = Tables::new(1_766_487_599.75);
        assert_eq!(t.szl_ids().len(), 112);
        let mut ids = t.szl_ids().to_vec();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 112);
        assert_eq!(&MLFB[..19], b"6ES7 315-2EH14-0AB0");
        for (_, size, recs) in &t.whole {
            assert!(recs.iter().all(|(_, r)| r.len() == *size));
        }
        for (_, size, by) in &t.indexed {
            assert!(by.iter().all(|(_, r)| !r.is_empty() && r.len() % size == 0));
        }
        let cpu = Cpu::new(&t, Clock::Fixed(1_766_491_200.25), 0, 1);
        let (lists, _) = cpu.block_lists();
        let counts: Vec<usize> = lists.iter().map(|(_, l)| l.len() / 4).collect();
        assert_eq!(counts, vec![1, 0, 0, 1, 8, 77, 15]);
        for ((ty, n), rec) in &t.program {
            assert_eq!(Cpu::block_info(rec).len(), 78);
            assert_eq!(&rec.head[..2], &[0x70, 0x70]);
            assert_eq!((rec.head.len(), rec.foot.len()), (36, 36));
            assert_eq!(list_type(rec.head[5]), Some(*ty));
            assert_eq!(be16(&rec.head, 6).map(u32::from), Some(*n));
            if let Some(b) = &rec.body {
                assert_eq!(72 + b.len() as u32, rec.load);
            }
            let sections: u32 = [28usize, 30, 34].iter().map(|&i| u32::from(be16(&rec.head, i).unwrap())).sum();
            assert_eq!(rec.load, 72 + sections);
        }
        let all: Vec<u8> = t.program.iter().flat_map(|(_, r)| r.body.clone().unwrap_or_default()).collect();
        assert!(!all.windows(12).any(|w| w == b"S7300/ET200M"));
    }

    #[test]
    fn hostile_bytes_close_the_connection_never_panic() {
        let t = Tables::new(1_766_487_599.75);
        let mut seed = 0x1234_5678_u32;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for n in 0..3000 {
            let mut cpu = Cpu::new(&t, Clock::Fixed(1_766_491_200.25), 3, 0xc1);
            // Some sessions get set up first, so the PDU paths are reached.
            if n % 2 == 0 {
                cpu.on_tpkt(&hex::decode("0300001611e00000000100c0010ac1020100c2020102").unwrap()).unwrap();
                cpu.on_tpkt(&hex::decode("0300001902f08032010000010000080000f0000001000101e0").unwrap()).unwrap();
            }
            for _ in 0..4 {
                let len = 7 + (rnd() as usize % 90);
                let mut b: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
                b[0] = 3;
                b[1] = 0;
                b[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                if n % 3 == 0 {
                    b[4] = 2;
                    b[5] = 0xF0;
                    b[6] = 0x80;
                    if len > 8 {
                        b[7] = 0x32;
                        b[8] = [1u8, 2, 3, 7][rnd() as usize % 4];
                    }
                }
                let _ = cpu.on_tpkt(&b);
            }
        }
    }
}
