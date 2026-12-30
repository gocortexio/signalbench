// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device against the sinkhole responder's own answers (goldens.rs,
//! generated from sinkhole_responder.py with its clock and
//! random draws fixed) and the PLC suite's golden rows: every reply to every
//! request the 19 ICS techniques over S7comm and Modbus/TCP with UMAS send,
//! byte for byte.

use super::goldens::{Script, DUR_START, JOB_REF, MODBUS, PLANT, RUN_SINCE, S7, T, UMAS_KEY};
use super::{modbus, s7, Clock};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn replay_s7(script: &Script) {
    let (name, pairs) = script;
    let tables = s7::Tables::new(RUN_SINCE);
    let mut cpu = s7::Cpu::new(&tables, Clock::Fixed(T), DUR_START, JOB_REF);
    for (k, (req, rep)) in pairs.iter().enumerate() {
        if *rep == "closed" {
            // The responder closes the connection here, and so must the device.
            assert!(cpu.on_tpkt(&h(req)).is_err(), "{name} #{k}: the device answered where the responder closed");
            assert_eq!(k + 1, pairs.len(), "{name}: a request after the close");
            return;
        }
        let out = cpu
            .on_tpkt(&h(req))
            .unwrap_or_else(|e| panic!("{name} #{k}: the device closed ({e}) where the responder answered {rep}"));
        assert_eq!(hex::encode(&out), *rep, "{name} #{k}: request {req}");
    }
}

/// A golden S7 request with its PDU's parameter and data changed (bytes
/// set, cut or added, the ROSCTR switched) and its TPKT length, plen and
/// dlen kept consistent, so it passes the framing and reaches a handler;
/// None for the Connection Request and anything not a whole S7 PDU.
fn mutate(frame: &[u8], rnd: &mut impl FnMut() -> u32) -> Option<Vec<u8>> {
    let pdu = frame.get(7..)?;
    if frame.get(4..7)? != [0x02, 0xF0, 0x80] || pdu.len() < 10 || pdu[0] != 0x32 {
        return None;
    }
    let mut rosctr = pdu[1];
    let hl = if matches!(rosctr, 2 | 3) { 12 } else { 10 };
    let plen = usize::from(u16::from_be_bytes([pdu[6], pdu[7]]));
    let dlen = usize::from(u16::from_be_bytes([pdu[8], pdu[9]]));
    if pdu.len() != hl + plen + dlen {
        return None;
    }
    let mut error = pdu[10..hl].to_vec();
    let mut param = pdu[hl..hl + plen].to_vec();
    let mut data = pdu[hl + plen..].to_vec();
    for _ in 0..1 + rnd() % 3 {
        let edge = [0x00, 0x01, 0x02, 0x09, 0x12, 0x7F, 0x80, 0xFE, 0xFF][rnd() as usize % 9];
        let value = if rnd().is_multiple_of(2) { edge } else { rnd() as u8 };
        match rnd() % 7 {
            0 | 1 if !param.is_empty() => {
                let at = rnd() as usize % param.len();
                param[at] = value;
            }
            2 if !data.is_empty() => {
                let at = rnd() as usize % data.len();
                data[at] = value;
            }
            3 => {
                if rnd().is_multiple_of(2) {
                    param.truncate(rnd() as usize % (param.len() + 1));
                } else {
                    data.truncate(rnd() as usize % (data.len() + 1));
                }
            }
            4 => data.extend((0..rnd() % 24).map(|_| rnd() as u8)),
            5 => {
                rosctr = [1u8, 2, 3, 7][rnd() as usize % 4];
                error = if matches!(rosctr, 2 | 3) { vec![0, if rnd().is_multiple_of(4) { value } else { 0 }] } else { vec![] };
            }
            _ if param.len() > 1 => {
                // An item count or a length field: the second byte, or one
                // of the item's (Read/Write Var items start at 2, 12 apart).
                let at = [1usize, 3, 4, 5, 7][rnd() as usize % 5].min(param.len() - 1);
                param[at] = value;
            }
            _ => {}
        }
    }
    let mut out = vec![0x32, rosctr, pdu[2], pdu[3], pdu[4], pdu[5]];
    out.extend_from_slice(&(param.len() as u16).to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&error);
    out.extend_from_slice(&param);
    out.extend_from_slice(&data);
    let total = 7 + out.len();
    if total > 4 + 1024 {
        return None;
    }
    let mut tpkt = vec![0x03, 0x00];
    tpkt.extend_from_slice(&(total as u16).to_be_bytes());
    tpkt.extend_from_slice(&[0x02, 0xF0, 0x80]);
    tpkt.extend_from_slice(&out);
    Some(tpkt)
}

/// Hostile PDUs that pass the framing, built from every S7 exchange the
/// goldens hold (the 19 techniques' and the rest): Read/Write Var, PI,
/// upload, download (the answers to the CPU's own jobs too), block and SZL
/// userdata, each with its fields changed.  Never a panic; most are
/// answered (they reached a handler), the rest close the connection.
#[test]
fn hostile_pdus_reach_every_s7_handler_and_never_panic() {
    let tables = s7::Tables::new(RUN_SINCE);
    let mut seed = 0x9E37_79B9_u32;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let (mut mutated, mut answered, mut kinds) = (0u32, 0u32, std::collections::BTreeSet::new());
    for n in 0..20_000usize {
        let (_, pairs) = S7[n % S7.len()];
        let mut cpu = s7::Cpu::new(&tables, Clock::Fixed(T), DUR_START, JOB_REF);
        for (req, _) in pairs.iter() {
            let frame = h(req);
            let hostile = if rnd().is_multiple_of(3) { mutate(&frame, &mut rnd) } else { None };
            let sent = hostile.as_deref().unwrap_or(&frame);
            let reply = cpu.on_tpkt(sent);
            if hostile.is_some() {
                mutated += 1;
                if reply.is_ok() {
                    answered += 1;
                    // ROSCTR, and the function or userdata group it names.
                    let at = if sent[8] == 7 { 7 + 10 + 5 } else { 7 + 10 + 2 * usize::from(matches!(sent[8], 2 | 3)) };
                    let fun = sent.get(at).copied();
                    kinds.insert((sent[8], fun));
                }
            }
            if reply.is_err() {
                break;
            }
        }
    }
    eprintln!("{mutated} hostile PDUs, {answered} answered, {} kinds", kinds.len());
    assert!(mutated > 20_000, "{mutated} hostile PDUs");
    assert!(answered > mutated / 3, "{answered} of {mutated} answered");
    for (rosctr, fun) in [(1, 0x04), (1, 0x05), (1, 0x28), (1, 0x29), (1, 0x1A), (1, 0x1D), (1, 0x1E), (3, 0x1B), (7, 0x44), (7, 0x43)] {
        assert!(kinds.contains(&(rosctr, Some(fun))), "no hostile ROSCTR {rosctr} {fun:#04x} was answered: {kinds:02x?}");
    }
}

fn replay_modbus(script: &Script) {
    let (name, pairs) = script;
    let umas = modbus::Umas::new();
    let mut plc = modbus::M580::new(&umas, Clock::Fixed(T), UMAS_KEY);
    for (k, (req, rep)) in pairs.iter().enumerate() {
        let frame = h(req);
        let head: [u8; 7] = frame[..7].try_into().unwrap();
        let reply = plc.on_pdu(frame[6], &frame[7..]);
        assert_eq!(hex::encode(modbus::M580::frame(&head, &reply)), *rep, "{name} #{k}: request {req}");
    }
}

#[test]
fn every_s7_exchange_is_the_responders_byte_for_byte() {
    assert!(S7.len() >= 14);
    for script in S7 {
        replay_s7(script);
    }
}

#[test]
fn every_modbus_exchange_is_the_responders_byte_for_byte() {
    assert!(MODBUS.len() >= 9);
    for script in MODBUS {
        replay_modbus(script);
    }
}

#[test]
fn the_plants_are_the_responders_at_every_moment() {
    for (t, want_s7, want_mb) in PLANT {
        let p = s7::plant(*t);
        let got = [&p.db1[..], &p.i[..2], &p.q[..1], &p.m[100..108], &p.timers[..4], &p.counters[..2]].concat();
        assert_eq!(hex::encode(got), *want_s7, "S7 plant at {t}");
        let (bits, words) = modbus::plant(*t);
        let got = [&bits[..2], &words[..70]].concat();
        assert_eq!(hex::encode(got), *want_mb, "Modbus plant at {t}");
    }
}

/// The PLC suite's golden rows (c2_traffic_test.py: S7_GOLDEN_*, S7_G1_*,
/// S7_G2H_*, MB_U3_DEVID with the M580's names), each a (request, reply)
/// on one connection.
#[test]
fn the_plc_suites_golden_rows() {
    let tables = s7::Tables::new(RUN_SINCE);
    let mut cpu = s7::Cpu::new(&tables, Clock::Fixed(T), DUR_START, JOB_REF);
    for (req, rep) in [
        ("0300001611e00000001400c1020100c2020102c0010a", "0300001611d00014000300c0010ac1020100c2020102"),
        ("0300001902f08032010000000000080000f0000001000101e0", "0300001b02f080320300000000000800000000f0000001000100f0"),
        (
            "0300002102f080320700000000000800080001120411440100ff09000400110001",
            concat!(
                "0300009902f080320700000000000c007c000112081284010100000000ff090078",
                "00110000001c0004",
                "000136455337203331352d32454831342d304142302000c000030001",
                "000636455337203331352d32454831342d304142302000c000030001",
                "0007202020202020202020202020202020202020202000c056030207",
                "0081426f6f74204c6f61646572202020202020202020000041200909"
            ),
        ),
        (
            "0300002702f080320100001800000e00080501120a100800010000830000800007000479e9f642",
            "0300001602f0803203000018000002000100000501ff",
        ),
        (
            "0300002102f080320100001c000010000029000000000009505f50524f4752414d",
            "0300001402f080320300001c0000010000000029",
        ),
        (
            "0300002702f080320100001f000016000028000000000000fd0002432009505f50524f4752414d",
            "0300001402f080320300001f0000010000000028",
        ),
        (
            "0300002302f080320100001d000012000028000000000000fd00024550055f4d4f4455",
            "0300001402f080320300001d0000010000000028",
        ),
        (
            "0300002302f080320100000800001200001d00000000000000095f3042303030303041",
            "0300002302f0803203000008000010000000001d000100000000070730303030323136",
        ),
        (
            "0300001902f080320100000900000800001e00000000000007",
            "030000f102f080320300000900000200dc00001e0000d800fb",
        ),
        (
            "0300002302f080320100001500001200001d00000000000000095f3038303030303041",
            "0300001302f08032020000150000000000d20c",
        ),
    ] {
        let out = hex::encode(cpu.on_tpkt(&h(req)).unwrap());
        // The upload part is checked to its data header (its image follows).
        assert!(out.starts_with(rep), "{req}: {out}");
    }
    // G2h's request download of SDB 7 (a fresh connection): Ack_Data 1A,
    // then the CPU's own job 0x1B naming the block, with its reference.
    let mut cpu = s7::Cpu::new(&tables, Clock::Fixed(T), DUR_START, JOB_REF);
    cpu.on_tpkt(&h("0300001611e00000000100c0010ac1020100c2020102")).unwrap();
    cpu.on_tpkt(&h("0300001902f08032010000010000080000f0000001000101e0")).unwrap();
    let out = hex::encode(
        cpu.on_tpkt(&h(
            "0300003102f080320100007700002000001a00010000000000095f30423030303037500d31303030303934303030303232",
        ))
        .unwrap(),
    );
    assert_eq!(
        out,
        concat!(
            "0300001402f0803203000077000001000000001a",
            "0300002302f08032010000c100001200001b00000000000000095f3042303030303750"
        )
    );
    // U3's Read Device Identification, the M340's names swapped for the M580's.
    let umas = modbus::Umas::new();
    let mut plc = modbus::M580::new(&umas, Clock::Fixed(T), UMAS_KEY);
    let frame = h("000700000005012b0e0100");
    let head: [u8; 7] = frame[..7].try_into().unwrap();
    assert_eq!(
        hex::encode(modbus::M580::frame(&head, &plc.on_pdu(frame[6], &frame[7..]))),
        "000700000032012b0e018100000300145363686e656964657220456c6563747269632020010c424d45205035382032303430020476322e37"
    );
}

/// The goldens' requests are the techniques' own bytes: the S7 and Modbus
/// builders of src/techniques/ics/ make each one.
#[test]
fn the_golden_requests_are_what_the_techniques_send() {
    use crate::techniques::ics::{modbus as mb, s7 as c};
    let nth = |n: u16| n.swap_bytes();
    let req = |script: &str, k: usize, table: &[Script]| -> Vec<u8> {
        h(table.iter().find(|(n, _)| *n == script).unwrap().1[k].0)
    };
    assert_eq!(req("T0888-S7", 0, S7), c::COTP_CR.to_vec());
    assert_eq!(req("T0888-S7", 1, S7), c::setup(nth(1)));
    assert_eq!(req("T0888-S7", 2, S7), c::szl_read(nth(2), 0x0011, 0));
    assert_eq!(req("T0888-S7", 4, S7), c::userdata_next(nth(4), 4, 1, 1));
    assert_eq!(req("T0861-S7", 2, S7), c::block_count(nth(2)));
    assert_eq!(req("T0861-S7", 6, S7), c::block_info(nth(6), c::BLOCK_OB, 1));
    let monitored = crate::techniques::ics::s7_probes::MONITORED;
    assert_eq!(req("T0801-S7", 2, S7), c::read_var(nth(2), &monitored));
    let db48 = c::Item::db(1, c::DWORD, 48);
    assert_eq!(req("T0836-S7", 3, S7), c::write_var(nth(3), &[(db48, c::WriteData::bytes(b"SBIC"))]));
    let q10 = c::Item::bit(c::AREA_Q, 1, 0);
    let qb2 = c::Item::new(c::AREA_Q, c::BYTE, 2);
    assert_eq!(
        req("T1692.001-S7", 3, S7),
        c::write_var(nth(3), &[(q10, c::WriteData::bit(true)), (qb2, c::WriteData::bytes(&[0x53]))])
    );
    assert_eq!(req("T0858-S7", 3, S7), c::plc_stop(nth(3)));
    assert_eq!(req("T0858-S7", 6, S7), c::restart(nth(6), false));
    assert_eq!(req("T0816-S7", 6, S7), c::restart(nth(6), true));
    assert_eq!(req("T0845-S7", 2, S7), c::upload_start(nth(2), &c::file(c::SUB_OB, 1, b'A')));
    assert_eq!(req("T0845-S7", 3, S7), c::upload_part(nth(3), 7));
    let image = c::benign_db(99, chrono::DateTime::from_timestamp_millis((T * 1000.0) as i64).unwrap());
    let passive = c::file(c::SUB_DB, 99, b'P');
    assert_eq!(req("T0843.003-S7", 4, S7), c::request_download(nth(4), &passive, image.len() as u32, 32));
    assert_eq!(req("T0843.003-S7", 5, S7), c::download_part(JOB_REF.swap_bytes(), false, &image));
    assert_eq!(req("T0843.003-S7", 7, S7), c::pi_block(nth(5), b"_INSE", &passive));
    let txn = 0x2000u16;
    assert_eq!(req("T0888-MODBUS", 0, MODBUS), mb::adu(txn, mb::UNIT, &mb::device_id(1, 0)));
    assert_eq!(req("T0888-MODBUS", 2, MODBUS), mb::adu(txn + 2, mb::UMAS_UNIT, &mb::umas(0, 0x01, &[0])));
    assert_eq!(
        req("T0861-MODBUS", 2, MODBUS),
        mb::adu(txn + 2, mb::UMAS_UNIT, &mb::umas(0, 0x20, &mb::memory_block_data(0x14, 0x64, 0xF6)))
    );
    assert_eq!(req("T0836-MODBUS", 1, MODBUS), mb::adu(txn + 1, mb::UNIT, &mb::write_register(32, 0x5342)));
    assert_eq!(req("T0836-MODBUS", 2, MODBUS), mb::adu(txn + 2, mb::UNIT, &mb::write_registers(30, &[0x5342, 0x4943])));
    let pattern: Vec<bool> = (0..8).map(|i| 0x53u8 >> i & 1 == 1).collect();
    assert_eq!(req("T1692.001-MODBUS", 2, MODBUS), mb::adu(txn + 2, mb::UNIT, &mb::write_coils(101, &pattern)));
    assert_eq!(
        req("T0858-MODBUS", 1, MODBUS),
        mb::adu(txn + 1, mb::UMAS_UNIT, &mb::umas(0, 0x10, &mb::reserve_data(*b"SB", b"SIGNALBENCH")))
    );
    assert_eq!(req("T0858-MODBUS", 5, MODBUS), mb::adu(txn + 5, mb::UMAS_UNIT, &mb::umas(UMAS_KEY, 0x41, &[0xFF, 0x00])));
}
