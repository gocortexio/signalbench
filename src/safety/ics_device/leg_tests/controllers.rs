// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The controllers' techniques (controller_flows.rs) on the bench: their bytes
//! against ot_lab.py's, what they say, and what they say when something is
//! blocked, lost or another's.

use super::*;
use crate::techniques::ics::controller_flows::{ControllerFlow, ControllerOp};

const fn flow(op: ControllerOp) -> ControllerFlow {
    ControllerFlow { op }
}

/// A run over the devices with nothing in the way: what it did, its message
/// and its log.
async fn whole(op: ControllerOp) -> (Vec<String>, String, String) {
    let (result, events, log) = on_the_bench(&flow(op), &[]).await;
    assert!(result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    (events, result.message, log)
}

/// `message` without the target it begins with.
fn after<'m>(message: &'m str, target: &str) -> &'m str {
    message.split_once(&format!(": {target}: ")).unwrap_or_else(|| panic!("no {target}: {message}")).1
}

const MODBUS: &str = "sinkhole.signalbench.sigre.xyz:502";
const S7: &str = "s7.signalbench.sigre.xyz:102";

fn sent(events: &[String]) -> Vec<&str> {
    events.iter().filter_map(|e| e.split_once(" send ").map(|(_, bytes)| bytes)).collect()
}

/// The attacks: every request, its order, its connection and the time after
/// it, over the device a Voltron victim is.
#[tokio::test]
async fn the_attacks_are_the_references_byte_for_byte() {
    let (events, message, _) = whole(ControllerOp::CyberAv3ngers).await;
    assert_eq!(events, ot_lab("unitronics"));
    assert_eq!(
        after(&message, "sinkhole.signalbench.sigre.xyz:20256"),
        "controller: 57T2  A00400965B00300101 identified, unit 00, name SIGNALBENCH_WP1; ten integers read (MI 0 is \
         71EE hex), 1 written to MI 0, the controller stopped and started, each answered"
    );

    let (events, message, _) = whole(ControllerOp::FrostyGoop).await;
    let mut wanted = ot_lab("frostygoop");
    // The time after its last connection, which nothing follows.
    assert_eq!(wanted.pop().as_deref(), Some("4 502 pause 1"));
    assert_eq!(events, wanted);
    let message = after(&message, MODBUS);
    assert!(message.starts_with("read 53370: 5 registers read: ") && message.contains("; read 53760: 10 registers read: "), "{message}");
    assert!(message.ends_with("; write 53882: 0 written, confirmed; write 54272: 1 to 10 written, confirmed"), "{message}");

    let (events, message, log) = whole(ControllerOp::Forescout).await;
    assert_eq!(events, ot_lab("modbus-recon"));
    assert_eq!(
        after(&message, &format!("{MODBUS}, {S7}")),
        "reads: Schneider Electric BME P58 2040 identified; units 1 to 254 asked for register 0: 254 answered (1-254); \
         100 registers read at 1, 10 and 100; coils: coil 200 switched on, coil 1 off and on, each confirmed; S7: CPU \
         315-2 PN/DP, station SIMATIC 300(1); its mode read: RUN (SZL 0x0424 event 0x5144, mode 0x08)"
    );
    assert!(log.contains("-- connection 27 (S7comm)"), "{log}");

    let (events, message, log) = whole(ControllerOp::Poland).await;
    assert_eq!(events, ot_lab("poland"));
    assert_eq!(
        after(&message, S7),
        "sweep: 8 of 8 ports opened: 102, 502, 11740, 554, 3389, 5900, 80, 443; S7: CPU 315-2 PN/DP, station SIMATIC \
         300(1) identified; PLC STOP acknowledged"
    );
    assert!(log.contains("C->S PLC STOP (P_PROGRAM) (33 bytes) "), "{log}");
}

/// Sixty passwords, each the reference's; its first connection, a look at its
/// own server, is not among them.
#[tokio::test]
async fn the_password_guesses_are_the_references_byte_for_byte() {
    let numbers: Vec<String> = (2..=61).map(|n: u32| n.to_string()).collect();
    let connections: Vec<(&str, &str)> = numbers.iter().map(|n| ("s7-bruteforce", n.as_str())).collect();
    let mut wanted = reference(&connections);
    assert_eq!(wanted.pop().as_deref(), Some("60 102 pause 0.02"));
    let (events, message, log) = whole(ControllerOp::PasswordGuessing).await;
    assert_eq!(events, wanted);
    let done = "passwords: 60 passwords tried, one in each connection, all refused with 0xd602 (wrong password)";
    assert_eq!(after(&message, S7), done);
    assert!(log.contains("(MITRE ATT&CK Enterprise)"), "{log}");
    let (events, result) = against_ot_lab(&flow(ControllerOp::PasswordGuessing), &connections).await;
    assert_eq!((events, after(&result.message, S7)), (wanted, done));
}

/// The protocols' own items begin with the reference's requests, all of them,
/// and then put back and look.
#[tokio::test]
async fn the_protocols_items_are_the_references_bytes_and_then_put_back() {
    let (events, message, _) = whole(ControllerOp::EtherNetIp).await;
    let mut wanted = ot_lab("rockwell");
    let end = wanted.split_off(wanted.len() - 2);
    assert_eq!(events[..wanted.len()], wanted);
    assert_eq!(events[events.len() - 2..], end);
    let back = sent(&events[wanted.len()..]);
    assert_eq!(
        back[..2],
        [
            // 650, as it was, and the read of it.
            "6f002400ab07000000000000000000000000000000000000000000000a00020000000000b20014004d0591084f544c41425f5350c40001008a020000",
            "6f001e00ab07000000000000000000000000000000000000000000000a00020000000000b2000e004c0591084f544c41425f53500100",
        ]
    );
    assert_eq!(back.len(), 3);
    assert_eq!(
        after(&message, "sinkhole.signalbench.sigre.xyz:44818"),
        "controller: 1756-L83E/B identified; OTLAB_SP read (650), written 1 and read again with the controller \
         stopped; the controller set to run and reset, each answered; OTLAB_SP put back to 650 and read"
    );

    let (events, message, _) = whole(ControllerOp::Pcom).await;
    let mut wanted = ot_lab("unitronics");
    assert_eq!(wanted.pop().as_deref(), Some("1 20256 close"));
    assert_eq!(events[..wanted.len()], wanted);
    let back: Vec<Vec<u8>> = sent(&events[wanted.len()..]).into_iter().map(|b| hex::decode(b).unwrap()).collect();
    assert_eq!(back, [b"\0\x08\x65\0\x12\0/00SW00000171EE1D\r".to_vec(), b"\0\x09\x65\0\x0e\0/00RW0000012A\r".to_vec()]);
    assert!(message.ends_with("the controller stopped and started, each answered; MI 0 put back to 71EE and read"), "{message}");

    let (events, message, _) = whole(ControllerOp::Restart).await;
    let wanted = ot_lab("modbus-abuse");
    let (open, close) = (&wanted[..1], wanted.last().unwrap());
    assert_eq!(events[..1], *open);
    let reads = ["1 502 send 000100000006010100000008", "1 502 send 000100000006010300000002"];
    assert_eq!(events[1..3], reads);
    let whole = &wanted[1..wanted.len() - 1];
    assert_eq!(events[3..3 + whole.len()], *whole);
    let after_it = sent(&events[3 + whole.len()..]);
    assert_eq!(after_it.len(), 4);
    assert!(after_it[0].starts_with("000300000008010f0000000801"), "{after_it:?}");
    assert!(after_it[1].starts_with("00030000000b01100000000204"), "{after_it:?}");
    assert_eq!(after_it[2..], ["000300000006010100000008", "000300000006010300000002"]);
    assert_eq!(events.last(), Some(close));
    assert_eq!(
        after(&message, MODBUS),
        "device: Schneider Electric BME P58 2040 identified, server information BME P58 2040; counters cleared, \
         communications restarted, four writes, each answered; registers 20000 to 20007 asked for: 8 refused with \
         exception 02 (Illegal Data Address); functions 100 to 107: 8 refused with exception 01 (Illegal Function); \
         force listen-only mode refused with exception 01 (Illegal Function), and the device still answers a read; \
         coils 0 to 7 and registers 0 and 1 put back and read, as they were"
    );
}

/// T0846-MODBUS: the sweep of the attack on the decoy, and both scans of the
/// abuses, on a connection of their own.
#[tokio::test]
async fn the_discovery_is_the_references_sweep_and_scans() {
    let (events, message, _) = whole(ControllerOp::Discovery).await;
    let recon = ot_lab("modbus-recon");
    let last = recon.iter().position(|e| e.ends_with("00fe00000006fe0300000001")).unwrap() + 1;
    // Without its first three reads.
    let mut wanted = [&recon[..1], &recon[4..=last]].concat();
    wanted.extend(["26 502 close", "27 502 open"].map(String::from));
    let abuse = ot_lab("modbus-abuse");
    let at = |end: &str| abuse.iter().position(|e| e.ends_with(end)).unwrap();
    let scans = &abuse[at("4e200001")..=at("000100000002016b")];
    assert_eq!(scans.len(), 16);
    wanted.extend(scans.iter().map(|e| e.replacen("1 502", "27 502", 1)));
    wanted.push("27 502 close".to_string());
    assert_eq!(events, wanted);
    assert_eq!(
        after(&message, MODBUS),
        "units: units 1 to 254 asked for register 0: 254 answered (1-254); scans: registers 20000 to 20007 asked \
         for: 8 refused with exception 02 (Illegal Data Address); functions 100 to 107: 8 refused with exception 01 \
         (Illegal Function)"
    );
}

/// What is blocked is named, and what comes after it goes out all the same.
#[tokio::test]
async fn a_blocked_part_of_the_controllers_items_is_named() {
    const REFUSED: &str = "ICS connection to the bench failed: connection refused (a blocking firewall looks the same)";
    let cases: [(ControllerOp, u32, &str, String); 5] = [
        (ControllerOp::FrostyGoop, 3, ": 3 of 4 parts done: read 53370: ", format!("; NOT DONE: write 53882: {REFUSED}")),
        (ControllerOp::Discovery, 4, ": 1 of 2 parts done: scans: ", format!("; NOT DONE: units: {REFUSED}")),
        (ControllerOp::Forescout, 5, ": 2 of 3 parts done: coils: coil 200 switched on", format!("; NOT DONE: reads: {REFUSED}")),
        (ControllerOp::Forescout, 27, ": 2 of 3 parts done: reads: ", format!("; NOT DONE: S7: {REFUSED}")),
        (ControllerOp::Poland, 9, ": 1 of 2 parts done: sweep: ", format!("; NOT DONE: S7: {REFUSED}")),
    ];
    for (op, dead, done, not) in cases {
        let (result, events, _) = on_the_bench(&flow(op), &[dead]).await;
        let message = &result.message;
        assert!(result.success && message.starts_with("[PARTIAL] "), "{message}");
        assert!(message.contains(done) && message.ends_with(&not), "{message}");
        assert!(!message.contains("NOT put back"), "{message}");
        assert!(events.last().unwrap().ends_with("close") || dead == 27 || dead == 9, "{events:?}");
    }
    // The twelfth connection: eleven guesses were refused by the controller.
    let (result, events, _) = on_the_bench(&flow(ControllerOp::PasswordGuessing), &[12]).await;
    assert!(!result.success, "{}", result.message);
    assert!(
        result.message.ends_with(&format!(
            ": 0 of 1 parts done; NOT DONE: passwords: 11 of 60 passwords refused, then {REFUSED}"
        )),
        "{}",
        result.message
    );
    assert_eq!(events.last().map(String::as_str), Some("12 102 open"));
}

/// The attack on the decoy, whose reads end on the last of the units'
/// connections: the coils are written all the same, on one of their own.
#[tokio::test]
async fn the_decoys_coils_are_written_whatever_became_of_its_reads() {
    // 100 registers at 1, unanswered.
    let bench = Bench { lost: vec!["010300010064".to_string()], ..Bench::default() };
    let (result, events, _) = run_on(&flow(ControllerOp::Forescout), bench).await;
    assert!(result.message.contains(": 2 of 3 parts done: coils: coil 200 switched on, "), "{}", result.message);
    assert!(result.message.contains("; NOT DONE: reads: ") && !result.message.contains("coils: ICS"), "{}", result.message);
    let own = events.iter().position(|e| e == "27 502 open").expect("a connection for the coils");
    let written: Vec<&str> = sent(&events[own..]).into_iter().filter(|b| b[14..].starts_with("05")).collect();
    let coils = ["00c8ff00", "00010000", "0001ff00"].map(|coil| format!("0001000000060105{coil}"));
    assert_eq!(written, coils);
    assert!(events.iter().any(|e| e == "28 102 open"), "{events:?}");
}

/// A change whose answer is lost may have been made: it is put back all the
/// same, and named if that is not confirmed either.
#[tokio::test]
async fn what_was_changed_is_put_back_when_an_answer_is_lost() {
    let lost = |ends: &[&str]| Bench { lost: ends.iter().map(|e| e.to_string()).collect(), ..Bench::default() };
    const LOST: &str = "ICS read timed out (a blocking firewall looks the same)";
    // The controller's STOP: started, and the tag as it was.
    let stop = "0702208e2401";
    let write = "c400010001000000";
    let (result, events, _) = run_on(&flow(ControllerOp::EtherNetIp), lost(&[stop])).await;
    let tail: Vec<&str> = sent(&events).into_iter().rev().take(3).collect();
    assert!(tail[2].ends_with("0602208e2401") && tail[1].ends_with("c40001008a020000"), "{tail:?}");
    assert!(
        !result.success
            && result.message.ends_with(&format!("NOT DONE: controller: no answer to CIP Stop the controller: {LOST}")),
        "{}",
        result.message
    );
    let (result, ..) = run_on(&flow(ControllerOp::EtherNetIp), lost(&[write, "c40001008a020000"])).await;
    let left = "; NOT put back: the tag OTLAB_SP and the controller's mode";
    assert!(result.message.contains("no answer to CIP Write Tag OTLAB_SP := 1: ") && result.message.ends_with(left), "{}", result.message);

    let command = |text: &str| hex::encode(text);
    let (result, events, _) = run_on(&flow(ControllerOp::Pcom), lost(&[&command("00CCS39\r")])).await;
    let texts: Vec<String> = sent(&events).iter().map(|b| String::from_utf8_lossy(&hex::decode(b).unwrap()).into_owned()).collect();
    assert!(texts[texts.len() - 3].contains("/00CCR") && texts[texts.len() - 2].contains("/00SW00000171EE"), "{texts:?}");
    assert!(
        !result.success
            && result.message.ends_with(&format!("NOT DONE: controller: no answer to PCOM CCS, stop the controller: {LOST}")),
        "{}",
        result.message
    );
    // The attack puts nothing back.
    let (_, events, _) = run_on(&flow(ControllerOp::CyberAv3ngers), lost(&[&command("00CCS39\r")])).await;
    assert!(sent(&events).last().unwrap().ends_with(&command("00CCS39\r")), "{events:?}");

    // One write, then the put back too.
    let (result, events, _) = run_on(&flow(ControllerOp::Restart), lost(&["010600010001"])).await;
    assert!(result.message.contains("NOT DONE: device: FC 06 write 1 to register 1: "), "{}", result.message);
    assert!(result.message.ends_with(&format!(": {LOST}")), "{}", result.message);
    assert_eq!(sent(&events).last(), Some(&"000300000006010300000002"));
    let (result, ..) = run_on(&flow(ControllerOp::Restart), lost(&["010600010001", "010300000002"])).await;
    // It never read what was there: nothing written.
    assert!(result.message.contains("NOT DONE: device: FC 03 read 2 at 0 of unit 1: ") && !result.message.contains("put back"), "{}", result.message);
    // Listen-only taken, or blocked: silence is not told from it.
    let (result, events, _) =
        run_on(&flow(ControllerOp::Restart), lost(&["010800040000", "000200000006010300000001"])).await;
    let wanted = format!(
        "NOT DONE: device: FC 08/0004 force listen-only mode: no answer to FC 03 read register 0, after it: {LOST}: \
         one that obeys is silent too"
    );
    assert!(result.message.ends_with(&wanted), "{}", result.message);
    assert_eq!(sent(&events).last(), Some(&"000300000006010300000002"));
    // One that obeys answers the read all the same (ot_lab.py's server).
    let (result, ..) = run_on(&flow(ControllerOp::Restart), lost(&["010800040000"])).await;
    assert!(result.message.contains("; force listen-only mode not answered, and the device still answers a read; "), "{}", result.message);
}

/// Answers that are whole but not to what was asked, or that refuse it: never
/// done.
#[tokio::test]
async fn a_wrong_answer_to_a_controllers_request_is_not_an_answer() {
    let said = async |op: ControllerOp, hex: &str| {
        let says = [(1, hex::decode(hex.replace(' ', "")).unwrap())].into_iter().collect();
        run_on(&flow(op), Bench { says, ..Bench::default() }).await.0.message
    };
    let pcom = |body: &str| hex::encode([&[0, 1, 0x65, 0, body.len() as u8, 0][..], body.as_bytes()].concat());
    let cases: Vec<(ControllerOp, String, &str)> = vec![
        // Another protocol, another command's answer, a wrong checksum.
        (ControllerOp::Pcom, hex::encode("HTTP/1.1 200 OK\r\n\r\n"), "the answer is not PCOM's to it"),
        (ControllerOp::Pcom, pcom("/A00UG0000\r"), "PCOM ID, identify: not the answer to it"),
        (ControllerOp::Pcom, pcom("/A00ID12344D\r"), "PCOM ID, identify: not the answer to it"),
        (ControllerOp::EtherNetIp, hex::encode("HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"), "the answer is not EtherNet/IP's to it"),
        (ControllerOp::EtherNetIp, format!("6300000000000000 01000000 {} 00000000", "00".repeat(8)), "ListIdentity: refused (status 0x01)"),
        (ControllerOp::EtherNetIp, format!("63000000000000000000 0000 {} 00000000", "00".repeat(8)), "ListIdentity: no identity in the answer"),
        // Another transaction's answer; a refusal.
        (ControllerOp::FrostyGoop, "00020000000dfe030a00000000000000000000".into(), "a reply for transaction 0x0002 unit 254"),
        (ControllerOp::FrostyGoop, "000100000003fe8302".into(), "read 53370: FC 03 read 5 at 53370 of unit 254: refused, exception 02"),
        (ControllerOp::PasswordGuessing, "0300000702f08000".into(), "0 of 60 passwords refused, then not a COTP Connection Confirm"),
    ];
    for (op, hex, wanted) in cases {
        let message = said(op, &hex).await;
        assert!(message.contains("NOT DONE: ") && message.contains(wanted), "{wanted}: {message}");
    }
    // A password taken: said so, and no more are tried.
    let accepted = "0300001611d00000000100c0010ac1020100c2020102 0300001b02f080320300000001000800000000f0000001000101e0 \
                    0300002102f080320700000002000c00040001120812850100000000000a000000";
    let message = said(ControllerOp::PasswordGuessing, accepted).await;
    assert!(message.ends_with(": passwords: password 1 of 60 accepted, the 0 before it refused"), "{message}");
}

/// Nothing opened anywhere is no sweep; a port that did not open is named.
#[tokio::test]
async fn a_port_sweep_says_what_opened() {
    struct Ports(Bench, &'static [u16]);

    #[async_trait]
    impl Line for Ports {
        type Conn = BenchWire;

        async fn dial(&self, service: IcsService, step: Duration) -> Result<BenchWire, IcsRefusal> {
            self.0.dial(service, step).await
        }

        async fn knock(&self, _: IcsService, port: u16, step: Duration) -> Result<String, IcsRefusal> {
            // Seven of them silent end before a victim's device gives up on the next.
            assert!(step <= Duration::from_secs(3), "{step:?}");
            Ok(match self.1.contains(&port) {
                true => format!("open (192.0.2.1:{} -> 192.0.2.2:{port})", 40000 + u32::from(port)),
                false => "closed".to_string(),
            })
        }

        async fn pause(&self, _: Duration) {}
    }

    for (open, wanted) in [
        (
            &[102, 443][..],
            "sweep: 2 of 8 ports opened: 102 from 192.0.2.1:40102, 443 from 192.0.2.1:40443; not open: 502 closed, \
             11740 closed, 554 closed, 3389 closed, 5900 closed, 80 closed; S7: ",
        ),
        (&[][..], "; NOT DONE: sweep: none of the 8 ports opened; not open: 102 closed, "),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut config = TechniqueConfig::default();
        config.parameters.insert("timeout_ms".into(), "20000".into());
        config.parameters.insert("log_file".into(), dir.path().join("flow.log").to_string_lossy().into_owned());
        let line = Ports(Bench::default(), open);
        let result = run_flow(&flow(ControllerOp::Poland), &config, false, |_| line).await.unwrap();
        assert!(result.message.contains(wanted), "{}", result.message);
        assert_eq!(result.message.starts_with("[PARTIAL]"), open.is_empty());
    }
}
