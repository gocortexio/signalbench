// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every one of the ATT&CK-for-ICS techniques as a Voltron dispatch on
//! one host (loopback): the victim's client runs the device (the sinkhole's
//! PLC, through the ICS executor's victim role), says it listens, and the
//! attacker's client runs the technique at it on the port it gave, sending
//! nothing until it hears which connection the device accepted (`relay`) --
//! the hive's order -- each through `execute_technique_mode`, the path a wire
//! dispatch takes.  The outcomes are what tests/ics_wire.rs requires of the
//! sinkhole itself; both ends' evidence and the hive's verdict are checked.
//! The two ends have two addresses, as two hosts have: the victim's device
//! listens on 127.0.0.2 (its address on the hive's network) and serves only
//! 127.0.0.1, the attacker's (Linux connects to 127.0.0.2 from 127.0.0.1),
//! so an attacker's and a victim's address swapped anywhere fails them.
//! The device binds the services' own ports or their fallback
//! (`IcsService::fallback_port`), so these run one at a time.

use super::*;
use crate::safety::ics_device::{DeviceReport, PORTS_IN_USE};
use crate::safety::ics_target::{connections_of, AttackRecord, IcsService};
use crate::voltron::flow::{decide, legs_of, IcsDispatch, Verdict};
use std::net::SocketAddr;

/// The attacker's address, and the victim's.
pub(super) const ATTACKER: &str = "127.0.0.1";
pub(super) const VICTIM: &str = "127.0.0.2";

pub(super) struct Flow {
    attacker: TechniqueResultParams,
    victim: TechniqueResultParams,
    pub(super) ready: TechniqueReadyParams,
    pub(super) record: AttackRecord,
    pub(super) report: DeviceReport,
}

impl Flow {
    pub(super) fn message(&self) -> &str {
        self.attacker.telemetry["message"].as_str().unwrap_or("")
    }
}

pub(super) async fn next(rx: &mut mpsc::Receiver<OutboundMessage>, method: &str) -> JsonRpcRequest {
    loop {
        match tokio::time::timeout(Duration::from_secs(150), rx.recv()).await {
            Ok(Some(OutboundMessage::Request(r))) if r.method == method => return r,
            Ok(Some(_)) => continue,
            Ok(None) => panic!("the channel closed before {method}"),
            Err(_) => panic!("no {method} within 150 s"),
        }
    }
}

/// The hive's part in between: what the victim's device accepted, told to
/// the attacker's run as it comes.  The rest of the victim's messages.
pub(super) fn relay(mut victim: mpsc::Receiver<OutboundMessage>) -> (Confirmation, mpsc::Receiver<OutboundMessage>) {
    let (tell, confirmation) = Confirmation::channel();
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(async move {
        while let Some(message) = victim.recv().await {
            match message {
                OutboundMessage::Request(r) if r.method == METHOD_ACCEPTED => {
                    let said: TechniqueAcceptedParams = serde_json::from_value(r.params.unwrap()).unwrap();
                    assert_eq!(said.role, Role::Victim);
                    let accepted = Accepted::parse(&said.peer, &said.listen).unwrap();
                    tell.send_modify(|words| assert!(words.hear(said.number, accepted)));
                }
                other => {
                    let _ = tx.send(other).await;
                }
            }
        }
    });
    (confirmation, rx)
}

/// A dispatch as the hive sends it: the attacker's names the victim (and
/// its device's port), the victim's names the attacker and the victim's
/// own address as the hive sees it.
pub(super) fn dispatch(id: &str, role: Role, params: serde_json::Value, port: Option<u16>) -> ExecuteTechniqueParams {
    let peer = |name: &str, ip: &str| TargetInfo {
        hostname: name.into(),
        ip: ip.into(),
        port,
        more_ports: vec![],
    };
    ExecuteTechniqueParams {
        technique_id: format!("flow-{id}"),
        technique: id.into(),
        role,
        params,
        target_info: (role == Role::Attacker).then(|| peer("flow-victim", VICTIM)),
        group_id: None,
        target_peers: vec![],
        attacker_info: (role == Role::Victim).then(|| peer("flow-attacker", ATTACKER)),
        own_ip: (role == Role::Victim).then(|| VICTIM.into()),
        device_deadline_secs: Some(60),
    }
}

/// The victim's device, its technique.ready, then the attacker at it.
pub(super) async fn flow(id: &str, extra: &[(&str, &str)]) -> Flow {
    let _ports = PORTS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let mut params = serde_json::json!({
        "log_file": dir.path().join("flow.log").to_string_lossy(),
        "block_file": dir.path().join("block.bin").to_string_lossy(),
    });
    for (k, v) in extra {
        params[*k] = serde_json::json!(v);
    }
    // Each end's control connection's local address: the victim's device
    // listens on its own.
    let (attacker_local, victim_local): (Option<IpAddr>, Option<IpAddr>) = (ATTACKER.parse().ok(), VICTIM.parse().ok());
    let (vtx, vrx) = mpsc::channel(64);
    let (stop, stopped) = watch::channel(None);
    let victim = tokio::spawn(VoltronClient::execute_technique_mode(
        dispatch(id, Role::Victim, params.clone(), None),
        vtx,
        false,
        false,
        victim_local,
        Some(stopped),
        Confirmation::default(),
    ));
    let (confirmation, mut vrx) = relay(vrx);
    let ready: TechniqueReadyParams =
        serde_json::from_value(next(&mut vrx, "technique.ready").await.params.unwrap()).unwrap();
    let port_of = |listen: &String| listen.parse::<SocketAddr>().unwrap().port();
    let mut to_attacker = dispatch(id, Role::Attacker, params, Some(port_of(&ready.listen)));
    to_attacker.target_info.as_mut().unwrap().more_ports = ready.more.iter().map(port_of).collect();
    let (atx, mut arx) = mpsc::channel(64);
    VoltronClient::execute_technique_mode(
        to_attacker,
        atx,
        false,
        false,
        attacker_local,
        None,
        confirmation,
    )
    .await
    .unwrap();
    let attacker: TechniqueResultParams =
        serde_json::from_value(next(&mut arx, "technique.result").await.params.unwrap()).unwrap();
    if connections_of(legs_of(id)) > 1 || legs_of(id)[0].service.is_udp() {
        // As the hive does.
        stop.send_replace(Some("the attacker is done".to_string()));
    }
    victim.await.unwrap().unwrap();
    let victim: TechniqueResultParams =
        serde_json::from_value(next(&mut vrx, "technique.result").await.params.unwrap()).unwrap();
    let key = if crate::voltron::flow::is_ics(id) { "ics" } else { "attack" };
    let record: AttackRecord = serde_json::from_value(attacker.telemetry[key].clone())
        .unwrap_or_else(|e| panic!("{id}: no attack record ({e}): {}", attacker.telemetry));
    let report: DeviceReport = serde_json::from_value(victim.telemetry["device"].clone())
        .unwrap_or_else(|e| panic!("{id}: no device report ({e}): {}", victim.telemetry));
    Flow {
        attacker,
        victim,
        ready,
        record,
        report,
    }
}

/// The flow must be proven: both ends done, the evidence agreeing, the
/// hive's verdict FLOW PROVEN; and the attacker's result must say `wanted`.
pub(super) fn proven(id: &str, f: &Flow, wanted: &[&str]) {
    let shown = || format!("{id}\nattacker: {}\nvictim: {}", f.attacker.telemetry, f.victim.telemetry);
    assert!(matches!(f.attacker.status, ExecutionStatus::Success), "{}", shown());
    assert!(matches!(f.victim.status, ExecutionStatus::Success), "{}", shown());
    assert!(!f.message().starts_with("[PARTIAL]"), "{}", shown());
    assert_eq!(f.attacker.role, Some(Role::Attacker));
    assert_eq!(f.victim.role, Some(Role::Victim));
    for want in wanted {
        assert!(f.message().contains(want), "{id}: missing {want:?} in {}", f.message());
    }
    // The device served the attacker, and no one else.
    assert!(f.report.served(), "{}", shown());
    assert_eq!(f.report.refused_total, 0, "{}", shown());
    assert_eq!(f.report.peer, f.record.local, "{}", shown());
    assert_eq!(f.record.remote.as_deref(), Some(f.ready.listen.as_str()), "{}", shown());
    assert!(f.record.answered && f.record.requests > 0 && f.record.replies > 0, "{}", shown());
    let listen = f.ready.listen.parse::<SocketAddr>().unwrap();
    let service = legs_of(id)[0].service;
    assert!([service.port(), service.fallback_port()].contains(&listen.port()), "{listen}");
    assert_eq!(listen.ip().to_string(), VICTIM, "the device listens on the victim's address");
    assert!(f.report.peer.as_deref().unwrap_or("").starts_with("127.0.0.1:"), "{}", shown());
    let port = listen.port();
    let d = IcsDispatch {
        technique_id: f.attacker.technique_id.clone(),
        technique: id.into(),
        attack_id: id.into(),
        // As the hive takes it: from the technique as resolved.
        service_port: crate::voltron::flow::service_port(
            &crate::techniques::get_technique_by_id_or_name(id).expect("registered").info().id,
        )
        .expect("an ICS technique's service"),
        attacker: "attacker".into(),
        victim: "victim".into(),
        attacker_ip: ATTACKER.parse().unwrap(),
        victim_ip: VICTIM.parse().unwrap(),
        port: Some(port),
        listen: Some(f.ready.listen.clone()),
        more_listen: f.ready.more.clone(),
        attacker_request: None,
        accepted: None,
        more_accepted: vec![],
        attacker_result: Some(f.attacker.clone()),
        victim_result: Some(f.victim.clone()),
    };
    let (verdict, why) = decide(&d, false).unwrap();
    // Run as root the device has the service's port (FLOW PROVEN); else its
    // fallback, which the verdict says.
    let own = |port: &u16| IcsService::ALL.iter().any(|service| service.port() == *port);
    let ports = f.ready.more.iter().map(|listen| listen.parse::<SocketAddr>().unwrap().port()).chain([port]);
    let wanted = if ports.into_iter().all(|p| own(&p)) { Verdict::Proven } else { Verdict::ProvenOnFallbackPort };
    assert_eq!(verdict, wanted, "{id}: {why}");
    if connections_of(legs_of(id)) == 1 && !service.is_udp() {
        assert!(why.contains("both ends saw the same connection"), "{why}");
    } else {
        for leg in legs_of(id) {
            let served = format!("{} ({}/{}): ", leg.service.label(), leg.service.port(), leg.service.transport());
            assert!(why.contains(&served) && !why.contains("NOT PROVEN"), "{why}");
        }
    }
    // The attacker's address and the victim's swapped: NOT PROVEN.
    let swapped = IcsDispatch { attacker_ip: d.victim_ip, victim_ip: d.attacker_ip, ..d };
    assert_eq!(decide(&swapped, false).unwrap().0, Verdict::NotProven);
}

#[tokio::test]
async fn s7_read_only_techniques_against_the_voltron_device() {
    let f = flow("T0888-S7", &[]).await;
    proven(
        "T0888-S7",
        &f,
        &[
            "a 6ES7 315-2EH14-0AB0 (CPU 315-2 PN/DP), firmware V3.2.7, hardware 3, boot loader A32.9.9",
            "station 'SIMATIC 300(1)', module 'CPU 315-2 PN/DP', serial 'S C-E6U582172011', memory card 'MMC 2E95C7D4'",
        ],
    );
    assert_eq!(f.record.identity.as_deref(), Some("6ES7 315-2EH14-0AB0 CPU 315-2 PN/DP firmware V3.2.7 serial S C-E6U582172011"));
    assert!(f.report.operations.iter().any(|(o, n)| o == "Read SZL 0x0011" && *n == 1), "{:?}", f.report.operations);
    assert!(f.report.operations.iter().any(|(o, _)| o == "Read SZL (follow-on)"), "{:?}", f.report.operations);
    let f = flow("T0868-S7", &[]).await;
    proven(
        "T0868-S7",
        &f,
        &["the CPU is in RUN (SZL 0x0424 event 0x5144, mode 0x08)", "protection level 1 (a password is configured), mode selector RUN-P"],
    );
    let f = flow("T0861-S7", &[]).await;
    proven(
        "T0861-S7",
        &f,
        &[
            "blocks OB 1, FB 0, FC 0, DB 1, SDB 8, SFC 77, SFB 15",
            "listed OB 1; DB 1; SDB 0 1 2 3 4 7 2000 1000",
            "OB1: FBD, 332 bytes, MC7 212, code 2014-03-12 10:06:48.645",
            "DB1: DB, 216 bytes, 88 data bytes",
        ],
    );
    let f = flow("T0801-S7", &[("polls", "3"), ("interval_ms", "300")]).await;
    proven("T0801-S7", &f, &["3 poll(s) of 10 values 300 ms apart: DB1.DBW0 ", "DB1.DBD8 ", "T0 ", "C0 ", " changed"]);
    let f = flow("T0877-S7", &[]).await;
    proven("T0877-S7", &f, &["inputs (PII) IB0-IB15 = ", "I0.4, I0.5", "I1.0, I1.1", "outputs (PIQ) QB0-QB15 = ", "Q0.3"]);
    let f = flow("T0845-S7", &[]).await;
    proven("T0845-S7", &f, &["OB1 uploaded: 332 bytes (FBD OB1, MC7 212, code 2014-03-12 10:06:48.645), SHA-256 "]);
}

#[tokio::test]
async fn s7_state_changes_against_the_voltron_device_are_made_and_put_back() {
    let f = flow("T0836-S7", &[]).await;
    proven(
        "T0836-S7",
        &f,
        &["DB1.DBD48 (DWORD) 0x00000334: wrote 0x53424943 ('SBIC'), read back 0x53424943; wrote 0x00000334 back (kept), read back 0x00000334"],
    );
    assert_eq!(f.record.state_changes.len(), 2, "{:?}", f.record.state_changes);
    assert!(f.report.state_changes.iter().all(|c| c.starts_with("Write Var")), "{:?}", f.report.state_changes);
    let f = flow("T1692.001-S7", &[]).await;
    proven(
        "T1692.001-S7",
        &f,
        &["commanded Q1.0 := 1 and QB2 := 0x53 ('S') (kept/kept), read back ", "0153", "put back Q1.0 := 0 and QB2 := 0x00 (kept/kept), read back "],
    );
    let f = flow("T0858-S7", &[]).await;
    proven(
        "T0858-S7",
        &f,
        &["RUN (SZL 0x0424 event 0x5144, mode 0x08) -> PLC STOP -> STOP (SZL 0x0424 event 0x510b, mode 0x03) -> PI P_PROGRAM (warm restart) acknowledged -> RUN (SZL 0x0424 event 0x5144, mode 0x08)"],
    );
    assert_eq!(
        f.report.state_changes,
        vec!["PLC STOP (RUN -> STOP)".to_string(), "PI P_PROGRAM warm restart (STOP -> RUN)".to_string()]
    );
    let f = flow("T0816-S7", &[]).await;
    proven(
        "T0816-S7",
        &f,
        &[
            "-> PI P_PROGRAM \"C \" (cold restart) acknowledged -> RUN",
            "the diagnostic buffer, newest first: 0x4302 STARTUP -> RUN at ",
            "0x1381 manual warm restart request at ",
            "0x4301 STOP -> STARTUP at ",
            "0x4304 STOP by a PG at ",
        ],
    );
    let f = flow("T0843.003-S7", &[]).await;
    proven(
        "T0843.003-S7",
        &f,
        &[
            "DB99 not on the CPU (block information 0xd209 (no such block)); DB99 (104 bytes: 32 data bytes \
             'SIGNALBENCH T0843 BENIGN DB 99') downloaded",
            "its job 0x1C acknowledged -- and PI _INSE acknowledged",
            "block information then gave DB99 104 bytes, 32 data bytes, author SBENCH, name T0843",
            "the user-program checksums 7b19a6f0 -> ",
            "PI _DELE acknowledged (block information 0xd209 (no such block)), checksums 7b19a6f0",
        ],
    );
    assert!(f.report.state_changes.iter().any(|c| c == "PI _INSE DB99"), "{:?}", f.report.state_changes);
    assert!(f.report.state_changes.iter().any(|c| c == "PI _DELE DB99"), "{:?}", f.report.state_changes);
}

#[tokio::test]
async fn modbus_techniques_against_the_voltron_device() {
    let f = flow("T0888-MODBUS", &[]).await;
    proven(
        "T0888-MODBUS",
        &f,
        &[
            "vendor 'Schneider Electric', product 'BME P58 2040', revision 'v2.7' (Read Device Identification, conformity 0x81)",
            "Report Server ID: BME P58 2040; ",
            "UMAS READ_ID: CPU 'BME P58 2040', hardware id 06300107 (also names BMX P34 2020); max UMAS frame 1021",
        ],
    );
    assert_eq!(f.record.identity.as_deref(), Some("Schneider Electric BME P58 2040 v2.7"));
    let f = flow("T0868-MODBUS", &[]).await;
    proven(
        "T0868-MODBUS",
        &f,
        &["READ_PLC_INFO status 0x86 (no reservation held), CRCs 42fee10b 55bbfd29", "moving (the program is scanning: RUN)"],
    );
    let f = flow("T0861-MODBUS", &[]).await;
    proven(
        "T0861-MODBUS",
        &f,
        &[
            "project 'Project' built 2018-10-03 14:22:41 (READ_PROJECT_INFO)",
            "project memory block 0x14 names Project, V13.1, OPS-ENG-02",
            "registers in use %MW",
            "coils set %M0",
            "%MW holds 1024 registers and %M 512 bits",
        ],
    );
    let f = flow("T0801-MODBUS", &[("polls", "3"), ("interval_ms", "300")]).await;
    proven("T0801-MODBUS", &f, &["3 poll(s) 300 ms apart: %MW0 ", "set points %MW30-%MW34 900 300 4500 "]);
    let f = flow("T0877-MODBUS", &[]).await;
    proven("T0877-MODBUS", &f, &["coils %M0-%M63 set: %M0-", "discrete inputs %M0-%M63 set: %M0-"]);
    let f = flow("T0836-MODBUS", &[]).await;
    proven(
        "T0836-MODBUS",
        &f,
        &[
            "set points %MW30-%MW34 0x0384 0x012c 0x1194 ",
            "FC 06 %MW32 := 0x5342 ('SB') acknowledged, FC 10 %MW30-%MW31 := 0x5342 0x4943 ('SBIC') acknowledged, read back 0x5342 0x4943 0x5342 ",
            "FC 10 %MW30-%MW32 := the originals acknowledged, read back 0x0384 0x012c 0x1194 ",
        ],
    );
    let f = flow("T1692.001-MODBUS", &[]).await;
    proven(
        "T1692.001-MODBUS",
        &f,
        &["coils %M100-%M108 000000000: FC 05 %M100 := ON acknowledged, FC 0F %M101-%M108 := 0x53 ('S') acknowledged, read back 111001010; FC 0F %M100-%M108 := the originals acknowledged, read back 000000000"],
    );
    let f = flow("T0858-MODBUS", &[]).await;
    proven(
        "T0858-MODBUS",
        &f,
        &[
            "reserved as SIGNALBENCH (key 0x",
            "READ_PLC_INFO status 0x8e (reserved)",
            "moving (the program is scanning: RUN) -> UMAS STOP_PLC acknowledged -> %MW0 ",
            "still (the program is not scanning: STOP) -> UMAS START_PLC acknowledged -> %MW0 ",
            "; reservation released",
        ],
    );
    assert_eq!(
        f.report.state_changes,
        vec![
            "UMAS reservation taken".to_string(),
            "UMAS STOP_PLC (RUN -> STOP)".to_string(),
            "UMAS START_PLC (STOP -> RUN)".to_string(),
            "UMAS reservation released".to_string(),
        ]
    );
}

/// Three connections, each confirmed before its first byte.
#[tokio::test]
async fn iec_104_commands_against_the_voltron_device() {
    let f = flow("T1692.001-IEC104", &[]).await;
    proven(
        "T1692.001-IEC104",
        &f,
        &[
            "every station: TESTFR and STARTDT confirmed, 11 messages from stations 1, 2 for the interrogation of station 65535; clock: ",
            "breaker 1258 opened and closed (double commands), each confirmed; every point as before",
        ],
    );
    assert_eq!((f.record.legs.len(), f.report.legs.len()), (1, 1), "{:?}", f.report);
    assert_eq!((f.record.legs[0].connections, f.report.legs[0].connections), (3, 3), "{:?}", f.record);
    assert_eq!(f.report.requests, f.record.requests);
    assert_eq!(f.record.state_changes.len(), 9, "{:?}", f.record.state_changes);
    // Of those the two selects switch nothing.
    assert_eq!(f.report.state_changes.len(), 7, "{:?}", f.report.state_changes);
}

/// The two protocols' own items: one connection each, to a device of theirs.
#[tokio::test]
async fn mms_and_dnp3_commands_against_the_voltron_device() {
    let f = flow("T1692.001-MMS", &[]).await;
    let wanted = "52 names listed; switches CSWI1, CSWI2, CSWI3 read, ordered open, read open and ordered back";
    proven("T1692.001-MMS", &f, &[wanted]);
    assert_eq!((f.report.requests, f.record.requests), (22, 22), "{:?}", f.report);
    assert_eq!((f.record.state_changes.len(), f.report.state_changes.len()), (6, 6), "{:?}", f.report.state_changes);
    assert_eq!(f.report.state_changes[..2], ["switch 1 open".to_string(), "switch 2 open".to_string()]);
    let f = flow("T1692.001-DNP3", &[]).await;
    proven("T1692.001-DNP3", &f, &["vendor Schneider Electric; ", "; a broadcast received; 6 unsolicited reports read; "]);
    assert_eq!((f.report.requests, f.record.requests), (22, 22), "{:?}", f.report);
    assert!(f.report.state_changes.contains(&"breaker 0 open".to_string()), "{:?}", f.report.state_changes);
    assert_eq!(f.record.identity.as_deref(), Some("DNP3 outstation of Schneider Electric"));
}

/// Three services at once, the proxy's three connections among them.
#[tokio::test]
async fn industroyer_against_the_voltron_device() {
    let f = flow("T1692.001-INDUSTROYER", &[]).await;
    proven(
        "T1692.001-INDUSTROYER",
        &f,
        &[
            "outputs 10 to 15 searched, 10, 11, 13, 14, 15 found and switched on and off twice, 25 executes confirmed",
            "52 names listed, 3 switches read and ordered open, each order taken",
            "CONNECT 93.115.27[.]57:443 and the check-in in the tunnel answered by our own proxy",
        ],
    );
    let served: Vec<(&str, u32)> = f.report.legs.iter().map(|l| (&l.service[..], l.connections)).collect();
    assert_eq!(served, [("IEC 104", 1), ("MMS", 1), ("HTTP proxy", 3)]);
    // The S-frames, which nothing answers, are no request to the device.
    assert_eq!(f.record.requests, f.report.requests, "{:?}", f.report);
}

/// Its two connections are open at once, each confirmed before its first
/// byte.  48 seconds: its own pace.
#[tokio::test]
async fn industroyer2_against_the_voltron_device() {
    let f = flow("T1692.001-INDUSTROYER2", &[]).await;
    proven(
        "T1692.001-INDUSTROYER2",
        &f,
        // Station 2 has fewer, so it is done first.
        &[
            "station 1: 29 points read, 16 breakers ordered open, each confirmed",
            "station 2: 8 points read, 8 breakers ordered open, each confirmed; ",
        ],
    );
    assert_eq!((f.record.legs[0].connections, f.report.legs[0].connections), (2, 2), "{:?}", f.record);
    assert_eq!(f.report.state_changes.len(), 24, "{:?}", f.report.state_changes);
}

#[tokio::test]
async fn cosmicenergy_against_the_voltron_device() {
    let f = flow("T1692.001-COSMICENERGY", &[]).await;
    let done = "29 points read, 8 outputs switched and the clock set, each confirmed";
    proven("T1692.001-COSMICENERGY", &f, &[&format!("ON: {done}; OFF: {done}")]);
    assert_eq!((f.record.legs[0].connections, f.report.legs[0].connections), (2, 2), "{:?}", f.record);
}

/// The controllers' own items: what they change is put back.
#[tokio::test]
async fn the_controllers_protocols_against_the_voltron_device() {
    let f = flow("T1692.001-ENIP", &[]).await;
    proven("T1692.001-ENIP", &f, &["1756-L83E/B identified; OTLAB_SP read (650), ", "; OTLAB_SP put back to 650 and read"]);
    // UnRegisterSession, which nothing answers, is a request to both.
    assert_eq!((f.report.requests, f.record.requests, f.record.replies), (12, 12, 11), "{:?}", f.report);
    assert_eq!(f.record.state_changes.len(), 5, "{:?}", f.record.state_changes);
    assert_eq!(f.report.state_changes.len(), 5, "{:?}", f.report.state_changes);
    assert_eq!(f.record.identity.as_deref(), Some("EtherNet/IP 1756-L83E/B"));

    let f = flow("T1692.001-PCOM", &[]).await;
    proven("T1692.001-PCOM", &f, &["name SIGNALBENCH_WP1; ten integers read (MI 0 is ", "; MI 0 put back to "]);
    assert_eq!((f.report.requests, f.record.requests, f.record.replies), (9, 9, 9), "{:?}", f.report);
    assert_eq!((f.record.state_changes.len(), f.report.state_changes.len()), (4, 4), "{:?}", f.report.state_changes);

    let f = flow("T0816-MODBUS", &[]).await;
    let wanted = "force listen-only mode refused with exception 01 (Illegal Function), and the device still answers a read; \
                  coils 0 to 7 and registers 0 and 1 put back and read, as they were";
    proven("T0816-MODBUS", &f, &["server information BME P58 2040; counters cleared, communications restarted, ", wanted]);
    assert_eq!((f.report.requests, f.record.requests), (32, 32), "{:?}", f.report);
}

/// 27 connections, each confirmed before its first byte.
#[tokio::test]
async fn the_modbus_discovery_against_the_voltron_device() {
    let f = flow("T0846-MODBUS", &[]).await;
    proven("T0846-MODBUS", &f, &["units: units 1 to 254 asked for register 0: 254 answered (1-254); scans: registers "]);
    assert_eq!((f.record.legs[0].connections, f.report.legs[0].connections), (27, 27), "{:?}", f.record);
    assert_eq!((f.report.requests, f.record.requests), (254 + 16, 254 + 16), "{:?}", f.report);
    assert!(f.report.state_changes.is_empty(), "{:?}", f.report.state_changes);
}

/// The attacks: each puts nothing back.
#[tokio::test]
async fn the_attacks_on_controllers_against_the_voltron_device() {
    let f = flow("T0858-CYBERAV3NGERS", &[]).await;
    proven("T0858-CYBERAV3NGERS", &f, &["1 written to MI 0, the controller stopped and started, each answered"]);
    assert_eq!((f.report.requests, f.report.state_changes.len()), (7, 3), "{:?}", f.report);

    let f = flow("T0836-FROSTYGOOP", &[]).await;
    proven("T0836-FROSTYGOOP", &f, &["read 53370: 5 registers read: ", "write 53882: 0 written, confirmed; write 54272: 1 to 10 written, confirmed"]);
    assert_eq!((f.report.legs[0].connections, f.report.requests), (4, 4), "{:?}", f.report);
    assert_eq!(f.report.state_changes.len(), 2, "{:?}", f.report.state_changes);

    let f = flow("T1692.001-FORESCOUT", &[]).await;
    let coils = "coils: coil 200 switched on, coil 1 off and on, each confirmed; S7: CPU 315-2 PN/DP, station SIMATIC 300(1); \
                 its mode read: RUN ";
    proven("T1692.001-FORESCOUT", &f, &["100 registers read at 1, 10 and 100; ", coils]);
    // Its 27th to Modbus is for the coils of a run whose reads fail: a device
    // that waited for it in vain takes nothing from the verdict (`proven`).
    let served: Vec<(&str, u32, u32)> = f.report.legs.iter().map(|l| (&l.service[..], l.connections, l.planned)).collect();
    assert_eq!(served, [("Modbus TCP", 26, 27), ("S7comm", 1, 1)]);

    let f = flow("T0858-POLAND", &[]).await;
    assert!(f.message().contains("S7: CPU 315-2 PN/DP, station SIMATIC 300(1) identified; PLC STOP acknowledged"), "{}", f.message());
    assert_eq!(f.report.state_changes, ["PLC STOP (RUN -> STOP)".to_string()]);
    if f.ready.listen.ends_with(":102") {
        // The sweep's was the device's first connection.
        assert_eq!(f.report.legs[0].connections, 2, "{:?}", f.report);
    } else {
        // The sweep goes to 102 all the same, where nothing listens.
        assert!(f.message().contains("102 closed, "), "{}", f.message());
        assert_eq!(f.report.legs[0].connections, 1, "{:?}", f.report);
    }
}

/// Over UDP: the flow is opened with empty datagrams until the victim's word
/// of it comes, then the ten requests.
#[tokio::test]
async fn the_tristation_items_against_the_voltron_device() {
    for id in ["T1692.001-TRISTATION", "T1692.001-TRITON"] {
        let f = flow(id, &[]).await;
        proven(id, &f, &["project SIGNALBENCH_SIS1, status read; ", "; the program halted and run, each answered"]);
        assert_eq!((f.report.requests, f.record.requests, f.record.replies), (10, 10, 10), "{:?}", f.report);
        let changed = [
            "attached",
            "download change started (8 octets, dropped)",
            "program allocated (33 octets, dropped)",
            "download change ended",
            "program halted",
            "program running",
        ];
        assert_eq!(f.report.state_changes, changed.map(String::from));
        assert_eq!(f.record.state_changes.len(), 6, "{:?}", f.record.state_changes);
        assert_eq!(f.record.identity.as_deref(), Some("TriStation, project SIGNALBENCH_SIS1"));
    }
}

/// 23 connections to one service, and one to each of two.
#[tokio::test]
async fn the_web_pages_and_logins_against_the_voltron_device() {
    let f = flow("T0888-WEB", &[]).await;
    let pages = "Rockwell pages: 16 of 16 pages answered: 16 with 200 OK; SEL pages: 5 of 5 pages answered: 4 with 200 OK, \
                 1 with 302 Moved Temporarily; Siemens pages: 2 of 2 pages answered: 1 with 200 OK, 1 with 404 Not Found";
    proven("T0888-WEB", &f, &[pages]);
    assert_eq!((f.record.legs[0].connections, f.report.legs[0].connections), (23, 23), "{:?}", f.record);
    assert_eq!((f.report.requests, f.report.state_changes.len()), (23, 0), "{:?}", f.report);

    let f = flow("T1694.001-SEL", &[]).await;
    proven("T1694.001-SEL", &f, &["FTPUSER and ACC logged in with their default passwords; ", "calibration access (CAL) given"]);
    let served: Vec<(&str, u32, u32)> = f.report.legs.iter().map(|l| (&l.service[..], l.connections, l.requests)).collect();
    assert_eq!(served, [("FTP", 1, 12), ("Telnet", 1, 3)]);
    assert!(f.report.state_changes.is_empty(), "{:?}", f.report.state_changes);
}

/// Two more of Enterprise's through the same guard.
#[tokio::test]
async fn the_mqtt_items_against_the_voltron_device() {
    let f = flow("T1071.005-MQTT", &[]).await;
    proven("T1071.005-MQTT", &f, &["subscribed to ot-lab/check and received \"ok\"; published on signalbench/test"]);
    assert_eq!((f.report.requests, f.record.requests), (5, 5), "{:?}", f.report);
    let f = flow("T1071.005-IOCONTROL", &[]).await;
    proven("T1071.005-IOCONTROL", &f, &["orders 0 and 1 received and answered with made-up text, nothing run"]);
    assert_eq!((f.report.requests, f.record.requests), (7, 7), "{:?}", f.report);
}

/// An Enterprise technique through the same guard: 60 connections.
#[tokio::test]
async fn password_guessing_against_the_voltron_device() {
    let f = flow("T1110.001-S7", &[]).await;
    proven("T1110.001-S7", &f, &["60 passwords tried, one in each connection, all refused with 0xd602 (wrong password)"]);
    assert_eq!((f.record.legs[0].connections, f.report.legs[0].connections), (60, 60), "{:?}", f.record);
    assert!(f.report.state_changes.is_empty() && f.record.state_changes.is_empty(), "{:?}", f.record.state_changes);
}

#[tokio::test]
async fn a_victim_without_the_attacker_reports_why_and_its_listener_is_gone() {
    // The attacker never comes: the device's deadline ends it, and the
    // victim's result says so (Failed, with the device's report).
    let _ports = PORTS_IN_USE.lock().await;
    let mut d = dispatch("T0868-S7", Role::Victim, serde_json::json!({}), None);
    d.device_deadline_secs = Some(10);
    d.attacker_info = Some(TargetInfo {
        hostname: "elsewhere".into(),
        ip: "127.0.0.2".into(),
        port: None,
        more_ports: vec![],
    });
    d.own_ip = Some(ATTACKER.into());
    let (tx, mut rx) = mpsc::channel(64);
    let ours = ATTACKER.parse().ok();
    let task =
        tokio::spawn(VoltronClient::execute_technique_mode(d, tx, false, false, ours, None, Confirmation::default()));
    let ready: TechniqueReadyParams =
        serde_json::from_value(next(&mut rx, "technique.ready").await.params.unwrap()).unwrap();
    // A connection from this host is not the attacker's: refused.
    let listen: SocketAddr = ready.listen.parse().unwrap();
    let mut wrong = tokio::net::TcpStream::connect(listen).await.unwrap();
    let mut got = Vec::new();
    let _ = tokio::io::AsyncReadExt::read_to_end(&mut wrong, &mut got).await;
    assert!(got.is_empty());
    task.await.unwrap().unwrap();
    let result: TechniqueResultParams =
        serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
    assert!(matches!(result.status, ExecutionStatus::Failed), "{:?}", result.status);
    let report: DeviceReport = serde_json::from_value(result.telemetry["device"].clone()).unwrap();
    assert_eq!(report.refused_total, 1);
    assert!(report.ended.contains("passed with no connection from 127.0.0.2"), "{}", report.ended);
    assert!(result.error.as_deref().unwrap_or("").contains("no connection from 127.0.0.2 was served"), "{:?}", result.error);
    assert!(tokio::net::TcpStream::connect(listen).await.is_err());
}

#[tokio::test]
async fn an_attacker_dispatched_to_another_port_is_refused_by_the_guard_with_its_reason() {
    // A dispatch naming a port that is neither the service's nor the
    // device's fallback never leaves the host; the reason reaches the hive.
    let (tx, mut rx) = mpsc::channel(8);
    VoltronClient::execute_technique_mode(
        dispatch("T0858-S7", Role::Attacker, serde_json::json!({}), Some(22)),
        tx,
        false,
        false,
        None,
        None,
        Confirmation::default(),
    )
    .await
    .unwrap();
    let result: TechniqueResultParams =
        serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
    assert!(matches!(result.status, ExecutionStatus::Failed));
    let e = result.error.unwrap();
    assert!(e.contains("the dispatch names port 22"), "{e}");
    assert_eq!(result.telemetry["role"], "attacker");
}

pub(super) fn wire(method: &str, params: serde_json::Value) -> JsonRpcRequest {
    JsonRpcRequest {
        jsonrpc: "2.0".to_string(),
        method: method.to_string(),
        params: Some(params),
        id: None,
    }
}

#[tokio::test]
async fn the_hives_stop_ends_a_victims_device_which_still_reports_once() {
    // The hive's verdict came first (the attacker never connected): its
    // abort stops the device, which reports what it saw -- the sources it
    // refused included -- and closes its port; an abort after that, the task
    // finished and its result sent, sends nothing more.
    let _ports = PORTS_IN_USE.lock().await;
    let running: Running = Arc::new(Mutex::new(HashMap::new()));
    let (tx, mut rx) = mpsc::channel(64);
    let execute = wire(
        "execute_technique",
        serde_json::json!({
            "technique_id": "stop-1", "technique": "T0868-S7", "role": "victim", "params": {},
            "attacker_ip": ATTACKER, "attacker_hostname": "flow-attacker", "own_ip": VICTIM,
            "device_deadline_secs": 60,
        }),
    );
    VoltronClient::handle_request(execute, &tx, &running, false, VICTIM.parse().ok()).await.unwrap();
    let ready: TechniqueReadyParams =
        serde_json::from_value(next(&mut rx, "technique.ready").await.params.unwrap()).unwrap();
    let listen: SocketAddr = ready.listen.parse().unwrap();
    assert_eq!(listen.ip().to_string(), VICTIM);
    // Another host's connection: refused, unanswered.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.3:0".parse().unwrap()).unwrap();
    let mut wrong = sock.connect(listen).await.unwrap();
    let mut got = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tokio::io::AsyncReadExt::read_to_end(&mut wrong, &mut got)).await;
    assert!(got.is_empty());
    let abort = wire(
        "abort_technique",
        serde_json::json!({"technique_id": "stop-1", "reason": "NOT PROVEN: the attacker never connected"}),
    );
    VoltronClient::handle_request(abort.clone(), &tx, &running, false, None).await.unwrap();
    let result: TechniqueResultParams =
        serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
    assert_eq!(result.role, Some(Role::Victim));
    assert!(matches!(result.status, ExecutionStatus::Failed), "{:?}", result.status);
    let report: DeviceReport = serde_json::from_value(result.telemetry["device"].clone())
        .unwrap_or_else(|e| panic!("no device report ({e}): {}", result.telemetry));
    assert_eq!(
        report.ended,
        "stopped by the hive (NOT PROVEN: the attacker never connected) with no connection from 127.0.0.1"
    );
    assert_eq!(report.refused_total, 1, "{}", report.summary());
    assert!(report.refused[0].source.starts_with("127.0.0.3:"), "{:?}", report.refused);
    assert!(tokio::net::TcpStream::connect(listen).await.is_err(), "the device still listens");
    // Late: nothing more is said.
    tokio::time::sleep(Duration::from_millis(100)).await;
    VoltronClient::handle_request(abort, &tx, &running, false, None).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(500), rx.recv()).await.is_err(), "a second result");
}

#[tokio::test]
async fn one_task_per_dispatch_and_role() {
    let running: Running = Arc::new(Mutex::new(HashMap::new()));
    let pending = || RunningTechnique {
        handle: tokio::spawn(std::future::pending::<()>()),
        stop: None,
        accepted: None,
        record: None,
    };
    let key = |role| ("t-1".to_string(), role);
    assert!(start_technique(&running, key(Role::Attacker), pending).await);
    // The same dispatch and role while it runs: not started twice.
    assert!(!start_technique(&running, key(Role::Attacker), pending).await);
    // The other role of the same dispatch is its own task.
    assert!(start_technique(&running, key(Role::Victim), pending).await);
    assert_eq!(running.lock().await.len(), 2);
    // An abort of the dispatch ends both, each reporting its own role.
    let (tx, mut rx) = mpsc::channel(8);
    VoltronClient::handle_request(wire("abort_technique", serde_json::json!({"technique_id": "t-1"})), &tx, &running, false, None)
        .await
        .unwrap();
    let mut roles = Vec::new();
    for _ in 0..2 {
        let r: TechniqueResultParams =
            serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
        assert!(matches!(r.status, ExecutionStatus::Aborted));
        roles.push(r.role.unwrap());
    }
    roles.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(roles, vec![Role::Attacker, Role::Victim]);
    assert!(running.lock().await.is_empty());
    // A finished task is dropped from the map when the next starts.
    let finished = || RunningTechnique { handle: tokio::spawn(async {}), stop: None, accepted: None, record: None };
    assert!(start_technique(&running, key(Role::Attacker), finished).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(start_technique(&running, ("t-2".to_string(), Role::Attacker), pending).await);
    assert_eq!(running.lock().await.len(), 1);
}

#[tokio::test]
async fn an_abort_after_the_task_finished_sends_nothing() {
    // The task reported and ended on its own, its entry still in the map;
    // the hive's abort comes late: no second (Aborted) result.
    let running: Running = Arc::new(Mutex::new(HashMap::new()));
    let finished = || RunningTechnique {
        handle: tokio::spawn(async {}),
        stop: None,
        accepted: None,
        record: None,
    };
    assert!(start_technique(&running, ("late-1".to_string(), Role::Attacker), finished).await);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(running.lock().await.len(), 1);
    let (tx, mut rx) = mpsc::channel(8);
    VoltronClient::handle_request(wire("abort_technique", serde_json::json!({"technique_id": "late-1"})), &tx, &running, false, None)
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(500), rx.recv()).await.is_err(), "an Aborted result after the real one");
    assert!(running.lock().await.is_empty());
}

/// v1.10 review S14: the hive's abort dropped an Enterprise dispatch's task
/// where it stood, and what its technique had made stayed.  Aborted half
/// way (connected, its log written), T1021.005 now ends, is cleaned up, and
/// reports Aborted once; a task that never heeds it is dropped in the end.
#[tokio::test]
async fn an_aborted_enterprise_dispatch_is_cleaned_up_and_reports_once() {
    let running: Running = Arc::new(Mutex::new(HashMap::new()));
    let (tx, mut rx) = mpsc::channel(64);
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("signalbench_vnc.log");
    // The target takes the connection and says nothing: the technique waits.
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let execute = wire(
        "execute_technique",
        serde_json::json!({
            "technique_id": "ent-1", "technique": "T1021.005", "role": "attacker", "victim_ip": "127.0.0.1",
            "params": { "log_file": log, "vnc_port": silent.local_addr().unwrap().port().to_string() },
        }),
    );
    VoltronClient::handle_request(execute, &tx, &running, false, None).await.unwrap();
    let _held = tokio::time::timeout(Duration::from_secs(20), silent.accept()).await.unwrap().unwrap();
    assert!(log.exists(), "half way: its log is there");
    let abort = wire("abort_technique", serde_json::json!({"technique_id": "ent-1", "reason": "the victim is gone"}));
    VoltronClient::handle_request(abort, &tx, &running, false, None).await.unwrap();
    let result: TechniqueResultParams = loop {
        let request = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.unwrap().unwrap();
        if let OutboundMessage::Request(r) = request {
            if r.method == "technique.result" {
                break serde_json::from_value(r.params.unwrap()).unwrap();
            }
        }
    };
    assert!(matches!(result.status, ExecutionStatus::Aborted), "{result:?}");
    let e = result.error.unwrap();
    assert!(e.starts_with("Aborted by server request"), "{e}");
    assert!(!log.exists(), "the aborted dispatch left its log: {e}");
    assert!(
        tokio::time::timeout(Duration::from_millis(500), rx.recv()).await.is_err(),
        "a second result"
    );
}

const SIGNAL_PROBE_DIR: &str = "SIGNALBENCH_VOLTRON_SIGNAL_PROBE_DIR";

/// A Ctrl-C at a Voltron client with four dispatches in flight -- an ICS
/// victim's device listening, an Enterprise attacker half way through, a
/// PROTO victim waiting for its attacker and a T1021.005 attacker in its
/// session: the handler returns within
/// seconds, not after the device's 120 s, and by then every listener is
/// closed, every log removed and every result handed to the writer.  In a
/// child process, as the signal is the whole process's: here it would stop
/// the devices of the tests beside this one.
#[tokio::test]
async fn a_signal_at_the_client_ends_every_dispatch_cleaned_up_and_reported() {
    let _ports = PORTS_IN_USE.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let out = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "voltron::client::ics_flow_tests::signal_probe_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(SIGNAL_PROBE_DIR, dir.path())
        .output()
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && text.contains("PROBE all ended"), "{text}\n{stderr}");
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().path()).collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

/// The child half of the test above; does nothing unless it started it.
#[tokio::test]
#[ignore = "started by a_signal_at_the_client_ends_every_dispatch_cleaned_up_and_reported"]
async fn signal_probe_child() {
    let Ok(dir) = std::env::var(SIGNAL_PROBE_DIR) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let running: Running = Arc::new(Mutex::new(HashMap::new()));
    // The writer: keeps what it is sent, and answers a flush, in order.
    let (tx, mut rx) = mpsc::channel(64);
    let seen: Arc<Mutex<Vec<JsonRpcRequest>>> = Arc::default();
    let written = seen.clone();
    tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            match m {
                // A result takes a moment to reach the hive: the exit must
                // wait for that, not only for the technique (rc fault M04,
                // execute_technique_mode's `_reporting`).
                OutboundMessage::Request(r) => {
                    if r.method == "technique.result" {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    written.lock().await.push(r)
                }
                OutboundMessage::Flush(done) => done.send(()).unwrap(),
                OutboundMessage::Shutdown => break,
            }
        }
    });
    let results = |id: &'static str| {
        let seen = seen.clone();
        async move {
            let seen = seen.lock().await;
            let of = |r: &&JsonRpcRequest| r.method == "technique.result" && r.params.as_ref().unwrap()["technique_id"] == id;
            let all: Vec<TechniqueResultParams> =
                seen.iter().filter(of).map(|r| serde_json::from_value(r.params.clone().unwrap()).unwrap()).collect();
            all
        }
    };
    // The attackers' targets: each takes the connection and says nothing
    // (T1021.001 then waits 5 s for the Connection Confirm).
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rdp_port = silent.local_addr().unwrap().port().to_string();
    let silent_vnc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vnc_port = silent_vnc.local_addr().unwrap().port().to_string();
    let (rdp_log, vnc_log) = (dir.join("rdp.log"), dir.join("vnc.log"));
    let ssh_log = dir.join("ssh.log");
    let execute = |id: &str, technique: &str, role: &str, params: serde_json::Value| {
        let mut p = serde_json::json!({
            "technique_id": id, "technique": technique, "role": role, "params": params,
        });
        if role == "victim" {
            p["attacker_ip"] = serde_json::json!(ATTACKER);
            p["attacker_hostname"] = serde_json::json!("flow-attacker");
            p["own_ip"] = serde_json::json!(VICTIM);
            p["device_deadline_secs"] = serde_json::json!(120);
        } else {
            p["victim_ip"] = serde_json::json!(ATTACKER);
        }
        VoltronClient::handle_request(wire("execute_technique", p), &tx, &running, false, VICTIM.parse().ok())
    };
    execute("device", "T0868-S7", "victim", serde_json::json!({})).await.unwrap();
    execute("proto", "T1021.004-PROTO", "victim", serde_json::json!({ "log_file": ssh_log })).await.unwrap();
    // Both victims listen, then the attackers connect: all four are in
    // flight.
    let mut listening: HashMap<String, SocketAddr> = HashMap::new();
    for _ in 0..200 {
        for r in seen.lock().await.iter().filter(|r| r.method == "technique.ready") {
            let r: TechniqueReadyParams = serde_json::from_value(r.params.clone().unwrap()).unwrap();
            listening.insert(r.technique_id, r.listen.parse().unwrap());
        }
        if listening.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let listen = *listening.get("device").expect("the device never listened");
    let proto_listen = *listening.get("proto").expect("the PROTO victim never listened");
    assert_eq!(proto_listen.to_string(), "127.0.0.2:2222");
    execute(
        "rdp",
        "T1021.001",
        "attacker",
        serde_json::json!({ "log_file": rdp_log, "target_host": ATTACKER, "target_port": rdp_port }),
    )
    .await
    .unwrap();
    execute("vnc", "T1021.005", "attacker", serde_json::json!({ "log_file": vnc_log, "vnc_port": vnc_port }))
        .await
        .unwrap();
    // This one the victim's device accepted, as the hive tells it, and it
    // says it is a VNC server: the attacker is in its session.
    let (mut vnc, from) = tokio::time::timeout(Duration::from_secs(20), silent_vnc.accept()).await.unwrap().unwrap();
    let told = wire(
        METHOD_ACCEPTED,
        serde_json::json!({
            "technique_id": "vnc", "role": "Victim",
            "peer": from.to_string(), "listen": silent_vnc.local_addr().unwrap().to_string(),
        }),
    );
    VoltronClient::handle_request(told, &tx, &running, false, None).await.unwrap();
    let mut version = [0u8; 12];
    tokio::io::AsyncWriteExt::write_all(&mut vnc, b"RFB 003.008\n").await.unwrap();
    tokio::io::AsyncReadExt::read_exact(&mut vnc, &mut version).await.unwrap();
    assert_eq!(&version, b"RFB 003.008\n");
    let _attacker = tokio::time::timeout(Duration::from_secs(20), silent.accept()).await.unwrap().unwrap();
    assert!(rdp_log.exists() && vnc_log.exists() && ssh_log.exists());

    // The signal handler's work, as src/main.rs calls it.
    let started = std::time::Instant::now();
    let said = runner::interrupt::on_signal(Duration::from_secs(120)).await;
    let took = started.elapsed();
    println!("PROBE handler {took:?}: {said}");
    assert!(took < Duration::from_secs(10), "the handler took {took:?}: {said}");
    assert_eq!(said, "interrupted: T1021.001 cleaned up");
    // main() exits here: everything below must already have happened.
    let device = results("device").await;
    assert_eq!(device.len(), 1, "the device's result was not sent before the exit");
    let report: DeviceReport = serde_json::from_value(device[0].telemetry["device"].clone()).unwrap();
    assert_eq!(
        report.ended,
        "stopped by a signal to this client with no connection from 127.0.0.1"
    );
    assert!(tokio::net::TcpStream::connect(listen).await.is_err(), "the device still listens on {listen}");
    let proto = results("proto").await;
    assert_eq!(proto.len(), 1, "the PROTO victim's result was not sent before the exit");
    assert!(proto[0].error.as_deref().unwrap().contains("stopped by a signal"), "{:?}", proto[0].error);
    assert!(tokio::net::TcpStream::connect(proto_listen).await.is_err(), "the PROTO victim still listens");
    let vnc = results("vnc").await;
    assert_eq!(vnc.len(), 1, "the VNC attacker's result was not sent before the exit");
    assert!(vnc[0].error.as_deref().unwrap().contains("ended early: stopped by a signal"), "{:?}", vnc[0]);
    let record: AttackRecord = serde_json::from_value(vnc[0].telemetry["attack"].clone()).unwrap();
    assert!(record.remote.is_some() && !record.answered, "{record:?}");
    let rdp = results("rdp").await;
    assert_eq!(rdp.len(), 1, "the attacker's result was not sent before the exit");
    assert!(rdp[0].error.as_deref().unwrap().contains("ended early"), "{:?}", rdp[0]);
    assert!(!rdp_log.exists() && !vnc_log.exists() && !ssh_log.exists(), "a log was left behind");
    // A dispatch after the signal starts nothing, and the hive is told.
    execute("late", "T0868-S7", "victim", serde_json::json!({})).await.unwrap();
    for _ in 0..40 {
        if !results("late").await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let late = results("late").await;
    assert!(late[0].error.as_deref().unwrap().contains("not started (interrupted)"), "{:?}", late[0].error);
    println!("PROBE all ended");
}
