// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! T1021.004-PROTO, T1021.005-PROTO and T1021.005 as Voltron dispatches on
//! one host: both ends through `execute_technique_mode` and the hive's
//! verdict, as ics_flow_tests.rs does for the ICS techniques (the victim on
//! 127.0.0.2, the attacker from 127.0.0.1); and what a victim does with a
//! peer that is not the attacker, or not a whole session.  The sessions are
//! the live ones, shorter (protocol_lateral_movement.rs, `PACE`).

use super::ics_flow_tests::{next, relay};
use super::*;
use crate::safety::ics_device::{DeviceReport, PORTS_IN_USE};
use crate::techniques::protocol_lateral_movement::vnc_des_encrypt;
use crate::voltron::flow::{decide, service_port, IcsDispatch, Verdict};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ATTACKER: &str = "127.0.0.1";
const VICTIM: &str = "127.0.0.2";
const LATERAL: [&str; 3] = ["T1021.004-PROTO", "T1021.005-PROTO", "T1021.005"];

fn dispatch(id: &str, role: Role, params: serde_json::Value, port: Option<u16>) -> ExecuteTechniqueParams {
    let peer = |ip: &str| Some(TargetInfo { hostname: ip.into(), ip: ip.into(), port, more_ports: vec![] });
    let (attacker, victim) = (role == Role::Attacker, role == Role::Victim);
    ExecuteTechniqueParams {
        technique_id: format!("lateral-{id}"),
        technique: id.into(),
        role,
        params,
        target_info: attacker.then(|| peer(VICTIM)).flatten(),
        group_id: None,
        target_peers: vec![],
        attacker_info: victim.then(|| peer(ATTACKER)).flatten(),
        own_ip: victim.then(|| VICTIM.into()),
        device_deadline_secs: Some(60),
    }
}

/// A victim dispatched: where it listens, and its task and messages.
struct Victim {
    id: String,
    listen: SocketAddr,
    task: JoinHandle<Result<(), VoltronError>>,
    rx: mpsc::Receiver<OutboundMessage>,
    /// What the hive tells the attacker of the connection it accepted.
    confirmation: Confirmation,
    dir: tempfile::TempDir,
}

impl Victim {
    async fn start(id: &str, extra: serde_json::Value) -> Victim {
        let dir = tempfile::tempdir().unwrap();
        let mut params = serde_json::json!({ "log_file": dir.path().join("victim.log") });
        params.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let (tx, rx) = mpsc::channel(64);
        let task = tokio::spawn(VoltronClient::execute_technique_mode(
            dispatch(id, Role::Victim, params, None),
            tx,
            false,
            false,
            VICTIM.parse().ok(),
            None,
            Confirmation::default(),
        ));
        let (confirmation, mut rx) = relay(rx);
        let ready: TechniqueReadyParams =
            serde_json::from_value(next(&mut rx, "technique.ready").await.params.unwrap()).unwrap();
        Victim {
            id: id.into(),
            listen: ready.listen.parse().unwrap(),
            task,
            rx,
            confirmation,
            dir,
        }
    }

    /// Its result, once it ended: nothing listens then, and no log is left.
    async fn result(mut self) -> TechniqueResultParams {
        let result: TechniqueResultParams =
            serde_json::from_value(next(&mut self.rx, "technique.result").await.params.unwrap()).unwrap();
        self.task.await.unwrap().unwrap();
        assert!(TcpStream::connect(self.listen).await.is_err(), "{}: still listening", self.id);
        let left: Vec<_> = std::fs::read_dir(self.dir.path()).unwrap().map(|e| e.unwrap().path()).collect();
        assert!(left.is_empty(), "{}: left behind {left:?}", self.id);
        result
    }
}

fn report(r: &TechniqueResultParams) -> DeviceReport {
    serde_json::from_value(r.telemetry["device"].clone()).unwrap_or_else(|e| panic!("{e}: {}", r.telemetry))
}

/// The technique's attacker, as dispatched to the port the victim gave, and
/// told of the connection its device accepts.
async fn attack(id: &str, port: u16, extra: serde_json::Value, confirmation: Confirmation) -> TechniqueResultParams {
    let dir = tempfile::tempdir().unwrap();
    let mut params = serde_json::json!({ "log_file": dir.path().join("attacker.log") });
    params.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    let (tx, mut rx) = mpsc::channel(64);
    VoltronClient::execute_technique_mode(
        dispatch(id, Role::Attacker, params, Some(port)),
        tx,
        false,
        false,
        ATTACKER.parse().ok(),
        None,
        confirmation,
    )
    .await
    .unwrap();
    assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none(), "{id}: the attacker left its log");
    serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap()
}

fn verdict(id: &str, listen: SocketAddr, attacker: TechniqueResultParams, victim: TechniqueResultParams) -> (Verdict, String) {
    let d = IcsDispatch {
        technique_id: attacker.technique_id.clone(),
        technique: id.into(),
        attack_id: id.into(),
        service_port: service_port(id).unwrap(),
        attacker: "attacker".into(),
        victim: "victim".into(),
        attacker_ip: ATTACKER.parse().unwrap(),
        victim_ip: VICTIM.parse().unwrap(),
        port: Some(listen.port()),
        listen: Some(listen.to_string()),
        more_listen: vec![],
        attacker_request: None,
        accepted: None,
        more_accepted: vec![],
        attacker_result: Some(attacker),
        victim_result: Some(victim),
    };
    decide(&d, true).unwrap()
}

#[tokio::test]
async fn each_flow_is_proven_by_both_ends() {
    let _ports = PORTS_IN_USE.lock().await;
    // T1021.005 on a port of its own, so the three run at once.
    let flows = LATERAL.map(|id| async move {
        let extra = if id == "T1021.005" { serde_json::json!({"vnc_port": "5907"}) } else { serde_json::json!({}) };
        let victim = Victim::start(id, extra.clone()).await;
        let listen = victim.listen;
        let port = match id {
            "T1021.005" => 5907,
            _ => service_port(id).unwrap(),
        };
        assert_eq!(listen, SocketAddr::new(VICTIM.parse().unwrap(), port), "{id}");
        let attacker = attack(id, port, extra, victim.confirmation.clone()).await;
        let victim = victim.result().await;
        assert!(matches!(attacker.status, ExecutionStatus::Success), "{id}: {attacker:?}");
        assert!(matches!(victim.status, ExecutionStatus::Success), "{id}: {victim:?}");
        assert!(report(&victim).peer.unwrap().starts_with("127.0.0.1:"), "{id}");
        (id, listen, attacker, victim)
    });
    for (id, listen, attacker, victim) in futures::future::join_all(flows).await {
        let seen = report(&victim);
        let (given, why) = verdict(id, listen, attacker, victim);
        assert_eq!(given, Verdict::Proven, "{id}: {why}");
        assert!(why.contains("both ends saw the same connection"), "{id}: {why}");
        let ops: HashMap<_, _> = seen.operations.iter().cloned().collect();
        if id == "T1021.004-PROTO" {
            assert!(ops["line 'whoami'"] >= 1 && ops["line 'password authentication'"] == 1, "{ops:?}");
            continue;
        }
        // The victim reads its client's messages, each as what it is.
        assert_eq!(ops["VNC Authentication response (accepted)"], 1, "{ops:?}");
        assert!(ops["FramebufferUpdateRequest"] >= 2 && ops["PointerEvent"] >= 1, "{ops:?}");
        let files: Vec<_> = seen.uploads.iter().map(|u| (u.name.as_str(), u.bytes)).collect();
        if id == "T1021.005-PROTO" {
            assert_eq!(files, [("gocortex.sh", 8192), ("ssigre-malware.bin", 24576)]);
            assert_eq!((ops["TightVNC Upload Request (132)"], ops["TightVNC Upload Data (133)"]), (2, 4));
            assert!(why.contains("received whole: gocortex.sh (8192 bytes, SHA-256 "), "{why}");
        } else {
            assert!(files.is_empty(), "{files:?}");
        }
    }
}

#[tokio::test]
async fn a_victim_serves_the_attacker_alone_and_refuses_the_rest_unread() {
    let _ports = PORTS_IN_USE.lock().await;
    let victims = futures::future::join_all(LATERAL[..2].iter().map(|id| Victim::start(id, serde_json::json!({})))).await;
    for victim in victims {
        // On its own address alone.
        let elsewhere = SocketAddr::new(ATTACKER.parse().unwrap(), victim.listen.port());
        assert!(TcpStream::connect(elsewhere).await.is_err(), "{}: listens on every address", victim.id);
        // Another host first, sending: not a byte for it.
        let other = tokio::net::TcpSocket::new_v4().unwrap();
        other.bind("127.0.0.3:0".parse().unwrap()).unwrap();
        let mut other = other.connect(victim.listen).await.unwrap();
        let _ = other.write_all(b"RFB 003.008\n").await;
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), other.read_to_end(&mut got)).await;
        assert!(got.is_empty(), "{}: served {got:?} to another host", victim.id);
        // The attacker's address connects and closes: that is no session.
        drop(TcpStream::connect(victim.listen).await.unwrap());
        let (id, listen) = (victim.id.clone(), victim.listen);
        let result = victim.result().await;
        assert!(matches!(result.status, ExecutionStatus::Failed), "{id}: {result:?}");
        let seen = report(&result);
        assert!(seen.peer.is_some() && seen.requests == 0 && !seen.complete, "{id}: {seen:?}");
        assert_eq!(seen.refused_total, 1, "{id}");
        assert!(seen.refused[0].source.starts_with("127.0.0.3:"), "{:?}", seen.refused);
        // And no flow, whatever the attacker's side says.
        let mut said = attack(&id, listen.port(), serde_json::json!({}), Confirmation::default()).await;
        assert!(matches!(said.status, ExecutionStatus::Failed), "nothing listens: {said:?}");
        said.status = ExecutionStatus::Success;
        let (given, why) = verdict(&id, listen, said, result);
        assert!(given == Verdict::NotProven && why.contains("the victim's device served no request"), "{id}: {why}");
    }
}

/// An RFB client's opening, by hand, to ServerInit.
async fn rfb_opened(listen: SocketAddr, password: &str) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(listen).await?;
    let mut buf = [0u8; 46];
    s.read_exact(&mut buf[..12]).await?;
    assert_eq!(&buf[..12], b"RFB 003.008\n");
    s.write_all(b"RFB 003.008\n").await?;
    s.read_exact(&mut buf[..2]).await?;
    assert_eq!(buf[..2], [1, 2], "one security type, VNC Authentication");
    s.write_all(&[2]).await?;
    let mut challenge = [0u8; 16];
    s.read_exact(&mut challenge).await?;
    s.write_all(&vnc_des_encrypt(&challenge, password)).await?;
    s.read_exact(&mut buf[..4]).await?;
    if buf[..4] != [0, 0, 0, 0] {
        return Err(std::io::Error::other("refused"));
    }
    s.write_all(&[1]).await?;
    s.read_exact(&mut buf[..46]).await?;
    assert_eq!(&buf[24..46], b"SignalBench VNC Server");
    Ok(s)
}

#[tokio::test]
async fn an_upload_not_received_whole_is_not_a_session() {
    let _ports = PORTS_IN_USE.lock().await;
    let upload = b"\x84\0\0\x04\0\0\0\0a.sh";
    let cases: [(&str, Vec<u8>, &str); 5] = [
        ("cut short", [&upload[..], b"\x85\0\x20\0\x20\0half"].concat(), "reading Upload Data"),
        ("no request", b"\x85\0\0\x01\0\x01x".to_vec(), "Upload Data before any Upload Request"),
        ("compressed", [&upload[..], b"\x85\x06\0\x09\0\x01x"].concat(), "compressed Upload Data"),
        ("a name of 64 KiB", b"\x84\0\xff\xff\0\0\0\0".to_vec(), "with a 65535-byte name refused"),
        ("another message", vec![6], "message type 6"),
    ];
    for (what, bytes, why) in cases {
        let victim = Victim::start("T1021.005-PROTO", serde_json::json!({})).await;
        let mut s = rfb_opened(victim.listen, "signalbench").await.unwrap();
        s.write_all(&bytes).await.unwrap();
        let _ = s.shutdown().await;
        let result = victim.result().await;
        assert!(matches!(result.status, ExecutionStatus::Failed), "{what}: {result:?}");
        let seen = report(&result);
        assert!(!seen.complete && seen.ended.contains(why), "{what}: {}", seen.ended);
    }
    // A client that does not know the password: refused, and no session.
    let victim = Victim::start("T1021.005-PROTO", serde_json::json!({"vnc_password": "other"})).await;
    assert!(rfb_opened(victim.listen, "signalbench").await.is_err());
    let result = victim.result().await;
    assert!(matches!(result.status, ExecutionStatus::Failed));
    assert!(report(&result).ended.starts_with("VNC Authentication failed"), "{result:?}");
}

#[tokio::test]
async fn a_port_in_use_is_reported_and_no_other_is_taken() {
    let _ports = PORTS_IN_USE.lock().await;
    let _taken = tokio::net::TcpListener::bind("127.0.0.2:2222").await.unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    let d = dispatch("T1021.004-PROTO", Role::Victim, serde_json::json!({}), None);
    let none = Confirmation::default();
    VoltronClient::execute_technique_mode(d, tx, false, false, VICTIM.parse().ok(), None, none).await.unwrap();
    let first = rx.recv().await;
    let Some(OutboundMessage::Request(r)) = first else { panic!("no message") };
    assert_eq!(r.method, "technique.result", "it said it listens");
    let result: TechniqueResultParams = serde_json::from_value(r.params.unwrap()).unwrap();
    let e = result.error.unwrap();
    assert!(e.contains("could not listen on 127.0.0.2:2222"), "{e}");
}

#[tokio::test]
async fn an_attacker_says_whom_it_did_not_test() {
    // A dry run of each attacker with a victim named: the lateral ones aim
    // at the victim, T1021.001 (no peer half) says the victim was not
    // contacted.
    for (id, port, wanted) in [
        ("T1021.004-PROTO", 2222, "connect to the victim's port 2222"),
        (
            "T1021.005",
            5901,
            "an RFB session to the victim at 127.0.0.2:5901 once its device confirms the connection; no viewer is started",
        ),
        ("T1021.001", 3389, "the Voltron victim 127.0.0.2 was not contacted: T1021.001 has no peer half"),
    ] {
        let (tx, mut rx) = mpsc::channel(8);
        let d = dispatch(id, Role::Attacker, serde_json::json!({}), Some(port));
        VoltronClient::execute_technique_mode(d, tx, false, true, None, None, Confirmation::default()).await.unwrap();
        let r: TechniqueResultParams =
            serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
        let message = r.telemetry["message"].as_str().unwrap();
        assert!(message.contains(wanted), "{id}: {message}");
    }
}
