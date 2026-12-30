// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A victim whose port leads somewhere else (a DNAT rule on it, on the
//! attacker or on the path): its device listens at the dispatched address
//! all the same, and the attacker's connection goes past it to whatever is
//! behind the rule.  A test cannot make such a rule, so a decoy stands at an
//! address of its own, on the device's port, and the attacker is dispatched
//! there: it must get a connection and not a byte.  Both ends run through
//! `execute_technique_mode`, as in ics_flow_tests.rs.

use super::ics_flow_tests::{dispatch, next, wire, ATTACKER, VICTIM};
use super::*;
use crate::safety::ics_device::{DeviceReport, PORTS_IN_USE};
use crate::safety::ics_target::AttackRecord;
use crate::voltron::flow::{decide, service_port, IcsDispatch, Verdict};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Where the port leads.
pub(super) const ELSEWHERE: &str = "127.0.0.4";
/// The attacker's wait here: nobody confirms, and 10 s teach no more.
pub(super) const SOON: Duration = Duration::from_millis(400);

/// What stands behind the forwarded port: it says `greeting`, as a service
/// that speaks first does, and keeps what it reads until its connection is
/// closed; and where that came from.  One connection: a second (a viewer
/// started at the victim) fails.
async fn decoy(at: SocketAddr, greeting: &'static [u8]) -> JoinHandle<(SocketAddr, Vec<u8>)> {
    let listener = TcpListener::bind(at).await.unwrap();
    tokio::spawn(async move {
        let (mut stream, from) = listener.accept().await.unwrap();
        stream.write_all(greeting).await.unwrap();
        let mut got = Vec::new();
        let closed = stream.read_to_end(&mut got).await;
        // A greeting nobody read makes the close a reset.
        assert!(closed.is_ok() || !greeting.is_empty(), "{closed:?}");
        let again = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
        assert!(again.is_err(), "a second connection");
        (from, got)
    })
}

/// A dispatch of `id` whose victim's device listens, for the attacker the
/// hive sees at `attacker_ip`.
pub(super) struct Listens {
    id: &'static str,
    attacker_ip: &'static str,
    dir: tempfile::TempDir,
    victim: JoinHandle<Result<(), VoltronError>>,
    stop: watch::Sender<Option<String>>,
    pub(super) rx: mpsc::Receiver<OutboundMessage>,
    pub(super) listen: SocketAddr,
}

impl Listens {
    pub(super) async fn new(id: &'static str, attacker_ip: &'static str) -> Listens {
        let dir = tempfile::tempdir().unwrap();
        let (stop, stopped) = watch::channel(None);
        let (tx, mut rx) = mpsc::channel(64);
        let mut to_victim = dispatch(id, Role::Victim, Self::log(&dir, "victim"), None);
        to_victim.attacker_info.as_mut().unwrap().ip = attacker_ip.into();
        let victim = tokio::spawn(VoltronClient::execute_technique_mode(
            to_victim,
            tx,
            false,
            false,
            VICTIM.parse().ok(),
            Some(stopped),
            Confirmation::default(),
        ));
        let ready: TechniqueReadyParams =
            serde_json::from_value(next(&mut rx, "technique.ready").await.params.unwrap()).unwrap();
        let listen = ready.listen.parse().unwrap();
        Listens { id, attacker_ip, dir, victim, stop, rx, listen }
    }

    fn log(dir: &tempfile::TempDir, end: &str) -> serde_json::Value {
        serde_json::json!({ "log_file": dir.path().join(format!("{end}.log")) })
    }

    /// The attacker, at the device's port of `ip`: its result, and its
    /// record, which says from where it connected and that it sent no request.
    pub(super) async fn attacked(&self, ip: &str, confirmation: Confirmation) -> (TechniqueResultParams, AttackRecord) {
        let (id, port) = (self.id, self.listen.port());
        let mut to_attacker = dispatch(id, Role::Attacker, Self::log(&self.dir, "attacker"), Some(port));
        to_attacker.target_info.as_mut().unwrap().ip = ip.into();
        let (tx, mut rx) = mpsc::channel(64);
        VoltronClient::execute_technique_mode(to_attacker, tx, false, false, ATTACKER.parse().ok(), None, confirmation)
            .await
            .unwrap();
        let result: TechniqueResultParams =
            serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
        assert!(matches!(result.status, ExecutionStatus::Failed), "{id}: {result:?}");
        let record = result.telemetry.get("ics").or(result.telemetry.get("attack")).unwrap();
        let record: AttackRecord = serde_json::from_value(record.clone()).unwrap();
        // With no address it reached: a hive of 1.10.0 waits for the victim
        // of an attacker that has one.
        assert!(record.unconfirmed && record.remote.is_none() && record.requests == 0, "{id}: {record:?}");
        (result, record)
    }

    /// The hive's side of it, the attacker's result in and the victim's not.
    pub(super) fn followed(&self, victim_ip: &str, attacker: TechniqueResultParams) -> IcsDispatch {
        IcsDispatch {
            technique_id: attacker.technique_id.clone(),
            technique: self.id.into(),
            attack_id: self.id.into(),
            service_port: service_port(self.id).unwrap(),
            attacker: "attacker".into(),
            victim: "victim".into(),
            attacker_ip: self.attacker_ip.parse().unwrap(),
            victim_ip: victim_ip.parse().unwrap(),
            port: Some(self.listen.port()),
            listen: Some(SocketAddr::new(victim_ip.parse().unwrap(), self.listen.port()).to_string()),
            more_listen: vec![],
            attacker_request: None,
            accepted: None,
            more_accepted: vec![],
            attacker_result: Some(attacker),
            victim_result: None,
        }
    }

    /// Stopped with the verdict, as the hive does: the result of a victim
    /// whose device has said of no connection that it accepted it.
    pub(super) async fn stopped(mut self, why: &str) -> TechniqueResultParams {
        self.stop.send_replace(Some(format!("{}: {why}", Verdict::NotProven.label())));
        let id = self.id;
        let result = async {
            loop {
                match self.rx.recv().await {
                    Some(OutboundMessage::Request(r)) if r.method == "technique.result" => return r,
                    Some(OutboundMessage::Request(r)) => assert_ne!(r.method, METHOD_ACCEPTED, "{id}"),
                    Some(_) => {}
                    None => panic!("{id}: no result"),
                }
            }
        };
        let result = tokio::time::timeout(Duration::from_secs(5), result).await;
        let result = result.expect("the device is still there").params.unwrap();
        self.victim.await.unwrap().unwrap();
        assert!(tokio::net::TcpStream::connect(self.listen).await.is_err(), "{id}: still listening");
        serde_json::from_value(result).unwrap()
    }
}

/// `id` with a victim whose device listens, and whose port leads to a decoy.
pub(super) async fn nothing_goes_elsewhere(id: &'static str, greeting: &'static [u8]) {
    let device = Listens::new(id, ATTACKER).await;
    let at = SocketAddr::new(ELSEWHERE.parse().unwrap(), device.listen.port());
    let decoy = decoy(at, greeting).await;
    let (_tell, confirmation) = confirmation_of(Role::Attacker);
    let (attacker, record) = device.attacked(ELSEWHERE, confirmation.waiting(SOON)).await;

    let (from, got) = tokio::time::timeout(Duration::from_secs(10), decoy).await.expect("never closed").unwrap();
    assert!(got.is_empty(), "{id}: {} byte(s) went to {at}: {got:02x?}", got.len());
    assert_eq!(record.local, Some(from.to_string()), "{id}");
    let said = attacker.error.as_deref().unwrap();
    for wanted in [
        &format!("NO REQUEST WAS SENT to {at}: ") as &str,
        "the victim's device did not confirm within ",
        "the port leads somewhere else than the victim's device: check the NAT rules",
        "on the victim, on the attacker and on the path between them",
    ] {
        assert!(said.contains(wanted), "{id}: no {wanted:?} in {said}");
    }

    // The verdict, with no word from the victim: its device is still there,
    // and the hive stops it now.
    let mut d = device.followed(ELSEWHERE, attacker);
    let (verdict, why) = decide(&d, false).expect("the victim's report is not awaited");
    assert!(verdict == Verdict::NotProven && why.starts_with("the attacker sent no request: "), "{id}: {why}");
    assert!(why.contains("check the NAT rules"), "{id}: {why}");
    assert!(!device.victim.is_finished(), "{id}: the device ended by itself");
    let result = device.stopped(&why).await;
    let report: DeviceReport = serde_json::from_value(result.telemetry["device"].clone()).unwrap();
    assert!(report.peer.is_none() && report.requests == 0, "{id}: {report:?}");
    assert!(report.ended.starts_with("stopped by the hive (NOT PROVEN: "), "{id}: {}", report.ended);
    d.victim_result = Some(result);
    assert_eq!(decide(&d, false).unwrap().0, Verdict::NotProven, "{id}");
}

#[tokio::test]
async fn no_ics_state_change_goes_where_the_victims_port_leads() {
    let _ports = PORTS_IN_USE.lock().await;
    nothing_goes_elsewhere("T0858-S7", b"").await;
    nothing_goes_elsewhere("T0836-MODBUS", b"").await;
}

#[tokio::test]
async fn no_lateral_session_goes_where_the_victims_port_leads() {
    let _ports = PORTS_IN_USE.lock().await;
    // The servers speak first: one that does is answered nothing either.
    for (id, greeting) in [
        ("T1021.004-PROTO", &b"SSH-2.0-SignalBench_SSH_1.0\r\n"[..]),
        ("T1021.005-PROTO", &b"RFB 003.008\n"[..]),
        ("T1021.005", &b"RFB 003.008\n"[..]),
    ] {
        nothing_goes_elsewhere(id, b"").await;
        nothing_goes_elsewhere(id, greeting).await;
    }
}

/// An attacker that reaches the victim from another address than the one the
/// hive sees it at (a second interface, source NAT) is refused by the device:
/// no port leads elsewhere, and both ends say what it was.
#[tokio::test]
async fn an_attacker_from_another_address_is_not_only_sent_after_the_nat_rules() {
    let _ports = PORTS_IN_USE.lock().await;
    for id in ["T0858-S7", "T1021.004-PROTO"] {
        let device = Listens::new(id, "127.0.0.3").await;
        let (_tell, confirmation) = confirmation_of(Role::Attacker);
        let (attacker, record) = device.attacked(VICTIM, confirmation.waiting(SOON)).await;
        let mut d = device.followed(VICTIM, attacker);
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::NotProven, "{id}: {why}");
        let refused = "the device refused it, as it came from another address than the one the server sees the attacker at";
        assert!(why.contains(refused) && why.contains("the victim's report lists what its device refused"), "{id}: {why}");
        d.victim_result = Some(device.stopped(&why).await);
        let (verdict, why) = decide(&d, false).unwrap();
        let from = record.local.unwrap();
        assert!(from.starts_with("127.0.0.1:"), "{id}: {from}");
        assert!(verdict == Verdict::NotProven && why.contains(&format!("refused 1: {from} (not the attacker's address)")), "{id}: {why}");
    }
}

/// The device accepted the attacker, and the word of that did not reach it in
/// time: refused all the same, and not said to be a port that leads elsewhere.
#[tokio::test]
async fn a_word_that_comes_too_late_is_not_called_a_forward() {
    let _ports = PORTS_IN_USE.lock().await;
    for id in ["T0858-S7", "T1021.005-PROTO"] {
        let mut device = Listens::new(id, ATTACKER).await;
        let (_tell, confirmation) = confirmation_of(Role::Attacker);
        let (attacker, _) = device.attacked(VICTIM, confirmation.waiting(SOON)).await;
        let said: TechniqueAcceptedParams =
            serde_json::from_value(next(&mut device.rx, METHOD_ACCEPTED).await.params.unwrap()).unwrap();
        let seen: TechniqueResultParams =
            serde_json::from_value(next(&mut device.rx, "technique.result").await.params.unwrap()).unwrap();
        let wanted = format!(
            "the attacker sent no request: the victim's device accepted its connection ({} on {}), but the attacker did \
             not hear of that within 10 s (a client had lost its connection to the server?): run it again",
            said.peer, said.listen
        );
        // The hive has the victim's word, or its report alone (its client was
        // the one away, and keeps no word of a device that has ended).
        for (accepted, victim_result) in [(Some(said), None), (None, Some(seen))] {
            let d = IcsDispatch { accepted, victim_result, ..device.followed(VICTIM, attacker.clone()) };
            let (verdict, why) = decide(&d, false).unwrap();
            assert!(verdict == Verdict::NotProven && why.starts_with(&wanted), "{id}: {why}");
            assert!(!why.contains("NAT rules"), "{id}: {why}");
        }
    }
}

/// The hive's word reaches the attacker's run of its dispatch, and no other;
/// its first, whatever comes later.
#[tokio::test]
async fn the_word_goes_to_the_dispatchs_attacker_only_and_once() {
    let running: Running = Arc::new(Mutex::new(HashMap::new()));
    let mut heard = HashMap::new();
    for (id, role) in [("t-1", Role::Attacker), ("t-1", Role::Victim), ("t-2", Role::Attacker)] {
        let (tell, hears) = watch::channel(Words::default());
        heard.insert((id, role), hears);
        let task = || RunningTechnique {
            handle: tokio::spawn(std::future::pending::<()>()),
            stop: None,
            accepted: Some(tell),
            record: None,
        };
        assert!(start_technique(&running, (id.to_string(), role), task).await);
    }
    let (tx, _rx) = mpsc::channel(8);
    let tell = |id: &str, peer: &str| {
        let params = serde_json::json!({"technique_id": id, "role": "Victim", "peer": peer, "listen": "10.0.0.2:102"});
        VoltronClient::handle_request(wire(METHOD_ACCEPTED, params), &tx, &running, false, None)
    };
    tell("t-3", "10.0.0.1:40000").await.unwrap();
    assert!(tell("t-1", "10.0.0.1").await.is_err(), "no port");
    assert!(heard.values().all(|h| h.borrow().first().is_none()));
    tell("t-1", "10.0.0.1:40001").await.unwrap();
    tell("t-1", "10.0.0.1:40002").await.unwrap();
    let first = Accepted::parse("10.0.0.1:40001", "10.0.0.2:102");
    assert_eq!(heard[&("t-1", Role::Attacker)].borrow().first(), first);
    for other in [("t-1", Role::Victim), ("t-2", Role::Attacker)] {
        assert!(heard[&other].borrow().first().is_none(), "{other:?}");
    }
    // What the client runs for a victim waits for none, and an attacker does.
    assert!(confirmation_of(Role::Victim).0.is_none() && confirmation_of(Role::Attacker).0.is_some());
}
