// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The malware check-ins from one SignalBench host to another, both ends
//! through `execute_technique_mode` as in ics_flow_tests.rs: what they send
//! the victim is, byte for byte and in the same order, what they send the
//! sinkhole; the victim's device answers it as the sinkhole does; and where
//! something on the path takes the connection, or answers in the device's
//! place, no request goes to it, or none with a published name.

use super::confirmation_tests::{nothing_goes_elsewhere, Listens, ELSEWHERE, SOON};
use super::ics_flow_tests::{dispatch, flow, next, proven, relay, ATTACKER, VICTIM};
use super::*;
use crate::safety::ics_device::{DeviceReport, PORTS_IN_USE};
use crate::safety::ics_target::{connections_of, AttackRecord, IcsService, MAX_CONNECTIONS};
use crate::voltron::flow::{decide, legs_of, Verdict};
use std::net::SocketAddr;
use std::sync::Mutex as StdMutex;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Each item, how many requests of its own it has, and how many with the
/// malware's published servers.
const ITEMS: [(&str, usize, usize); 9] = [
    ("T1071-IOC-HAVEX", 1, 1),
    ("T1071-IOC-STUXNET", 1, 2),
    ("T1071-IOC-BLACKENERGY", 6, 6),
    ("T1071-IOC-TELEBOTS", 3, 3),
    ("T1071-IOC-DRAGONFLY", 3, 3),
    ("T1071-IOC-VPNFILTER", 1, 2),
    ("T1071-IOC-VOLTTYPHOON", 2, 0),
    ("T1071-IOC-KAPEKA", 1, 1),
    ("T1071-IOC-HADES", 1, 1),
];

/// Every item's requests are those of the sinkhole path (what ot_lab.py
/// sends, of which the fixture is made), and the responder's answers.
const CHECK_INS: &str = include_str!("../../../tests/fixtures/sinkhole_checkins.txt");

/// The script `name` of the fixture: its request, and the answer.
fn exchange_of(name: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let row: Vec<&str> = CHECK_INS.lines().map(|l| l.split(' ').collect::<Vec<_>>()).find(|row| row[0] == name)?;
    Some((hex::decode(row[2]).unwrap(), hex::decode(row[3]).unwrap()))
}

/// What `id` is to send, in order, and what the sinkhole answers each with:
/// its own, the check request, and those with the published servers.
fn wanted(id: &str, own: usize, published: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let slug = id.strip_prefix("T1071-IOC-").unwrap().to_ascii_lowercase();
    let mut all: Vec<_> = (1..).map_while(|n| exchange_of(&format!("odd-{slug}-{n}"))).collect();
    assert_eq!(all.len(), own + published, "{id}");
    let ours = format!("\r\nHost: {slug}.t1071.signalbench.sigre.xyz\r\n");
    let address = format!("\r\nHost: {VICTIM}\r\n");
    for (n, (request, _)) in all.iter().enumerate() {
        // Volt Typhoon's second has the victim's address there
        let named = if (slug.as_str(), n) == ("volttyphoon", 1) { &address } else { &ours };
        assert_eq!(String::from_utf8_lossy(request).contains(named), n < own, "{id} {n}");
    }
    if published > 0 {
        all.insert(own, exchange_of("odd-guard").unwrap());
    }
    all
}

/// What stands where the victim's device should, at its address and port,
/// with the hive's word for each connection as if it were the device's own:
/// a device seen from inside, or a proxy that keeps both ends' addresses.
#[derive(Default)]
struct Seen {
    /// Each connection's request, and when it was accepted.
    got: Vec<(Instant, Vec<u8>)>,
    /// Bytes there before that connection was confirmed.
    early: usize,
}

/// The attacker's half of `id` at such a one, which answers a request with
/// what `answers` has for it: its result, its record, and what it was seen to
/// send.
async fn attacked(
    id: &str,
    answers: impl Fn(&[u8]) -> Vec<u8> + Send + 'static,
) -> (TechniqueResultParams, AttackRecord, Seen) {
    let at = SocketAddr::new(VICTIM.parse().unwrap(), IcsService::Http.fallback_port());
    let listener = TcpListener::bind(at).await.unwrap();
    let (tell, confirmation) = confirmation_of(Role::Attacker);
    let (tell, seen) = (tell.unwrap(), Arc::new(StdMutex::new(Seen::default())));
    let kept = seen.clone();
    let stands = tokio::spawn(async move {
        for number in 0..MAX_CONNECTIONS {
            let (mut stream, from) = listener.accept().await.unwrap();
            let accepted = Instant::now();
            let mut buf = vec![0u8; 8192];
            let early = tokio::time::timeout(Duration::from_millis(50), stream.peek(&mut buf)).await;
            kept.lock().unwrap().early += early.map_or(0, |n| n.unwrap());
            let word = Accepted::parse(&from.to_string(), &at.to_string()).unwrap();
            tell.send_modify(|words| assert!(words.hear(number, word)));
            let n = stream.read(&mut buf).await.unwrap();
            buf.truncate(n);
            let _ = stream.write_all(&answers(&buf)).await;
            kept.lock().unwrap().got.push((accepted, buf));
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let params = serde_json::json!({ "log_file": dir.path().join("attacker.log") });
    let (tx, mut rx) = mpsc::channel(64);
    let to_attacker = dispatch(id, Role::Attacker, params, Some(at.port()));
    VoltronClient::execute_technique_mode(to_attacker, tx, false, false, ATTACKER.parse().ok(), None, confirmation)
        .await
        .unwrap();
    stands.abort();
    assert!(stands.await.unwrap_err().is_cancelled(), "{id}: what stands there failed");
    let result: TechniqueResultParams =
        serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
    assert!(result.telemetry["ics"].is_null(), "{id} is no ICS technique: {}", result.telemetry);
    let record: AttackRecord = serde_json::from_value(result.telemetry["attack"].clone()).unwrap();
    let seen = std::mem::take(&mut *seen.lock().unwrap());
    (result, record, seen)
}

/// The sinkhole's answers, from the fixture.
fn as_the_sinkhole(id: &str, own: usize, published: usize) -> impl Fn(&[u8]) -> Vec<u8> + Send + 'static {
    let all = wanted(id, own, published);
    move |request| all.iter().find(|(asked, _)| asked == request).map(|(_, answer)| answer.clone()).unwrap_or_default()
}

/// All nine, at the victim's own device: proven.
#[tokio::test]
async fn every_check_in_against_the_voltron_device() {
    for (id, own, published) in ITEMS {
        let f = flow(id, &[]).await;
        let with = if published > 0 { format!("; with published names {published} of {published}") } else { String::new() };
        let to = format!(" to Voltron peer {}: {own} of {own} answered{with}", f.ready.listen);
        proven(id, &f, &[&to]);
        for not in ["not received", "not the ", "no answer", "none of"] {
            assert!(!f.message().contains(not), "{id}: {}", f.message());
        }
        let all = (own + published + usize::from(published > 0)) as u32;
        assert_eq!(connections_of(legs_of(id)), all, "{id}");
        assert_eq!((f.record.requests, f.record.replies, f.report.requests), (all, all, all), "{id}: {:?}", f.report);
        assert!(f.report.state_changes.is_empty() && f.record.state_changes.is_empty(), "{id}: {:?}", f.report);
    }
}

/// The bytes, their order and the second between them are the sinkhole
/// path's, and nothing is there before a connection is confirmed.
#[tokio::test]
async fn a_victim_is_sent_byte_for_byte_what_the_sinkhole_is() {
    let _ports = PORTS_IN_USE.lock().await;
    for (id, own, published) in ITEMS {
        let (result, record, seen) = attacked(id, as_the_sinkhole(id, own, published)).await;
        assert!(matches!(result.status, ExecutionStatus::Success), "{id}: {result:?}");
        let sent: Vec<&Vec<u8>> = seen.got.iter().map(|(_, request)| request).collect();
        let all = wanted(id, own, published);
        assert_eq!(sent, all.iter().map(|(request, _)| request).collect::<Vec<_>>(), "{id}");
        assert_eq!(seen.early, 0, "{id}: sent before the device's word");
        for two in seen.got.windows(2) {
            assert!(two[1].0 - two[0].0 >= Duration::from_millis(1000), "{id}: {:?} apart", two[1].0 - two[0].0);
        }
        assert!(record.answered && record.requests as usize == all.len(), "{id}: {record:?}");
    }
}

/// What the hive sends a victim whose port leads somewhere else: nothing.
#[tokio::test]
async fn no_check_in_goes_where_the_victims_port_leads() {
    let _ports = PORTS_IN_USE.lock().await;
    for (id, ..) in ITEMS {
        nothing_goes_elsewhere(id, b"").await;
    }
}

/// A proxy between the two that makes connections of its own, here to the
/// victim's device itself, which accepts and confirms them: they are not the
/// attacker's, so it sends nothing, whatever name would have gone in the Host
/// header.
#[tokio::test]
async fn no_check_in_goes_through_a_proxy_that_makes_its_own_connections() {
    let _ports = PORTS_IN_USE.lock().await;
    for (id, ..) in ITEMS {
        let mut device = Listens::new(id, ATTACKER).await;
        let listen = device.listen;
        let at = SocketAddr::new(ELSEWHERE.parse().unwrap(), listen.port());
        let listener = TcpListener::bind(at).await.unwrap();
        let between = tokio::spawn(async move {
            let (mut attacker, _) = listener.accept().await.unwrap();
            let mut victim = tokio::net::TcpStream::connect(listen).await.unwrap();
            let carried = tokio::io::copy_bidirectional(&mut attacker, &mut victim).await.unwrap();
            let again = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
            assert!(again.is_err(), "a second connection");
            (victim.local_addr().unwrap(), carried)
        });
        let (confirmation, rx) = relay(std::mem::replace(&mut device.rx, mpsc::channel(1).1));
        device.rx = rx;
        let (attacker, _) = device.attacked(ELSEWHERE, confirmation.waiting(SOON)).await;
        let said = attacker.error.as_deref().unwrap();
        assert!(said.contains(&format!("NO REQUEST WAS SENT to {at}: ")), "{id}: {said}");
        let (proxy, carried) = tokio::time::timeout(Duration::from_secs(10), between).await.unwrap().unwrap();
        assert_eq!(carried, (0, 0), "{id}: bytes through {proxy}");
        // The device did take the proxy's connection for the attacker's
        // (it comes from its address), and got nothing on it.
        let mut d = device.followed(ELSEWHERE, attacker);
        let result = device.stopped("the attacker is done").await;
        let report: DeviceReport = serde_json::from_value(result.telemetry["device"].clone()).unwrap();
        assert_eq!((report.peer.clone(), report.requests), (Some(proxy.to_string()), 0), "{id}: {report:?}");
        d.victim_result = Some(result);
        let (verdict, why) = decide(&d, false).unwrap();
        assert_eq!(verdict, Verdict::NotProven, "{id}: {why}");
    }
}

/// A proxy that keeps both ends' addresses and ports is not seen by the
/// confirmation, and may go by the Host header: the check request is the first
/// with a name that is not SignalBench's own, and without the device's page
/// for it no published name goes out.
#[tokio::test]
async fn a_proxy_that_answers_the_check_request_gets_no_published_name() {
    let _ports = PORTS_IN_USE.lock().await;
    let (guard, _) = exchange_of("odd-guard").unwrap();
    let no_such_host = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
    let (_, neutral) = exchange_of("odd-hades-1").unwrap();
    for (answer, why) in [
        (no_such_host, "got HTTP 502, not the device's 200 (a firewall's or proxy's own)"),
        (neutral, "got another page than the device's (a firewall's or proxy's own)"),
        (vec![], "got no answer: closed without an answer"),
    ] {
        for (id, own, published) in [ITEMS[1], ITEMS[7]] {
            let (check, answer, sinkhole) = (guard.clone(), answer.clone(), as_the_sinkhole(id, own, published));
            let (result, record, seen) =
                attacked(id, move |r| if r == check { answer.clone() } else { sinkhole(r) }).await;
            let sent: Vec<&Vec<u8>> = seen.got.iter().map(|(_, request)| request).collect();
            let all = wanted(id, own, published);
            assert_eq!(sent, all[..=own].iter().map(|(request, _)| request).collect::<Vec<_>>(), "{id}");
            assert_eq!(sent.last(), Some(&&guard), "{id}");
            let held = format!("; with published names none of {published} sent, so that none reaches the real server: ");
            let said = result.telemetry["message"].as_str().unwrap();
            assert!(said.contains(&held) && said.ends_with(why), "{id}: {said}");
            // The item's own were answered; the flow is not proven by that.
            assert!(!record.answered && record.legs[0].why.as_ref().unwrap().contains(why), "{id}: {record:?}");
        }
    }
}

/// The device's page in place of another, for each request in turn: what the
/// hive takes for an answered flow is every one with its own page.
#[tokio::test]
async fn one_answer_that_is_not_the_devices_leaves_the_flow_unproven() {
    let _ports = PORTS_IN_USE.lock().await;
    let (id, own, published) = ITEMS[7];
    for n in 0..own + published + 1 {
        let all = wanted(id, own, published);
        let (asked, sinkhole) = (all[n].0.clone(), as_the_sinkhole(id, own, published));
        let block = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 7\r\n\r\nblocked".to_vec();
        let (_, record, _) = attacked(id, move |r| if r == asked { block.clone() } else { sinkhole(r) }).await;
        assert!(!record.answered && record.legs.iter().all(|leg| !leg.answered), "{id} {n}: {record:?}");
        assert!(record.legs[0].why.as_ref().unwrap().contains("got HTTP 503"), "{id} {n}: {record:?}");
    }
}

/// Nothing at the victim's port, as with a firewall that resets: said, with
/// no address reached.
#[tokio::test]
async fn a_blocked_check_in_says_so() {
    let _ports = PORTS_IN_USE.lock().await;
    let (_tell, confirmation) = confirmation_of(Role::Attacker);
    let dir = tempfile::tempdir().unwrap();
    let params = serde_json::json!({ "log_file": dir.path().join("attacker.log") });
    let (tx, mut rx) = mpsc::channel(64);
    let to_attacker = dispatch("T1071-IOC-STUXNET", Role::Attacker, params, Some(IcsService::Http.fallback_port()));
    VoltronClient::execute_technique_mode(to_attacker, tx, false, false, ATTACKER.parse().ok(), None, confirmation)
        .await
        .unwrap();
    let result: TechniqueResultParams =
        serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
    assert!(matches!(result.status, ExecutionStatus::Failed), "{result:?}");
    let said = result.error.as_deref().unwrap();
    assert!(said.contains(": 0 of 1 answered; no answer to Stuxnet check-in: no connection: "), "{said}");
    assert!(said.contains("(a blocking firewall looks like this)"), "{said}");
    let record: AttackRecord = serde_json::from_value(result.telemetry["attack"].clone()).unwrap();
    assert!(record.remote.is_none() && record.requests == 0 && !record.unconfirmed, "{record:?}");
}

/// Dry, each end says what it would do, and does nothing.
#[tokio::test]
async fn a_dry_run_names_the_victim_and_listens_nowhere() {
    for (id, own, published) in ITEMS {
        for role in [Role::Attacker, Role::Victim] {
            let (tx, mut rx) = mpsc::channel(64);
            let port = (role == Role::Attacker).then(|| IcsService::Http.fallback_port());
            VoltronClient::execute_technique_mode(
                dispatch(id, role, serde_json::json!({}), port),
                tx,
                false,
                true,
                VICTIM.parse().ok(),
                None,
                confirmation_of(role).1,
            )
            .await
            .unwrap();
            let result: TechniqueResultParams =
                serde_json::from_value(next(&mut rx, "technique.result").await.params.unwrap()).unwrap();
            assert!(matches!(result.status, ExecutionStatus::Success), "{id}: {result:?}");
            let said = result.telemetry["message"].as_str().unwrap();
            if role == Role::Victim {
                let all = own + published + usize::from(published > 0);
                let would = match all {
                    1 => format!("would answer as the sinkhole's web server on {VICTIM} port 80 (or 10080) for one connection from {ATTACKER}, "),
                    _ => format!("would answer on {VICTIM} as the sinkhole's web server on 80/tcp (or 10080) for {all} connection(s), from {ATTACKER} only, "),
                };
                assert!(said.contains(&would) && said.ends_with("nothing listened"), "{id}: {said}");
                continue;
            }
            let s = if own == 1 { "" } else { "s" };
            let start = format!("DRY RUN: Would send {own} HTTP request{s} to the Voltron peer {VICTIM}:10080: ");
            assert!(said.starts_with(&start), "{id}: {said}");
            assert!(said.ends_with("nothing is sent on a connection that the device has not confirmed"), "{id}: {said}");
            let then = format!("only if the device's own page answers it, {published} more to the device");
            assert_eq!(said.contains(&then), published > 0, "{id}: {said}");
        }
    }
}
