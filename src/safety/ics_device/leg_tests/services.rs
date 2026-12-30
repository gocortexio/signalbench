// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The services' techniques (service_flows.rs) on the bench: their bytes
//! against ot_lab.py's, what they say, and what they say when something is
//! blocked, lost or another's.

use super::*;
use crate::techniques::ics::service_flows::{ServiceFlow, ServiceOp};

const fn flow(op: ServiceOp) -> ServiceFlow {
    ServiceFlow { op }
}

/// A run over the devices with nothing in the way: what it did and what it
/// came to, without the target, and its log.
async fn whole(op: ServiceOp) -> (Vec<String>, String, String) {
    let (result, events, log) = on_the_bench(&flow(op), &[]).await;
    assert!(result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    let at = result.message.find(&format!(": {}", first_part(op))).expect("the first part") + 2;
    (events, result.message[at..].to_string(), log)
}

fn first_part(op: ServiceOp) -> &'static str {
    match op {
        ServiceOp::TriStation | ServiceOp::Triton => "controller: ",
        ServiceOp::WebPages => "Rockwell pages: ",
        ServiceOp::DefaultLogins => "FTP: ",
        ServiceOp::Mqtt | ServiceOp::Iocontrol => "broker: ",
    }
}

fn sent(events: &[String]) -> Vec<Vec<u8>> {
    events.iter().filter_map(|e| e.split_once(" send ")).map(|(_, bytes)| hex::decode(bytes).unwrap()).collect()
}

fn lost(ends: &[&str]) -> Bench {
    Bench { lost: ends.iter().map(|e| e.to_string()).collect(), ..Bench::default() }
}

/// What `op` says when its connections are told `says`, in hex.
async fn told(op: ServiceOp, says: &[(u32, &str)]) -> String {
    let says = says.iter().map(|(n, hex)| (*n, hex::decode(hex.replace(' ', "")).unwrap())).collect();
    run_on(&flow(op), Bench { says, says_and_closes: true, ..Bench::default() }).await.0.message
}

/// IOCONTROL's client number, in two parts as in service_flows.rs.
fn published_number() -> String {
    ["855958ce-6483-", "4953-8c18-3f9625d88c27"].concat()
}

const LOST: &str = "ICS read timed out (a blocking firewall looks the same)";
const HALT: &str = "1508000031000a005db2";

/// The attack and the protocol's own item send the same: over the device a
/// Voltron victim is, and over ot_lab.py's own server.
#[tokio::test]
async fn the_tristation_items_are_the_references_byte_for_byte() {
    for op in [ServiceOp::Triton, ServiceOp::TriStation] {
        let (events, message, log) = whole(op).await;
        assert_eq!(events, ot_lab("triton"));
        assert_eq!(
            message,
            "controller: project SIGNALBENCH_SIS1, status read; attached, chassis status read; a download change \
             started, plain text allocated, the change ended; the program halted and run, each answered"
        );
        assert!(log.contains("C->S TriStation 0x37 allocate program (plain text) (49 bytes) 05002b00"), "{log}");
        let (events, result) = against_ot_lab(&flow(op), &[("triton", "1")]).await;
        assert_eq!(events, ot_lab("triton"));
        assert!(result.success && result.message.contains(": controller: project OTLAB-TEST, status read; "), "{}", result.message);
    }
}

/// Everything the device answers is what ot_lab.py's server did, apart from
/// the project's name.
#[test]
fn the_safety_controller_answers_as_ot_labs_server_does() {
    let named = |answer: &[u8]| answer.len() > 100;
    let mut device = tristation::Tricon::new();
    let of = |fixture| rows(fixture).filter(|row| row[0] == "triton" && row[3] == "send").map(|row| hex::decode(row[4]).unwrap());
    let answers: Vec<Vec<u8>> = of(OT_LAB_ANSWERS).collect();
    assert_eq!(answers.len(), 10);
    for (request, wanted) in of(OT_LAB).zip(answers) {
        assert_eq!(device.cut(&request), Ok(Some(request.len())));
        let got = device.answer(&request).out.concat();
        if named(&wanted) {
            assert_eq!(got.len(), wanted.len());
            // Type, length, code and number; the status up to the name, and after it.
            assert_eq!((&got[..10], &got[14..80]), (&wanted[..10], &wanted[14..80]));
            assert!(got[80..].starts_with(b"SIGNALBENCH_SIS1\0") && wanted[80..].starts_with(b"OTLAB-TEST\0"));
            assert_eq!(got[96..190], wanted[96..190]);
        } else {
            assert_eq!(got, wanted);
        }
        // One bit wrong, a cut one, or one with more after it: silence.
        for wrong in [[&request[..5], &[request[5] ^ 1], &request[6..]].concat(), request[..request.len() - 1].to_vec(), [&request[..], b"x"].concat()] {
            assert!(device.cut(&wrong).is_err(), "{}", hex::encode(wrong));
        }
    }
}

/// UDP goes to a Voltron peer or nowhere: with none, no socket is opened, and
/// it says what to name; and nothing gets the sinkhole's name past it.
#[tokio::test]
async fn the_tristation_items_go_to_no_sinkhole() {
    for op in [ServiceOp::Triton, ServiceOp::TriStation] {
        let spec = flow(op).spec();
        assert!(spec.voltron_only() && spec.info().voltron_only);
        for host in [None, Some("sinkhole.signalbench.sigre.xyz"), Some("192.0.2.2")] {
            for dry_run in [true, false] {
                let mut config = TechniqueConfig::default();
                if let Some(host) = host {
                    config.parameters.insert("target_host".into(), host.into());
                }
                let never = |_| -> Bench { panic!("authorized") };
                let why = run_flow(&flow(op), &config, dry_run, never).await.unwrap_err();
                assert!(why.contains("TriStation (UDP 1502) goes only to a Voltron peer, never to the sinkhole"), "{why}");
            }
        }
    }
    for op in [ServiceOp::WebPages, ServiceOp::DefaultLogins, ServiceOp::Mqtt, ServiceOp::Iocontrol] {
        assert!(!flow(op).spec().voltron_only());
    }
}

/// A datagram is lost now and then: it is sent again; a late or doubled
/// answer is no answer to the next.  The protocol's own item runs the program
/// again if it may be halted; the attack does not.
#[tokio::test]
async fn a_lost_or_late_tristation_answer() {
    // Each of the reference's answers twice.
    let twice: String = rows(OT_LAB_ANSWERS).filter(|row| row[0] == "triton").map(|row| row[4].repeat(2)).collect();
    let says = [(1, hex::decode(twice).unwrap())].into_iter().collect();
    let (result, events, _) = run_on(&flow(ServiceOp::Triton), Bench { says, ..Bench::default() }).await;
    assert!(result.success && !result.message.contains("NOT"), "{}", result.message);
    assert_eq!(events, ot_lab("triton"));

    let halt = format!("NOT DONE: controller: no answer to TriStation 0x15 halt program: {LOST}");
    let (result, events, _) = run_on(&flow(ServiceOp::TriStation), lost(&[HALT])).await;
    assert!(!result.success && result.message.ends_with(&halt), "{}", result.message);
    let functions: Vec<u8> = sent(&events)[1..].iter().map(|b| b[6]).collect();
    assert_eq!(functions, [0x13, 0x0D, 0x18, 0x01, 0x37, 0x0B, 0x13, 0x15, 0x15, 0x15, 0x14]);
    // Neither answered: 9 is the number of the command that runs it.
    let (result, ..) = run_on(&flow(ServiceOp::TriStation), lost(&[HALT, "1409000031000a008cbe"])).await;
    let left = format!("{halt}; NOT put back: the control program, which may be halted");
    assert!(result.message.ends_with(&left), "{}", result.message);
    let (result, events, _) = run_on(&flow(ServiceOp::Triton), lost(&[HALT])).await;
    assert!(result.message.ends_with(&halt), "{}", result.message);
    assert_eq!(sent(&events).last().unwrap()[6], 0x15);

    // Nothing at all comes: a blocked path.
    let (result, events, _) = run_on(&flow(ServiceOp::Triton), lost(&["0100000001fc"])).await;
    let nothing = format!(": 0 of 1 parts done; NOT DONE: controller: no answer to TriStation connection request: {LOST}");
    assert!(!result.success && result.message.ends_with(&nothing), "{}", result.message);
    assert_eq!(sent(&events).len(), 3);
}

#[tokio::test]
async fn a_wrong_tristation_answer_is_not_an_answer() {
    const CONNECTED: &str = "0200000001b8";
    for (says, wanted) in [
        ("0200000001b9", "TriStation connection request: an answer with a wrong checksum: 0200000001b9"),
        ("485454502f312e31", "TriStation connection request: the answer is not TriStation's: 48545450"),
        // Another command's code, and no name.
        (
            &format!("{CONNECTED} 05000a0001006a01000080000a00c396"),
            "TriStation 0x13 get control program status: ",
        ),
    ] {
        let message = told(ServiceOp::Triton, &[(1, says)]).await;
        assert!(message.contains(": 0 of 1 parts done; NOT DONE: controller: ") && message.contains(wanted), "{message}");
    }
}

/// The pages, each byte ot_lab.py's but the Host.
#[tokio::test]
async fn the_web_pages_are_the_references_with_our_own_names() {
    let (events, message, log) = whole(ServiceOp::WebPages).await;
    let numbers: Vec<String> = (1..=23).map(|n: u32| n.to_string()).collect();
    let pages: Vec<(&str, &str)> = numbers.iter().map(|n| ("plc-web", n.as_str())).collect();
    let bare = hex::encode("\r\nHost: sinkhole.signalbench.sigre.xyz\r\n");
    let named = |n: usize| match n {
        1..=16 => "rockwell",
        17..=21 => "sel-relay",
        _ => "s7web",
    };
    let wanted: Vec<String> = reference(&pages)
        .iter()
        .map(|e| {
            let n = e.split(' ').next().unwrap().parse().unwrap();
            assert_eq!(e.contains(&bare), e.contains(" send "), "{e}");
            e.replace(&bare, &hex::encode(format!("\r\nHost: {}.signalbench.sigre.xyz\r\n", named(n))))
        })
        .collect();
    assert_eq!(events, wanted);
    assert_eq!(
        message,
        "Rockwell pages: 16 of 16 pages answered: 16 with 200 OK; SEL pages: 5 of 5 pages answered: 4 with 200 OK, 1 \
         with 302 Moved Temporarily; Siemens pages: 2 of 2 pages answered: 1 with 200 OK, 1 with 404 Not Found"
    );
    assert!(log.contains("-- connection 23 (HTTP)"), "{log}");
}

/// A page that is stopped or another's stops no other; a connection that is
/// not made stops its product's.
#[tokio::test]
async fn a_blocked_web_page_is_named_and_the_rest_are_read() {
    let block = hex::encode("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 7\r\n\r\nblocked");
    let cut = hex::encode("HTTP/1.1 200 OK\r\nContent-Length: 70\r\n\r\nTCP Statistics");
    let says = [(1, cut.as_str()), (2, &block), (3, ""), (4, "00")];
    let says = says.iter().map(|(n, hex)| (*n, hex::decode(hex).unwrap())).collect();
    let (result, events, _) = run_on(&flow(ServiceOp::WebPages), Bench { says, says_and_closes: true, dead: vec![19], ..Bench::default() }).await;
    let message = result.message;
    assert!(result.success && message.starts_with("[PARTIAL] ") && message.contains(": 1 of 3 parts done: Siemens pages: 2 of 2"), "{message}");
    for wanted in [
        "NOT DONE: Rockwell pages: 12 of 16 pages answered: 12 with 200 OK; NOT /rokform/advancedDiags?pagereq=tcp: \
         HTTP/1.1 200 OK: 14 bytes of the 70 it says it has; /rokform/advancedDiags?pagereq=udp: another server than \
         ours answered: 503 Service Unavailable; /rokform/advancedDiags?pagereq=iproute: the connection was closed \
         without an answer (a blocking firewall looks the same); /rokform/advancedDiags?pagereq=genmem: the answer is \
         not HTTP: 00; ",
        "SEL pages: 2 of 5 pages answered: 1 with 200 OK, 1 with 302 Moved Temporarily; NOT /errors/err401.sel?username=otlab and \
         what comes after it: ICS connection to the bench failed: connection refused (a blocking firewall looks the same)",
    ] {
        assert!(message.contains(wanted), "{wanted}\n{message}");
    }
    assert_eq!(events.iter().filter(|e| e.ends_with(" open")).count(), 21);
    // None at all.
    let (result, events, _) = on_the_bench(&flow(ServiceOp::WebPages), &[1, 2, 3]).await;
    assert!(!result.success && result.message.contains(": 0 of 3 parts done; NOT DONE: Rockwell pages: /rokform/"), "{}", result.message);
    assert_eq!(events.len(), 3);
}

/// A server's own text -- a status line, an order -- is shown in the result
/// and in the log with its control characters written out: on root's terminal
/// they would move the cursor and write over what stands there.
#[tokio::test]
async fn no_control_character_of_a_servers_reaches_the_result_or_the_log() {
    let answer = |status: &str, body: &str| format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    let (path, wanted) = ("/rokform/advancedDiags?pagereq=tcp", "TCP Statistics");
    let push = format!("{}/push", published_number());
    let order = |text: &str| [&[0x30, (2 + push.len() + text.len()) as u8, 0, push.len() as u8], push.as_bytes(), text.as_bytes()].concat();
    let orders = [vec![0x20, 2, 0, 0, 0x90, 3, 0, 1, 0], order("8;\x1b[2J\rok"), order("8;\u{9b}2J"), vec![0xD0, 0]].concat();
    let shown = "orders 8;\\u{1b}[2J\\rok and 8;\\u{9b}2J received";
    for (op, says, wanted) in [
        // One that has what the page has, one that has not, one cut short.
        (ServiceOp::WebPages, answer("200 \x1b[2JOK", wanted).into_bytes(), "1 with 200 \\u{1b}[2JOK".to_string()),
        (ServiceOp::WebPages, answer("503 \x1b[2J", "x").into_bytes(), format!("{path}: another server than ours answered: 503 \\u{{1b}}[2J")),
        (ServiceOp::WebPages, b"HTTP/1.1 200 \x07\r\nContent-Length: 9\r\n\r\nx".to_vec(), format!("{path}: HTTP/1.1 200 \\u{{7}}: 1 bytes of the 9")),
        (ServiceOp::Iocontrol, orders, shown.to_string()),
    ] {
        let bench = Bench { says: [(1, says)].into_iter().collect(), says_and_closes: true, ..Bench::default() };
        let (result, _, log) = run_on(&flow(op), bench).await;
        assert!(result.message.contains(&wanted), "{wanted}: {}", result.message);
        for text in [&result.message, &log] {
            assert!(!text.contains(|c: char| c.is_control() && c != '\n'), "{text:?}");
        }
    }
    // The tunnel's, of Industroyer's proxy.
    let says = [(3, b"HTTP/1.1 403 \x1b[2J\r\n\r\n".to_vec())].into_iter().collect();
    let (result, _, log) = run_on(&GridFlow { op: GridOp::Industroyer }, Bench { says, ..Bench::default() }).await;
    assert!(result.message.contains("was answered with \"HTTP/1.1 403 \\u{1b}[2J\""), "{}", result.message);
    assert!(log.contains("S->C HTTP/1.1 403 \\u{1b}[2J (") && !log.contains('\x1b'), "{log:?}");
}

#[tokio::test]
async fn the_sel_logins_are_the_references_byte_for_byte() {
    let (events, message, _) = whole(ServiceOp::DefaultLogins).await;
    assert_eq!(events, reference(&[("plc-web", "24"), ("plc-web", "25")]));
    assert_eq!(
        message,
        "FTP: \"220 SEL-2701 FTP server ready.\"; FTPUSER and ACC logged in with their default passwords; 3 files asked \
         for and 2 offered, answered \"425 Can't open data connection.\"; Telnet: \"COMMUNICATIONS PROCESSOR-S/N \
         2004187051 Date: 12/24/26 Time: 10:20:30\"; access level 1 (ACC) and calibration access (CAL) given"
    );
    // One stops, the other goes on.
    let (result, ..) = on_the_bench(&flow(ServiceOp::DefaultLogins), &[1]).await;
    assert!(result.message.contains(": 1 of 2 parts done: Telnet: ") && result.message.contains("; NOT DONE: FTP: ICS connection"), "{}", result.message);
    let refuses: String = ["220 x", "331 x", "530 Login incorrect.", "331 x", "230 x", "331 x", "250 x"]
        .iter()
        .chain(&["550 x"; 5])
        .chain(&["221 x"])
        .map(|line| hex::encode(format!("{line}\r\n")))
        .collect();
    for (says, wanted) in [
        ((1, hex::encode("SSH-2.0-OpenSSH_9.6\r\n")), "NOT DONE: FTP: the greeting is not an FTP server's: \"SSH-2.0-OpenSSH_9.6\""),
        ((1, refuses), "NOT DONE: FTP: every line answered, but a default password was refused: \"530 Login incorrect.\""),
        ((2, hex::encode("login: \r\nLogin incorrect\r\n")), "NOT DONE: Telnet: calibration access was not given, "),
        ((2, String::new()), "NOT DONE: Telnet: no greeting: "),
    ] {
        let message = told(ServiceOp::DefaultLogins, &[(says.0, &says.1)]).await;
        assert!(message.starts_with("[PARTIAL] ") && message.contains(wanted), "{message}");
    }
}

/// The malware's connection, whole; and the one ot_lab.py looks at its server
/// with, which the protocol's own item begins with.
#[tokio::test]
async fn the_mqtt_items_are_the_references_byte_for_byte() {
    let malware = [("iocontrol", "2")];
    let done = "broker: connected with the published client number, name and password; hello sent; orders 0 and 1 \
                received and answered with made-up text, nothing run";
    let (events, message, log) = whole(ServiceOp::Iocontrol).await;
    assert_eq!((&events, message.as_str()), (&reference(&malware), done));
    assert!(log.contains("(MITRE ATT&CK Enterprise)"), "{log}");
    let (events, result) = against_ot_lab(&flow(ServiceOp::Iocontrol), &malware).await;
    assert!(events == reference(&malware) && result.message.ends_with(done), "{}", result.message);

    let (events, message, _) = whole(ServiceOp::Mqtt).await;
    let mut wanted = reference(&[("iocontrol", "1")]);
    let close = wanted.pop().unwrap();
    assert_eq!(events[..wanted.len()], wanted);
    assert_eq!(events.last(), Some(&close));
    assert_eq!(
        sent(&events)[2..],
        [b"\x30\x2c\0\x10signalbench/testSignalBench T1071.005-MQTT".to_vec(), vec![0xC0, 0], vec![0xE0, 0]]
    );
    assert_eq!(
        message,
        "broker: connected as ot-lab-check; subscribed to ot-lab/check and received \"ok\"; published on \
         signalbench/test, then a ping answered"
    );
}

#[tokio::test]
async fn a_wrong_mqtt_answer_is_not_an_answer() {
    const CONNACK: &str = "20020000";
    for (says, wanted) in [
        ("20020005".to_string(), "MQTT CONNECT: refused with return code 5"),
        (hex::encode("HTTP/1.1 400 Bad Request\r\n\r\n"), "not an MQTT CONNACK: 4854"),
        (format!("{CONNACK} 9003000180"), "refused: 000180"),
        (format!("{CONNACK} 9003000100 30ffffff7f"), "not an MQTT PUBLISH: 30ffffff"),
        (format!("{CONNACK} 9003000100 30050003612f62"), "a message that is not on "),
    ] {
        for op in [ServiceOp::Mqtt, ServiceOp::Iocontrol] {
            let message = told(op, &[(1, &says)]).await;
            assert!(message.contains(": 0 of 1 parts done; NOT DONE: broker: ") && message.contains(wanted), "{wanted}: {message}");
        }
    }
    // An order is looked at and never run, whatever it is.
    let number = published_number();
    let order = |text: &str| format!("30{:02x}0029{}", 43 + text.len(), hex::encode(format!("{number}/push{text}")));
    let says = format!("{CONNACK} 9003000100 {} {} d000", order("touch /tmp/x"), order("8; reboot"));
    let message = told(ServiceOp::Iocontrol, &[(1, &says)]).await;
    assert!(message.ends_with("orders touch /tmp/x and 8; reboot received and answered with made-up text, nothing run"), "{message}");
}
