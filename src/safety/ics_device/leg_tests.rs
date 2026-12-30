// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The device with several connections, and the engines:
//!
//!   * every engine against the sinkhole responder's own answers
//!     (`replay`; tests/fixtures/sinkhole_*.txt, scripts/sinkhole-fixtures.py);
//!   * every technique of several connections over those engines with no
//!     network (`Bench`): the bytes it sends, in order, against ot_lab.py's
//!     (tests/fixtures/ot_lab_requests.txt), each decoded by the guard as what
//!     the technique calls it;
//!   * the network part: which connections are served, numbered, refused, and
//!     when it ends.

use super::engine::{datagram_session, stream_session, Answer, Engine, MAX_DATAGRAMS, MAX_MESSAGES};
use super::*;
use crate::config::TechniqueConfig;
use crate::safety::ics_target::{check_read, check_state_change, IcsRefusal, IcsTarget, VoltronPeer};
use crate::safety::run_record::{self, RunRecord};
use crate::techniques::ics::controller_flows::{ControllerFlow, ControllerOp};
use crate::techniques::ics::dnp3 as dnp3_client;
use crate::techniques::ics::flow::{run_flow, Flow, Line, Run, StopSign};
use crate::techniques::ics::grid_flows::{GridFlow, GridOp};
use crate::techniques::ics::iec104_flows::{Iec104Flow, Iec104Op};
use crate::techniques::ics::modbus_probes::{ModbusOp, ModbusProbe};
use crate::techniques::ics::s7_probes::{S7Op, S7Probe};
use crate::techniques::ics::service_flows::{ServiceFlow, ServiceOp};
use crate::techniques::ics::wire::{self, Kind, Probe, Spec, Wire};
use crate::techniques::ics::{modbus as mb, s7 as s7c};
use crate::techniques::{Matrix, SimulationResult};
use async_trait::async_trait;
use chrono::{DateTime, Local, TimeZone};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The controllers' techniques.
mod controllers;
/// The safety controller's, the web pages', the logins' and MQTT's.
mod services;

/// The clock scripts/sinkhole-fixtures.py gave the responder, and its draws.
const FIXED: f64 = 1798107630.25;
const DRAW: u32 = 0x07AA;

const OT_LAB: &str = include_str!("../../../tests/fixtures/ot_lab_requests.txt");
/// The malware check-ins', and what else their names are asked.
const CHECK_INS: &str = include_str!("../../../tests/fixtures/sinkhole_checkins.txt");
const OT_LAB_ANSWERS: &str = include_str!("../../../tests/fixtures/ot_lab_answers.txt");

fn rows(fixture: &'static str) -> impl Iterator<Item = Vec<&'static str>> {
    fixture.lines().filter(|l| !l.starts_with('#')).map(|l| l.split_whitespace().collect())
}

/// Every request of `fixture` to a new `engine` for each connection: what it
/// answers, all of it, is what the responder answered, and it closes where the
/// responder closed.  A row whose request is "-" is what it says first.
fn replay(fixture: &'static str, engine: impl Fn() -> Box<dyn Engine>) {
    let mut now = ("", "");
    let mut device = engine();
    let mut buf = Vec::new();
    let mut requests = 0;
    for row in rows(fixture) {
        let (script, number, request, wanted) = (row[0], row[1], row[2], row[3]);
        if now != (script, number) {
            (now, device, buf) = ((script, number), engine(), Vec::new());
        }
        let shown = format!("{script} {number}: {request}");
        if request == "-" {
            assert_eq!(hex::encode(device.greeting()), wanted, "{shown}");
            continue;
        }
        buf.extend(hex::decode(request).unwrap());
        let (mut out, mut closed) = (Vec::new(), None);
        while closed.is_none() {
            match device.cut(&buf) {
                Ok(Some(n)) => {
                    let message: Vec<u8> = buf.drain(..n).collect();
                    let answer = device.answer(&message);
                    out.extend(answer.out.concat());
                    closed = answer.close;
                }
                Ok(None) => break,
                Err(why) => closed = Some(why),
            }
        }
        assert_eq!(hex::encode(&out), wanted.trim_start_matches('-'), "{shown}");
        assert_eq!(closed.is_some(), row.get(4) == Some(&"closed"), "{shown}: {closed:?}");
        requests += 1;
    }
    assert!(requests > 20, "{requests} requests");
}

#[test]
fn the_iec_104_device_answers_as_the_sinkhole_does() {
    let rtu = || -> Box<dyn Engine> { Box::new(iec104::Rtu::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_iec104.txt"), rtu);
}

#[test]
fn the_iec_61850_device_answers_as_the_sinkhole_does() {
    let relay = || -> Box<dyn Engine> { Box::new(mms::Relay::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_mms.txt"), relay);
}

#[test]
fn the_dnp3_device_answers_as_the_sinkhole_does() {
    let rtu = || -> Box<dyn Engine> { Box::new(dnp3::Outstation::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_dnp3.txt"), rtu);
}

#[test]
fn the_proxy_answers_as_the_sinkhole_does() {
    let proxy = || -> Box<dyn Engine> { Box::new(proxy::Proxy::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_proxy.txt"), proxy);
}

#[test]
fn the_ethernet_ip_device_answers_as_the_sinkhole_does() {
    let controller = || -> Box<dyn Engine> { Box::new(enip::Controller::new(Clock::Fixed(FIXED), DRAW + 1)) };
    replay(include_str!("../../../tests/fixtures/sinkhole_enip.txt"), controller);
}

#[test]
fn the_pcom_device_answers_as_the_sinkhole_does() {
    let vision = || -> Box<dyn Engine> { Box::new(pcom::Vision::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_pcom.txt"), vision);
}

#[test]
fn the_mqtt_broker_answers_as_the_sinkhole_does() {
    replay(include_str!("../../../tests/fixtures/sinkhole_mqtt.txt"), || Box::new(mqtt::Broker::new()));
}

#[test]
fn the_sel_devices_logins_answer_as_the_sinkhole_does() {
    replay(include_str!("../../../tests/fixtures/sinkhole_ftp.txt"), || Box::new(sel::Ftp::new()));
    let terminal = || -> Box<dyn Engine> { Box::new(sel::Terminal::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_telnet.txt"), terminal);
}

#[test]
fn the_controllers_web_pages_are_the_sinkholes() {
    let site = || -> Box<dyn Engine> { Box::new(web::Site::new(Clock::Fixed(FIXED))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_web.txt"), site);
}

#[test]
fn the_malware_check_ins_answers_are_the_sinkholes() {
    let site = || -> Box<dyn Engine> { Box::new(web::Site::new(Clock::Fixed(FIXED))) };
    replay(CHECK_INS, site);
}

/// A request for a check-in's name that is no plain one is dropped, and one
/// for a name nobody knows gets the check request's site: its page, or a 404,
/// and nothing that was asked for.
#[test]
fn the_check_ins_names_take_plain_requests_only() {
    let asked = |request: &str| {
        let mut site = web::Site::new(Clock::Fixed(FIXED));
        let (mut buf, mut out) = (request.as_bytes().to_vec(), Vec::new());
        loop {
            match site.cut(&buf) {
                Ok(Some(n)) => {
                    let message: Vec<u8> = buf.drain(..n).collect();
                    let answer = site.answer(&message);
                    out.extend(answer.out.concat());
                    if answer.close.is_some() {
                        return Some((answer.op, String::from_utf8(out).unwrap()));
                    }
                }
                Ok(None) => return None,
                Err(why) => return Some((Some(why), String::new())),
            }
        }
    };
    let havex = "Host: havex.t1071.signalbench.sigre.xyz\r\n";
    for request in [
        "GET / HTTP/1.1\r\n\r\n".to_string(),
        "GET / HTTP/1.1\r\nHost: \r\n\r\n".to_string(),
        format!("GET / HTTP/1.1\r\n{havex}{havex}\r\n"),
        format!("PUT / HTTP/1.1\r\n{havex}\r\n"),
        format!("OPTIONS / HTTP/1.1\r\n{havex}\r\n"),
        format!("CONNECT havex:80 HTTP/1.1\r\n{havex}\r\n"),
        format!("GET http://example.com/ HTTP/1.1\r\n{havex}\r\n"),
        format!("GET //example.com/ HTTP/1.1\r\n{havex}\r\n"),
        format!("GET / HTTP/2\r\n{havex}\r\n"),
        format!("POST / HTTP/1.1\r\n{havex}Content-Length: 99999\r\n\r\n"),
        format!("POST / HTTP/1.1\r\n{havex}Content-Length: 1\r\nContent-Length: 2\r\n\r\na"),
        format!("POST / HTTP/1.1\r\n{havex}Content-Length: -1\r\n\r\n"),
    ] {
        let (_, out) = asked(&request).unwrap_or_else(|| panic!("not ended: {request:?}"));
        assert_eq!(out, "", "{request:?}");
    }
    // A body is waited for, and dropped.
    let post = format!("POST /index.php HTTP/1.1\r\n{havex}Content-Length: 4\r\n\r\n");
    assert_eq!(asked(&format!("{post}abc")), None);
    assert!(asked(&format!("{post}abcd")).unwrap().1.starts_with("HTTP/1.0 200 OK\r\n"));
    for host in ["example.com", "otlab", "10.0.0.5.example.com", "x.havex.t1071.signalbench.sigre.xyz", ".t1071.signalbench.sigre.xyz"] {
        let (op, page) = asked(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")).unwrap();
        assert_eq!(op.as_deref(), Some("unknown name, 200"), "{host}");
        assert!(page.contains("signalbench sinkhole: this request arrived") && !page.contains(host), "{page}");
        let (op, page) = asked(&format!("GET /otlab-canary HTTP/1.1\r\nHost: {host}\r\n\r\n")).unwrap();
        assert_eq!(op.as_deref(), Some("unknown name, 404"), "{host}");
        assert!(!page.contains("canary") && !page.contains(host), "{page}");
    }
    // An address has the default page, for the one request that names it.
    for host in ["10.0.0.5", "10.0.0.5:10080", "[2001:db8::80]"] {
        let (op, page) = asked(&format!("GET /otlab HTTP/1.1\r\nHost: {host}\r\n\r\n")).unwrap();
        assert_eq!(op.as_deref(), Some("an address for a name, 200"), "{host}");
        assert!(page.contains("<title>Welcome to nginx!</title>") && !page.contains(host), "{page}");
        for target in ["/", "/otlab-canary"] {
            let (op, page) = asked(&format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n")).unwrap();
            assert_eq!(op.as_deref(), Some("an address for a name, 404"), "{host}");
            assert!(!page.contains("canary") && !page.contains(host), "{page}");
        }
    }
}

/// What rules for the malware's own files could look for is whole nowhere in
/// the device's code, as in techniques/malware_check_ins.rs.
#[test]
fn no_check_ins_page_is_whole_in_the_device() {
    let code = include_str!("checkins.rs");
    for whole in [["havex", "havex"], ["mega http", "-equiv"], ["down", "exec"], ["Execute", " command"], ["Uninstall", " backdoor"]] {
        assert!(!code.contains(&whole.concat()), "{}", whole.concat());
        let split = whole.join("#");
        assert!(code.contains(&split), "{split}");
    }
}

/// What the goldens (goldens.rs) do not reach of the M580.
#[test]
fn the_m580_answers_the_abuses_as_the_sinkhole_does() {
    let key = 1 + (DRAW % 255) as u8;
    let plc = || -> Box<dyn Engine> { Box::new(M580(modbus::M580::new(umas_tables(), Clock::Fixed(FIXED), key))) };
    replay(include_str!("../../../tests/fixtures/sinkhole_modbus.txt"), plc);
}

/// Whatever comes, an engine neither panics nor answers without end.
#[test]
fn no_input_stops_an_engine() {
    let mut seed = 0x2545_F491u32;
    let mut random = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for service in IcsService::ALL {
        if engine::of(service).is_none() {
            continue;
        }
        // Its own scenarios' messages, one byte or more of each changed.
        let port = service.port().to_string();
        let messages: Vec<Vec<u8>> = rows(OT_LAB)
            .filter(|row| row[2].split('/').next() == Some(&port) && row[3] == "send")
            .map(|row| hex::decode(row[4]).unwrap())
            .collect();
        assert!(!messages.is_empty(), "{}: ot_lab.py sends nothing to it", service.label());
        let check_ins = rows(CHECK_INS).filter(|_| service == IcsService::Http).map(|row| hex::decode(row[2]).unwrap());
        let messages: Vec<Vec<u8>> = messages.into_iter().chain(check_ins).collect();
        for _ in 0..400 {
            let mut device = engine::of(service).unwrap();
            device.greeting();
            let mut buf: Vec<u8> = Vec::new();
            let start = random() as usize % messages.len();
            for message in messages.iter().skip(start).take(12) {
                let mut message = message.clone();
                for _ in 0..random() % 3 {
                    let at = random() as usize % message.len();
                    message[at] = random() as u8;
                }
                if random() % 8 == 0 {
                    message.truncate(random() as usize % message.len());
                }
                buf.extend(message);
                while let Ok(Some(n)) = device.cut(&buf) {
                    assert!(n > 0 && n <= buf.len(), "{}: cut {n} of {}", service.label(), buf.len());
                    let message: Vec<u8> = buf.drain(..n).collect();
                    let answer = device.answer(&message);
                    let size: usize = answer.out.iter().map(Vec::len).sum();
                    assert!(size <= 64 * 1024, "{}: {size} bytes to {}", service.label(), hex::encode(message));
                    if answer.close.is_some() {
                        buf.clear();
                    }
                }
                // A datagram is whole or nothing.
                if service.is_udp() {
                    buf.clear();
                }
            }
        }
    }
}

/// The S7 CPU and the M580 have their own sessions on the network; on the
/// bench they are engines like the others.
struct Cpu(s7::Cpu<'static>);

impl Engine for Cpu {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let size = buf.get(2..4).map(|n| usize::from(u16::from_be_bytes([n[0], n[1]])));
        Ok(size.filter(|n| *n >= 7 && buf.len() >= *n))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        match self.0.on_tpkt(message) {
            Ok(out) => Answer::to(self.0.last_op.take().unwrap_or_default(), vec![out]),
            Err(why) => Answer::default().closing(why),
        }
    }
}

struct M580(modbus::M580<'static>);

impl Engine for M580 {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        let Some(head) = buf.get(..7).and_then(|head| <&[u8; 7]>::try_from(head).ok()) else {
            return Ok(None);
        };
        Ok(Some(6 + modbus::M580::header_length(head)?).filter(|n| buf.len() >= *n))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        let reply = self.0.on_pdu(message[6], &message[7..]);
        let head = <&[u8; 7]>::try_from(&message[..7]).unwrap();
        Answer::to("a request", vec![modbus::M580::frame(head, &reply)])
    }
}

fn device_of(service: IcsService) -> Box<dyn Engine> {
    match service {
        IcsService::S7comm => Box::new(Cpu(s7::Cpu::new(s7_tables(), Clock::Fixed(FIXED), 7, 0xC1))),
        IcsService::ModbusTcp => Box::new(M580(modbus::M580::new(umas_tables(), Clock::Fixed(FIXED), 0x5C))),
        IcsService::EtherNetIp => Box::new(enip::Controller::new(Clock::Fixed(FIXED), DRAW + 1)),
        IcsService::Pcom => Box::new(pcom::Vision::new(Clock::Fixed(FIXED))),
        IcsService::Http => Box::new(web::Site::new(Clock::Fixed(FIXED))),
        IcsService::Telnet => Box::new(sel::Terminal::new(Clock::Fixed(FIXED))),
        _ => engine::of(service).unwrap_or_else(|| panic!("no {} engine", service.label())),
    }
}

/// What a run did, one line for each event as tests/fixtures/ot_lab_requests.txt
/// writes them, without the scenario: "<connection> <port> <event> [...]".
type Events = Arc<Mutex<Vec<String>>>;

/// A `Line` with the device's engines at its other end.
#[derive(Default)]
struct Bench {
    events: Events,
    dialled: Mutex<u32>,
    /// The connections (from 1) nobody answers.
    dead: Vec<u32>,
    /// The ends, in hex, of the requests whose answers are lost.
    lost: Vec<String>,
    /// What the other end of a connection (from 1) says instead of the
    /// device: all of it at once, whatever it is asked.
    says: std::collections::BTreeMap<u32, Vec<u8>>,
    /// Then it closes; else it is silent.
    says_and_closes: bool,
    /// The other end, if not `device_of`'s.
    device: Option<fn() -> Box<dyn Engine>>,
    /// The requests sent, and the one (from 1) after which the run is stopped.
    sent: Arc<AtomicUsize>,
    stops_after: Option<usize>,
}

/// The other end of a connection in `Bench::says`: it has said it all.
struct Said {
    closes: bool,
}

impl Engine for Said {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        Ok(Some(buf.len()).filter(|n| *n > 0))
    }

    fn answer(&mut self, _: &[u8]) -> Answer {
        if self.closes { Answer::default().closing("said it all") } else { Answer::default() }
    }
}

struct BenchWire {
    service: IcsService,
    number: u32,
    device: Box<dyn Engine>,
    asked: Vec<u8>,
    answers: Vec<u8>,
    /// The device has closed it.
    closed: bool,
    events: Events,
    lost: Vec<String>,
    sent: Arc<AtomicUsize>,
}

fn event(events: &Events, line: String) {
    events.lock().unwrap().push(line.trim_end().to_string());
}

#[async_trait]
impl Line for Bench {
    type Conn = BenchWire;

    async fn dial(&self, service: IcsService, _: Duration) -> Result<BenchWire, IcsRefusal> {
        let number = {
            let mut dialled = self.dialled.lock().unwrap();
            *dialled += 1;
            *dialled
        };
        event(&self.events, format!("{number} {} open", port_of(service)));
        if self.dead.contains(&number) {
            return Err(IcsRefusal::Connect { target: "the bench".into(), detail: "connection refused".into() });
        }
        let mut device = self.device.map_or_else(|| device_of(service), |new| new());
        let mut answers = device.greeting();
        if let Some(said) = self.says.get(&number) {
            (device, answers) = (Box::new(Said { closes: self.says_and_closes }), said.clone());
        }
        let (events, lost, sent) = (self.events.clone(), self.lost.clone(), self.sent.clone());
        Ok(BenchWire { service, number, device, asked: vec![], answers, closed: false, events, lost, sent })
    }

    async fn knock(&self, _: IcsService, port: u16, _: Duration) -> Result<String, IcsRefusal> {
        let mut dialled = self.dialled.lock().unwrap();
        *dialled += 1;
        event(&self.events, format!("{dialled} {port} open"));
        event(&self.events, format!("{dialled} {port} close"));
        Ok("open".to_string())
    }

    /// Of the connection used last.
    async fn pause(&self, time: Duration) {
        let last = self.events.lock().unwrap().last().cloned().unwrap_or_default();
        let on: Vec<&str> = last.split(' ').take(2).collect();
        // What is left of Industroyer2's 3 s, which run while the breaker
        // answers: less by what this machine took.
        let time = Some(time.as_secs_f64()).filter(|t| !(2.0..3.0).contains(t)).unwrap_or(3.0);
        event(&self.events, format!("{} pause {time}", on.join(" ")));
    }

    fn stop_sign(&self) -> StopSign {
        let (sent, last) = (self.sent.clone(), self.stops_after.unwrap_or(usize::MAX));
        Box::new(move || sent.load(Ordering::Relaxed) >= last)
    }

    fn now(&self) -> DateTime<Local> {
        bench_now()
    }
}

/// scripts/ot-lab-fixtures.py's time.
fn bench_now() -> DateTime<Local> {
    Local.with_ymd_and_hms(2026, 12, 24, 10, 20, 30).unwrap() + chrono::Duration::milliseconds(456)
}

/// "2404", and of UDP "1502/udp", as the fixtures write it.
fn port_of(service: IcsService) -> String {
    let udp = if service.is_udp() { "/udp" } else { "" };
    format!("{}{udp}", service.port())
}

#[async_trait]
impl Wire for BenchWire {
    fn peer(&self) -> String {
        "the bench".into()
    }

    /// As the guard sends it: decoded, and refused if it is not what the
    /// technique calls it.
    async fn put(&mut self, kind: Kind, bytes: &[u8], _: Duration) -> std::io::Result<()> {
        let checked = match kind {
            Kind::Read => check_read(self.service, bytes).map(|_| ()),
            Kind::Change(change) => check_state_change(self.service, change, bytes).map(|_| ()),
        };
        checked.map_err(std::io::Error::other)?;
        event(&self.events, format!("{} {} send {}", self.number, port_of(self.service), hex::encode(bytes)));
        self.sent.fetch_add(1, Ordering::Relaxed);
        self.asked.extend_from_slice(bytes);
        while let Ok(Some(n)) = self.device.cut(&self.asked) {
            let message: Vec<u8> = self.asked.drain(..n).collect();
            let answer = self.device.answer(&message);
            if !self.lost.iter().any(|end| hex::encode(&message).ends_with(end.as_str())) {
                self.answers.extend(answer.out.concat());
                self.closed |= answer.close.is_some();
            }
        }
        // What is no datagram of the service's is not half of the next.
        if self.service.is_udp() {
            self.asked.clear();
        }
        Ok(())
    }

    async fn take(&mut self, buf: &mut [u8], _: Duration) -> std::io::Result<()> {
        if self.answers.len() < buf.len() {
            if self.closed {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "ICS read timed out"));
        }
        let left = self.answers.split_off(buf.len());
        buf.copy_from_slice(&std::mem::replace(&mut self.answers, left));
        Ok(())
    }

    fn hang_up(self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        event(&self.events, format!("{} {} close", self.number, port_of(self.service)));
        Box::pin(async {})
    }

    /// None any more once the other end closed it, as of a reset socket.
    fn endpoints(&self) -> Option<(String, String)> {
        if self.closed {
            return None;
        }
        Some((format!("192.0.2.1:{}", 40000 + self.number), format!("192.0.2.2:{}", self.service.port())))
    }
}

/// Run `flow` on the bench: its result, what it did, and its log.
async fn on_the_bench<F: Flow>(flow: &F, dead: &[u32]) -> (SimulationResult, Vec<String>, String) {
    run_on(flow, Bench { dead: dead.to_vec(), ..Bench::default() }).await
}

async fn run_on<F: Flow>(flow: &F, bench: Bench) -> (SimulationResult, Vec<String>, String) {
    let dir = tempfile::tempdir().unwrap();
    let mut config = TechniqueConfig::default();
    config.parameters.insert("log_file".into(), dir.path().join("flow.log").to_string_lossy().into_owned());
    let events = bench.events.clone();
    // With no peer the guard authorizes the sinkhole's name, which nothing here looks up; with one, its address.
    if flow.spec().voltron_only() {
        config.voltron_peer = VoltronPeer::from_authenticated_dispatch("192.0.2.2");
    }
    let result = run_flow(flow, &config, false, |targets| {
        assert_eq!(targets.len(), flow.spec().legs.len());
        bench
    })
    .await
    .unwrap();
    let log = std::fs::read_to_string(&result.artifacts[0]).unwrap();
    let events = events.lock().unwrap().clone();
    // No more connections than it declares, to no other service.
    for leg in flow.spec().legs {
        let opened = events.iter().filter(|e| e.ends_with(&format!(" {} open", port_of(leg.service)))).count();
        assert!(opened as u32 <= leg.connections, "{}: {opened} connections", leg.service.label());
    }
    (result, events, log)
}

/// A scenario's events in tests/fixtures/ot_lab_requests.txt.
fn ot_lab(scenario: &str) -> Vec<String> {
    let of = rows(OT_LAB).filter(|row| row[0] == scenario).map(|row| row[1..].join(" ")).collect::<Vec<_>>();
    assert!(!of.is_empty(), "no scenario {scenario}");
    of
}

#[tokio::test]
async fn iec_104_commands_are_the_references_bytes_in_its_order() {
    let (result, events, log) = on_the_bench(&Iec104Flow { op: Iec104Op::Control }, &[]).await;
    assert!(result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    // The scanner's two connections, and its clock: ot_lab.py's, whole.
    let probe = ot_lab("iec104-probe");
    assert_eq!(events[..probe.len()], probe[..]);
    // The third: each frame's number and acknowledgement counted right.
    let third = [
        "3 2404 open",
        "3 2404 send 680407000000",
        "3 2404 send 680e0000000064010600010000000014",
        "3 2404 pause 0.25",
        "3 2404 send 680e02000c002d01060001000a000081",
        "3 2404 pause 0.25",
        "3 2404 send 680e04000e002d01060001000a000001",
        "3 2404 pause 0.25",
        "3 2404 send 680e060014002d01060001000a000080",
        "3 2404 pause 0.25",
        "3 2404 send 680e080016002d01060001000a000000",
        "3 2404 pause 0.25",
        "3 2404 send 680e0a001c002d010600010022000001",
        "3 2404 pause 0.25",
        "3 2404 send 680e0c0022002d010600010022000000",
        "3 2404 pause 0.25",
        "3 2404 send 680e0e0028002e0106000100ea040001",
        "3 2404 pause 0.25",
        "3 2404 send 680e10002e002e0106000100ea040002",
        "3 2404 pause 0.25",
        "3 2404 send 680e1200340064010600010000000014",
        "3 2404 close",
    ];
    assert_eq!(events[probe.len()..], third);
    assert_eq!(
        result.message,
        "Unauthorized Message: Command Message (IEC 104): sinkhole.signalbench.sigre.xyz:2404: every station: TESTFR \
         and STARTDT confirmed, 11 messages from stations 1, 2 for the interrogation of station 65535; clock: station 1's set to \
         2026-12-24 10:20:30.456; commands: station 1's 29 points read; output 10 on and off (select, execute), \
         output 34 on and off (single commands), breaker 1258 opened and closed (double commands), each confirmed; \
         every point as before"
    );
    for wanted in [
        "Technique ID: T1692.001-IEC104 (MITRE ATT&CK for ICS)",
        "-- connection 1 (IEC 104)",
        "Connected: the bench from 192.0.2.1:40002 at 2026-12-24T10:20:30.456",
        "C->S C_SC_NA_1 select station 1 output 10 order 0x81 (16 bytes) 680e02000c002d01060001000a000081",
        "S->C type 45 cause 7 (16 bytes) ",
        "C->S C_DC_NA_1 execute station 1 output 1258 order 0x02 (16 bytes) ",
        "Part done: clock: ",
    ] {
        assert!(log.contains(wanted), "no {wanted:?} in {log}");
    }
}

/// A part that is stopped stops no other, and the result names it.
#[tokio::test]
async fn a_part_that_is_stopped_stops_no_other() {
    let flow = Iec104Flow { op: Iec104Op::Control };
    let (result, events, log) = on_the_bench(&flow, &[2]).await;
    assert!(result.success, "{}", result.message);
    assert!(
        result.message.starts_with(
            "[PARTIAL] Unauthorized Message: Command Message (IEC 104): sinkhole.signalbench.sigre.xyz:2404: 2 of 3 \
             parts done: every station: "
        ) && result.message.ends_with(
            "; NOT DONE: clock: ICS connection to the bench failed: connection refused (a blocking firewall looks the \
             same)"
        ),
        "{}",
        result.message
    );
    assert!(events.iter().any(|e| e == "3 2404 close"), "{events:?}");
    assert!(log.contains("Not connected: ") && log.contains("Part NOT DONE: clock: "), "{log}");
    let (result, ..) = on_the_bench(&flow, &[1, 2, 3]).await;
    assert!(!result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    assert!(result.message.contains(": 0 of 3 parts done; NOT DONE: every station, clock, commands: "), "{}", result.message);
}

/// `flow` stopped after each of its requests in turn (after some forty of
/// them, when it has more): it opens no other connection and sends nothing
/// more but the at most `most` requests that put back what it had changed, and
/// its result says that it was stopped.
async fn stopped_anywhere<F: Flow>(flow: &F, most: usize) {
    let sends = |events: &[String]| events.iter().filter(|e| e.contains(" send ")).count();
    let (whole, all, _) = on_the_bench(flow, &[]).await;
    assert!(whole.success && !whole.message.contains("stopped before its end"), "{}", whole.message);
    let count = sends(&all);
    assert!(most < count - 1, "a run that is not stopped would pass");
    for last in (1..count).step_by((count / 40).max(1)) {
        let (result, events, log) = run_on(flow, Bench { stops_after: Some(last), ..Bench::default() }).await;
        let shown = format!("{} stopped after {last} of {count}: {}", flow.spec().id, result.message);
        let sent = sends(&events);
        assert!((last..=last + most).contains(&sent), "{sent} sent: {shown}");
        // Nor is anything written down as sent that was not.
        assert_eq!(log.lines().filter(|l| l.contains("C->S ")).count(), sent, "{shown}: {log}");
        let at = events.iter().enumerate().filter(|(_, e)| e.contains(" send ")).nth(last - 1).unwrap().0;
        assert!(!events[at..].iter().any(|e| e.ends_with(" open")), "{shown}: {events:?}");
        // With only its putting back left to do it is as if never stopped.
        let done = most > 0 && result.success && !result.message.starts_with("[PARTIAL]");
        assert!(done || result.message.contains(": stopped before its end, "), "{shown}");
        assert!(done || result.message.contains("the run was stopped before it"), "{shown}");
        assert!(most == 0 || !result.message.contains("NOT put back"), "{shown}");
    }
}

#[tokio::test]
async fn a_stopped_run_sends_only_what_puts_back_what_it_changed() {
    // A select and an execute; an order and a read of each of three switches.
    stopped_anywhere(&Iec104Flow { op: Iec104Op::Control }, 2).await;
    stopped_anywhere(&GridFlow { op: GridOp::Mms }, 2 * 3).await;
    // One restart puts back all of it.
    stopped_anywhere(&GridFlow { op: GridOp::Dnp3 }, 1).await;
    // Run, the value, and a read (a Modbus device's coils and registers).
    stopped_anywhere(&ControllerFlow { op: ControllerOp::EtherNetIp }, 3).await;
    stopped_anywhere(&ControllerFlow { op: ControllerOp::Pcom }, 3).await;
    stopped_anywhere(&ControllerFlow { op: ControllerOp::Restart }, 4).await;
    stopped_anywhere(&ServiceFlow { op: ServiceOp::TriStation }, 1).await;
    // The attacks as published put nothing back.
    for op in [GridOp::Industroyer, GridOp::Industroyer2, GridOp::Cosmicenergy] {
        stopped_anywhere(&GridFlow { op }, 0).await;
    }
    use ControllerOp::{CyberAv3ngers, Discovery, Forescout, FrostyGoop, PasswordGuessing, Poland};
    for op in [CyberAv3ngers, Discovery, Forescout, FrostyGoop, PasswordGuessing, Poland] {
        stopped_anywhere(&ControllerFlow { op }, 0).await;
    }
}

/// The probes of one connection, told to stop: no other poll, and no STOP of
/// a PLC that was not stopped yet; what they had taken is given back.
#[tokio::test]
async fn a_stopped_probe_neither_polls_on_nor_stops_the_plc() {
    async fn stopped<P: Probe>(probe: P, bench: Bench) -> (SimulationResult, Vec<String>, String) {
        let dir = tempfile::tempdir().unwrap();
        let mut config = TechniqueConfig::default();
        config.parameters.insert("log_file".into(), dir.path().join("probe.log").to_string_lossy().into_owned());
        let record: std::sync::Arc<RunRecord> = std::sync::Arc::default();
        record.stop("the test");
        let (service, events) = (probe.spec().legs[0].service, bench.events.clone());
        let line = move |_: IcsTarget, step| async move { bench.dial(service, step).await };
        let result = run_record::scope(record, wire::run(&probe, &config, false, line)).await.unwrap();
        let log = std::fs::read_to_string(&result.artifacts[0]).unwrap();
        let events = events.lock().unwrap().clone();
        (result, events, log)
    }
    for (result, _, log) in [
        stopped(S7Probe { op: S7Op::Monitor }, Bench::default()).await,
        stopped(ModbusProbe { op: ModbusOp::Monitor }, Bench::default()).await,
    ] {
        let message = &result.message;
        assert!(!result.success && message.ends_with("ended early: the run was stopped after 1 of 5 polls"), "{message}");
        assert!(log.contains("poll 1: ") && !log.contains("poll 2: "), "{log}");
    }
    // Its program is seen running, which takes a clock that goes on.
    let device: fn() -> Box<dyn Engine> = || Box::new(M580(modbus::M580::new(umas_tables(), Clock::System, 0x5C)));
    let bench = Bench { device: Some(device), ..Bench::default() };
    let (result, events, log) = stopped(ModbusProbe { op: ModbusOp::ChangeMode }, bench).await;
    let message = &result.message;
    assert!(message.starts_with("[PARTIAL] "), "{message}");
    assert!(
        message.ends_with(
            "; the run was stopped before STOP_PLC, so the PLC was not stopped; reservation released"
        ),
        "{message}"
    );
    // UMAS's own codes: neither STOP (41) nor START (40), and the release (11).
    let umas = |code: &str| events.iter().filter(|e| e.contains(" send ") && e.contains("005a") && e.contains(code)).count();
    assert_eq!((umas("41ff00"), umas("40ff00")), (0, 0), "{events:?}");
    assert!(!log.contains("STOP_PLC (") && log.contains("UMAS RELEASE_PLC_RESERVATION"), "{log}");
}

/// An order whose answer is lost may have been carried out: the output is
/// ordered back all the same, and named if that is not confirmed either.
#[tokio::test]
async fn an_output_is_ordered_back_when_its_answer_is_lost() {
    let flow = Iec104Flow { op: Iec104Op::Control };
    let (on, off) = ("2d010600010022000001", "2d010600010022000000");
    for (lost, left) in [(vec![on], ""), (vec![on, off], "; NOT put back: station 1 output 34")] {
        let lost = lost.into_iter().map(str::to_string).collect();
        let (result, events, _) = run_on(&flow, Bench { lost, ..Bench::default() }).await;
        assert!(events.iter().any(|e| e.ends_with(off)), "{events:?}");
        let wanted = format!(
            "; NOT DONE: commands: no answer to C_SC_NA_1 execute station 1 output 34 order 0x01: ICS read timed out \
             (a blocking firewall looks the same){left}"
        );
        assert!(result.message.starts_with("[PARTIAL] ") && result.message.ends_with(&wanted), "{}", result.message);
        // The breaker after it is left alone.
        assert!(!events.iter().any(|e| e.contains("2e010600")), "{events:?}");
    }
}

/// The events of ot_lab.py's connections `(scenario, number)`, as a run that
/// opens them in this order: 1, 2...  The time in an MMS order is the bench's.
fn reference(connections: &[(&str, &str)]) -> Vec<String> {
    let at = format!("9108{:08x}0000000a", bench_now().timestamp());
    let mut events = Vec::new();
    for (n, (scenario, number)) in (1..).zip(connections) {
        let of = rows(OT_LAB).filter(|row| (row[0], row[1]) == (*scenario, *number));
        let before = events.len();
        events.extend(of.map(|row| format!("{n} {}", row[2..].join(" ")).replace("91086b2cf1ee0000000a", &at)));
        assert!(events.len() > before + 3, "no connection {number} of {scenario}");
    }
    events
}

/// `flow` against what ot_lab.py's own server said on `connections`: what it
/// did, and its message.
async fn against_ot_lab<F: Flow>(flow: &F, connections: &[(&str, &str)]) -> (Vec<String>, SimulationResult) {
    let answers = |(scenario, number): &(&str, &str)| -> Vec<u8> {
        let of = rows(OT_LAB_ANSWERS).filter(|row| (row[0], row[1]) == (*scenario, *number));
        of.flat_map(|row| hex::decode(row[4]).unwrap()).collect()
    };
    let says = (1..).zip(connections.iter().map(answers)).collect();
    let (result, events, _) = run_on(flow, Bench { says, ..Bench::default() }).await;
    (events, result)
}

/// Every request of the three malware items, its order and the time after it,
/// against the server ot_lab.py was run with: N(R) included, which follows
/// what is received.
#[tokio::test]
async fn the_malware_items_are_the_references_byte_for_byte() {
    // Its first connection is ot_lab.py's own look at the server.
    let industroyer = [
        ("industroyer", "2"),
        ("industroyer-61850", "1"),
        ("industroyer-c2", "1"),
        ("industroyer-c2", "2"),
        ("industroyer-c2", "3"),
    ];
    let (events, result) = against_ot_lab(&GridFlow { op: GridOp::Industroyer }, &industroyer).await;
    assert!(result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    let mut wanted = reference(&industroyer);
    // The time after its last connection, which nothing follows.
    assert_eq!(wanted.pop().as_deref(), Some("5 3128 pause 1"));
    assert_eq!(events, wanted);
    // 5 outputs in 5 rounds, and one that does not exist.
    let ordered = |order: &str| events.iter().filter(|e| e.starts_with("1 2404 send 680e") && e.ends_with(order)).count();
    assert_eq!((ordered("81"), ordered("01"), ordered("80"), ordered("00")), (16, 15, 10, 10));

    let stations = [("industroyer2", "1"), ("industroyer2", "2")];
    let (events, result) = against_ot_lab(&GridFlow { op: GridOp::Industroyer2 }, &stations).await;
    assert!(result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    assert_eq!(events, reference(&stations));

    let runs = [("cosmicenergy", "1"), ("cosmicenergy", "2")];
    let (events, result) = against_ot_lab(&GridFlow { op: GridOp::Cosmicenergy }, &runs).await;
    assert!(result.success && !result.message.starts_with("[PARTIAL]"), "{}", result.message);
    assert_eq!(events, reference(&runs));
}

/// The two protocols' own items begin with the reference's requests, all of
/// them, and then put back and look.
#[tokio::test]
async fn mms_and_dnp3_are_the_references_bytes_and_then_put_back() {
    let (result, events, log) = on_the_bench(&GridFlow { op: GridOp::Mms }, &[]).await;
    assert_eq!(
        result.message,
        "Unauthorized Message: Command Message (IEC 61850 MMS): sinkhole.signalbench.sigre.xyz:102: switches: 52 \
         names listed; switches CSWI1, CSWI2, CSWI3 read, ordered open, read open and ordered back, each as it was \
         before"
    );
    // The relay's domain is not ot_lab.py's, and as long.
    let (theirs, ours) = (hex::encode("OTLAB_TESTCTRL"), hex::encode("SBENCH_F60CTRL"));
    let mut wanted = reference(&[("industroyer-61850", "1")]);
    assert_eq!(wanted.pop().as_deref(), Some("1 102 close"));
    let wanted: Vec<String> = wanted.iter().map(|e| e.replace(&theirs, &ours)).collect();
    assert_eq!(events[..wanted.len()], wanted);
    let after: Vec<&String> = events[wanted.len()..].iter().filter(|e| e.contains(" send ")).collect();
    let opens = |e: &&&String| e.contains("a21e830100");
    let closes = |e: &&&String| e.contains("a21e830101");
    assert_eq!((after.len(), after.iter().filter(opens).count(), after.iter().filter(closes).count()), (9, 0, 3));
    assert_eq!(events.last().map(String::as_str), Some("1 102 close"));
    for wanted in [
        "C->S COTP Connection Request, called TSAP 00 01 (22 bytes) 0300001611e00000000100c1020000c2020001c0010a",
        "C->S write SBENCH_F60CTRL/CSWI1$CO$Pos$Oper (open) (104 bytes) ",
        "C->S write SBENCH_F60CTRL/CSWI3$CO$Pos$Oper (close) (104 bytes) ",
        "S->C MMS answer 1 (48 bytes) ",
    ] {
        assert!(log.contains(wanted), "no {wanted:?} in {log}");
    }

    let (result, events, log) = on_the_bench(&GridFlow { op: GridOp::Dnp3 }, &[]).await;
    assert_eq!(
        result.message,
        "Unauthorized Message: Command Message (DNP3): sinkhole.signalbench.sigre.xyz:20000: outstation: vendor \
         Schneider Electric; all data read (72 bytes); unsolicited reports disabled, the restart flag cleared, \
         breaker 0 tripped, the application stopped, a warm and a cold restart, each answered; 6 points and 4 \
         functions refused; a broadcast received; 6 unsolicited reports read; breakers closed and the application \
         running at the end"
    );
    let mut wanted = reference(&[("dnp3-abuse", "1")]);
    assert_eq!(wanted.pop().as_deref(), Some("1 20000 close"));
    assert_eq!(events[..wanted.len()], wanted);
    // As ot_lab.py's dnp3_frame builds them.
    let after = [
        "1 20000 send 056411c40a0001000615c0c2153c02063c03063c04060678",
        "1 20000 send 05640dc40a00010075bac0c30101020000078a79",
        "1 20000 close",
    ];
    assert_eq!(events[wanted.len()..], after);
    for wanted in ["C->S direct operate: trip breaker 0 (35 bytes) ", "S->C DNP3 unsolicited report, IIN 8400 ("] {
        assert!(log.contains(wanted), "no {wanted:?} in {log}");
    }
}

/// The malware items over the device a Voltron victim is.
#[tokio::test]
async fn the_malware_items_over_the_devices() {
    let (result, _, log) = on_the_bench(&GridFlow { op: GridOp::Industroyer }, &[]).await;
    assert_eq!(
        result.message,
        "Unauthorized Message: Command Message (Industroyer): sinkhole.signalbench.sigre.xyz:2404, \
         sinkhole.signalbench.sigre.xyz:102, sinkhole.signalbench.sigre.xyz:3128: IEC 104: outputs 10 to 15 \
         searched, 10, 11, 13, 14, 15 found and switched on and off twice, 25 executes confirmed; IEC 61850: 52 names \
         listed, 3 switches read and ordered open, each order taken; proxy: CONNECT ot-lab.invalid:443 and the \
         check-in in the tunnel answered by our own proxy; control server 5.39.218[.]152: CONNECT 5.39.218[.]152:443 and \
         the check-in in the tunnel answered by our own proxy; control server 93.115.27[.]57: CONNECT 93.115.27[.]57:443 \
         and the check-in in the tunnel answered by our own proxy"
    );
    for wanted in [
        "C->S S-frame acknowledging 2, one more than received (6 bytes) 680401000400",
        "S->C type 45 cause 7 (16 bytes) ",
        "S->C HTTP/1.1 200 Connection established (39 bytes) ",
        "S->C the page (28 bytes) ",
    ] {
        assert!(log.contains(wanted), "no {wanted:?} in {log}");
    }
    let (result, events, _) = on_the_bench(&GridFlow { op: GridOp::Industroyer2 }, &[]).await;
    assert_eq!(
        result.message,
        "Unauthorized Message: Command Message (Industroyer2): sinkhole.signalbench.sigre.xyz:2404: station 1: 29 \
         points read, 16 breakers ordered open, each confirmed; station 2: 8 points read, 8 breakers ordered open, \
         each confirmed"
    );
    // The device answers more than ot_lab.py's: N(R) differs, nothing else.
    let without_nr = |e: &String| match e.split_once(" send 680e") {
        Some((head, frame)) => format!("{head} {}{}", &frame[..4], &frame[8..]),
        None => e.clone(),
    };
    let wanted = reference(&[("industroyer2", "1"), ("industroyer2", "2")]);
    assert_eq!(
        events.iter().map(without_nr).collect::<Vec<_>>(),
        wanted.iter().map(without_nr).collect::<Vec<_>>()
    );
    let (result, ..) = on_the_bench(&GridFlow { op: GridOp::Cosmicenergy }, &[]).await;
    assert_eq!(
        result.message,
        "Unauthorized Message: Command Message (COSMICENERGY): sinkhole.signalbench.sigre.xyz:2404: ON: 29 points \
         read, 8 outputs switched and the clock set, each confirmed; OFF: 29 points read, 8 outputs switched and the \
         clock set, each confirmed"
    );
}

/// Industroyer's control servers are named only to our own proxy: not when
/// the first request is not answered, nor after an answer that is another's.
#[tokio::test]
async fn industroyers_servers_are_named_to_our_own_proxy_only() {
    let flow = GridFlow { op: GridOp::Industroyer };
    // In two parts, as in proxy.rs.
    let servers = [["5.39.218", "152:443"], ["93.115.27", "57:443"]].map(|parts| hex::encode(parts.join(".")));
    let named = |events: &[String]| servers.clone().map(|name| events.iter().any(|e| e.contains(&name)));
    let ok = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
    let page = |body: &str| format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
    let ours = page("<html><body>ok</body></html>");
    let refusal = "NOT DONE: proxy: CONNECT ot-lab.invalid:443 was answered with \"HTTP/1.1 503 Service Unavailable\"; \
                   control server 5.39.218[.]152, control server 93.115.27[.]57: not sent, as the check-in before \
                   it was not answered by our own proxy";
    let stranger = "NOT DONE: control server 5.39.218[.]152: another server than ours answered in the tunnel: \
                    \"HTTP/1.1 200 OK\"; control server 93.115.27[.]57: not sent, as the check-in before it was not \
                    answered by our own proxy";
    let cases: [(u32, Vec<u8>, [bool; 2], &str); 5] = [
        (3, b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec(), [false, false], refusal),
        (3, [&ok[..], &page("hello")].concat(), [false, false], "NOT DONE: proxy: another server than ours answered"),
        (4, [&ok[..], &page("hello")].concat(), [true, false], stranger),
        // Silence after the CONNECT or after the check-in, as a firewall leaves it.
        (4, ok.clone(), [true, true], "NOT DONE: control server 5.39.218[.]152: no answer to POST / in the tunnel: ICS read timed out (a blocking firewall looks the same)"),
        (4, vec![], [true, true], "NOT DONE: control server 5.39.218[.]152: no answer to CONNECT 5.39.218[.]152:443: "),
    ];
    for (number, said, wanted, message) in cases {
        let says = [(number, said)].into_iter().collect();
        let (result, events, _) = run_on(&flow, Bench { says, ..Bench::default() }).await;
        assert!(result.message.starts_with("[PARTIAL] ") && result.message.contains(message), "{}", result.message);
        assert_eq!(named(&events), wanted, "{}", result.message);
    }
    // Our own answer, whole, is what lets the next go out.
    let says = [(3, [&ok[..], &ours].concat())].into_iter().collect();
    let (result, events, _) = run_on(&flow, Bench { says, ..Bench::default() }).await;
    assert!(!result.message.starts_with("[PARTIAL]") && named(&events) == [true, true], "{}", result.message);
    // No connection to the proxy at all.
    let (result, events, _) = on_the_bench(&flow, &[3]).await;
    assert!(result.message.contains("NOT DONE: proxy: ICS connection to the bench failed: "), "{}", result.message);
    assert_eq!(named(&events), [false, false]);
}

/// One method stopped does not stop the others, and what was moved and not
/// confirmed back is named.
#[tokio::test]
async fn a_blocked_part_of_the_grids_items_is_named() {
    let (result, events, _) = on_the_bench(&GridFlow { op: GridOp::Industroyer }, &[2]).await;
    assert!(
        result.message.starts_with("[PARTIAL] ")
            && result.message.contains(": 4 of 5 parts done: IEC 104: ")
            && result.message.ends_with(
                "; NOT DONE: IEC 61850: ICS connection to the bench failed: connection refused (a blocking firewall \
                 looks the same)"
            ),
        "{}",
        result.message
    );
    assert!(events.iter().any(|e| e == "5 3128 close"), "{events:?}");
    // A single double command dropped ends that station, not the other.
    let lost = vec!["2e0106000100ec040005".to_string()];
    let (result, events, _) = run_on(&GridFlow { op: GridOp::Industroyer2 }, Bench { lost, ..Bench::default() }).await;
    assert!(result.message.contains(": 1 of 2 parts done: station 2: "), "{}", result.message);
    assert!(result.message.contains("no answer to C_DC_NA_1 execute station 1 output 1260 order 0x05: "), "{}", result.message);
    assert!(!events.iter().any(|e| e.contains("0100ed040005")), "{events:?}");

    // An order whose answer is lost is ordered back; and named if that is not
    // confirmed either.
    let order = |close: bool| hex::encode(crate::techniques::ics::mms::order(close, bench_now().timestamp() as u32));
    for (lost, left) in [
        (vec![order(false)], ""),
        (vec![order(false), order(true)], "; NOT put back: switch SBENCH_F60CTRL/CSWI1"),
    ] {
        let (result, events, _) = run_on(&GridFlow { op: GridOp::Mms }, Bench { lost, ..Bench::default() }).await;
        let wanted = format!(
            ": 0 of 1 parts done; NOT DONE: switches: no answer to write SBENCH_F60CTRL/CSWI1$CO$Pos$Oper (open): ICS \
             read timed out (a blocking firewall looks the same){left}"
        );
        assert!(!result.success && result.message.ends_with(&wanted), "{}", result.message);
        assert!(events.iter().any(|e| e.ends_with(&order(true))), "{events:?}");
        assert!(!events.iter().any(|e| e.contains(&hex::encode("CSWI2$CO"))), "{events:?}");
    }
    // The trip's answer lost: the outstation may have done it, so it is
    // restarted; a request lost after its restart left nothing to put back.
    let trip = "6400000000005b".to_string();
    let restart = hex::encode(dnp3_client::request(dnp3_client::OUTSTATION, 15, dnp3_client::COLD_RESTART, &[]));
    let point = hex::encode(dnp3_client::request(dnp3_client::OUTSTATION, 2, dnp3_client::READ, &[30, 0, 0, 202, 202]));
    let enable = hex::encode(dnp3_client::request(
        dnp3_client::OUTSTATION,
        1,
        dnp3_client::ENABLE_UNSOLICITED,
        &[60, 2, 6, 60, 3, 6, 60, 4, 6],
    ));
    let order = |n, function, objects: &[u8]| {
        hex::encode(dnp3_client::request(dnp3_client::OUTSTATION, n, function, objects))
    };
    let stop = order(5, dnp3_client::STOP_APPLICATION, &[90, 1, 6]);
    let warm = order(6, dnp3_client::WARM_RESTART, &[]);
    let cold = order(7, dnp3_client::COLD_RESTART, &[]);
    let nothing = " (a blocking firewall looks the same)";
    let breaker = "; NOT put back: breaker 0 of the outstation";
    let left = "; NOT put back: breaker 0 and the application of the outstation";
    let reports = "; NOT put back: the unsolicited reports of the outstation";
    for (lost, what, end) in [
        (vec![trip.clone()], "direct operate: trip breaker 0", "; put back by a cold restart"),
        (vec![trip, restart.clone()], "direct operate: trip breaker 0", breaker),
        (vec![stop, restart.clone()], "stop the application", left),
        (vec![warm, restart.clone()], "warm restart", left),
        (vec![cold], "cold restart", nothing),
        (vec![enable.clone()], "enable unsolicited reports", "; put back by a cold restart"),
        (vec![enable, restart.clone()], "enable unsolicited reports", reports),
        (vec![point], "read analog input 202, which does not exist", nothing),
    ] {
        let (result, events, _) = run_on(&GridFlow { op: GridOp::Dnp3 }, Bench { lost, ..Bench::default() }).await;
        let why = format!("NOT DONE: outstation: no answer to {what}: ");
        let message = &result.message;
        assert!(!result.success && message.contains(&why) && message.ends_with(end), "{message}");
        assert_eq!(events.iter().any(|e| e.ends_with(&restart)), end != nothing, "{events:?}");
    }
}

/// Answers that are whole but not to what was asked, or that refuse it: never
/// done.
#[tokio::test]
async fn a_wrong_answer_is_not_an_answer() {
    let said = |op: GridOp, hex: &str| {
        let says = [(1, hex::decode(hex).unwrap())].into_iter().collect();
        async move { run_on(&GridFlow { op }, Bench { says, ..Bench::default() }).await.0.message }
    };
    let confirm = "0300001611d00001000300c0010ac1020000c2020001";
    let cases: [(GridOp, &str, &str); 9] = [
        (GridOp::Mms, "0300000702f08000", "not a COTP Connection Confirm"),
        (GridOp::Mms, "485454502f312e31", "the answer is not a TPKT"),
        (GridOp::Mms, &format!("{confirm}0300000902f0801900"), "the MMS association was not accepted"),
        // A checksum, another station's answer, another sequence, a refusal.
        (GridOp::Dnp3, "05640a4401000a006e25c0c0818000b3f4", "a wrong DNP3 checksum"),
        (GridOp::Dnp3, "05640a4401000b008c0bc0c0818000b3f3", "the answer is not DNP3"),
        (GridOp::Dnp3, "05640a4401000a006e25c1c18180005d12", "an answer to something else"),
        (GridOp::Dnp3, "05640a4401000a006e25c0c0818000b3f3", "read the vendor's name: not the answer to it"),
        (GridOp::Cosmicenergy, "68040b000000680e0000020064014700010000000014", "refused (type 100, cause 7, negative)"),
        (GridOp::Cosmicenergy, "680423000000", "STARTDT was not confirmed"),
    ];
    for (op, hex, wanted) in cases {
        let message = said(op, hex).await;
        assert!(message.contains("NOT DONE: ") && message.contains(wanted), "{wanted}: {message}");
    }
    // Confirmed, but for another output: not this one's answer.
    let answers = "68040b000000680e0000020064010a00010000000014680e020004002d010a000100230000 01".replace(' ', "");
    let message = said(GridOp::Cosmicenergy, &answers).await;
    assert!(message.contains("no answer to C_SC_NA_1 execute station 1 output 34 order 0x01"), "{message}");
}

/// Three services at once, the S7 and Modbus sessions of the techniques with
/// one connection among them.
struct Mixed;

#[async_trait]
impl Flow for Mixed {
    fn spec(&self) -> Spec {
        Spec {
            id: "T0000-MIXED",
            name: "A test flow",
            category: "execution",
            legs: &[
                Leg { service: IcsService::S7comm, connections: 1 },
                Leg { service: IcsService::ModbusTcp, connections: 1 },
                Leg { service: IcsService::Iec104, connections: 1 },
            ],
            matrix: Matrix::Enterprise,
            description: "",
            detection: String::new(),
            log: "/tmp/signalbench_t0000_mixed.log",
            plan: "test".into(),
            polling: None,
            saves: None,
        }
    }

    async fn exchange<L: Line>(&self, run: &Run<'_, L>) {
        let s7 = run.part(IcsService::S7comm, "identity", async {
            let mut call = run.dial(IcsService::S7comm).await?;
            let (wire, t) = call.session();
            let mut s7 = s7c::S7::open(wire, t, run.params.step).await?;
            let records = s7.szl(0x0011, 0).await?.record(1).is_some();
            call.end().await;
            Ok(format!("read: {records}"))
        });
        let modbus = run.part(IcsService::ModbusTcp, "coils", async {
            let mut call = run.dial(IcsService::ModbusTcp).await?;
            let request = mb::adu(1, mb::UNIT, &mb::read_request(0x01, 0, 8));
            call.send(Kind::Read, "read coils", &request).await?;
            let head = call.read(7).await?;
            let rest = call.read(usize::from(head[5]) - 1).await?;
            call.got("coils", &rest);
            // Not ended: dropped, and in the log all the same.
            Ok(format!("{} byte(s)", rest.len()))
        });
        // A state change called a read never leaves.
        let refused = run.part(IcsService::Iec104, "a lie", async {
            let mut call = run.dial(IcsService::Iec104).await?;
            call.send(Kind::Read, "a command", &hex::decode("680e000000002d010600010022000001").unwrap()).await?;
            Ok(String::new())
        });
        futures::join!(s7, modbus, refused);
    }
}

#[tokio::test]
async fn a_flow_over_several_services() {
    let (result, events, log) = on_the_bench(&Mixed, &[]).await;
    assert!(result.message.starts_with("[PARTIAL] A test flow: s7.signalbench.sigre.xyz:102, sinkhole.signalbench.sigre.xyz:502, sinkhole.signalbench.sigre.xyz:2404: "), "{}", result.message);
    assert!(result.message.contains("2 of 3 parts done: identity: read: true; coils: 3 byte(s); NOT DONE: a lie: a command: "), "{}", result.message);
    assert!(!events.iter().any(|e| e.contains("2404 send")), "{events:?}");
    assert!(log.contains("-- connection 2 (Modbus TCP)") && log.contains("S->C coils (3 bytes) "), "{log}");
    assert!(log.contains("(MITRE ATT&CK Enterprise)"), "{log}");
}

const TWO: &[Leg] = &[Leg { service: IcsService::Iec104, connections: 2 }, Leg { service: IcsService::S7comm, connections: 1 }];

async fn within<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), what).await.expect("not within 10 s")
}

const STARTDT: [u8; 6] = [0x68, 4, 7, 0, 0, 0];

/// A connection to `to` that has had STARTDT confirmed.
async fn started(to: SocketAddr) -> TcpStream {
    let mut stream = TcpStream::connect(to).await.unwrap();
    stream.write_all(&STARTDT).await.unwrap();
    let mut con = [0u8; 6];
    within(stream.read_exact(&mut con)).await.unwrap();
    assert_eq!(con, [0x68, 4, 0x0B, 0, 0, 0]);
    stream
}

/// Whether the other end closed it with nothing sent.
async fn closed(mut stream: TcpStream) -> bool {
    let mut got = Vec::new();
    let _ = within(stream.read_to_end(&mut got)).await;
    got.is_empty()
}

#[tokio::test]
async fn several_connections_are_served_at_once_each_told_of_and_no_more_than_planned() {
    let (setup, mut link) = VoltronDevice::on_loopback("127.0.0.1");
    // The victim's address is another host's: 127.0.0.1 is the attacker here.
    let setup = VoltronDevice { bind: Some("127.0.0.2".parse().unwrap()), ..setup };
    let (stop, stopped) = watch::channel(None);
    let task = tokio::spawn(async move { setup.with_stop(stopped).serve_legs(TWO).await });
    let listening = within(link.ready.recv()).await.unwrap();
    let (iec, s7) = (listening.listen, listening.more[0].listen);
    assert_eq!((listening.protocol, listening.more[0].protocol, listening.more.len()), ("IEC 104", "S7comm", 1));
    assert_ne!(iec.port(), s7.port());
    let (one, two) = (started(iec).await, started(iec).await);
    for stream in [&one, &two] {
        let word = within(link.accepted.recv()).await.unwrap();
        assert_eq!((word.peer, word.listen), (stream.local_addr().unwrap(), iec));
    }
    // A third to the same service: refused, though another service still
    // waits; and nobody is told of it.
    assert!(closed(TcpStream::connect(iec).await.unwrap()).await);
    let last = TcpStream::connect(s7).await.unwrap();
    let word = within(link.accepted.recv()).await.unwrap();
    assert_eq!((word.peer, word.listen), (last.local_addr().unwrap(), s7));
    // The attacker is done: those still open end, and it reports them all.
    drop(one);
    stop.send_replace(Some("the attacker is done".into()));
    let report = within(task).await.unwrap();
    assert_eq!(report.ended, "stopped by the hive (the attacker is done)");
    assert_eq!((report.requests, report.refused_total), (2, 1), "{report:?}");
    assert_eq!(report.refused[0].why, "one more than the 2 connection(s) the technique opens");
    assert_eq!(report.operations, [("STARTDT".to_string(), 2)]);
    let legs: Vec<(&str, u16, u32, u32, u32)> =
        report.legs.iter().map(|l| (&l.service[..], l.port, l.connections, l.planned, l.requests)).collect();
    assert_eq!(legs, [("IEC 104", 2404, 2, 2, 2), ("S7comm", 102, 1, 1, 0)]);
    assert!(link.accepted.recv().await.is_none(), "one more was told of");
    assert!(TcpStream::connect(iec).await.is_err(), "still listening");
}

#[tokio::test]
async fn a_device_with_all_its_connections_served_ends_by_itself() {
    let (setup, mut link) = VoltronDevice::on_loopback("127.0.0.1");
    let setup = VoltronDevice { bind: Some("127.0.0.2".parse().unwrap()), ..setup };
    let legs = &[Leg { service: IcsService::Iec104, connections: 2 }];
    let task = tokio::spawn(async move { setup.serve_legs(legs).await });
    let iec = within(link.ready.recv()).await.unwrap().listen;
    for _ in 0..2 {
        drop(started(iec).await);
    }
    let report = within(task).await.unwrap();
    assert_eq!(report.ended, "all 2 connection(s) served");
    assert!(report.served() && report.requests == 2, "{report:?}");
}

#[tokio::test]
async fn several_connections_serve_the_attackers_address_only_and_bounded_plans() {
    // From 127.0.0.1, when the attacker is 127.0.0.3.
    let (setup, mut link) = VoltronDevice::on_loopback("127.0.0.3");
    let task = tokio::spawn(async move { setup.with_deadline(Duration::from_millis(700)).serve_legs(TWO).await });
    let iec = within(link.ready.recv()).await.unwrap().listen;
    assert!(closed(TcpStream::connect(iec).await.unwrap()).await);
    let report = within(task).await.unwrap();
    assert!(!report.served() && report.refused[0].why == "not the attacker's address", "{report:?}");
    assert_eq!(report.ended, "the deadline (0 s) passed");
    assert!(link.accepted.recv().await.is_none());
    // Plans no technique may have, and a service without a device: nothing listens.
    let leg = |service, connections| Leg { service, connections };
    for (legs, why) in [
        (vec![], "0 services"),
        (vec![leg(IcsService::Iec104, 81)], "81 connections"),
        (vec![leg(IcsService::S7comm, 1), leg(IcsService::Mms, 1)], "two services on port 102"),
    ] {
        let (setup, mut link) = VoltronDevice::on_loopback("127.0.0.3");
        let report = within(setup.serve_legs(&legs)).await;
        assert!(report.ended.contains(why), "{}", report.ended);
        assert!(link.ready.recv().await.is_none(), "it listened");
    }
}

/// Answers what it is sent, once more.
struct Echo;

impl Engine for Echo {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        Ok(Some(buf.len()).filter(|n| *n > 0))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        let answer = Answer::to("an echo", vec![message.to_vec()]);
        if message == b"bye" {
            answer.closing("said goodbye")
        } else {
            answer
        }
    }
}

#[tokio::test]
async fn a_udp_flow_is_opened_by_an_empty_datagram_and_only_the_attackers_is_answered() {
    let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = device.local_addr().unwrap();
    let (tell, mut told) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut report = DeviceReport::default();
        let deadline = Instant::now() + Duration::from_secs(10);
        let attacker = "127.0.0.1".parse().unwrap();
        let ended = datagram_session(&mut Echo, &device, attacker, deadline, &tell, &mut report).await;
        (ended, report)
    });
    let from = |ip: &'static str| async move { UdpSocket::bind((ip, 0)).await.unwrap() };
    let mut buf = [0u8; 64];
    let mut silent = async |socket: &UdpSocket| {
        let answer = tokio::time::timeout(Duration::from_millis(150), socket.recv_from(&mut buf)).await;
        assert!(answer.is_err(), "answered {answer:?}");
    };
    // Another address, and the attacker's own before its flow is open.
    let (stranger, attacker, second) = (from("127.0.0.9").await, from("127.0.0.1").await, from("127.0.0.1").await);
    for (socket, bytes) in [(&stranger, &b""[..]), (&stranger, b"hello"), (&attacker, b"hello")] {
        socket.send_to(bytes, at).await.unwrap();
        silent(socket).await;
    }
    assert!(told.try_recv().is_err());
    // Opened: told of once, answered with nothing.
    for _ in 0..2 {
        attacker.send_to(b"", at).await.unwrap();
        silent(&attacker).await;
    }
    let word = within(told.recv()).await.unwrap();
    assert_eq!((word.peer, word.listen), (attacker.local_addr().unwrap(), at));
    assert!(told.try_recv().is_err());
    // A second flow of the attacker's, and the stranger again: silence.
    for (socket, bytes) in [(&second, &b""[..]), (&second, b"hello"), (&stranger, b"hello")] {
        socket.send_to(bytes, at).await.unwrap();
        silent(socket).await;
    }
    let mut buf = [0u8; 64];
    for bytes in [&b"hello"[..], b"bye"] {
        attacker.send_to(bytes, at).await.unwrap();
        let (n, from) = within(attacker.recv_from(&mut buf)).await.unwrap();
        assert_eq!((&buf[..n], from), (bytes, at));
    }
    let (ended, report) = within(task).await.unwrap();
    assert_eq!((ended.as_str(), report.requests, report.refused_total), ("said goodbye", 2, 6), "{report:?}");
}

/// Takes each byte for a message, and is patient for 400 ms.
struct Bytes;

impl Engine for Bytes {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        Ok((!buf.is_empty()).then_some(1))
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        Answer::to("a byte", vec![message.to_vec()])
    }

    fn patience(&self) -> Duration {
        Duration::from_millis(400)
    }
}

/// One connection carries so many messages and no more.
#[tokio::test]
async fn a_connection_ends_after_its_most_messages() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut attacker = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (stream, _) = listener.accept().await.unwrap();
    let task = tokio::spawn(async move {
        let mut report = DeviceReport::default();
        let deadline = Instant::now() + Duration::from_secs(30);
        let ended = stream_session(&mut Bytes, stream, deadline, &mut report).await;
        (ended, report.requests)
    });
    attacker.write_all(&vec![b'x'; MAX_MESSAGES as usize + 1000]).await.unwrap();
    let mut answers = Vec::new();
    let _ = within(attacker.read_to_end(&mut answers)).await;
    let ended = within(task).await.unwrap();
    assert_eq!((ended, answers.len() as u32), (("4000 messages".to_string(), MAX_MESSAGES), MAX_MESSAGES));
}

/// A flow to a device that `engine` is: its end, the attacker's (opened, and
/// that told), a stranger's, and the session with what it came to.
type Session = tokio::task::JoinHandle<(String, DeviceReport)>;
async fn flow_to(mut engine: impl Engine + 'static) -> (SocketAddr, UdpSocket, UdpSocket, Session) {
    let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = device.local_addr().unwrap();
    let (tell, mut told) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        let mut report = DeviceReport::default();
        let deadline = Instant::now() + Duration::from_secs(60);
        let attacker = "127.0.0.1".parse().unwrap();
        let ended = datagram_session(&mut engine, &device, attacker, deadline, &tell, &mut report).await;
        (ended, report)
    });
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    attacker.send_to(b"", at).await.unwrap();
    within(told.recv()).await.unwrap();
    (at, attacker, UdpSocket::bind("127.0.0.9:0").await.unwrap(), task)
}

/// One message of the attacker's flow, answered.
async fn asked(attacker: &UdpSocket, at: SocketAddr) -> bool {
    let mut buf = [0u8; 8];
    attacker.send_to(b"x", at).await.unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(3), attacker.recv_from(&mut buf)).await;
    answer.is_ok_and(|got| got.unwrap().0 == 1)
}

/// A flow carries so many messages, and so many datagrams, and no more; what
/// a stranger sends is none of them.
#[tokio::test]
async fn a_udp_flow_ends_after_its_most_messages_or_datagrams_and_a_strangers_do_not_count() {
    let (at, attacker, _, task) = flow_to(Echo).await;
    for n in 0..MAX_MESSAGES {
        assert!(asked(&attacker, at).await, "message {n}");
    }
    attacker.send_to(b"x", at).await.unwrap();
    let (ended, report) = within(task).await.unwrap();
    assert_eq!((ended.as_str(), report.requests), ("4000 messages", MAX_MESSAGES));

    // A hundred at a time, and then a message whose answer says that they
    // were read: more would not fit the socket's buffer.
    const AT_ONCE: u32 = 100;
    let rounds = MAX_DATAGRAMS / AT_ONCE + 1;
    let (at, attacker, stranger, task) = flow_to(Echo).await;
    for _ in 0..rounds {
        for _ in 0..AT_ONCE {
            stranger.send_to(b"hello", at).await.unwrap();
        }
        assert!(asked(&attacker, at).await, "ended by a stranger");
    }
    let mut answered = 0;
    while answered < rounds {
        for _ in 0..AT_ONCE {
            attacker.send_to(b"", at).await.unwrap();
        }
        if !asked(&attacker, at).await {
            break;
        }
        answered += 1;
    }
    assert!(answered < rounds, "it does not end");
    let (ended, report) = within(task).await.unwrap();
    assert_eq!(ended, "20000 datagrams");
    assert!(report.refused_total > MAX_DATAGRAMS, "{report:?}");
}

/// The device waits for the attacker's next datagram, not for a stranger's:
/// one that sends all the time does not keep it there.
#[tokio::test]
async fn a_strangers_datagrams_do_not_keep_an_idle_udp_flow_open() {
    let (at, attacker, stranger, task) = flow_to(Bytes).await;
    assert!(asked(&attacker, at).await);
    let started = Instant::now();
    while !task.is_finished() {
        assert!(started.elapsed() < Duration::from_secs(8), "kept open by a stranger");
        stranger.send_to(b"hello", at).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (ended, report) = task.await.unwrap();
    assert!(ended.contains("idle"), "{ended}");
    assert!(report.requests == 1 && report.refused_total > 0, "{report:?}");
}

/// Every technique's victim can be the device it needs, and says what it is.
#[test]
fn every_service_a_technique_names_has_a_device() {
    for info in crate::techniques::get_all_techniques().iter().map(|t| t.info()) {
        let legs = crate::voltron::flow::legs_of(&info.id);
        if legs.is_empty() {
            assert_ne!(info.matrix, Matrix::Ics, "{} declares no service", info.id);
            continue;
        }
        assert_eq!(crate::safety::ics_target::legs_refused(legs), None, "{}", info.id);
        for leg in legs {
            assert!(engine::emulated(leg.service), "{}: no {} device", info.id, leg.service.label());
        }
    }
}
