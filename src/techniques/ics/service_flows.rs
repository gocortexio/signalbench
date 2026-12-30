// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What is left of the control network's services: a safety controller's
//! protocol, the web pages and logins of controllers, and MQTT.  Four are a
//! protocol's or a product's own requests and say nothing of good or bad:
//! T1692.001-TRISTATION, T0888-WEB, T1694.001-SEL and T1071.005-MQTT.  Two are
//! published attacks: T1692.001-TRITON and T1071.005-IOCONTROL.  The two over
//! TriStation, which is UDP, go to a Voltron peer or nowhere; the two over
//! MQTT are Enterprise's.
//!
//! The requests, their order and the time between them are
//! ot_lab.py's, byte for byte (`safety::ics_device::leg_tests`
//! compares them), but for the Host of the web pages: a name of our own for
//! each product.  Nothing that is received is ever run.

use super::flow::{over_the_guard, run_flow, Call, Flow, Line, Run};
use super::http;
use super::mqtt::Mqtt;
use super::tristation::{self, TriStation};
use super::wire::{cleanup, hex_shown, listed, Kind, Spec, Wire};
use crate::config::TechniqueConfig;
use crate::safety::ics_target::{IcsService, Leg, StateChange};
use crate::techniques::{AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, Technique};
use async_trait::async_trait;
use std::collections::BTreeMap;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceOp {
    /// T1692.001-TRISTATION, for a Voltron peer only.
    TriStation,
    /// T1692.001-TRITON: the safety controllers of a petrochemical plant,
    /// 2017.  For a Voltron peer only.
    Triton,
    /// T0888-WEB.
    WebPages,
    /// T1694.001-SEL.
    DefaultLogins,
    /// T1071.005-MQTT, an Enterprise technique.
    Mqtt,
    /// T1071.005-IOCONTROL: fuel pumps and routers, 2023 and 2024.  An
    /// Enterprise technique.
    Iocontrol,
}

/// The services of each and the connections it opens to them.
pub const fn legs(op: ServiceOp) -> &'static [Leg] {
    match op {
        ServiceOp::TriStation | ServiceOp::Triton => &[Leg { service: IcsService::TriStation, connections: 1 }],
        // One for each page.
        ServiceOp::WebPages => &[Leg { service: IcsService::Http, connections: 23 }],
        ServiceOp::DefaultLogins => &[
            Leg { service: IcsService::Ftp, connections: 1 },
            Leg { service: IcsService::Telnet, connections: 1 },
        ],
        ServiceOp::Mqtt | ServiceOp::Iocontrol => &[Leg { service: IcsService::Mqtt, connections: 1 }],
    }
}

pub struct ServiceFlow {
    pub op: ServiceOp,
}

fn spec_of(op: ServiceOp) -> Spec {
    match op {
        ServiceOp::TriStation => Spec {
            id: "T1692.001-TRISTATION",
            name: "Unauthorized Message: Command Message (TriStation)",
            category: "impair_process_control",
            legs: legs(op),
            matrix: Matrix::Ics,
            description: "Reads and commands a Triconex safety controller as its engineering software does, with \
                          TriStation on UDP 1502: its status read, attached, its chassis read, a download change \
                          started, room for a program asked for with plain text in it, the change ended, the program \
                          halted and run. One flow. Only between two SignalBench hosts, as it is UDP: the victim \
                          answers in the controller's place. The program is running again at the end; the download change stays, \
                          with that made-up controller, until the run is over.",
            detection: "TriStation on UDP 1502 from a host that is not the safety system's engineering workstation: \
                        the functions 0x01, 0x37 and 0x0B (a download change), 0x15 (halt) and 0x14 (run). The \
                        sinkhole does not answer it: name a victim."
                .to_string(),
            log: "/tmp/signalbench_t1692_001_tristation.log",
            plan: "send a connection request, get the control program's status, attach, get the chassis status, start \
                   a download change, allocate a program (plain text), end the change, get the status, halt and run \
                   the program"
                .to_string(),
            polling: None,
            saves: None,
        },
        ServiceOp::Triton => Spec {
            id: "T1692.001-TRITON",
            name: "Unauthorized Message: Command Message (TRITON)",
            category: "impair_process_control",
            legs: legs(op),
            matrix: Matrix::Ics,
            description: "Simulates TRITON, the malware found in the safety controllers of a petrochemical plant in \
                          2017, by its network traffic and with no malware: over TriStation on UDP 1502 it connects, \
                          reads the status and makes a download change, half a second apart. What it puts where the \
                          malware's program was is plain text. Then the program is halted and run: the malware had \
                          both commands, but was not seen to use them. One flow, only between two SignalBench hosts, \
                          as it is UDP: the victim answers in the controller's place. Like the attack it puts nothing back.",
            detection: "TriStation on UDP 1502 from any host but the safety system's engineering workstation: a \
                        connection request, status 0x13, then a download change (0x01, 0x37, 0x0B) within seconds; \
                        halt (0x15) and run (0x14). The sinkhole does not answer it: name a victim."
                .to_string(),
            log: "/tmp/signalbench_t1692_001_triton.log",
            plan: "send a connection request, get the control program's status, attach, get the chassis status, start \
                   a download change, allocate a program (plain text), end the change, get the status, halt and run \
                   the program"
                .to_string(),
            polling: None,
            saves: None,
        },
        ServiceOp::WebPages => Spec {
            id: "T0888-WEB",
            name: "Remote System Information Discovery (controller web pages)",
            category: "discovery",
            legs: legs(op),
            matrix: Matrix::Ics,
            description: "Reads the web pages by which controllers tell what they are, over HTTP on TCP 80: 16 of a \
                          Rockwell controller (its network and memory diagnostics, system data, chassis), 5 of an SEL \
                          device (its sign-in pages, script and stylesheet) and 2 of a Siemens S7-1200. They are the \
                          paths of NSA's ELITEWOLF rules. 23 connections, 0.2 s apart, one page each. Every one goes \
                          to the sinkhole; the Host header names the product. Nothing is written.",
            detection: "Requests for /rokform/, /chassisWho.asp, a .sel page or /CSS/S7Web.css from a host that is no \
                        engineering workstation, one after another. The sinkhole answers on port 80 to the names \
                        rockwell, sel-relay and s7web under signalbench.sigre.xyz. SignalBench has them in the Host \
                        header alone: it connects to the sinkhole's address and looks none of them up."
                .to_string(),
            log: "/tmp/signalbench_t0888_web.log",
            plan: "GET 23 pages, one in each connection: 16 as rockwell.signalbench.sigre.xyz, 5 as \
                   sel-relay.signalbench.sigre.xyz, 2 as s7web.signalbench.sigre.xyz"
                .to_string(),
            polling: None,
            saves: None,
        },
        ServiceOp::DefaultLogins => Spec {
            id: "T1694.001-SEL",
            name: "Insecure Credentials: Default Credentials (SEL FTP and Telnet)",
            category: "lateral_movement",
            legs: legs(op),
            matrix: Matrix::Ics,
            description: "Logs in to an SEL communications processor with the default passwords its manual prints: by \
                          FTP (TCP 21) as FTPUSER and as ACC, then asks for three settings files and offers two; by \
                          Telnet (TCP 23) it goes to access level 1 (ACC) and to calibration (CAL). Two connections. \
                          No file goes over in either direction and nothing is changed.",
            detection: "FTP logins as FTPUSER, ACC or 2AC, and SET_DNP1.TXT or DNPMAP.TXT asked for or offered; the \
                        words ACC and CAL sent to TCP 23 and the answer Calibration Access Established. The \
                        sinkhole answers as an SEL-2032 on sinkhole.signalbench.sigre.xyz:21 and :23."
                .to_string(),
            log: "/tmp/signalbench_t1694_001_sel.log",
            plan: "log in by FTP as FTPUSER and ACC, change to /SEL-2701, RETR three files, STOR two and QUIT; send \
                   ACC, CAL and QUIT by Telnet"
                .to_string(),
            polling: None,
            saves: None,
        },
        ServiceOp::Mqtt => Spec {
            id: "T1071.005-MQTT",
            name: "Application Layer Protocol: Publish/Subscribe Protocols (MQTT)",
            category: "command_and_control",
            legs: legs(op),
            matrix: Matrix::Enterprise,
            description: "Talks to an MQTT broker as any client does, in clear text on TCP 1883: connect, subscribe to \
                          a topic, receive a message on it, publish one of its own, ping and disconnect. One \
                          connection, no password. The sinkhole's broker lets in this client and IOCONTROL's \
                          login, no other, and passes nothing on.",
            detection: "MQTT on TCP 1883 to a broker that is not the site's own: CONNECT, SUBSCRIBE and PUBLISH. The \
                        sinkhole's broker answers on sinkhole.signalbench.sigre.xyz:1883."
                .to_string(),
            log: "/tmp/signalbench_t1071_005_mqtt.log",
            plan: "connect, subscribe to ot-lab/check and receive its message, publish one on signalbench/test, ping \
                   and disconnect"
                .to_string(),
            polling: None,
            saves: None,
        },
        ServiceOp::Iocontrol => Spec {
            id: "T1071.005-IOCONTROL",
            name: "Application Layer Protocol: Publish/Subscribe Protocols (IOCONTROL)",
            category: "command_and_control",
            legs: legs(op),
            matrix: Matrix::Enterprise,
            description: "Simulates IOCONTROL, the CyberAv3ngers group's malware for fuel pumps and routers, by the \
                          MQTT traffic Claroty published of it in December 2024 and with no malware: connect with its \
                          client number and the name and password cut from it, say hello, subscribe to its orders and \
                          answer the two that come. The host in the hello and both answers are made up: no order is \
                          ever run. The malware spoke TLS on 8883; this is clear text on TCP 1883, so that it can be \
                          read. One connection.",
            detection: "An MQTT client whose number is a UUID, with that number's characters 3 to 8 for a name and 13 \
                        to 30 for a password; the topics <number>/hello, /push and /output; a hello in JSON with \
                        hostname, device_model and firmware_version. The sinkhole's broker answers on \
                        sinkhole.signalbench.sigre.xyz:1883."
                .to_string(),
            log: "/tmp/signalbench_t1071_005_iocontrol.log",
            plan: "connect with the published client number, name and password, publish a hello, subscribe to its \
                   /push topic, answer the two orders that come with made-up text, ping and disconnect"
                .to_string(),
            polling: None,
            saves: None,
        },
    }
}

#[async_trait]
impl AttackTechnique for ServiceFlow {
    fn info(&self) -> Technique {
        spec_of(self.op).info()
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(run_flow(self, config, dry_run, over_the_guard))
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(cleanup(artifacts))
    }
}

#[async_trait]
impl Flow for ServiceFlow {
    fn spec(&self) -> Spec {
        spec_of(self.op)
    }

    async fn exchange<L: Line>(&self, run: &Run<'_, L>) {
        match self.op {
            ServiceOp::TriStation => {
                run.part(IcsService::TriStation, "controller", safety_controller(run, true)).await;
            }
            ServiceOp::Triton => {
                run.part(IcsService::TriStation, "controller", safety_controller(run, false)).await;
            }
            ServiceOp::WebPages => {
                for (name, host, pages) in [
                    ("Rockwell pages", "rockwell", &ROCKWELL_PAGES[..]),
                    ("SEL pages", "sel-relay", &SEL_PAGES),
                    ("Siemens pages", "s7web", &SIEMENS_PAGES),
                ] {
                    run.part(IcsService::Http, name, web_pages(run, host, pages)).await;
                }
            }
            ServiceOp::DefaultLogins => {
                run.part(IcsService::Ftp, "FTP", ftp_logins(run)).await;
                run.part(IcsService::Telnet, "Telnet", telnet_access(run)).await;
            }
            ServiceOp::Mqtt => {
                run.part(IcsService::Mqtt, "broker", publish_and_subscribe(run)).await;
            }
            ServiceOp::Iocontrol => {
                run.part(IcsService::Mqtt, "broker", iocontrol(run)).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TriStation
// ---------------------------------------------------------------------------

/// After each command.
const PAUSE: Duration = Duration::from_millis(500);

/// T1692.001-TRISTATION (`back`: the program is left running, whatever was
/// lost on the way) and T1692.001-TRITON.
async fn safety_controller<L: Line>(run: &Run<'_, L>, back: bool) -> Result<String, String> {
    let mut call = run.dial(IcsService::TriStation).await?;
    let mut controller = TriStation::on(&mut call, run.params.step);
    let mut halted = false;
    let done = change_and_mode(run, &mut controller, &mut halted).await;
    if back && halted && run.put_back(controller.ask(&tristation::RUN)).await.is_err() {
        run.left("the control program, which may be halted");
    }
    let project = done?;
    call.end().await;
    Ok(format!(
        "project {project}, status read; attached, chassis status read; a download change started, plain text \
         allocated, the change ended; the program halted and run, each answered"
    ))
}

async fn change_and_mode<L: Line>(
    run: &Run<'_, L>,
    controller: &mut TriStation<'_, '_, L::Conn>,
    halted: &mut bool,
) -> Result<String, String> {
    controller.connect().await?;
    let project = controller.status().await?;
    run.identity(format!("TriStation, project {project}"));
    run.pause(PAUSE).await;
    use tristation::{ALLOCATE, ATTACH, CHASSIS, END_CHANGE, HALT, RUN, START_CHANGE};
    for command in [&ATTACH, &CHASSIS, &START_CHANGE, &ALLOCATE, &END_CHANGE] {
        controller.ask(command).await?;
        run.pause(PAUSE).await;
    }
    controller.status().await?;
    run.pause(PAUSE).await;
    run.goes_on()?;
    // An order whose answer is lost may have been carried out.
    *halted = true;
    controller.ask(&HALT).await?;
    run.pause(PAUSE).await;
    controller.ask(&RUN).await?;
    *halted = false;
    run.pause(PAUSE).await;
    Ok(project)
}

// ---------------------------------------------------------------------------
// Web pages
// ---------------------------------------------------------------------------

/// Between two pages.
const BETWEEN_PAGES: Duration = Duration::from_millis(200);

/// A path, and what its answer has that another's (a firewall's block page)
/// has not.
type Asked = (&'static str, &'static str);

const ROCKWELL_PAGES: [Asked; 16] = [
    ("/rokform/advancedDiags?pagereq=tcp", "TCP Statistics"),
    ("/rokform/advancedDiags?pagereq=udp", "UDP Statistics"),
    ("/rokform/advancedDiags?pagereq=iproute", "IP Routing Table"),
    ("/rokform/advancedDiags?pagereq=genmem", "General Memory Statistics"),
    ("/rokform/advancedDiags?pagereq=heap", "Heap Memory Statistics"),
    ("/rokform/advancedDiags?pagereq=icmp", "ICMP Statistics"),
    ("/rokform/advancedDiags?pagereq=igmp", "IGMP Statistics"),
    ("/rokform/advancedDiags?pagereq=arp", "ARP Table"),
    ("/rokform/advancedDiags?pagereq=if", "Interface Statistics"),
    ("/rokform/advancedDiags?pagereq=ip", "IP Statistics"),
    ("/rokform/advancedDiags?pagereq=crash", "Crash Display"),
    ("/rokform/SysDataDetail?name=otlab", "System Data"),
    ("/rokform/SysListDetail?name=otlab", "System Data"),
    ("/rokform/chassisDetail?slot=0", "Module Information"),
    ("/chassisWho.asp", "Browse Chassis"),
    ("/css/radevice.css", "#banner"),
];
const SEL_PAGES: [Asked; 5] = [
    // It wants a sign-in, and sends there.
    ("/home.sel", "Location: /default.sel"),
    ("/default.sel", "SEL-2488 - Login"),
    ("/errors/err401.sel?username=otlab", "SEL-2488 - Unauthorized"),
    ("/scripts/dScripts.sel", "function check(form)"),
    ("/css/sel.css?vid=1", "#login"),
];
const SIEMENS_PAGES: [Asked; 2] = [
    // No picture of that name.
    ("/Images/CPU1200/otlab.gif", "<h1>404 Not Found</h1>"),
    ("/CSS/S7Web.css", ".Navigation_Area"),
];

/// The pages of the product `host`, each in a connection of its own.  One that
/// is not answered does not stop the next: a firewall may know one path and
/// miss another.  A connection that cannot be made does.
async fn web_pages<L: Line>(run: &Run<'_, L>, host: &str, pages: &[Asked]) -> Result<String, String> {
    let mut answered: BTreeMap<String, usize> = BTreeMap::new();
    let mut not = Vec::new();
    for (path, wanted) in pages {
        let page = match run.dial(IcsService::Http).await {
            Ok(call) => web_page(call, host, path, wanted).await,
            Err(why) => {
                not.push(format!("{path} and what comes after it: {why}"));
                break;
            }
        };
        match page {
            Ok(status) => *answered.entry(status).or_default() += 1,
            Err(why) => not.push(format!("{path}: {why}")),
        }
        run.pause(BETWEEN_PAGES).await;
    }
    let statuses: Vec<String> = answered.iter().map(|(status, n)| format!("{n} with {status}")).collect();
    let count: usize = answered.values().sum();
    let said = format!("{count} of {} pages answered: {}", pages.len(), statuses.join(", "));
    match (not.is_empty(), answered.is_empty()) {
        (true, _) => Ok(said),
        (false, true) => Err(not.join("; ")),
        (false, false) => Err(format!("{said}; NOT {}", not.join("; "))),
    }
}

/// The page `path` of `host`: its status ("200 OK").
async fn web_page<W: Wire>(mut call: Call<'_, W>, host: &str, path: &str, wanted: &str) -> Result<String, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}.signalbench.sigre.xyz\r\nUser-Agent: Mozilla/5.0\r\n\
         Connection: close\r\n\r\n"
    );
    call.send(Kind::Read, &format!("GET {path} of {host}"), request.as_bytes()).await?;
    let (status, page) = http::to_close(&mut call).await?;
    call.end().await;
    let status = status.split_once(' ').map_or("", |(_, status)| status);
    if !page.contains(wanted) {
        return Err(format!("another server than ours answered: {status}"));
    }
    Ok(status.to_string())
}

// ---------------------------------------------------------------------------
// The logins of SEL's devices
// ---------------------------------------------------------------------------

/// After a line of FTP's, and one of Telnet's.
const AFTER_FTP: Duration = Duration::from_millis(200);
const AFTER_TELNET: Duration = Duration::from_millis(500);
/// The longest line, and the longest answer of the terminal.
const MAX_LINE: usize = 512;
const MAX_SHOWN: usize = 8192;

const LOGIN: Kind = Kind::Change(StateChange::Password);
const STORE: Kind = Kind::Change(StateChange::Write);

/// The names and passwords are the maker's printed defaults.
const FTP_LINES: [(Kind, &str); 12] = [
    (LOGIN, "USER FTPUSER"),
    (LOGIN, "PASS TAIL"),
    (LOGIN, "USER ACC"),
    (LOGIN, "PASS otter"),
    (LOGIN, "USER 2AC"),
    (Kind::Read, "CWD /SEL-2701"),
    (Kind::Read, "RETR SET_DNP1.TXT"),
    (Kind::Read, "RETR DNPMAP.TXT"),
    (Kind::Read, "RETR ERR.TXT"),
    (STORE, "STOR SET_DNP1.TXT"),
    (STORE, "STOR DNPMAP.TXT"),
    (Kind::Read, "QUIT"),
];

/// The next line of `call`'s, without its end.
async fn text_line<W: Wire>(call: &mut Call<'_, W>, what: &str) -> Result<String, String> {
    let line = call.read_until(b"\n", MAX_LINE).await?;
    call.got(what, &line);
    Ok(String::from_utf8_lossy(&line).trim().to_string())
}

/// Whether `line` is a reply of FTP's: three digits and the rest.
fn is_ftp(line: &str) -> bool {
    line.len() > 3 && line.is_ascii() && line[..3].bytes().all(|b| b.is_ascii_digit()) && line[3..].starts_with(' ')
}

async fn ftp_logins<L: Line>(run: &Run<'_, L>) -> Result<String, String> {
    let mut call = run.dial(IcsService::Ftp).await?;
    let server = text_line(&mut call, "greeting").await?;
    if !is_ftp(&server) {
        return Err(format!("the greeting is not an FTP server's: {server:?}"));
    }
    let (mut logins, mut files) = (Vec::new(), Vec::new());
    for (kind, line) in FTP_LINES {
        call.send(kind, &format!("FTP {line}"), format!("{line}\r\n").as_bytes()).await?;
        let reply = text_line(&mut call, "reply").await?;
        if !is_ftp(&reply) {
            return Err(format!("{line}: the reply is not FTP's: {reply:?}"));
        }
        match &line[..4] {
            "PASS" => logins.push(reply),
            "RETR" | "STOR" => files.push(reply),
            _ => {}
        }
        run.pause(AFTER_FTP).await;
    }
    call.end().await;
    if let Some(refused) = logins.iter().find(|reply| !reply.starts_with("230")) {
        return Err(format!("every line answered, but a default password was refused: {refused:?}"));
    }
    let replies = listed(files.into_iter(), ", ");
    Ok(format!(
        "{server:?}; FTPUSER and ACC logged in with their default passwords; 3 files asked for and 2 offered, answered \
         {replies:?}"
    ))
}

/// The terminal's words are all sent and then read to the end: hanging up
/// early would hide the answer from what listens on the way.
async fn telnet_access<L: Line>(run: &Run<'_, L>) -> Result<String, String> {
    let mut call = run.dial(IcsService::Telnet).await?;
    let title = text_line(&mut call, "greeting").await?;
    for (kind, line) in [(LOGIN, "ACC"), (LOGIN, "CAL"), (Kind::Read, "QUIT")] {
        call.send(kind, &format!("Telnet {line}"), format!("{line}\r\n").as_bytes()).await?;
        run.pause(AFTER_TELNET).await;
    }
    let shown = call.read_to_close(MAX_SHOWN).await?;
    call.got("the terminal", &shown);
    call.end().await;
    if !String::from_utf8_lossy(&shown).contains("Calibration Access Established") {
        return Err(format!("calibration access was not given, or the answer arrived changed: {}", hex_shown(&shown)));
    }
    let title: Vec<&str> = title.split_whitespace().collect();
    Ok(format!("{:?}; access level 1 (ACC) and calibration access (CAL) given", title.join(" ")))
}

// ---------------------------------------------------------------------------
// MQTT
// ---------------------------------------------------------------------------

/// What ot_lab.py looks at its server with, before the malware's connection.
/// The sinkhole's broker, and a Voltron victim's, let in this client and
/// IOCONTROL's login, and refuse every other (return code 5).
const CLIENT: &str = "ot-lab-check";
const CHECK: &str = "ot-lab/check";
const TOPIC: &str = "signalbench/test";
const TEXT: &str = "SignalBench T1071.005-MQTT";

/// T1071.005-MQTT.
async fn publish_and_subscribe<L: Line>(run: &Run<'_, L>) -> Result<String, String> {
    let mut call = run.dial(IcsService::Mqtt).await?;
    let mut broker = Mqtt::on(&mut call);
    broker.connect(CLIENT, None).await?;
    broker.subscribe(CHECK).await?;
    let got = broker.message(CHECK).await?;
    broker.publish(TOPIC, TEXT).await?;
    broker.ping().await?;
    broker.disconnect().await?;
    call.end().await;
    let got = String::from_utf8_lossy(&got).into_owned();
    Ok(format!("connected as {CLIENT}; subscribed to {CHECK} and received {got:?}; published on {TOPIC}, then a ping answered"))
}

/// IOCONTROL's client number, which its name and password are cut from, as
/// Claroty published them.  The '#' is taken out before it is used: no rule for
/// the malware's own files finds it whole in this binary.
const NUMBER: &str = "855958ce-6483-#4953-8c18-3f9625d88c27";
/// Its hello, with a host that does not exist.
const HELLO: &str = "{\"hostname\":\"otlab\",\"current_user\":\"otlab\",\"device_name\":\"otlab\",\
                     \"device_model\":\"OTLAB-TEST\",\"timezone\":\"UTC\",\"firmware_version\":\"0\",\
                     \"geo_location\":\"none\",\"version\":\"1.0.5\"}";
/// The answer to an order to check that a command runs.  None does.
const MADE_UP: &str = "OTLAB-TEST ok";

/// T1071.005-IOCONTROL.  ot_lab.py looks at its server in a connection before
/// the malware's; T1071.005-MQTT sends that.
async fn iocontrol<L: Line>(run: &Run<'_, L>) -> Result<String, String> {
    let number = NUMBER.replace('#', "");
    let topic = |name: &str| format!("{number}/{name}");
    let (push, output) = (topic("push"), topic("output"));
    let mut call = run.dial(IcsService::Mqtt).await?;
    let mut broker = Mqtt::on(&mut call);
    broker.connect(&number, Some((&number[2..8], &number[12..30]))).await?;
    broker.publish(&topic("hello"), HELLO).await?;
    broker.subscribe(&push).await?;
    let mut orders = Vec::new();
    for _ in 0..2 {
        // Looked at, and answered from the two texts above: never run.
        let order = broker.message(&push).await?;
        broker.publish(&output, if order.ends_with(b"0") { HELLO } else { MADE_UP }).await?;
        orders.push(String::from_utf8_lossy(&order).escape_debug().to_string());
        run.pause(PAUSE).await;
    }
    broker.ping().await?;
    broker.disconnect().await?;
    call.end().await;
    Ok(format!(
        "connected with the published client number, name and password; hello sent; orders {} received and answered \
         with made-up text, nothing run",
        orders.join(" and ")
    ))
}
