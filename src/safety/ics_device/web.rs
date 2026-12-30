// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's web server, the sinkhole's on port 80, each site chosen
//! by the name in the Host header: three controllers' web pages
//! (sinkhole_responder.py, `_ra_site`, `_sel_site` and
//! `_s7_site`), ported function for function, so every page is the responder's
//! byte for byte (tests/fixtures/sinkhole_web.txt) -- a ControlLogix
//! 1756-L83E/B, an SEL-2488 clock and a SIMATIC S7-1200 -- and for any other
//! name what the malware check-ins get (checkins.rs).
//!
//! Every page is a constant or a function of the time; of a request only the
//! method, the path and one argument are looked at, a check-in's body is read
//! and dropped, and nothing of either comes back.  Departures: a request for a
//! controller that is no plain GET or HEAD, and any that has not exactly one
//! Host, closes the connection unanswered, where the sinkhole has each
//! server's own refusal.

use super::checkins;
use super::engine::{Answer, Engine};
use super::proxy::body_size;
use super::Clock;
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 4096;

const ROCKWELL: &str = "rockwell.signalbench.sigre.xyz";
const SEL: &str = "sel-relay.signalbench.sigre.xyz";
const SIEMENS: &str = "s7web.signalbench.sigre.xyz";

/// One answer: the status line, the headers with `{date}` for the time (and
/// what else each server says), the body.
struct Page {
    status: &'static str,
    headers: String,
    body: String,
}

// ---------------------------------------------------------------------------
// Rockwell
// ---------------------------------------------------------------------------

/// 2026-10-01: what the counters count from.
const COUNTED_FROM: f64 = 1790812800.0;

const RA_CSS: &str = "body { margin: 0; font: 12px Arial, Helvetica, sans-serif; color: #333; }\r\n\
#banner { padding: 10px 16px; background: #cd163f; color: #fff; font-size: 16px; font-weight: bold; }\r\n\
#menu { float: left; width: 190px; margin: 0; padding: 12px 16px; list-style: none; line-height: 1.8; }\r\n\
#menu a { color: #003e7e; text-decoration: none; }\r\n\
#page { margin-left: 222px; padding: 12px 16px; }\r\n\
h1 { margin: 0 0 10px; font-size: 14px; }\r\n\
table { border-collapse: collapse; }\r\n\
td, th { padding: 3px 12px 3px 6px; border: 1px solid #c8c8c8; text-align: left; }\r\n\
th { background: #e6e6e6; }\r\n";

/// A value of the diagnostics: as it is, or so many a second.
enum Value {
    Is(&'static str),
    Rate(f64),
}
use Value::{Is, Rate};

type Diagnostics = (&'static str, &'static str, &'static [(&'static str, Value)]);

/// `_RA_DIAGS`: pagereq's value, the page's title, its rows.
const RA_DIAGS: [Diagnostics; 11] = [
    (
        "tcp",
        "TCP Statistics",
        &[
            ("Connections open", Is("4")),
            ("Connections accepted", Rate(0.0031)),
            ("Connections opened", Rate(0.00004)),
            ("Connections dropped", Rate(0.00002)),
            ("Segments received", Rate(12.2)),
            ("Segments sent", Rate(11.7)),
            ("Segments retransmitted", Rate(0.0004)),
            ("Checksum errors", Is("0")),
        ],
    ),
    (
        "udp",
        "UDP Statistics",
        &[
            ("Datagrams received", Rate(25.1)),
            ("Datagrams sent", Rate(25.0)),
            ("Datagrams to no port", Rate(0.017)),
            ("Checksum errors", Is("0")),
        ],
    ),
    (
        "iproute",
        "IP Routing Table",
        &[("default", Is("172.16.30.1")), ("172.16.30.0/24", Is("172.16.30.21")), ("127.0.0.1", Is("127.0.0.1"))],
    ),
    (
        "genmem",
        "General Memory Statistics",
        &[
            ("Total memory (bytes)", Is("134217728")),
            ("Used (bytes)", Is("87556096")),
            ("Free (bytes)", Is("46661632")),
        ],
    ),
    (
        "heap",
        "Heap Memory Statistics",
        &[
            ("Heap size (bytes)", Is("33554432")),
            ("Allocated (bytes)", Is("19922944")),
            ("Free (bytes)", Is("13631488")),
            ("Largest free block (bytes)", Is("12582912")),
            ("Failed allocations", Is("0")),
        ],
    ),
    (
        "icmp",
        "ICMP Statistics",
        &[
            ("Echo requests received", Rate(0.0167)),
            ("Echo replies sent", Rate(0.0167)),
            ("Destination unreachable sent", Rate(0.017)),
            ("Errors", Is("0")),
        ],
    ),
    (
        "igmp",
        "IGMP Statistics",
        &[
            ("Queries received", Rate(0.008)),
            ("Reports sent", Rate(0.016)),
            ("Groups joined", Is("1")),
            ("Errors", Is("0")),
        ],
    ),
    (
        "arp",
        "ARP Table",
        &[
            ("172.16.30.1", Is("00-00-5E-00-01-1E")),
            ("172.16.30.31", Is("00-1D-9C-C6-20-4D")),
            ("172.16.30.40", Is("00-1D-9C-C7-0A-92")),
        ],
    ),
    (
        "if",
        "Interface Statistics",
        &[
            ("Physical address", Is("F4-54-33-A7-C5-3E")),
            ("Speed", Is("1 Gbps, full duplex")),
            ("Packets received", Rate(37.4247)),
            ("Packets sent", Rate(36.7597)),
            ("Input errors", Is("0")),
            ("Output errors", Is("0")),
            ("Collisions", Is("0")),
        ],
    ),
    (
        "ip",
        "IP Statistics",
        &[
            ("Packets received", Rate(37.3247)),
            ("Packets sent", Rate(36.7497)),
            ("Packets forwarded", Is("0")),
            ("Header errors", Is("0")),
            ("Fragments received", Is("0")),
            ("No route", Is("0")),
        ],
    ),
    ("crash", "Crash Display", &[("Crash dumps recorded", Is("0"))]),
];

/// `_RA_CHASSIS`: slot, module, revision, serial number.
const RA_CHASSIS: [[&str; 4]; 5] = [
    ["0", "1756-L83E/B", "32.011", "01A7C53E"],
    ["1", "1756-EN2T/D", "11.002", "01B2F06A"],
    ["2", "1756-IB32/B", "3.006", "0098D417"],
    ["3", "1756-OB32/A", "3.003", "0091C2E8"],
    ["4", "1756-IF16/A", "1.005", "00A40D33"],
];

const GOAHEAD: &str = "Server: GoAhead-Webs\r\nDate: {date}\r\n";
const RA_NO_CACHE: &str = "Pragma: no-cache\r\nCache-Control: no-cache\r\nContent-Type: text/html\r\n";

/// As the responder takes it: the first value of a query's argument, or "" for
/// none or a long one.
fn argument<'q>(query: &'q str, name: &str) -> &'q str {
    let value = |pair: &'q str| pair.strip_prefix(name)?.strip_prefix('=');
    query.split('&').filter_map(value).find(|v| v.len() <= 16).unwrap_or_default()
}

/// `_ra_page`: a page, its table given as rows of cells, the first of them
/// headings if it says so.
fn ra_page(title: &str, headed: bool, rows: &[Vec<String>]) -> Page {
    let cells = |(n, row): (usize, &Vec<String>)| -> String {
        let tag = if headed && n == 0 { "th" } else { "td" };
        let cells: String = row.iter().map(|cell| format!("<{tag}>{cell}</{tag}>")).collect();
        format!("<tr>{cells}</tr>\r\n")
    };
    let table: String = rows.iter().enumerate().map(cells).collect();
    let menu: String = RA_DIAGS
        .iter()
        .map(|(key, name, _)| format!("<li><a href=\"/rokform/advancedDiags?pagereq={key}\">{name}</a></li>\r\n"))
        .collect();
    Page {
        status: "HTTP/1.0 200 OK",
        headers: format!("{GOAHEAD}{RA_NO_CACHE}"),
        body: format!(
            "<html>\r\n<head>\r\n<title>1756-L83E/B - {title}</title>\r\n\
             <link rel=\"stylesheet\" type=\"text/css\" href=\"/css/radevice.css\">\r\n</head>\r\n<body>\r\n\
             <div id=\"banner\">1756-L83E/B&nbsp; SIGNALBENCH_WTP1</div>\r\n\
             <ul id=\"menu\">\r\n<li><a href=\"/index.html\">Home</a></li>\r\n\
             <li><a href=\"/chassisWho.asp\">Browse Chassis</a></li>\r\n{menu}</ul>\r\n<div id=\"page\">\r\n\
             <h1>{title}</h1>\r\n<table>\r\n{table}</table>\r\n</div>\r\n</body>\r\n</html>\r\n"
        ),
    }
}

fn row(cells: &[&str]) -> Vec<String> {
    cells.iter().map(|cell| cell.to_string()).collect()
}

/// `_ra_site`: the controller's answer.
fn rockwell(path: &str, query: &str, now: f64) -> Page {
    let up = (now - COUNTED_FROM).max(0.0);
    let [_, module, revision, serial] = RA_CHASSIS[0];
    match path {
        "/" => Page {
            status: "HTTP/1.0 302 Redirect",
            headers: format!("{GOAHEAD}Location: http://{ROCKWELL}/index.html\r\n{RA_NO_CACHE}"),
            body: format!(
                "<html><head></head><body>\r\n\t\tThis document has moved to a new \
                 <a href=\"http://{ROCKWELL}/index.html\">location</a>.\r\n\t\tPlease update your documents to \
                 reflect the new location.\r\n\t\t</body></html>\r\n\r\n"
            ),
        },
        "/css/radevice.css" => Page {
            status: "HTTP/1.0 200 OK",
            headers: format!(
                "{GOAHEAD}Last-modified: Tue, 14 Apr 2020 09:12:40 GMT\r\nContent-Length: {}\r\n\
                 Content-Type: text/css\r\n",
                RA_CSS.len()
            ),
            body: RA_CSS.to_string(),
        },
        "/index.html" => ra_page(
            "Home",
            false,
            &[
                row(&["Device Name", module]),
                row(&["Device Description", "SignalBench Lab, water treatment line 1"]),
                row(&["Controller", "SIGNALBENCH_WTP1"]),
                row(&["Ethernet Address (MAC)", "F4-54-33-A7-C5-3E"]),
                row(&["IP Address", "172.16.30.21"]),
                row(&["Product Revision", revision]),
                row(&["Serial Number", serial]),
                row(&["Status", "Remote Run"]),
            ],
        ),
        "/chassisWho.asp" => {
            let mut rows = vec![row(&["Slot", "Module", "Revision", "Serial Number"])];
            rows.extend(RA_CHASSIS.iter().map(|slot| row(slot)));
            ra_page("Browse Chassis", true, &rows)
        }
        "/rokform/chassisDetail" => {
            let slot = argument(query, "slot");
            let rows = match RA_CHASSIS.iter().find(|of| of[0] == slot) {
                Some([slot, module, revision, serial]) => vec![
                    row(&["Slot", slot]),
                    row(&["Module", module]),
                    row(&["Revision", revision]),
                    row(&["Serial Number", serial]),
                    row(&["Vendor", "Rockwell Automation"]),
                ],
                None => vec![row(&["Slot is empty"])],
            };
            ra_page("Module Information", false, &rows)
        }
        "/rokform/SysDataDetail" | "/rokform/SysListDetail" => {
            ra_page("System Data", false, &[row(&["Item not found"])])
        }
        _ => {
            let asked = argument(query, "pagereq");
            let Some((_, title, values)) =
                RA_DIAGS.iter().find(|(key, ..)| *key == asked && path == "/rokform/advancedDiags")
            else {
                return Page {
                    status: "HTTP/1.0 404 Site or Page Not Found",
                    headers: format!("{GOAHEAD}{RA_NO_CACHE}"),
                    body: "<html><head><title>Document Error: Site or Page Not Found</title></head>\r\n\t\t\
                           <body><h2>Access Error: Site or Page Not Found</h2>\r\n\t\t<p>Cannot open URL</p>\
                           </body></html>\r\n\r\n"
                        .to_string(),
                };
            };
            let shown = |(name, value): &(&str, Value)| match value {
                Is(text) => row(&[name, text]),
                Rate(rate) => row(&[name, &((rate * up) as u64 & 0xFFFF_FFFF).to_string()]),
            };
            ra_page(title, false, &values.iter().map(shown).collect::<Vec<_>>())
        }
    }
}

// ---------------------------------------------------------------------------
// SEL
// ---------------------------------------------------------------------------

const SEL_CSS: &str = "body { margin: 0; background: #eef1f4; color: #222; font: 13px Verdana, Arial, sans-serif; }\n\
#top { padding: 12px 20px; background: #00447c; color: #fff; }\n\
#top b { font-size: 17px; }\n\
#login { width: 340px; margin: 60px auto; padding: 18px 24px; border: 1px solid #b4bec8; background: #fff; }\n\
#login label { display: block; margin-top: 10px; }\n\
#login input { width: 100%; box-sizing: border-box; }\n\
#login .go { width: auto; margin-top: 14px; }\n\
.note { color: #a11; }\n";
const SEL_SCRIPT: &str = "function $(id) { return document.getElementById(id); }\n\
function start() { if ($(\"username\")) $(\"username\").focus(); }\n\
function check(form) {\n  if (form.username.value && form.password.value) return true;\n  \
$(\"note\").textContent = \"Enter a user name and a password.\";\n  return false;\n}\n";
const SEL_LOGIN: &str = "<form method=\"post\" action=\"/auth.sel\" onsubmit=\"return check(this)\">\n\
<label>Username<input id=\"username\" name=\"username\"></label>\n\
<label>Password<input type=\"password\" name=\"password\"></label>\n\
<input class=\"go\" type=\"submit\" value=\"Login\">\n<p class=\"note\" id=\"note\"></p>\n</form>\n";
const SEL_REFUSED: &str = "<p class=\"note\">Login failed: the user name or the password is not valid.</p>\n\
<p><a href=\"/default.sel\">Login</a></p>\n";

/// `_sel_web_page`: a page of the clock's, in its frame.
fn sel_page(title: &str, inside: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<title>SEL-2488 - {title}</title>\n\
         <link rel=\"stylesheet\" href=\"/css/sel.css?vid=R106\">\n\
         <script src=\"/scripts/dScripts.sel\"></script>\n</head>\n<body onload=\"start()\">\n\
         <div id=\"top\"><b>SEL-2488</b> Satellite-Synchronized Network Clock<br>SIGNALBENCH-CLK1</div>\n\
         <div id=\"login\">\n{inside}</div>\n</body>\n</html>\n"
    )
}

/// nginx's own page for a status.
fn nginx_page(status: &str) -> String {
    format!(
        "<html>\r\n<head><title>{status}</title></head>\r\n<body>\r\n<center><h1>{status}</h1></center>\r\n\
         <hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
    )
}

/// `_sel_site`: the clock's answer.  A sign-in always fails.
fn sel(path: &str) -> Page {
    let html = "text/html; charset=utf-8";
    let (status, kind, location, body) = match path {
        "/" | "/default.sel" => ("HTTP/1.1 200 OK", html, "", sel_page("Login", SEL_LOGIN)),
        "/home.sel" => {
            ("HTTP/1.1 302 Moved Temporarily", "text/html", "Location: /default.sel\r\n", nginx_page("302 Found"))
        }
        "/errors/err401.sel" | "/auth.sel" => ("HTTP/1.1 200 OK", html, "", sel_page("Unauthorized", SEL_REFUSED)),
        "/scripts/dScripts.sel" => ("HTTP/1.1 200 OK", "application/javascript", "", SEL_SCRIPT.to_string()),
        "/css/sel.css" => ("HTTP/1.1 200 OK", "text/css", "", SEL_CSS.to_string()),
        _ => ("HTTP/1.1 404 Not Found", "text/html", "", nginx_page("404 Not Found")),
    };
    // nginx's own 404 has not what the clock's program adds.
    let more = if status.contains("404") { "" } else { "Cache-Control: no-cache\r\nX-Frame-Options: SAMEORIGIN\r\n" };
    let headers = format!(
        "Server: nginx\r\nDate: {{date}}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\
         {location}{more}",
        body.len()
    );
    Page { status, headers, body }
}

// ---------------------------------------------------------------------------
// Siemens
// ---------------------------------------------------------------------------

const S7_START: &str = "/Portal/Portal.mwsl?PriNav=Start";
const S7_CSS: &str = "body { margin: 0; color: #000; font: 12px Arial, sans-serif; }\r\n\
.Title_Area { height: 52px; padding: 8px 16px 0; background: #00646e; color: #fff; font-size: 15px; }\r\n\
.Navigation_Area { float: left; width: 170px; margin: 0; padding: 12px 0; list-style: none; background: #dfe6ed; }\r\n\
.Navigation_Area li { padding: 5px 14px; }\r\n\
.Content_Area { margin-left: 186px; padding: 12px; }\r\n\
.static_field { padding: 2px 18px 2px 0; }\r\n";
const S7_FACTS: [(&str, &str); 7] = [
    ("Station name:", "SIMATIC 1200 station_SIGNALBENCH"),
    ("Module name:", "PLC_BOOSTER_2"),
    ("Module type:", "CPU 1214C DC/DC/DC"),
    ("Order number:", "6ES7 214-1AG40-0XB0"),
    ("Firmware:", "V.4.2.3"),
    ("Operating Mode:", "RUN"),
    ("Status:", "OK"),
];

fn s7_start() -> String {
    let rows: String = S7_FACTS
        .iter()
        .map(|(name, value)| format!("<tr><td class=\"static_field\">{name}</td><td>{value}</td></tr>\r\n"))
        .collect();
    format!(
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" \
         \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\r\n\
         <html xmlns=\"http://www.w3.org/1999/xhtml\">\r\n<head>\r\n\
         <title>SIMATIC 1200 station_SIGNALBENCH</title>\r\n\
         <link rel=\"stylesheet\" type=\"text/css\" href=\"/CSS/S7Web.css\" />\r\n</head>\r\n<body>\r\n\
         <div class=\"Title_Area\">SIEMENS&nbsp; SIMATIC 1200 station_SIGNALBENCH / PLC_BOOSTER_2</div>\r\n\
         <ul class=\"Navigation_Area\">\r\n<li><a href=\"{S7_START}\">Start page</a></li>\r\n</ul>\r\n\
         <div class=\"Content_Area\">\r\n<table>\r\n{rows}</table>\r\n</div>\r\n</body>\r\n</html>\r\n"
    )
}

/// `_s7_site`: the CPU's answer.
fn siemens(path: &str) -> Page {
    let (status, first, kind, body) = match path {
        "/" => ("HTTP/1.1 302 Found", format!("Location: {S7_START}\r\n"), "text/html", String::new()),
        "/Portal/Portal.mwsl" => {
            ("HTTP/1.1 200 OK", "Cache-Control: no-cache\r\n".to_string(), "text/html; charset=utf-8", s7_start())
        }
        "/CSS/S7Web.css" => {
            ("HTTP/1.1 200 OK", "Cache-Control: max-age=3600\r\n".to_string(), "text/css", S7_CSS.to_string())
        }
        _ => (
            "HTTP/1.1 404 Not Found",
            String::new(),
            "text/html",
            "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>\r\n".to_string(),
        ),
    };
    let headers = format!("{first}Content-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    Page { status, headers, body }
}

// ---------------------------------------------------------------------------
// The server
// ---------------------------------------------------------------------------

/// One connection to the web server.
pub(crate) struct Site {
    clock: Clock,
    /// The body of a request: so many bytes of it still to come, then the
    /// answer.
    body: Option<(usize, Answer)>,
}

impl Site {
    pub fn new(clock: Clock) -> Site {
        Site { clock, body: None }
    }

    /// The answer to the request that `head` begins, and the length of its
    /// body; None for what is not taken.
    fn page(&self, head: &str) -> Option<(Answer, usize)> {
        let mut lines = head.split("\r\n");
        let first: Vec<&str> = lines.next()?.split(' ').collect();
        let [method, target, "HTTP/1.0" | "HTTP/1.1"] = first[..] else {
            return None;
        };
        let mut hosts =
            lines.filter_map(|line| line.split_once(':')).filter(|(name, _)| name.eq_ignore_ascii_case("host"));
        let (Some((_, host)), None) = (hosts.next(), hosts.next()) else {
            return None;
        };
        let host = host.split(':').next()?.trim().to_ascii_lowercase();
        if !target.starts_with('/') || target.starts_with("//") {
            return None;
        }
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (whose, page) = match (host.as_str(), method) {
            (ROCKWELL, "GET" | "HEAD") => ("Rockwell", rockwell(path, query, self.clock.now())),
            (SEL, "GET" | "HEAD") => ("SEL", sel(path)),
            (SIEMENS, "GET" | "HEAD") => ("Siemens", siemens(path)),
            (ROCKWELL | SEL | SIEMENS, _) => return None,
            (host, _) => {
                let (what, out) = checkins::answer(host, method, target, &self.clock.http_date())?;
                return Some((Answer::to(what, vec![out]).closing("answered"), body_size(head)?));
            }
        };
        let headers = page.headers.replace("{date}", &self.clock.http_date());
        let body = if method == "HEAD" { "" } else { &page.body };
        let out = format!("{}\r\n{headers}\r\n{body}", page.status).into_bytes();
        let status = page.status.split(' ').nth(1).unwrap_or_default();
        Some((Answer::to(format!("{whose} page, {status}"), vec![out]).closing("answered"), 0))
    }
}

impl Engine for Site {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        if let Some((left, _)) = self.body {
            return Ok(Some(buf.len().min(left)).filter(|n| *n > 0));
        }
        match buf.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(end) if end <= MAX_HEAD => Ok(Some(end + 4)),
            _ if buf.len() > MAX_HEAD + 4 => Err(format!("a head past {MAX_HEAD} bytes")),
            _ if buf.first().is_some_and(|b| !b.is_ascii_uppercase()) => Err("no HTTP request".to_string()),
            _ => Ok(None),
        }
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        if let Some((left, answer)) = &mut self.body {
            *left = left.saturating_sub(message.len());
            return if *left > 0 { Answer::default() } else { std::mem::take(answer) };
        }
        let head = std::str::from_utf8(&message[..message.len().saturating_sub(4)]).ok();
        match head.filter(|head| head.is_ascii()).and_then(|head| self.page(head)) {
            Some((answer, 0)) => answer,
            Some((answer, size)) => {
                self.body = Some((size, answer));
                Answer::default()
            }
            None => Answer::to("a request, not taken", vec![]).closing("not a request for one of its pages"),
        }
    }

    fn patience(&self) -> Duration {
        IDLE
    }
}
