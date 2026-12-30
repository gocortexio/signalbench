// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's web proxy: the sinkhole's on port 3128
//! (sinkhole_responder.py, the `_proxy_*` functions), ported
//! function for function, so every reply is the responder's byte for byte
//! (tests/fixtures/sinkhole_proxy.txt).
//!
//! IT CONNECTS NOWHERE.  A Squid that says yes to CONNECT for port 443 of
//! Industroyer's two published servers and of names under .invalid, which
//! cannot exist, and in the tunnel a web server's empty page to the one request
//! that comes: the name asked for is compared and dropped, never looked up, and
//! the bytes after it are read here.  Any other CONNECT and a request to fetch
//! a URL are refused.

use super::engine::{Answer, Engine};
use super::Clock;
use std::time::Duration;

const IDLE: Duration = Duration::from_secs(10);
const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 65536;
const ORIGIN_PAGE: &str = "<html><body>ok</body></html>";
/// `_PROXY_TAKEN`: Industroyer's servers (Dragos, 2017).  The '#' is not part of
/// one: no rule for the malware's own files finds one whole in this binary.
const TAKEN: [&str; 2] = ["5.39.#218.152", "93.115.#27.57"];

enum State {
    /// Before CONNECT.
    Proxy,
    /// After it: the request in the tunnel.
    Tunnel,
    /// Its body: so many bytes of it still to come, then the answer.
    Body(usize, String),
}

/// One connection's proxy.
pub(crate) struct Proxy {
    clock: Clock,
    state: State,
}

/// `_PROXY_LINE`: the method and the target of a request line.
fn request_line(head: &str) -> Option<(&str, &str)> {
    let parts: Vec<&str> = head.split("\r\n").next()?.split(' ').collect();
    let [method, target, "HTTP/1.0" | "HTTP/1.1"] = parts[..] else {
        return None;
    };
    let good = (1..=16).contains(&method.len())
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && (1..=2048).contains(&target.len())
        && target.bytes().all(|b| b.is_ascii_graphic());
    good.then_some((method, target))
}

/// `_proxy_takes`: whether CONNECT's target is port 443 of one of `TAKEN` or of
/// a name under .invalid.
fn takes(target: &str) -> bool {
    let target = target.to_ascii_lowercase();
    let Some((host, "443")) = target.rsplit_once(':') else {
        return false;
    };
    let invalid = host.len() <= 253
        && host.ends_with(".invalid")
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    invalid || TAKEN.iter().any(|server| server.replace('#', "") == host)
}

/// The length of a request's body; None for one past MAX_BODY, or two of them.
pub(super) fn body_size(head: &str) -> Option<usize> {
    let sizes: Vec<&str> = head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim())
        .collect();
    let size = match sizes[..] {
        [] => Some(0),
        [n] if (1..=5).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) => n.parse().ok(),
        _ => None,
    };
    size.filter(|n| *n <= MAX_BODY)
}

impl Proxy {
    pub fn new(clock: Clock) -> Proxy {
        Proxy { clock, state: State::Proxy }
    }

    /// `_proxy_refusal`.
    fn refusal(&self, status: &str, error: &str, words: &str) -> Vec<u8> {
        let page = format!(
            "<!DOCTYPE html>\n<html><head><title>ERROR: The requested URL could not be retrieved</title></head><body>\
             <h1>ERROR</h1><p>{words}.</p></body></html>\n"
        );
        format!(
            "HTTP/1.1 {status}\r\nServer: squid/5.7\r\nMime-Version: 1.0\r\nDate: {}\r\n\
             Content-Type: text/html;charset=utf-8\r\nContent-Length: {}\r\nX-Squid-Error: {error} 0\r\n\
             Connection: close\r\n\r\n{page}",
            self.clock.http_date(),
            page.len()
        )
        .into_bytes()
    }

    /// `_proxy_origin`, without its page for HEAD.
    fn origin(&self, method: &str) -> Vec<u8> {
        let page = if method == "HEAD" { "" } else { ORIGIN_PAGE };
        format!(
            "HTTP/1.1 200 OK\r\nServer: nginx/1.10.2\r\nDate: {}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{page}",
            self.clock.http_date(),
            ORIGIN_PAGE.len()
        )
        .into_bytes()
    }

    fn answered(&self, method: &str) -> Answer {
        Answer { out: vec![self.origin(method)], ..Answer::default() }.closing("answered")
    }

    fn connect(&mut self, head: &str) -> Answer {
        match request_line(head) {
            Some(("CONNECT", target)) if takes(target) => {
                self.state = State::Tunnel;
                Answer::to("CONNECT", vec![b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec()])
            }
            Some(_) => {
                let page = self.refusal("403 Forbidden", "ERR_ACCESS_DENIED", "Access Denied");
                Answer::to("a request, refused", vec![page]).closing("refused")
            }
            None => {
                let page = self.refusal("400 Bad Request", "ERR_INVALID_REQ", "Invalid Request");
                Answer::to("a request, refused", vec![page]).closing("refused")
            }
        }
    }

    fn tunnel(&mut self, head: &str) -> Answer {
        let Some((method @ ("GET" | "HEAD" | "POST"), _)) = request_line(head) else {
            return Answer::default().closing("no HTTP request in the tunnel");
        };
        let Some(size) = body_size(head) else {
            return Answer::default().closing(format!("a body of more than {MAX_BODY} bytes"));
        };
        let asked = Answer { op: Some("a request in the tunnel".to_string()), ..Answer::default() };
        if size > 0 {
            self.state = State::Body(size, method.to_string());
            return asked;
        }
        Answer { op: asked.op, ..self.answered(method) }
    }
}

impl Engine for Proxy {
    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        if let State::Body(left, _) = self.state {
            return Ok(Some(buf.len().min(left)).filter(|n| *n > 0));
        }
        match buf.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(end) if end <= MAX_HEAD => Ok(Some(end + 4)),
            _ if buf.first().is_some_and(|b| !b.is_ascii_uppercase()) => Err("no HTTP request".to_string()),
            _ => Ok(None),
        }
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        if let State::Body(left, method) = &self.state {
            let (left, method) = (left.saturating_sub(message.len()), method.clone());
            if left > 0 {
                self.state = State::Body(left, method);
                return Answer::default();
            }
            return self.answered(&method);
        }
        // Whatever is no text is in no line that is looked at.
        let head = String::from_utf8_lossy(&message[..message.len().saturating_sub(4)]).into_owned();
        match self.state {
            State::Proxy => self.connect(&head),
            _ => self.tunnel(&head),
        }
    }

    fn patience(&self) -> Duration {
        IDLE
    }
}
