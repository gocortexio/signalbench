// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Voltron device's SEL communications processor: the sinkhole's SEL-2032
//! with its FTP server on port 21 and its terminal on 23
//! (sinkhole_responder.py, the `_sel_*` functions), ported
//! function for function, so every reply is the responder's byte for byte
//! (tests/fixtures/sinkhole_ftp.txt and sinkhole_telnet.txt).
//!
//! OF FTP THE CONTROL CHANNEL ALONE: no data connection is ever opened, in
//! either direction, nothing is stored and no file is read; a transfer ends in
//! 425.  The terminal takes SEL's access commands and gives its title, its
//! identity and the time.  One departure: PORT is refused for every address,
//! the client's own too, which an engine does not know.

use super::engine::{Answer, Engine};
use super::Clock;
use chrono::DateTime;
use std::time::Duration;

const CONNECT_IDLE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(30);
const MAX_LINES: u32 = 2000;
const MAX_LINE: usize = 256;
const SERIAL: &str = "2004187051";
const FID: &str = "SEL-2032-R114-V0-Z002001-D20091015";
/// The accounts and their printed default passwords.
const USERS: [(&str, &str); 3] = [("FTPUSER", "TAIL"), ("ACC", "OTTER"), ("2AC", "TAIL")];
const FILES: [&str; 3] = ["SET_DNP1.TXT", "DNPMAP.TXT", "ERR.TXT"];
/// At access level 0, 1, 2 and with calibration's.
const PROMPTS: [&str; 4] = ["\r\n*", "\r\n*>", "\r\n*>>", "\r\n*>>"];

/// How many bytes `buf`, which starts with 0xFF, begins with that are Telnet's
/// own: 0 while it is not known to be a command.
fn telnet_command(buf: &[u8]) -> usize {
    match buf.get(1) {
        Some(0xFB..=0xFE) if buf.len() > 2 => 3,
        Some(0xFA) => buf[2..].windows(2).position(|w| w == [0xFF, 0xF0]).map_or(0, |at| at + 4),
        Some(0x00..=0xF9 | 0xFF) => 2,
        _ => 0,
    }
}

/// `_sel_line`: the first line typed, without its end and Telnet's own
/// commands, and the bytes of `buf` it took; None while none is whole.
fn line(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    // What is typed, each byte with the place after it.
    let mut typed: Vec<(u8, usize)> = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        let skip = if buf[at] == 0xFF { telnet_command(&buf[at..]) } else { 0 };
        if skip > 0 {
            at += skip;
            continue;
        }
        at += 1;
        if !(typed.is_empty() && matches!(buf[at - 1], b'\n' | 0)) {
            typed.push((buf[at - 1], at));
        }
    }
    let within = &typed[..typed.len().min(MAX_LINE + 1)];
    if let Some(end) = within.iter().position(|(c, _)| matches!(c, b'\r' | b'\n')) {
        let two = within[end].0 == b'\r' && matches!(within.get(end + 1), Some((b'\n' | 0, _)));
        let text = within[..end].iter().map(|(c, _)| *c).collect();
        return Ok(Some((text, within[end + usize::from(two)].1)));
    }
    if typed.len() > MAX_LINE { Err(format!("a line past {MAX_LINE} bytes")) } else { Ok(None) }
}

/// What the two servers have in common: a line at a time.
fn cut(buf: &[u8]) -> Result<Option<usize>, String> {
    Ok(line(buf)?.map(|(_, size)| size))
}

fn typed(message: &[u8]) -> Vec<u8> {
    line(message).ok().flatten().map(|(text, _)| text).unwrap_or_default()
}

/// Python's bytes.strip().
fn stripped(text: &[u8]) -> &[u8] {
    let blank = |c: &u8| matches!(c, b' ' | b'\t'..=b'\r');
    let start = text.iter().position(|c| !blank(c)).unwrap_or(text.len());
    let end = text.iter().rposition(|c| !blank(c)).map_or(start, |at| at + 1);
    &text[start..end]
}

fn upper(text: &[u8]) -> String {
    String::from_utf8_lossy(&text.to_ascii_uppercase()).into_owned()
}

/// The patience of both, `lines` after the greeting.
fn patience(lines: u32) -> Duration {
    if lines == 0 { CONNECT_IDLE } else { IDLE }
}

fn ended(answer: Answer, lines: u32) -> Answer {
    if lines < MAX_LINES || answer.close.is_some() { answer } else { answer.closing(format!("{MAX_LINES} lines")) }
}

/// One connection to the FTP server.
#[derive(Default)]
pub(crate) struct Ftp {
    lines: u32,
    /// The name USER gave, and who is logged in.
    asked: Option<String>,
    user: Option<&'static str>,
    in_sel_2701: bool,
}

impl Ftp {
    pub fn new() -> Ftp {
        Ftp::default()
    }

    /// `_sel_ftp_answer`.
    fn command(&mut self, line: &[u8]) -> Answer {
        let (verb, rest) = match line.iter().position(|c| *c == b' ') {
            Some(at) => (upper(&line[..at]), stripped(&line[at + 1..])),
            None => (upper(line), &b""[..]),
        };
        let rest = upper(rest);
        let is_command = (3..=4).contains(&verb.len()) && verb.bytes().all(|b| b.is_ascii_uppercase());
        let op = if is_command { format!("FTP {verb}") } else { "FTP: no command".to_string() };
        let says = |reply: &str| Answer::to(op.clone(), vec![format!("{reply}\r\n").into_bytes()]);
        match verb.as_str() {
            "QUIT" => return says("221 Goodbye.").closing("quit"),
            "USER" => {
                self.asked = Some(rest);
                return says("331 Password required.");
            }
            "PASS" => {
                let asked = self.asked.take().unwrap_or_default();
                let Some((user, _)) = USERS.iter().find(|(user, password)| *user == asked && *password == rest) else {
                    return says("530 Login incorrect.");
                };
                self.user = Some(user);
                return Answer::to(format!("FTP PASS, logged in as {user}"), says("230 User logged in.").out);
            }
            "NOOP" => return says("200 OK."),
            _ if !is_command => return says("500 Command not understood."),
            "CWD" | "CDUP" | "PWD" | "TYPE" | "MODE" | "STRU" | "PORT" | "LIST" | "NLST" | "RETR" | "STOR" => {}
            _ => return says("502 Command not implemented."),
        }
        if self.user.is_none() {
            return says("530 Please log in with USER and PASS.");
        }
        let name = rest.rsplit('/').next().unwrap_or_default();
        match verb.as_str() {
            "CWD" | "CDUP" => {
                self.in_sel_2701 = match if verb == "CDUP" { ".." } else { rest.as_str() } {
                    "/" | ".." => false,
                    "SEL-2701" | "/SEL-2701" | "/SEL-2701/" => true,
                    _ => return says("550 No such directory."),
                };
                says("250 CWD command successful.")
            }
            "PWD" => {
                says(&format!("257 \"{}\" is the current directory.", if self.in_sel_2701 { "/SEL-2701" } else { "/" }))
            }
            "TYPE" | "MODE" | "STRU" => match (verb.as_str(), rest.as_str()) {
                ("TYPE", "A" | "A N" | "I") | ("MODE", "S") | ("STRU", "F") => says("200 OK."),
                _ => says("504 Parameter not implemented."),
            },
            "PORT" => {
                let numbers: Vec<&str> = rest.split(',').collect();
                let digits = |n: &&str| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
                let address = numbers.len() == 6
                    && numbers.iter().all(digits)
                    && numbers.iter().all(|n| n.parse::<u16>().is_ok_and(|n| n < 256));
                says(if address { "500 Illegal PORT command." } else { "501 Bad PORT parameter." })
            }
            "RETR" if !FILES.contains(&name) => says("550 No such file."),
            "STOR" if !FILES[..2].contains(&name) => says("550 Permission denied."),
            _ => says("425 Can't open data connection."),
        }
    }
}

impl Engine for Ftp {
    fn greeting(&mut self) -> Vec<u8> {
        b"220 SEL-2701 FTP server ready.\r\n".to_vec()
    }

    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        cut(buf)
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.lines += 1;
        ended(self.command(&typed(message)), self.lines)
    }

    fn patience(&self) -> Duration {
        patience(self.lines)
    }
}

/// One connection to the terminal.
pub(crate) struct Terminal {
    clock: Clock,
    lines: u32,
    /// The access level: 1, 2, and 3 for calibration.
    level: usize,
}

impl Terminal {
    pub fn new(clock: Clock) -> Terminal {
        Terminal { clock, lines: 0, level: 0 }
    }

    fn time(&self, format: &str) -> String {
        DateTime::from_timestamp(self.clock.now().floor() as i64, 0).unwrap_or_default().format(format).to_string()
    }

    /// `_sel_title`: the line it names itself with.
    fn title(&self) -> String {
        let time = self.time("Date: %m/%d/%y   Time: %H:%M:%S");
        format!("COMMUNICATIONS PROCESSOR-S/N {SERIAL}      {time}\r\n")
    }

    /// `_sel_telnet_answer`.
    fn command(&mut self, line: &[u8]) -> Answer {
        let word = upper(stripped(line).get(..3).unwrap_or(stripped(line)));
        let prompt = PROMPTS[self.level];
        let refused = |why: &str| {
            Answer::to(format!("terminal: {}", why.to_lowercase()), vec![format!("\r\n{why}\r\n{prompt}").into_bytes()])
        };
        let shown = match word.as_str() {
            "" => return Answer::to("terminal: an empty line", vec![prompt.as_bytes().to_vec()]),
            "QUI" => return Answer::to("terminal QUIT", vec![b"\r\n".to_vec()]).closing("quit"),
            "2AC" | "CAL" if self.level == 0 => return refused("Invalid Access Level"),
            "ACC" | "2AC" => {
                self.level = if word == "ACC" { 1 } else { 2 };
                format!("{}Level {}\r\n", self.title(), self.level)
            }
            "CAL" => {
                self.level = 3;
                "Calibration Access Established\r\n".to_string()
            }
            "ID" => [format!("\"FID={FID}\""), "\"DEVID=SEL-2032\"".to_string()]
                .iter()
                .map(|x| format!("{x},\"{:04X}\"\r\n", x.bytes().map(u32::from).sum::<u32>() & 0xFFFF))
                .collect(),
            "DAT" => self.time("%m/%d/%y\r\n"),
            "TIM" => self.time("%H:%M:%S\r\n"),
            _ => return refused("Invalid Command"),
        };
        Answer::to(format!("terminal {word}"), vec![format!("\r\n{shown}{}", PROMPTS[self.level]).into_bytes()])
    }
}

impl Engine for Terminal {
    fn greeting(&mut self) -> Vec<u8> {
        format!("{}{}", self.title(), PROMPTS[0]).into_bytes()
    }

    fn cut(&self, buf: &[u8]) -> Result<Option<usize>, String> {
        cut(buf)
    }

    fn answer(&mut self, message: &[u8]) -> Answer {
        self.lines += 1;
        ended(self.command(&typed(message)), self.lines)
    }

    fn patience(&self) -> Duration {
        patience(self.lines)
    }
}
