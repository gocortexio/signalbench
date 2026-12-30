// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a request does, for the services beside S7comm and Modbus TCP (whose
//! decoders are in the guard itself): IEC 104, MMS, DNP3, EtherNet/IP with
//! CIP, Unitronics PCOM, TriStation, HTTP (to a controller and to a proxy),
//! FTP, Telnet and MQTT.
//!
//! One function per service, each over a whole buffer: every frame in it, in
//! order, or an error when the framing is wrong (then nothing is sent).  Only
//! what is known to change nothing is a `Read`.  A function no line here
//! names is `Changes(None)`: it goes out as a state change, under the label
//! `Other` or any other, and is logged as a function the guard does not know.

use super::{frame, Effect, Frame, StateChange};
use Effect::{Changes, Read};

const fn known(what: &'static str, change: StateChange) -> Frame {
    frame(what, Changes(Some(change)))
}

const fn unknown(what: &'static str) -> Frame {
    frame(what, Changes(None))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// IEC 60870-5-104: 0x68, the length, four control octets, and in an I-frame
/// the ASDU (type, qualifier, cause, originator, station, objects).
pub(super) fn iec104(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        let size = match (rest[0], rest.get(1)) {
            (0x68, Some(&n)) if (4..=253).contains(&n) && rest.len() >= 2 + usize::from(n) => 2 + usize::from(n),
            _ => return Err("not an IEC 104 APDU (0x68, a length of 4 to 253 that frames it)".into()),
        };
        let (apdu, tail) = rest.split_at(size);
        frames.push(iec104_apdu(&apdu[2..])?);
        rest = tail;
    }
    Ok(frames)
}

fn iec104_apdu(apdu: &[u8]) -> Result<Frame, String> {
    if apdu[0] & 1 == 1 {
        if apdu.len() != 4 {
            return Err("an IEC 104 S- or U-frame that is not four control octets".into());
        }
        return Ok(match (apdu[0] & 3, apdu[0]) {
            (1, _) => frame("IEC 104 S-frame (acknowledgement)", Read),
            (_, 0x43 | 0x83) => frame("IEC 104 TESTFR", Read),
            (_, 0x07 | 0x0B) => frame("IEC 104 STARTDT", Read),
            (_, 0x13 | 0x23) => frame("IEC 104 STOPDT", Read),
            _ => unknown("an IEC 104 U-frame the guard does not know"),
        });
    }
    // Type, qualifier, cause, originator, station (2), object address (3).
    let asdu = &apdu[4..];
    if asdu.len() < 9 {
        return Err("an IEC 104 I-frame without an information object".into());
    }
    // The last octet of a command's first object: bit 7 selects only.
    let select = asdu.get(9).is_some_and(|q| q & 0x80 != 0);
    Ok(match asdu[0] {
        100 => frame("IEC 104 type 100 general interrogation", Read),
        // Bits 6-7 of its qualifier freeze or reset the counters.
        101 if asdu.get(9).is_some_and(|q| q & 0xC0 == 0) => frame("IEC 104 type 101 counter interrogation", Read),
        102 => frame("IEC 104 type 102 read command", Read),
        104 | 107 => frame("IEC 104 test command", Read),
        45 if select => known("IEC 104 type 45 single command, select", StateChange::Operate),
        45 => known("IEC 104 type 45 single command", StateChange::Operate),
        46 if select => known("IEC 104 type 46 double command, select", StateChange::Operate),
        46 => known("IEC 104 type 46 double command", StateChange::Operate),
        47 | 58..=60 => known("IEC 104 control command (step, or with a time tag)", StateChange::Operate),
        48..=51 | 61..=64 => known("IEC 104 set point command", StateChange::Write),
        103 => known("IEC 104 type 103 clock synchronisation", StateChange::Clock),
        105 => known("IEC 104 type 105 reset process", StateChange::Restart),
        110..=113 => known("IEC 104 parameter", StateChange::Write),
        _ => unknown("an IEC 104 type the guard does not know"),
    })
}

/// One BER element of `b`: its tag, its content, what follows it.
fn ber(b: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let bad = || "a BER element that does not frame its content".to_string();
    let (&tag, rest) = b.split_first().ok_or_else(bad)?;
    let (&first, rest) = rest.split_first().ok_or_else(bad)?;
    let (size, rest) = match first {
        0..=0x7F => (usize::from(first), rest),
        0x81 | 0x82 => {
            let octets = usize::from(first & 0x0F);
            let head = rest.get(..octets).ok_or_else(bad)?;
            (head.iter().fold(0, |n, b| n << 8 | usize::from(*b)), &rest[octets..])
        }
        _ => return Err(bad()),
    };
    if size > rest.len() {
        return Err(bad());
    }
    let (content, tail) = rest.split_at(size);
    Ok((tag, content, tail))
}

/// The content of the element tagged `tag` that `b` starts with.
fn inside(b: &[u8], tag: u8) -> Result<&[u8], String> {
    match ber(b)? {
        (t, content, _) if t == tag => Ok(content),
        (t, ..) => Err(format!("an MMS request with a 0x{t:02X} where 0x{tag:02X} belongs")),
    }
}

/// The data of a COTP DT TPDU on an MMS connection: ISO session, then
/// presentation, then MMS.  S7comm (0x32) here is no session PDU: never a
/// read.
pub(super) fn mms(data: &[u8]) -> Result<Frame, String> {
    match data {
        [] => Ok(frame("COTP data, empty", Read)),
        [0x0D, ..] => Ok(frame("ISO session CONNECT with the MMS initiate request", Read)),
        [0x09 | 0x19, ..] => Ok(frame("ISO session finish or abort", Read)),
        // Give-tokens and data-transfer SPDUs, both without parameters.
        [0x01, 0x00, 0x01, 0x00, ppdu @ ..] => {
            let list = inside(inside(ppdu, 0x61)?, 0x30)?;
            let (_, _, value) = ber(list)?; // the presentation context
            mms_pdu(inside(value, 0xA0)?)
        }
        _ => Ok(unknown("COTP data that is no ISO session PDU (S7comm?)")),
    }
}

fn mms_pdu(pdu: &[u8]) -> Result<Frame, String> {
    let (kind, request, _) = ber(pdu)?;
    if kind == 0x8B {
        return Ok(frame("MMS conclude", Read));
    }
    if kind != 0xA0 {
        return Ok(unknown("an MMS PDU that is no confirmed request"));
    }
    let (_, _, service) = ber(request)?; // the invoke ID
    let (tag, body, _) = ber(service)?;
    let names = |what: &[u8]| body.windows(what.len()).any(|w| w == what);
    Ok(match tag {
        0x80 => frame("MMS status", Read),
        0xA1 => frame("MMS getNameList", Read),
        0x82 => frame("MMS identify", Read),
        0xA4 => frame("MMS read", Read),
        // IEC 61850's control objects: Oper, SBOw and Cancel.
        0xA5 if names(b"$Oper") || names(b"$SBOw") || names(b"$Cancel") => {
            known("MMS write to an IEC 61850 control object", StateChange::Operate)
        }
        0xA5 => known("MMS write", StateChange::Write),
        0xA6 => frame("MMS getVariableAccessAttributes", Read),
        0xAC => frame("MMS getNamedVariableListAttributes", Read),
        _ => unknown("an MMS service the guard does not know"),
    })
}

/// DNP3's CRC of one block, low octet first.
pub(crate) fn dnp3_crc(block: &[u8]) -> [u8; 2] {
    let mut crc = 0u16;
    for b in block {
        crc ^= u16::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { crc >> 1 ^ 0xA6BC } else { crc >> 1 };
        }
    }
    (!crc).to_le_bytes()
}

/// DNP3: the link header (05 64, length, control, two addresses, CRC), the
/// user data in blocks of 16 with a CRC each; in it the transport octet, the
/// application control and the function.
pub(super) fn dnp3(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        if rest.len() < 10 || rest[..2] != [0x05, 0x64] || rest[2] < 5 {
            return Err("not a DNP3 link frame (05 64, a length of at least 5)".into());
        }
        let user = usize::from(rest[2]) - 5;
        let size = 10 + user + 2 * user.div_ceil(16);
        if rest.len() < size {
            return Err("a DNP3 length past the end of the buffer".into());
        }
        let (link, tail) = rest.split_at(size);
        let mut data = Vec::with_capacity(user);
        for block in std::iter::once(&link[..10]).chain(link[10..].chunks(18)) {
            let (body, crc) = block.split_at(block.len() - 2);
            if dnp3_crc(body) != crc {
                return Err("a DNP3 block with a wrong CRC".into());
            }
            data.extend_from_slice(body);
        }
        frames.push(dnp3_function(link[3], &data[8..]));
        rest = tail;
    }
    Ok(frames)
}

fn dnp3_function(control: u8, user: &[u8]) -> Frame {
    // Without user data: the link layer's own (reset, test, status).
    if user.is_empty() {
        return match control & 0x4F {
            0x40 | 0x42 | 0x49 => frame("DNP3 link reset, test or status request", Read),
            _ => unknown("a DNP3 link function the guard does not know"),
        };
    }
    // The first segment of a fragment has its function code.
    let function = match user {
        [transport, _, function, ..] if transport & 0x40 != 0 => *function,
        _ => return unknown("a DNP3 segment without a function code"),
    };
    match function {
        0x00 => frame("DNP3 0x00 confirm", Read),
        0x01 => frame("DNP3 0x01 read", Read),
        0x02 => known("DNP3 0x02 write", StateChange::Write),
        0x03 => known("DNP3 0x03 select", StateChange::Operate),
        0x04 => known("DNP3 0x04 operate", StateChange::Operate),
        0x05 | 0x06 => known("DNP3 direct operate", StateChange::Operate),
        0x0D => known("DNP3 0x0D cold restart", StateChange::Restart),
        0x0E => known("DNP3 0x0E warm restart", StateChange::Restart),
        0x11 => known("DNP3 0x11 start application", StateChange::Start),
        0x12 => known("DNP3 0x12 stop application", StateChange::Stop),
        0x14 => known("DNP3 0x14 enable unsolicited responses", StateChange::Settings),
        0x15 => known("DNP3 0x15 disable unsolicited responses", StateChange::Settings),
        0x17 => frame("DNP3 0x17 delay measurement", Read),
        _ => unknown("a DNP3 function the guard does not know"),
    }
}

/// EtherNet/IP: the 24-octet encapsulation header, and in SendRRData the CIP
/// request of its unconnected data item.
pub(super) fn enip(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        let size = match (rest.len() >= 24, le16(rest, 2)) {
            (true, Some(n)) if rest.len() >= 24 + usize::from(n) => 24 + usize::from(n),
            _ => return Err("an EtherNet/IP message shorter than its header and length".into()),
        };
        let (message, tail) = rest.split_at(size);
        frames.push(match le16(message, 0).unwrap_or_default() {
            0x04 => frame("EtherNet/IP 0x04 ListServices", Read),
            0x63 => frame("EtherNet/IP 0x63 ListIdentity", Read),
            0x64 => frame("EtherNet/IP 0x64 ListInterfaces", Read),
            0x65 => frame("EtherNet/IP 0x65 RegisterSession", Read),
            0x66 => frame("EtherNet/IP 0x66 UnRegisterSession", Read),
            0x6F => cip(&message[24..])?,
            _ => unknown("an EtherNet/IP command the guard does not know"),
        });
        rest = tail;
    }
    Ok(frames)
}

/// SendRRData's data: interface handle (4), timeout (2), the item count, and
/// each item's type, length and data.
fn cip(data: &[u8]) -> Result<Frame, String> {
    let bad = || "a SendRRData whose items do not frame its data".to_string();
    let count = le16(data, 6).ok_or_else(bad)?;
    let mut at = 8;
    let mut request = None;
    for _ in 0..count {
        let (kind, size) = (le16(data, at).ok_or_else(bad)?, le16(data, at + 2).ok_or_else(bad)?);
        let item = data.get(at + 4..at + 4 + usize::from(size)).ok_or_else(bad)?;
        at += 4 + item.len();
        if kind == 0xB2 && request.replace(item).is_some() {
            return Err("a SendRRData with two CIP requests".into());
        }
    }
    if at != data.len() {
        return Err(bad());
    }
    let request = request.ok_or("a SendRRData without a CIP request")?;
    let words = request.get(1).map(|n| 2 * usize::from(*n)).ok_or("a CIP request without a path")?;
    if request.len() < 2 + words {
        return Err("a CIP path past the end of its request".into());
    }
    Ok(match request[0] {
        0x01 => frame("CIP 0x01 Get Attributes All", Read),
        0x03 => frame("CIP 0x03 Get Attribute List", Read),
        0x0E => frame("CIP 0x0E Get Attribute Single", Read),
        0x4C => frame("CIP 0x4C Read Tag", Read),
        0x55 => frame("CIP 0x55 Get Instance Attribute List", Read),
        0x02 | 0x04 | 0x10 => known("CIP Set Attribute", StateChange::Write),
        0x4D => known("CIP 0x4D Write Tag", StateChange::Write),
        0x05 => known("CIP 0x05 Reset", StateChange::Restart),
        0x06 => known("CIP 0x06 Start", StateChange::Start),
        0x07 => known("CIP 0x07 Stop", StateChange::Stop),
        // 0x52 among them: a tag read, or another request wrapped for a route.
        _ => unknown("a CIP service the guard does not know"),
    })
}

/// Unitronics PCOM over TCP: transaction (2), 0x65 ASCII or 0x66 binary, 0,
/// the length, then the PCOM message.
pub(super) fn pcom(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        let size = match (rest.get(3), le16(rest, 4)) {
            (Some(0), Some(n)) if rest.len() >= 6 + usize::from(n) => 6 + usize::from(n),
            _ => return Err("not a PCOM/TCP message (a 0, and a length that frames it)".into()),
        };
        let (message, tail) = rest.split_at(size);
        let body = &message[6..];
        frames.push(match message[2] {
            0x65 => pcom_ascii(body)?,
            0x66 => match body {
                [b'/', b'_', b'O', b'P', b'L', b'C', ..] if body.len() >= 27 && body.ends_with(b"\\") => match body[12] {
                    0x0C => frame("PCOM binary 0x0C read the PLC name", Read),
                    _ => unknown("a PCOM binary command the guard does not know"),
                },
                _ => return Err("not a PCOM binary message (/_OPLC ... \\)".into()),
            },
            _ => return Err("a PCOM/TCP message that is neither ASCII (0x65) nor binary (0x66)".into()),
        });
        rest = tail;
    }
    Ok(frames)
}

/// "/", the unit (2), the command, its data, a checksum (2), CR.
fn pcom_ascii(body: &[u8]) -> Result<Frame, String> {
    if body.len() < 8 || body[0] != b'/' || !body.ends_with(b"\r") {
        return Err("not a PCOM ASCII message (/ unit command checksum CR)".into());
    }
    let command = &body[3..body.len() - 3];
    Ok(match command {
        b"ID" => frame("PCOM ID identify", Read),
        b"UG" => frame("PCOM UG read the unit number", Read),
        b"CCS" => known("PCOM CCS stop", StateChange::Stop),
        b"CCR" => known("PCOM CCR run", StateChange::Start),
        b"CCE" => known("PCOM CCE reset", StateChange::Restart),
        [b'R', b'A' | b'B' | b'E' | b'F' | b'M' | b'N' | b'S' | b'T' | b'W' | b'X', ..] => frame("PCOM read operands", Read),
        [b'S', b'A' | b'B' | b'D' | b'F' | b'N' | b'S' | b'W', ..] => known("PCOM write operands", StateChange::Write),
        _ => unknown("a PCOM command the guard does not know"),
    })
}

/// TriStation's CRC-16 (0xA001), low octet first.
pub(crate) fn tristation_crc(data: &[u8]) -> [u8; 2] {
    let mut crc = 0u16;
    for b in data {
        crc ^= u16::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { crc >> 1 ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc.to_le_bytes()
}

/// One TriStation datagram: the type, a 0, the data's length, the data (in a
/// command: direction, 0, function, number, 4 more), and the CRC of it all.
pub(super) fn tristation(datagram: &[u8]) -> Result<Vec<Frame>, String> {
    if datagram.len() < 6 {
        return Err("a TriStation datagram shorter than its header and CRC".into());
    }
    let (body, crc) = datagram.split_at(datagram.len() - 2);
    if tristation_crc(body) != crc {
        return Err("a TriStation datagram with a wrong CRC".into());
    }
    if le16(body, 2).map(usize::from) != Some(body.len() - 4) {
        return Err("a TriStation length that does not frame the datagram".into());
    }
    Ok(vec![match body[0] {
        0x01 => frame("TriStation connection request", Read),
        0x03 | 0x04 => frame("TriStation disconnect", Read),
        0x05 => match body.get(6) {
            Some(0x13) => frame("TriStation 0x13 get control program status", Read),
            Some(0x18) => frame("TriStation 0x18 get chassis status", Read),
            Some(0x0D) => known("TriStation 0x0D attach", StateChange::Reserve),
            Some(0x01) => known("TriStation 0x01 start download change", StateChange::Download),
            Some(0x0B) => known("TriStation 0x0B end download change", StateChange::Download),
            Some(0x37) => known("TriStation 0x37 allocate program", StateChange::Download),
            Some(0x14) => known("TriStation 0x14 run program", StateChange::Start),
            Some(0x15) => known("TriStation 0x15 halt program", StateChange::Stop),
            _ => unknown("a TriStation function the guard does not know"),
        },
        _ => unknown("a TriStation message type the guard does not know"),
    }])
}

/// HTTP/1.1 requests, each a head and the body its Content-Length gives: to a
/// controller's web server, or (`proxy`) to a web proxy.
pub(super) fn http(pdu: &[u8], proxy: bool) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        let end = rest.windows(4).position(|w| w == b"\r\n\r\n").ok_or("an HTTP request without the end of its head")?;
        let head = std::str::from_utf8(&rest[..end]).map_err(|_| "an HTTP head that is not text".to_string())?;
        let mut lines = head.split("\r\n");
        let first: Vec<&str> = lines.next().unwrap_or_default().split(' ').collect();
        let [method, _, version] = first[..] else {
            return Err("not an HTTP request line".into());
        };
        if !version.starts_with("HTTP/1.") {
            return Err("not an HTTP/1 request line".into());
        }
        let mut body = 0;
        for (name, value) in lines.filter_map(|l| l.split_once(':')) {
            if name.trim().eq_ignore_ascii_case("content-length") {
                body = value.trim().parse::<u16>().map_err(|_| "a Content-Length that is no number".to_string())?.into();
            }
        }
        let size = end + 4 + body;
        if rest.len() < size {
            return Err("an HTTP body shorter than its Content-Length".into());
        }
        frames.push(match method {
            "GET" => frame("HTTP GET", Read),
            "HEAD" => frame("HTTP HEAD", Read),
            // What a page may be asked with: as safe as GET (RFC 9110, 9.2.1).
            "OPTIONS" => frame("HTTP OPTIONS", Read),
            // It opens a tunnel at the proxy and changes nothing there.
            "CONNECT" if proxy => frame("HTTP CONNECT to a proxy", Read),
            "POST" => known("HTTP POST", StateChange::Write),
            "PUT" | "DELETE" | "PATCH" => known("HTTP PUT, DELETE or PATCH", StateChange::Write),
            _ => unknown("an HTTP method the guard does not know"),
        });
        rest = &rest[size..];
    }
    Ok(frames)
}

/// The CRLF-terminated lines of `pdu`, each as its first word in upper case.
fn verbs(pdu: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(pdu).map_err(|_| "a line that is not text".to_string())?;
    let lines = text.strip_suffix("\r\n").ok_or("a line without its end (CRLF)")?;
    Ok(lines
        .split("\r\n")
        .map(|line| line.split_whitespace().next().unwrap_or_default().to_ascii_uppercase())
        .collect())
}

/// FTP's control connection, line by line.
pub(super) fn ftp(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    Ok(verbs(pdu)?
        .iter()
        .map(|verb| match verb.as_str() {
            "USER" | "PASS" | "ACCT" => known("FTP login (USER, PASS)", StateChange::Password),
            "RETR" => frame("FTP RETR (a file read)", Read),
            "CWD" | "CDUP" | "PWD" | "SYST" | "FEAT" | "TYPE" | "PASV" | "EPSV" | "LIST" | "NLST" | "SIZE" | "MDTM"
            | "STAT" | "HELP" | "NOOP" | "QUIT" => frame("FTP session command", Read),
            "STOR" | "APPE" | "STOU" => known("FTP STOR (a file written)", StateChange::Write),
            "DELE" | "MKD" | "RMD" | "RNFR" | "RNTO" => known("FTP file or directory changed", StateChange::Write),
            _ => unknown("an FTP command the guard does not know"),
        })
        .collect())
}

/// What is typed at the prompt of an SEL relay or communications processor,
/// line by line.  A password on a line of its own cannot be told from an
/// unknown command: it goes out as a state change either way.
pub(super) fn telnet(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    Ok(verbs(pdu)?
        .iter()
        .map(|verb| match verb.as_str() {
            // The access levels: each asks for a higher one.
            "ACC" | "2AC" | "BAC" | "CAL" => known("SEL access level command (ACC, 2AC, CAL)", StateChange::Password),
            "ID" | "STA" | "STATUS" | "SHO" | "MET" | "HIS" | "EVE" | "SER" | "TAR" | "QUI" | "QUIT" => {
                frame("SEL display or QUIT command", Read)
            }
            "OPE" | "OPEN" | "CLO" | "CLOSE" | "PUL" | "PULSE" | "CON" => {
                known("SEL breaker or output command", StateChange::Operate)
            }
            "SET" | "PAS" | "PASSWORD" => known("SEL SET or PAS (settings, passwords)", StateChange::Settings),
            _ => unknown("a line the guard does not know"),
        })
        .collect())
}

/// MQTT 3.1.1 control packets: the type, the remaining length, the rest.
pub(super) fn mqtt(pdu: &[u8]) -> Result<Vec<Frame>, String> {
    let mut frames = Vec::new();
    let mut rest = pdu;
    while !rest.is_empty() {
        let (mut size, mut at) = (0usize, 1);
        loop {
            let b = *rest.get(at).ok_or("an MQTT packet without its length")?;
            size |= usize::from(b & 0x7F) << (7 * (at - 1));
            at += 1;
            if b & 0x80 == 0 {
                break;
            }
            if at > 4 {
                return Err("an MQTT length of more than four octets".into());
            }
        }
        if rest.len() < at + size {
            return Err("an MQTT length past the end of the buffer".into());
        }
        // The type and its flags: each packet but PUBLISH has only one form.
        frames.push(match (rest[0], size) {
            (0x10, _) if rest[at..].starts_with(b"\0\x04MQTT") => frame("MQTT CONNECT", Read),
            (0x30..=0x3F, _) => known("MQTT PUBLISH", StateChange::Write),
            (0x40 | 0x50 | 0x62 | 0x70, 2) => frame("MQTT publish acknowledgement", Read),
            (0x82, _) => frame("MQTT SUBSCRIBE", Read),
            (0xA2, _) => frame("MQTT UNSUBSCRIBE", Read),
            (0xC0, 0) => frame("MQTT PINGREQ", Read),
            (0xE0, 0) => frame("MQTT DISCONNECT", Read),
            _ => unknown("an MQTT packet the guard does not know"),
        });
        rest = &rest[at + size..];
    }
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::super::{check_read, check_state_change, classify, IcsService};
    use super::*;

    /// Every request of ot_lab.py, as it sends them
    /// (scripts/ot-lab-fixtures.py).
    const REFERENCE: &str = include_str!("../../../tests/fixtures/ot_lab_requests.txt");

    fn service_of(scenario: &str, port: &str) -> IcsService {
        match port {
            "102" if scenario == "industroyer-61850" => IcsService::Mms,
            "102" => IcsService::S7comm,
            "502" => IcsService::ModbusTcp,
            "1502/udp" => IcsService::TriStation,
            other => IcsService::ALL
                .into_iter()
                .find(|s| s.port().to_string() == other)
                .unwrap_or_else(|| panic!("no service on {other}")),
        }
    }

    #[test]
    fn every_request_of_the_reference_goes_out_as_what_it_is() {
        let mut seen: Vec<(IcsService, &'static str, Option<StateChange>)> = Vec::new();
        let mut unknowns = Vec::new();
        for line in REFERENCE.lines().filter(|l| !l.starts_with('#')) {
            let words: Vec<&str> = line.split(' ').collect();
            if words[3] != "send" {
                continue;
            }
            let service = service_of(words[0], words[2]);
            let pdu = hex::decode(words[4]).unwrap();
            let frames = classify(service, &pdu).unwrap_or_else(|e| panic!("{e}: {line}"));
            assert_eq!(frames.len(), 1, "{line}");
            match frames[0].effect {
                Read => {
                    check_read(service, &pdu).unwrap_or_else(|e| panic!("{e}: {line}"));
                    assert!(check_state_change(service, StateChange::Other, &pdu).is_err(), "{line}");
                    seen.push((service, frames[0].what, None));
                }
                Changes(label) => {
                    assert!(check_read(service, &pdu).is_err(), "{line}");
                    if label.is_none() {
                        unknowns.push((words[0], words[4]));
                    }
                    check_state_change(service, label.unwrap_or(StateChange::Other), &pdu).unwrap();
                    seen.push((service, frames[0].what, label));
                }
            }
        }
        // The only ones the guard cannot name are the scans of function
        // codes that no device has.
        for (scenario, hex) in &unknowns {
            assert!(matches!(*scenario, "modbus-abuse" | "dnp3-abuse"), "{scenario} {hex}");
        }
        assert_eq!(unknowns.len(), 8 + 4, "{unknowns:?}");
        let sent = |service, what: &str, label| {
            assert!(seen.iter().any(|(s, w, l)| *s == service && w.contains(what) && *l == label), "{what}: {seen:?}");
        };
        use IcsService::*;
        sent(Iec104, "general interrogation", None);
        sent(Iec104, "single command, select", Some(StateChange::Operate));
        sent(Iec104, "double command", Some(StateChange::Operate));
        sent(Iec104, "clock synchronisation", Some(StateChange::Clock));
        sent(Mms, "getNameList", None);
        sent(Mms, "control object", Some(StateChange::Operate));
        sent(Dnp3, "direct operate", Some(StateChange::Operate));
        sent(Dnp3, "stop application", Some(StateChange::Stop));
        sent(Dnp3, "cold restart", Some(StateChange::Restart));
        sent(Dnp3, "disable unsolicited", Some(StateChange::Settings));
        sent(EtherNetIp, "Write Tag", Some(StateChange::Write));
        sent(EtherNetIp, "Stop", Some(StateChange::Stop));
        sent(Pcom, "CCS stop", Some(StateChange::Stop));
        sent(Pcom, "write operands", Some(StateChange::Write));
        sent(TriStation, "allocate program", Some(StateChange::Download));
        sent(TriStation, "halt program", Some(StateChange::Stop));
        sent(HttpProxy, "CONNECT", None);
        sent(HttpProxy, "POST", Some(StateChange::Write));
        sent(Http, "GET", None);
        sent(Ftp, "login", Some(StateChange::Password));
        sent(Ftp, "STOR", Some(StateChange::Write));
        sent(Telnet, "access level", Some(StateChange::Password));
        sent(Mqtt, "PUBLISH", Some(StateChange::Write));
        sent(ModbusTcp, "restart communications", Some(StateChange::Restart));
        sent(ModbusTcp, "listen-only", Some(StateChange::Restart));
        sent(ModbusTcp, "clear counters", Some(StateChange::Settings));
        sent(S7comm, "PLC password", Some(StateChange::Password));
    }

    #[test]
    fn a_protocol_on_another_ones_connection_is_never_a_read() {
        // Every request of every service, given to every other service's
        // decoder: an error, or a state change -- never a read, except where
        // both speak the same bytes (COTP's connection request and HTTP).
        let lines: Vec<(IcsService, Vec<u8>)> = REFERENCE
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split(' ').collect::<Vec<_>>())
            .filter(|w| w[3] == "send")
            .map(|w| (service_of(w[0], w[2]), hex::decode(w[4]).unwrap()))
            .collect();
        let shared = |a: IcsService, b: IcsService, pdu: &[u8]| {
            let iso = |s| matches!(s, IcsService::S7comm | IcsService::Mms);
            let web = |s| matches!(s, IcsService::Http | IcsService::HttpProxy);
            let lines = |s| matches!(s, IcsService::Ftp | IcsService::Telnet);
            (iso(a) && iso(b) && pdu.get(5) == Some(&0xE0)) || (web(a) && web(b)) || (lines(a) && lines(b))
        };
        for (own, pdu) in &lines {
            for other in IcsService::ALL.into_iter().filter(|s| s != own && !shared(*own, *s, pdu)) {
                assert!(check_read(other, pdu).is_err(), "{own:?} as {other:?}: {pdu:02x?}");
            }
        }
    }

    #[test]
    fn broken_framing_is_an_error_for_every_service() {
        // Each request cut short, at every length: never a read, never sent.
        for line in REFERENCE.lines().filter(|l| l.contains(" send ")) {
            let words: Vec<&str> = line.split(' ').collect();
            let service = service_of(words[0], words[2]);
            let pdu = hex::decode(words[4]).unwrap();
            for n in 0..pdu.len() {
                assert!(classify(service, &pdu[..n]).is_err(), "{service:?} cut to {n}: {line}");
            }
            // And one with a byte after it, unless that begins nothing.
            let more = [pdu.clone(), vec![0xFF]].concat();
            assert!(classify(service, &more).is_err(), "{line}");
        }
    }

    /// A request in good form for something its service's decoder does not
    /// know is a state change without a name, for every service: never a read,
    /// and refused under none of the labels.
    #[test]
    fn what_no_decoder_knows_is_a_state_change() {
        use IcsService::*;
        // TPKT and COTP data around `data`.
        let iso = |data: &[u8]| [&[3, 0, 0, 7 + data.len() as u8, 2, 0xF0, 0x80], data].concat();
        // MMS confirmed service 7, defineNamedVariable.
        let mms = [
            1, 0, 1, 0, 0x61, 0x0E, 0x30, 0x0C, 2, 1, 3, 0xA0, 7, 0xA0, 5, 2, 1, 5, 0xA7, 0,
        ];
        let s7 = [0x32, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0x77];
        let dnp3 = |body: &[u8]| [body, &dnp3_crc(body)].concat();
        // Two items, no address and a request: CIP service 0x70 to object 1.
        let cip = [&[0u8; 6][..], &[2, 0, 0, 0, 0, 0, 0xB2, 0, 6, 0, 0x70, 2, 0x20, 1, 0x24, 1]].concat();
        let enip = [&[0x6F, 0, cip.len() as u8, 0][..], &[0; 20], &cip].concat();
        let tristation = [5, 0, 10, 0, 0, 0, 0x70, 1, 0, 0, 0x7B, 0, 10, 0];
        let http = b"TRACE / HTTP/1.1\r\n\r\n".to_vec();
        let unknown = [
            (S7comm, iso(&s7)),
            (ModbusTcp, vec![0, 1, 0, 0, 0, 2, 1, 100]),
            (Iec104, vec![0x68, 0x0E, 0, 0, 0, 0, 200, 1, 6, 0, 1, 0, 0, 0, 0, 0]),
            (Mms, iso(&mms)),
            (Dnp3, [dnp3(&[5, 0x64, 8, 0xC4, 10, 0, 1, 0]), dnp3(&[0xC0, 0xC0, 0x70])].concat()),
            (HttpProxy, http.clone()),
            (EtherNetIp, enip),
            (Pcom, b"\0\x01\x65\0\x08\0/00ZZ14\r".to_vec()),
            (TriStation, [&tristation[..], &tristation_crc(&tristation)].concat()),
            (Http, http),
            (Ftp, b"SITE CHMOD 777 x\r\n".to_vec()),
            (Telnet, b"NOBODY\r\n".to_vec()),
            (Mqtt, vec![0xF0, 0]),
        ];
        for service in IcsService::ALL {
            assert!(unknown.iter().any(|(s, _)| *s == service), "{service:?} has none");
        }
        for (service, pdu) in &unknown {
            let frames = classify(*service, pdu).unwrap_or_else(|e| panic!("{service:?}: {e}"));
            assert_eq!((frames.len(), frames[0].effect), (1, Changes(None)), "{service:?}: {}", frames[0].what);
            assert!(check_read(*service, pdu).unwrap_err().contains("send_state_change"), "{service:?}");
            check_state_change(*service, StateChange::Other, pdu).unwrap();
        }
    }

    #[test]
    fn a_state_change_behind_a_read_is_seen() {
        let start = [0x68, 4, 7, 0, 0, 0];
        let on = [0x68, 0x0E, 0, 0, 0, 0, 45, 1, 6, 0, 1, 0, 10, 0, 0, 1];
        let both = [start.as_slice(), &on].concat();
        assert!(check_read(IcsService::Iec104, &start).is_ok());
        assert!(check_read(IcsService::Iec104, &both).unwrap_err().contains("single command"));
        assert!(check_state_change(IcsService::Iec104, StateChange::Operate, &both).is_ok());
        assert!(check_state_change(IcsService::Iec104, StateChange::Clock, &both).is_err());
        let lines = b"QUIT\r\nOPE 1\r\n";
        assert!(check_read(IcsService::Telnet, lines).is_err());
        let pages = b"GET / HTTP/1.1\r\n\r\nPOST /x HTTP/1.1\r\nContent-Length: 2\r\n\r\nab";
        assert!(check_read(IcsService::Http, pages).unwrap_err().contains("HTTP POST"));
        assert!(check_read(IcsService::Http, b"CONNECT a:443 HTTP/1.1\r\n\r\n").is_err(), "a controller is no proxy");
        // A counter interrogation that freezes the counters is no read.
        let counters = |q: u8| [0x68, 0x0E, 0, 0, 0, 0, 101, 1, 6, 0, 1, 0, 0, 0, 0, q];
        assert!(check_read(IcsService::Iec104, &counters(0x05)).is_ok());
        assert!(check_read(IcsService::Iec104, &counters(0x45)).is_err());
    }
}
