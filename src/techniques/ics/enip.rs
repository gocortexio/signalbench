// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! EtherNet/IP and CIP over TCP 44818 as an engineering workstation speaks
//! them: the frames, byte for byte ot_lab.py's (`enip`,
//! `cip_wrap`), and a session.  Every request is sent alone and its answer
//! read; a CIP request goes unconnected, in SendRRData.

use super::flow::Call;
use super::wire::{Kind, Wire};

const LIST_IDENTITY: u16 = 0x63;
const REGISTER_SESSION: u16 = 0x65;
const UNREGISTER_SESSION: u16 = 0x66;
const SEND_RR_DATA: u16 = 0x6F;
/// The longest answer read, as ot_lab.py's client has it.
const MAX_DATA: usize = 1024;
/// The sender context of a ListIdentity, as Nmap's enip-info sends it.
const NMAP: [u8; 8] = [0, 0, 0, 0, 0xC1, 0xDE, 0xBE, 0xD1];

/// CIP services.
pub const GET_ATTRIBUTES_ALL: u8 = 0x01;
pub const RESET: u8 = 0x05;
pub const START: u8 = 0x06;
pub const STOP: u8 = 0x07;
pub const READ_TAG: u8 = 0x4C;
pub const WRITE_TAG: u8 = 0x4D;
/// Paths: the Identity object, and the controller's mode as the engineering
/// software changes it.
pub const IDENTITY: [u8; 4] = [0x20, 0x01, 0x24, 0x01];
pub const MODE: [u8; 4] = [0x20, 0x8E, 0x24, 0x01];
/// A tag of 32 bits: DINT, one of it.
const DINT: [u8; 2] = [0xC4, 0x00];
const ONE: [u8; 2] = [0x01, 0x00];

/// An encapsulation command of `session` with `data`.
pub fn command(command: u16, session: u32, context: [u8; 8], data: &[u8]) -> Vec<u8> {
    let mut v = command.to_le_bytes().to_vec();
    v.extend_from_slice(&(data.len() as u16).to_le_bytes());
    v.extend_from_slice(&session.to_le_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&context);
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(data);
    v
}

/// A CIP request as SendRRData carries it: interface 0, 10 s, two items, a
/// null address and the unconnected data.
pub fn unconnected(request: &[u8]) -> Vec<u8> {
    let mut v = vec![0, 0, 0, 0, 10, 0, 2, 0, 0, 0, 0, 0, 0xB2, 0];
    v.extend_from_slice(&(request.len() as u16).to_le_bytes());
    v.extend_from_slice(request);
    v
}

/// The path to the tag `name`.
pub fn tag(name: &str) -> Vec<u8> {
    let mut v = vec![0x91, name.len() as u8];
    v.extend_from_slice(name.as_bytes());
    if name.len() % 2 == 1 {
        v.push(0);
    }
    v
}

/// What Write Tag carries for one DINT.
pub fn dint(value: i32) -> Vec<u8> {
    [&DINT[..], &ONE, &value.to_le_bytes()].concat()
}

/// A DINT's value in the answer to a Read Tag.
fn dint_in(answer: &[u8]) -> Option<i32> {
    match answer.strip_prefix(&DINT)? {
        [a, b, c, d] => Some(i32::from_le_bytes([*a, *b, *c, *d])),
        _ => None,
    }
}

/// A CIP status in words.
fn status_text(status: u8) -> String {
    let name = match status {
        0x01 => "a connection failure",
        0x04 => "a path it cannot read",
        0x05 => "no such object or tag",
        0x08 => "a service it does not have",
        0x0F => "no permission",
        0x10 => "not in its present state",
        0x13 => "too little data",
        0x15 => "too much data",
        _ => "an error",
    };
    format!("CIP status {status:#04x} ({name})")
}

/// The product's name in an Identity object's attributes 1 to 7: 14 bytes,
/// its length, text.
fn product(identity: &[u8]) -> Option<String> {
    let (size, rest) = identity.get(14..)?.split_first()?;
    let name = rest.get(..usize::from(*size))?;
    let good = !name.is_empty() && name.iter().all(|c| matches!(c, 0x20..=0x7E));
    good.then(|| String::from_utf8_lossy(name).into_owned())
}

/// A connection to a controller; its session once there is one.
pub struct Enip<'c, 'r, W: Wire> {
    call: &'c mut Call<'r, W>,
    session: u32,
}

impl<'c, 'r, W: Wire> Enip<'c, 'r, W> {
    pub fn on(call: &'c mut Call<'r, W>) -> Enip<'c, 'r, W> {
        Enip { call, session: 0 }
    }

    /// Send the encapsulation command and read the answer to it: the session
    /// it names, and its data.
    async fn ask(
        &mut self,
        kind: Kind,
        what: &str,
        code: u16,
        context: [u8; 8],
        data: &[u8],
    ) -> Result<(u32, Vec<u8>), String> {
        self.call.send(kind, what, &command(code, self.session, context, data)).await?;
        let head = self.call.read(24).await?;
        let word = |at: usize| u16::from_le_bytes([head[at], head[at + 1]]);
        let size = usize::from(word(2));
        if word(0) != code || size > MAX_DATA {
            return Err(format!("{what}: the answer is not EtherNet/IP's to it: {}", hex::encode(&head)));
        }
        let data = if size == 0 { Vec::new() } else { self.call.read(size).await? };
        self.call.got(&format!("answer to {what}"), &[&head[..], &data].concat());
        if head[8..12] != [0; 4] {
            return Err(format!("{what}: refused (status {:#04x})", u32::from(word(8))));
        }
        Ok((u32::from_le_bytes([head[4], head[5], head[6], head[7]]), data))
    }

    /// ListIdentity: the product's name.
    pub async fn list_identity(&mut self) -> Result<String, String> {
        let what = "ListIdentity";
        let (_, data) = self.ask(Kind::Read, what, LIST_IDENTITY, NMAP, &[]).await?;
        // One item, its type 0x0C and its length; in it a version, a socket
        // address, the identity.
        let identity = data.strip_prefix(&[1, 0, 0x0C, 0]).and_then(|item| item.get(2 + 18..));
        identity.and_then(product).ok_or_else(|| format!("{what}: no identity in the answer: {}", hex::encode(data)))
    }

    /// RegisterSession: what follows belongs to the session it gives.
    pub async fn register(&mut self) -> Result<(), String> {
        let what = "RegisterSession";
        let (session, _) = self.ask(Kind::Read, what, REGISTER_SESSION, [0; 8], &[1, 0, 0, 0]).await?;
        if session == 0 {
            return Err(format!("{what}: no session given"));
        }
        self.session = session;
        Ok(())
    }

    /// The CIP request `service` to `path`: the data of its answer.
    pub async fn cip(
        &mut self,
        kind: Kind,
        what: &str,
        service: u8,
        path: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        let request = [&[service, (path.len() / 2) as u8], path, data].concat();
        let (_, answer) = self.ask(kind, what, SEND_RR_DATA, [0; 8], &unconnected(&request)).await?;
        match answer.get(16..) {
            // The service with its answer's bit, a zero, the status, how many
            // words say more of it.
            Some([code, 0, status, more, rest @ ..]) if *code == service | 0x80 => match status {
                0 => Ok(rest.get(2 * usize::from(*more)..).unwrap_or_default().to_vec()),
                status => Err(format!("{what}: refused, {}", status_text(*status))),
            },
            _ => Err(format!("{what}: not the answer to it: {}", hex::encode(answer))),
        }
    }

    /// Get Attributes All of the Identity object: the product's name.
    pub async fn identity(&mut self) -> Result<String, String> {
        let what = "CIP Get Attributes All of the identity";
        let answer = self.cip(Kind::Read, what, GET_ATTRIBUTES_ALL, &IDENTITY, &[]).await?;
        product(&answer).ok_or_else(|| format!("{what}: no identity in the answer: {}", hex::encode(answer)))
    }

    /// The value of the DINT tag `name`.
    pub async fn read_dint(&mut self, name: &str) -> Result<i32, String> {
        let what = format!("CIP Read Tag {name}");
        let answer = self.cip(Kind::Read, &what, READ_TAG, &tag(name), &ONE).await?;
        dint_in(&answer).ok_or_else(|| format!("{what}: not one DINT: {}", hex::encode(answer)))
    }

    /// UnRegisterSession, which nothing answers.
    pub async fn unregister(&mut self) -> Result<(), String> {
        let bytes = command(UNREGISTER_SESSION, self.session, [0; 8], &[]);
        self.call.send(Kind::Read, "UnRegisterSession", &bytes).await
    }
}
