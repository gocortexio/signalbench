// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! T1021.001 - Remote Services: Remote Desktop Protocol.
//!
//! A Network Level Authentication login attempt as xfreerdp 2.x on Linux
//! makes it, against the sinkhole's RDP service (rdp.signalbench.sigre.xyz,
//! port 3389; sinkhole_responder.py handle_rdp, which always refuses):
//!
//!   C->S X.224 Connection Request, "Cookie: mstshash=<user>", RDP_NEG_REQ
//!        PROTOCOL_SSL | PROTOCOL_HYBRID                      (cleartext)
//!   S->C X.224 Connection Confirm, RDP_NEG_RSP selecting PROTOCOL_HYBRID
//!   TLS  (the server certificate accepted, as mstsc's "connect anyway")
//!   C->S CredSSP TSRequest v6 { NTLM NEGOTIATE }
//!   S->C TSRequest { NTLM CHALLENGE }  -- the server's names, logged
//!   C->S TSRequest { NTLM AUTHENTICATE, pubKeyAuth, clientNonce }
//!   S->C TSRequest { errorCode STATUS_LOGON_FAILURE }        -- the refusal
//!
//! The AUTHENTICATE is shaped as NTLMv2 but its proofs (NTProofStr, MIC,
//! session key, pubKeyAuth) are random bytes: no password is ever derived or
//! sent, so the attempt cannot log in anywhere -- even at a real server named
//! through --config -- and no TSCredentials are ever sent.

use crate::config::TechniqueConfig;
use crate::techniques::{
    AttackTechnique, CleanupFuture, ExecuteFuture, Matrix, SimulationResult, Technique,
    TechniqueParameter,
};
use async_trait::async_trait;
use log::{info, warn};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// The sinkhole's RDP identity (sinkhole_responder.py RDP_HOST).
pub const RDP_SINKHOLE_HOST: &str = "rdp.signalbench.sigre.xyz";
pub const RDP_PORT: u16 = 3389;
const DEFAULT_USER: &str = "sb-lab-user";
const DEFAULT_DOMAIN: &str = "SIGNALBENCH-LAB";
/// The workstation name the AUTHENTICATE carries (not this host's name).
const WORKSTATION: &str = "SIGNALBENCH";
const DEFAULT_LOG: &str = "/tmp/signalbench_t1021_001_rdp.log";
const CONNECT_WAIT: Duration = Duration::from_secs(5);
const READ_WAIT: Duration = Duration::from_secs(5);
const SESSION_WAIT: Duration = Duration::from_secs(20);
/// Most bytes read for the Connection Confirm and for one TSRequest.
const MAX_TPKT: usize = 4096;
const MAX_TSREQUEST: usize = 16 * 1024;
/// CredSSP version the client speaks (MS-CSSP; FreeRDP 2.x sends 6).
const CREDSSP_VERSION: u8 = 6;
/// How a read reports the peer closing the connection (TCP FIN, or TLS
/// close_notify or a TLS connection closed without one).
const CLOSED: &str = "connection closed";

/// requestedProtocols / selectedProtocol bits (MS-RDPBCGR 2.2.1.1.1).
pub const PROTOCOL_SSL: u32 = 0x01;
pub const PROTOCOL_HYBRID: u32 = 0x02;
pub const PROTOCOL_HYBRID_EX: u32 = 0x08;

/// NEGOTIATE flags: 56, key exchange, 128, version, extended session
/// security, always sign, NTLM, LM key, seal, sign, request target, OEM,
/// Unicode -- what winpr's NTLM (FreeRDP) and Windows clients send.
pub const NTLM_NEGOTIATE_FLAGS: u32 = 0xE208_82B7;
const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLMSSP_NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
/// The AUTHENTICATE's flags apart from key exchange, as winpr's
/// ntlm_write_AuthenticateMessage builds them from none rather than echoing
/// the CHALLENGE's: 56, version, target info (a MIC is sent), workstation
/// supplied, seal (CredSSP asks for confidentiality: pubKeyAuth is sealed),
/// 128, extended session security, always sign, NTLM, sign, request target,
/// Unicode.  Never a target-type bit (those are the server's to send).
pub const NTLM_AUTHENTICATE_FLAGS: u32 = 0xA288_A235;
/// NTLMSSP_VERSION: 6.1 build 7601, revision 15 -- what winpr reports on a
/// host that is not Windows.
pub const NTLM_CLIENT_VERSION: [u8; 8] = [6, 1, 0xb1, 0x1d, 0, 0, 0, 0x0f];
const STATUS_LOGON_FAILURE: u32 = 0xC000_006D;

// ---------------------------------------------------------------------------
// X.224 (ITU-T X.224 class 0 over TPKT, RFC 1006) with RDP negotiation
// ---------------------------------------------------------------------------

/// The Connection Request: TPKT, the X.224 CR TPDU (LI, CR 0xE0, DST-REF 0,
/// SRC-REF 0, class 0), the routing cookie "Cookie: mstshash=<user>\r\n" and an
/// RDP_NEG_REQ asking for TLS and CredSSP.
pub fn x224_connection_request(user: &str) -> Vec<u8> {
    let cookie = format!("Cookie: mstshash={user}\r\n");
    let mut x224 = vec![0u8, 0xE0, 0, 0, 0, 0, 0];
    x224.extend_from_slice(cookie.as_bytes());
    x224.extend_from_slice(&[0x01, 0x00, 0x08, 0x00]);
    x224.extend_from_slice(&(PROTOCOL_SSL | PROTOCOL_HYBRID).to_le_bytes());
    x224[0] = (x224.len() - 1) as u8;
    let mut pdu = vec![3u8, 0];
    pdu.extend_from_slice(&((x224.len() + 4) as u16).to_be_bytes());
    pdu.extend_from_slice(&x224);
    pdu
}

/// What the server's Connection Confirm said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    /// RDP_NEG_RSP: the protocol selected and the response flags.
    Selected { protocol: u32, flags: u8 },
    /// RDP_NEG_FAILURE and its failure code.
    Failure(u32),
    /// A bare confirm: standard RDP security, no negotiation.
    NoNegotiation,
}

pub fn parse_x224_confirm(pdu: &[u8]) -> Result<Confirm, String> {
    if pdu.len() < 11 || pdu[0] != 3 || pdu[1] != 0 {
        return Err("not a TPKT".into());
    }
    let x224 = &pdu[4..];
    if x224[0] as usize + 1 != x224.len() || x224[1] & 0xF0 != 0xD0 {
        return Err(format!("not an X.224 Connection Confirm (code {:#04x})", x224[1]));
    }
    let neg = &x224[7..];
    if neg.is_empty() {
        return Ok(Confirm::NoNegotiation);
    }
    if neg.len() < 8 || neg[2..4] != [8, 0] {
        return Err("malformed RDP negotiation block".into());
    }
    let value = u32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]]);
    match neg[0] {
        0x02 => Ok(Confirm::Selected {
            protocol: value,
            flags: neg[1],
        }),
        0x03 => Ok(Confirm::Failure(value)),
        other => Err(format!("unknown RDP negotiation type {other:#04x}")),
    }
}

async fn read_exact<S: AsyncRead + Unpin>(s: &mut S, buf: &mut [u8], what: &str) -> Result<(), String> {
    match timeout(READ_WAIT, s.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(format!("reading {what}: {CLOSED}"))
        }
        Ok(Err(e)) => Err(format!("reading {what}: {e}")),
        Err(_) => Err(format!("reading {what}: no answer in {} s", READ_WAIT.as_secs())),
    }
}

/// One TPKT (header and body), at most MAX_TPKT bytes.
pub async fn read_tpkt<S: AsyncRead + Unpin>(s: &mut S) -> Result<Vec<u8>, String> {
    let mut head = [0u8; 4];
    read_exact(s, &mut head, "the Connection Confirm").await?;
    if head[0] != 3 || head[1] != 0 {
        return Err(format!("not a TPKT (first bytes {:02x} {:02x})", head[0], head[1]));
    }
    let size = u16::from_be_bytes([head[2], head[3]]) as usize;
    if !(11..=MAX_TPKT).contains(&size) {
        return Err(format!("TPKT of {size} bytes refused"));
    }
    let mut pdu = head.to_vec();
    pdu.resize(size, 0);
    read_exact(s, &mut pdu[4..], "the Connection Confirm").await?;
    Ok(pdu)
}

// ---------------------------------------------------------------------------
// DER, as much of it as CredSSP's TSRequest needs
// ---------------------------------------------------------------------------

fn der_len(n: usize) -> Vec<u8> {
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0xff => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

/// (tag, start, end) of the TLV at `pos` in `buf`: single-byte tags, lengths
/// of at most two bytes, all within `buf`.
fn der_read(buf: &[u8], pos: usize) -> Result<(u8, usize, usize), String> {
    if pos + 2 > buf.len() {
        return Err("DER: short".into());
    }
    let tag = buf[pos];
    let (size, start) = match buf[pos + 1] {
        n @ 0..=0x7f => (n as usize, pos + 2),
        0x81 if pos + 3 <= buf.len() => (buf[pos + 2] as usize, pos + 3),
        0x82 if pos + 4 <= buf.len() => (u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize, pos + 4),
        _ => return Err("DER: length".into()),
    };
    if start + size > buf.len() {
        return Err("DER: length past the end".into());
    }
    Ok((tag, start, start + size))
}

// ---------------------------------------------------------------------------
// CredSSP (MS-CSSP) TSRequest
// ---------------------------------------------------------------------------

/// A TSRequest: [0] version, [1] negoTokens (one), [3] pubKeyAuth,
/// [5] clientNonce.
pub fn ts_request(
    version: u8,
    nego_token: Option<&[u8]>,
    pub_key_auth: Option<&[u8]>,
    client_nonce: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = der(0xA0, &der(0x02, &[version]));
    if let Some(token) = nego_token {
        body.extend(der(0xA1, &der(0x30, &der(0x30, &der(0xA0, &der(0x04, token))))));
    }
    if let Some(auth) = pub_key_auth {
        body.extend(der(0xA3, &der(0x04, auth)));
    }
    if let Some(nonce) = client_nonce {
        body.extend(der(0xA5, &der(0x04, nonce)));
    }
    der(0x30, &body)
}

/// What a server's TSRequest carried.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TsReply {
    pub version: u32,
    pub nego_token: Option<Vec<u8>>,
    pub error_code: Option<u32>,
    pub pub_key_auth: bool,
}

pub fn parse_ts_request(data: &[u8]) -> Result<TsReply, String> {
    let (tag, start, end) = der_read(data, 0)?;
    if tag != 0x30 || end != data.len() {
        return Err("not a TSRequest".into());
    }
    let mut reply = TsReply::default();
    let mut version = None;
    let mut pos = start;
    while pos < end {
        let (tag, cstart, cend) = der_read(data, pos)?;
        match tag {
            0xA0 | 0xA4 => {
                let (itag, istart, iend) = der_read(data, cstart)?;
                if itag != 0x02 || !(1..=5).contains(&(iend - istart)) {
                    return Err("TSRequest: bad INTEGER".into());
                }
                let value = data[istart..iend]
                    .iter()
                    .fold(0u64, |acc, b| (acc << 8) | u64::from(*b)) as u32;
                if tag == 0xA0 {
                    version = Some(value);
                } else {
                    reply.error_code = Some(value);
                }
            }
            0xA1 => {
                let mut at = cstart;
                let mut last = (cstart, cstart);
                for want in [0x30, 0x30, 0xA0, 0x04] {
                    let (t, s, e) = der_read(data, at)?;
                    if t != want {
                        return Err("TSRequest: bad negoTokens".into());
                    }
                    at = s;
                    last = (s, e);
                }
                reply.nego_token = Some(data[last.0..last.1].to_vec());
            }
            0xA3 => reply.pub_key_auth = true,
            _ => {}
        }
        pos = cend;
    }
    reply.version = version.ok_or("TSRequest without a version")?;
    Ok(reply)
}

/// One TSRequest (a DER SEQUENCE) off the stream, at most MAX_TSREQUEST bytes.
pub async fn read_ts_request<S: AsyncRead + Unpin>(s: &mut S) -> Result<Vec<u8>, String> {
    let mut head = [0u8; 2];
    read_exact(s, &mut head, "a TSRequest").await?;
    if head[0] != 0x30 {
        return Err(format!("not a TSRequest (tag {:#04x})", head[0]));
    }
    let extra = match head[1] {
        0..=0x7f => 0,
        0x81 => 1,
        0x82 => 2,
        _ => return Err("TSRequest length form refused".into()),
    };
    let mut more = vec![0u8; extra];
    read_exact(s, &mut more, "a TSRequest").await?;
    let size = if extra == 0 {
        head[1] as usize
    } else {
        more.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize)
    };
    if size > MAX_TSREQUEST {
        return Err(format!("TSRequest of {size} bytes refused"));
    }
    let mut out = head.to_vec();
    out.extend_from_slice(&more);
    let at = out.len();
    out.resize(at + size, 0);
    read_exact(s, &mut out[at..], "a TSRequest").await?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// NTLM (MS-NLMP)
// ---------------------------------------------------------------------------

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

fn from_utf16le(bytes: &[u8]) -> String {
    let (pairs, _) = bytes.as_chunks::<2>();
    let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    String::from_utf16_lossy(&units)
}

/// The NEGOTIATE message (type 1): no domain or workstation supplied.
pub fn ntlm_negotiate() -> Vec<u8> {
    let mut msg = b"NTLMSSP\0".to_vec();
    msg.extend_from_slice(&1u32.to_le_bytes());
    msg.extend_from_slice(&NTLM_NEGOTIATE_FLAGS.to_le_bytes());
    msg.extend_from_slice(&[0u8; 16]); // DomainNameFields, WorkstationFields
    msg.extend_from_slice(&NTLM_CLIENT_VERSION);
    msg
}

/// What a CHALLENGE message (type 2) carried.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub flags: u32,
    pub server_challenge: [u8; 8],
    pub target_name: String,
    /// The target information's AV pairs, in order, without MsvAvEOL.
    pub target_info: Vec<(u16, Vec<u8>)>,
}

impl Challenge {
    fn pair(&self, id: u16) -> Option<&[u8]> {
        self.target_info
            .iter()
            .find(|(i, _)| *i == id)
            .map(|(_, v)| v.as_slice())
    }

    /// The server's names, as rdp-ntlm-info reports them.
    pub fn summary(&self) -> String {
        let name = |id| self.pair(id).map(from_utf16le).unwrap_or_default();
        format!(
            "NetBIOS {}\\{}, DNS computer {}, DNS domain {}, DNS tree {}, target {}",
            name(2),
            name(1),
            name(3),
            name(4),
            name(5),
            self.target_name
        )
    }
}

fn field(msg: &[u8], at: usize) -> Result<&[u8], String> {
    if at + 8 > msg.len() {
        return Err("NTLM: short".into());
    }
    let len = u16::from_le_bytes([msg[at], msg[at + 1]]) as usize;
    let offset = u32::from_le_bytes([msg[at + 4], msg[at + 5], msg[at + 6], msg[at + 7]]) as usize;
    if len > 4096 || offset.checked_add(len).is_none_or(|end| end > msg.len()) {
        return Err("NTLM: field past the end".into());
    }
    Ok(&msg[offset..offset + len])
}

pub fn parse_ntlm_challenge(msg: &[u8]) -> Result<Challenge, String> {
    if msg.len() < 48 || &msg[..8] != b"NTLMSSP\0" || msg[8..12] != 2u32.to_le_bytes() {
        return Err("not an NTLM CHALLENGE".into());
    }
    let flags = u32::from_le_bytes([msg[20], msg[21], msg[22], msg[23]]);
    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&msg[24..32]);
    let target_name = field(msg, 12)?;
    let target_name = if flags & NTLMSSP_NEGOTIATE_UNICODE != 0 {
        from_utf16le(target_name)
    } else {
        String::from_utf8_lossy(target_name).into_owned()
    };
    let info = field(msg, 40)?;
    let mut target_info = Vec::new();
    let mut at = 0;
    while at + 4 <= info.len() && target_info.len() < 32 {
        let id = u16::from_le_bytes([info[at], info[at + 1]]);
        let len = u16::from_le_bytes([info[at + 2], info[at + 3]]) as usize;
        if id == 0 {
            break;
        }
        if at + 4 + len > info.len() {
            return Err("NTLM: AV pair past the end".into());
        }
        target_info.push((id, info[at + 4..at + 4 + len].to_vec()));
        at += 4 + len;
    }
    Ok(Challenge {
        flags,
        server_challenge,
        target_name,
        target_info,
    })
}

/// Now as a Windows FILETIME (100 ns since 1601-01-01).
fn filetime_now() -> [u8; 8] {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    ((unix.as_secs() + 11_644_473_600) * 10_000_000 + u64::from(unix.subsec_nanos() / 100)).to_le_bytes()
}

fn av_pair(out: &mut Vec<u8>, id: u16, value: &[u8]) {
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
}

/// The AUTHENTICATE's NegotiateFlags: `NTLM_AUTHENTICATE_FLAGS`, plus key
/// exchange when the server's CHALLENGE offered it (as winpr does).
pub fn ntlm_authenticate_flags(challenge_flags: u32) -> u32 {
    NTLM_AUTHENTICATE_FLAGS | (challenge_flags & NTLMSSP_NEGOTIATE_KEY_EXCH)
}

/// The AUTHENTICATE message (type 3), NTLMv2-shaped: LMv2 Z(24) (the server
/// sent a timestamp), an NTLMv2 response whose client blob carries the
/// server's AV pairs plus MsvAvFlags (MIC present), zero channel bindings and
/// MsvAvTargetName "TERMSRV/<host>", and a session key and MIC.  NTProofStr,
/// MIC and session key are random: no password is involved.
pub fn ntlm_authenticate(challenge: &Challenge, domain: &str, user: &str, workstation: &str, spn: &str) -> Vec<u8> {
    let domain = utf16le(domain);
    let user = utf16le(user);
    let workstation = utf16le(workstation);
    let lm = [0u8; 24];

    let mut blob = vec![1u8, 1, 0, 0, 0, 0, 0, 0];
    match challenge.pair(7) {
        Some(ts) if ts.len() == 8 => blob.extend_from_slice(ts),
        _ => blob.extend_from_slice(&filetime_now()),
    }
    blob.extend_from_slice(&rand::random::<[u8; 8]>()); // client challenge
    blob.extend_from_slice(&[0u8; 4]);
    for (id, value) in &challenge.target_info {
        if !matches!(id, 6 | 9 | 10) {
            av_pair(&mut blob, *id, value);
        }
    }
    av_pair(&mut blob, 6, &2u32.to_le_bytes()); // MsvAvFlags: MIC present
    av_pair(&mut blob, 10, &[0u8; 16]); // MsvAvChannelBindings
    av_pair(&mut blob, 9, &utf16le(spn)); // MsvAvTargetName
    av_pair(&mut blob, 0, &[]); // MsvAvEOL
    blob.extend_from_slice(&[0u8; 4]);
    let mut nt = rand::random::<[u8; 16]>().to_vec(); // NTProofStr
    nt.extend_from_slice(&blob);
    let session_key = rand::random::<[u8; 16]>();

    const HEADER: usize = 88;
    let parts: [&[u8]; 6] = [&domain, &user, &workstation, &lm, &nt, &session_key];
    let mut offsets = [0usize; 6];
    let mut at = HEADER;
    for (i, part) in parts.iter().enumerate() {
        offsets[i] = at;
        at += part.len();
    }
    let fields = |i: usize| -> [u8; 8] {
        let len = (parts[i].len() as u16).to_le_bytes();
        let off = (offsets[i] as u32).to_le_bytes();
        [len[0], len[1], len[0], len[1], off[0], off[1], off[2], off[3]]
    };
    let mut msg = b"NTLMSSP\0".to_vec();
    msg.extend_from_slice(&3u32.to_le_bytes());
    for i in [3, 4, 0, 1, 2, 5] {
        // LmChallengeResponse, NtChallengeResponse, DomainName, UserName,
        // Workstation, EncryptedRandomSessionKey
        msg.extend_from_slice(&fields(i));
    }
    msg.extend_from_slice(&ntlm_authenticate_flags(challenge.flags).to_le_bytes());
    msg.extend_from_slice(&NTLM_CLIENT_VERSION);
    msg.extend_from_slice(&rand::random::<[u8; 16]>()); // MIC
    debug_assert_eq!(msg.len(), HEADER);
    for part in parts {
        msg.extend_from_slice(part);
    }
    msg
}

/// The CredSSP exchange after TLS, over any stream: NEGOTIATE, CHALLENGE,
/// AUTHENTICATE, and the server's last word (the refusal), each step noted.
pub async fn credssp_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    user: &str,
    domain: &str,
    host: &str,
    notes: &mut Vec<String>,
) -> Result<NlaResult, String> {
    let first = ts_request(CREDSSP_VERSION, Some(&ntlm_negotiate()), None, None);
    s.write_all(&first)
        .await
        .map_err(|e| format!("sending the NTLM NEGOTIATE: {e}"))?;
    notes.push(format!(
        "C->S TSRequest v{CREDSSP_VERSION} {{ NTLM NEGOTIATE, flags {NTLM_NEGOTIATE_FLAGS:#010x} }} ({} bytes)",
        first.len()
    ));

    let reply = parse_ts_request(&read_ts_request(s).await?)?;
    if let Some(code) = reply.error_code {
        return Err(format!("server refused the NEGOTIATE: NTSTATUS {code:#010x}"));
    }
    let token = reply.nego_token.ok_or("server's TSRequest has no negoToken")?;
    let at = token
        .windows(8)
        .position(|w| w == b"NTLMSSP\0")
        .ok_or("server's negoToken holds no NTLM message (Kerberos or SPNEGO only?)")?;
    let challenge = parse_ntlm_challenge(&token[at..])?;
    notes.push(format!(
        "S->C TSRequest v{} {{ NTLM CHALLENGE, flags {:#010x}, challenge {}{} }}: {}",
        reply.version,
        challenge.flags,
        hex::encode(challenge.server_challenge),
        if at > 0 { ", inside SPNEGO" } else { "" },
        challenge.summary()
    ));

    let authenticate = ntlm_authenticate(&challenge, domain, user, WORKSTATION, &format!("TERMSRV/{host}"));
    let third = ts_request(
        CREDSSP_VERSION,
        Some(&authenticate),
        Some(&rand::random::<[u8; 48]>()),
        Some(&rand::random::<[u8; 32]>()),
    );
    s.write_all(&third)
        .await
        .map_err(|e| format!("sending the NTLM AUTHENTICATE: {e}"))?;
    notes.push(format!(
        "C->S TSRequest v{CREDSSP_VERSION} {{ NTLM AUTHENTICATE {domain}\\{user} from {WORKSTATION}, pubKeyAuth, clientNonce }} ({} bytes)",
        third.len()
    ));

    match read_ts_request(s).await {
        Ok(data) => {
            let last = parse_ts_request(&data)?;
            match last.error_code {
                Some(code) => {
                    let name = if code == STATUS_LOGON_FAILURE {
                        " STATUS_LOGON_FAILURE"
                    } else {
                        ""
                    };
                    notes.push(format!("S->C TSRequest {{ errorCode {code:#010x}{name} }}: login refused"));
                    Ok(NlaResult::Refused(code))
                }
                None if last.pub_key_auth => {
                    notes.push("S->C TSRequest { pubKeyAuth }: the server answered as if the login were accepted; no credentials are ever sent, so the session ends here".into());
                    Ok(NlaResult::Answered)
                }
                None => Ok(NlaResult::Answered),
            }
        }
        Err(e) if e.contains(CLOSED) || e.contains("close_notify") => {
            notes.push("S->C connection closed after the AUTHENTICATE: login refused".into());
            Ok(NlaResult::Closed)
        }
        Err(e) => Err(e),
    }
}

/// How the server ended the NLA login attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NlaResult {
    /// A TSRequest errorCode (NTSTATUS), STATUS_LOGON_FAILURE from the sinkhole.
    Refused(u32),
    /// The connection closed (a server speaking CredSSP before version 3).
    Closed,
    /// A TSRequest with no error.
    Answered,
}

// ---------------------------------------------------------------------------
// TLS: any certificate accepted (mstsc's "connect anyway", FreeRDP's
// /cert:ignore), handshake signatures still verified with the presented key.
// ---------------------------------------------------------------------------

mod tls {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error, SignatureScheme};
    use std::sync::Arc;

    #[derive(Debug)]
    pub struct AnyCertificate(pub Arc<CryptoProvider>);

    impl ServerCertVerifier for AnyCertificate {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, Error> {
            verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}

fn tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS configuration: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(tls::AnyCertificate(provider)))
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Everything one attempt established, step by step.
#[derive(Debug, Default)]
pub struct RdpAttempt {
    pub notes: Vec<String>,
    pub peer: Option<String>,
    pub nla: Option<NlaResult>,
}

async fn attempt(host: &str, port: u16, user: &str, domain: &str, out: &mut RdpAttempt) -> Result<(), String> {
    let mut tcp = match timeout(CONNECT_WAIT, tokio::net::TcpStream::connect((host, port))).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("could not reach {host}:{port}: {e} (no fallback address is used)")),
        Err(_) => return Err(format!("no TCP connection to {host}:{port} within {} s", CONNECT_WAIT.as_secs())),
    };
    let peer = tcp.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".into());
    out.notes.push(format!("Connected: {peer}"));
    out.peer = Some(peer);

    let request = x224_connection_request(user);
    tcp.write_all(&request)
        .await
        .map_err(|e| format!("sending the X.224 Connection Request: {e}"))?;
    out.notes.push(format!(
        "C->S X.224 Connection Request ({} bytes): Cookie: mstshash={user}, RDP_NEG_REQ PROTOCOL_SSL|PROTOCOL_HYBRID",
        request.len()
    ));
    let confirm = parse_x224_confirm(&read_tpkt(&mut tcp).await?)?;
    match confirm {
        Confirm::Selected { protocol, flags } => {
            out.notes.push(format!(
                "S->C X.224 Connection Confirm: RDP_NEG_RSP selected {protocol:#x}, flags {flags:#04x}"
            ));
            if protocol & (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX) == 0 {
                return Err(format!("server selected protocol {protocol:#x}, not CredSSP: no NLA to attempt"));
            }
        }
        Confirm::Failure(code) => return Err(format!("server refused the negotiation: RDP_NEG_FAILURE {code:#x}")),
        Confirm::NoNegotiation => return Err("server offers standard RDP security only: no NLA to attempt".into()),
    }

    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("'{host}' is no TLS server name: {e}"))?;
    let mut tls = match timeout(READ_WAIT * 2, tls_connector()?.connect(name, tcp)).await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => return Err(format!("TLS handshake: {e}")),
        Err(_) => return Err("TLS handshake: no answer".into()),
    };
    {
        let (_, conn) = tls.get_ref();
        let version = conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "?".into());
        let suite = conn
            .negotiated_cipher_suite()
            .map(|s| format!("{:?}", s.suite()))
            .unwrap_or_else(|| "?".into());
        let cert = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| format!("{} bytes, SHA-256 {}", c.len(), hex::encode(Sha256::digest(c.as_ref()))))
            .unwrap_or_else(|| "none".into());
        out.notes.push(format!("TLS: {version}, {suite}; server certificate {cert} (accepted without verification)"));
    }

    let result = credssp_exchange(&mut tls, user, domain, host, &mut out.notes).await;
    let _ = tls.shutdown().await;
    out.nla = Some(result?);
    Ok(())
}

// ---------------------------------------------------------------------------
// The technique
// ---------------------------------------------------------------------------

pub struct RdpLateralMovement {}

fn param(config: &TechniqueConfig, key: &str) -> Option<String> {
    config
        .parameters
        .get(key)
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// A user or domain name for the cookie and the AUTHENTICATE: 1-64
/// characters, none that would break the cookie line.
fn identity(config: &TechniqueConfig, key: &str, default: &str) -> Result<String, String> {
    let value = param(config, key).unwrap_or_else(|| default.to_string());
    if value.chars().count() > 64 || value.chars().any(|c| c.is_control() || c == ' ') {
        return Err(format!("{key} must be 1-64 characters with no spaces or control characters"));
    }
    Ok(value)
}

#[async_trait]
impl AttackTechnique for RdpLateralMovement {
    fn info(&self) -> Technique {
        Technique {
            id: "T1021.001".to_string(),
            name: "RDP Lateral Movement".to_string(),
            description: "An RDP Network Level Authentication login attempt as xfreerdp makes it, against the sinkhole's RDP service (rdp.signalbench.sigre.xyz:3389; target_host and target_port override it, resolved by the system resolver with no fallback): an X.224 Connection Request with the routing cookie Cookie: mstshash=<user> and an RDP_NEG_REQ for TLS and CredSSP, the TLS handshake, then CredSSP TSRequests carrying NTLM NEGOTIATE, the server's CHALLENGE and an AUTHENTICATE with lab credentials, refused by the server (STATUS_LOGON_FAILURE). The NTLM proofs are random, so the attempt cannot log in anywhere; no credentials are ever sent.".to_string(),
            category: "lateral_movement".to_string(),
            parameters: vec![
                TechniqueParameter {
                    name: "target_host".to_string(),
                    description: "RDP server (default the sinkhole, rdp.signalbench.sigre.xyz; no fallback address)".to_string(),
                    required: false,
                    default: Some(RDP_SINKHOLE_HOST.to_string()),
                },
                TechniqueParameter {
                    name: "target_port".to_string(),
                    description: "RDP port".to_string(),
                    required: false,
                    default: Some(RDP_PORT.to_string()),
                },
                TechniqueParameter {
                    name: "username".to_string(),
                    description: "Lab user name for the mstshash cookie and the NTLM AUTHENTICATE".to_string(),
                    required: false,
                    default: Some(DEFAULT_USER.to_string()),
                },
                TechniqueParameter {
                    name: "domain".to_string(),
                    description: "Lab domain for the NTLM AUTHENTICATE".to_string(),
                    required: false,
                    default: Some(DEFAULT_DOMAIN.to_string()),
                },
                TechniqueParameter {
                    name: "log_file".to_string(),
                    description: "Path to save the RDP exchange log".to_string(),
                    required: false,
                    default: Some(DEFAULT_LOG.to_string()),
                },
            ],
            detection: "Monitor for outbound TCP 3389 to internet hosts, X.224 Connection Requests carrying Cookie: mstshash=<user> and RDP_NEG_REQ (requestedProtocols 0x3), TLS on 3389 straight after the Connection Confirm, and NLA/CredSSP login failures (Windows 4625 logon type 3 with NTLM on a real server). Network sensors see the cleartext X.224 cookie and the TLS ClientHello; the NTLM exchange rides inside TLS.".to_string(),
            cleanup_support: true,
            platforms: vec!["Linux".to_string()],
            permissions: vec!["user".to_string()],
            voltron_only: false,
            matrix: Matrix::Enterprise,
        }
    }

    fn execute<'a>(&'a self, config: &'a TechniqueConfig, dry_run: bool) -> ExecuteFuture<'a> {
        Box::pin(async move {
            let info = self.info();
            let requested_log = param(config, "log_file");
            let log_file = requested_log.clone().unwrap_or_else(|| DEFAULT_LOG.to_string());
            let user = identity(config, "username", DEFAULT_USER)?;
            let domain = identity(config, "domain", DEFAULT_DOMAIN)?;
            let port = match param(config, "target_port") {
                Some(p) => p
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or_else(|| format!("target_port must be 1-65535, not '{p}'"))?,
                None => RDP_PORT,
            };
            let role = config.parameters.get("__voltron_role").map(|r| r.to_lowercase());
            if role.as_deref() == Some("victim") {
                return Ok(SimulationResult {
                    technique_id: info.id,
                    success: true,
                    message: "RDP victim role: nothing done, and this host was not tested: T1021.001 has no peer half (the \
                              attacker's NLA attempt goes to the sinkhole, or to target_host)"
                        .into(),
                    artifacts: vec![],
                    cleanup_required: false,
                });
            }
            // target_host, else the sinkhole -- for a Voltron attacker too: a
            // Linux victim has no RDP service with NLA to answer, so aiming
            // at it would send no more than a TCP SYN.
            let host = param(config, "target_host").unwrap_or_else(|| RDP_SINKHOLE_HOST.to_string());
            crate::techniques::refuse_sinkhole_ssh(&host, port).await?;
            // Said in the result, so nobody reads it as a test of the path
            // to the victim.
            let untested = match config.voltron_peer.as_ref().map(|peer| peer.ip().to_string()) {
                Some(ip) if ip != host => {
                    format!("; the Voltron victim {ip} was not contacted: T1021.001 has no peer half, the path to it was not tested")
                }
                _ => String::new(),
            };

            if dry_run {
                return Ok(SimulationResult {
                    technique_id: info.id,
                    success: true,
                    message: format!(
                        "DRY RUN: would make an RDP NLA login attempt at {host}:{port} -- X.224 \
                         Connection Request (Cookie: mstshash={user}, PROTOCOL_SSL|PROTOCOL_HYBRID), \
                         TLS, CredSSP with NTLM NEGOTIATE and AUTHENTICATE as {domain}\\{user} -- and \
                         log it to {log_file}; nothing sent{untested}"
                    ),
                    artifacts: vec![log_file],
                    cleanup_required: false,
                });
            }

            // The default log, or a new one beside it when an earlier run kept it.
            let (log_file, mut log) = crate::utils::create_run_log(requested_log.as_deref(), DEFAULT_LOG)?;
            let _ = writeln!(log, "=== SignalBench RDP Lateral Movement (NLA login attempt) ===");
            let _ = writeln!(log, "Technique ID: T1021.001");
            let _ = writeln!(log, "Timestamp: {}", chrono::Local::now());
            let _ = writeln!(log, "Target: {host}:{port}");
            info!("[T1021.001] RDP NLA login attempt at {host}:{port} as {domain}\\{user}");

            let mut out = RdpAttempt::default();
            let result = match timeout(SESSION_WAIT, attempt(&host, port, &user, &domain, &mut out)).await {
                Ok(r) => r,
                Err(_) => Err(format!("exchange not done within {} s", SESSION_WAIT.as_secs())),
            };
            for note in &out.notes {
                let _ = writeln!(log, "{note}");
            }
            let peer = out.peer.clone().unwrap_or_else(|| "unreached".into());
            let (success, message) = match (&result, &out.nla) {
                (Ok(()), Some(NlaResult::Refused(code))) => (
                    true,
                    format!("RDP lateral movement: NLA login attempt at {host}:{port} ({peer}) as {domain}\\{user} refused by the server (NTSTATUS {code:#010x}), as expected"),
                ),
                (Ok(()), Some(NlaResult::Closed)) => (
                    true,
                    format!("RDP lateral movement: NLA login attempt at {host}:{port} ({peer}) as {domain}\\{user}; the server closed the connection (refused)"),
                ),
                (Ok(()), _) => (
                    true,
                    format!("RDP lateral movement: NLA login attempt at {host}:{port} ({peer}) as {domain}\\{user}; the server answered without an error (no credentials were sent)"),
                ),
                (Err(e), _) => (
                    false,
                    format!("RDP lateral movement: attempt at {host}:{port} ({peer}) ended early: {e}"),
                ),
            };
            let message = message + &untested;
            let _ = writeln!(log, "Result: {message}");
            if success {
                info!("[T1021.001] {message}");
            } else {
                warn!("[T1021.001] {message}");
            }
            Ok(SimulationResult {
                technique_id: info.id,
                success,
                message,
                artifacts: vec![log_file],
                cleanup_required: true,
            })
        })
    }

    fn cleanup<'a>(&'a self, artifacts: &'a [String]) -> CleanupFuture<'a> {
        Box::pin(async move {
            crate::utils::remove_artifacts(artifacts)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn the_connection_request_is_what_mstsc_and_freerdp_send() {
        let pdu = x224_connection_request("sb-lab-user");
        let mut want = vec![0x03, 0x00, 0x00, 0x31, 0x2c, 0xe0, 0, 0, 0, 0, 0];
        want.extend_from_slice(b"Cookie: mstshash=sb-lab-user\r\n");
        want.extend_from_slice(&[0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00]);
        assert_eq!(pdu, want);
        // As sinkhole_responder.py _rdp_parse_cr reads it.
        let x = &pdu[4..];
        assert_eq!(x[0] as usize + 1, x.len());
        assert_eq!(x[1] & 0xF0, 0xE0);
        assert_eq!(u16::from_be_bytes([pdu[2], pdu[3]]) as usize, pdu.len());
    }

    #[test]
    fn the_sinkhole_confirm_selects_credssp() {
        // _rdp_confirm for requested 0x3: CC, RDP_NEG_RSP flags 0x1f, HYBRID.
        let cc = [0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(parse_x224_confirm(&cc), Ok(Confirm::Selected { protocol: 2, flags: 0x1f }));
        let fail = [0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00];
        assert_eq!(parse_x224_confirm(&fail), Ok(Confirm::Failure(5)));
        let bare = [0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00];
        assert_eq!(parse_x224_confirm(&bare), Ok(Confirm::NoNegotiation));
        assert!(parse_x224_confirm(&[0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn negotiate_is_winpr_shaped() {
        let n = ntlm_negotiate();
        assert_eq!(hex::encode(&n), "4e544c4d5353500001000000b78208e2000000000000000000000000000000000601b11d0000000f");
        let ts = ts_request(6, Some(&n), None, None);
        let reply = parse_ts_request(&ts).unwrap();
        assert_eq!(reply.version, 6);
        assert_eq!(reply.nego_token.as_deref(), Some(n.as_slice()));
        assert_eq!(&ts[..7], &[0x30, 0x37, 0xa0, 0x03, 0x02, 0x01, 0x06]);
    }

    /// An NTLM CHALLENGE as sinkhole_responder.py _rdp_ntlm_challenge builds it.
    fn sinkhole_challenge() -> Vec<u8> {
        let target = utf16le("SIGNALBENCH");
        let mut info = Vec::new();
        av_pair(&mut info, 1, &utf16le("RDP"));
        av_pair(&mut info, 2, &utf16le("SIGNALBENCH"));
        av_pair(&mut info, 3, &utf16le("rdp.signalbench.sigre.xyz"));
        av_pair(&mut info, 4, &utf16le("signalbench.sigre.xyz"));
        av_pair(&mut info, 5, &utf16le("signalbench.sigre.xyz"));
        av_pair(&mut info, 7, &[1, 2, 3, 4, 5, 6, 7, 8]);
        av_pair(&mut info, 0, &[]);
        let mut m = b"NTLMSSP\0".to_vec();
        m.extend_from_slice(&2u32.to_le_bytes());
        m.extend_from_slice(&(target.len() as u16).to_le_bytes());
        m.extend_from_slice(&(target.len() as u16).to_le_bytes());
        m.extend_from_slice(&56u32.to_le_bytes());
        m.extend_from_slice(&0xE289_8215u32.to_le_bytes());
        m.extend_from_slice(&[0xAA; 8]);
        m.extend_from_slice(&[0; 8]);
        m.extend_from_slice(&(info.len() as u16).to_le_bytes());
        m.extend_from_slice(&(info.len() as u16).to_le_bytes());
        m.extend_from_slice(&((56 + target.len()) as u32).to_le_bytes());
        m.extend_from_slice(&[10, 0, 0x39, 0x38, 0, 0, 0, 15]);
        m.extend_from_slice(&target);
        m.extend_from_slice(&info);
        m
    }

    #[test]
    fn the_sinkhole_challenge_parses_and_names_the_server() {
        let c = parse_ntlm_challenge(&sinkhole_challenge()).unwrap();
        assert_eq!(c.flags, 0xE289_8215);
        assert_eq!(c.server_challenge, [0xAA; 8]);
        assert_eq!(c.target_name, "SIGNALBENCH");
        assert_eq!(c.target_info.len(), 6);
        assert_eq!(
            c.summary(),
            "NetBIOS SIGNALBENCH\\RDP, DNS computer rdp.signalbench.sigre.xyz, DNS domain signalbench.sigre.xyz, DNS tree signalbench.sigre.xyz, target SIGNALBENCH"
        );
        let mut short = sinkhole_challenge();
        short.truncate(60);
        assert!(parse_ntlm_challenge(&short).is_err());
    }

    /// (domain, user, workstation) as sinkhole_responder.py _rdp_ntlm_identity reads them.
    fn identity_as_the_sinkhole_reads_it(msg: &[u8]) -> (String, String, String) {
        assert!(msg.len() >= 64 && &msg[..8] == b"NTLMSSP\0");
        assert_eq!(u32::from_le_bytes(msg[8..12].try_into().unwrap()), 3);
        let flags = u32::from_le_bytes(msg[60..64].try_into().unwrap());
        assert_eq!(flags & 1, 1, "Unicode");
        let get = |at: usize| {
            let size = u16::from_le_bytes([msg[at], msg[at + 1]]) as usize;
            let off = u32::from_le_bytes(msg[at + 4..at + 8].try_into().unwrap()) as usize;
            assert!(size <= 512 && off + size <= msg.len());
            from_utf16le(&msg[off..off + size])
        };
        (get(28), get(36), get(44))
    }

    #[test]
    fn authenticate_carries_the_lab_identity_where_the_sinkhole_reads_it() {
        let c = parse_ntlm_challenge(&sinkhole_challenge()).unwrap();
        let a = ntlm_authenticate(&c, "SIGNALBENCH-LAB", "sb-lab-user", "SIGNALBENCH", "TERMSRV/rdp.signalbench.sigre.xyz");
        assert_eq!(
            identity_as_the_sinkhole_reads_it(&a),
            ("SIGNALBENCH-LAB".into(), "sb-lab-user".into(), "SIGNALBENCH".into())
        );
        // LMv2 is Z(24); the NTLMv2 blob starts 01 01 and carries the server's
        // timestamp and the TERMSRV target name.
        let lm = field(&a, 12).unwrap();
        assert_eq!(lm, &[0u8; 24]);
        let nt = field(&a, 20).unwrap();
        assert_eq!(&nt[16..18], &[1u8, 1]);
        assert_eq!(&nt[24..32], &[1u8, 2, 3, 4, 5, 6, 7, 8]);
        let spn = utf16le("TERMSRV/rdp.signalbench.sigre.xyz");
        assert!(nt.windows(spn.len()).any(|w| w == spn.as_slice()));
        assert_eq!(field(&a, 52).unwrap().len(), 16);
        // Two attempts never carry the same proofs: nothing is derived from a password.
        let b = ntlm_authenticate(&c, "SIGNALBENCH-LAB", "sb-lab-user", "SIGNALBENCH", "TERMSRV/x");
        assert_ne!(&field(&a, 20).unwrap()[..16], &field(&b, 20).unwrap()[..16]);
    }

    #[test]
    fn authenticate_flags_are_built_as_winpr_builds_them() {
        // Against the sinkhole's CHALLENGE (0xE2898215, which offers key
        // exchange): no target-type bit of the server's, and SEAL, which the
        // client's own NEGOTIATE asked for and CredSSP needs.
        assert_eq!(ntlm_authenticate_flags(0xE289_8215), 0xE288_A235);
        assert_eq!(ntlm_authenticate_flags(0xA289_8215), 0xA288_A235, "key exchange only if offered");
        let flags = ntlm_authenticate_flags(0xE289_8215);
        assert_eq!(flags & 0x0007_0000, 0, "TARGET_TYPE_DOMAIN / SERVER / SHARE are the server's");
        assert_eq!(flags & 0x20, 0x20, "NTLMSSP_NEGOTIATE_SEAL");
        assert_eq!(flags & NTLM_NEGOTIATE_FLAGS & 0x20, 0x20, "the NEGOTIATE asked for SEAL too");
        let c = parse_ntlm_challenge(&sinkhole_challenge()).unwrap();
        let a = ntlm_authenticate(&c, "D", "U", "W", "TERMSRV/x");
        assert_eq!(u32::from_le_bytes(a[60..64].try_into().unwrap()), 0xE288_A235);
    }

    #[test]
    fn the_refusal_parses() {
        // _rdp_tsrequest(6, error=0xC000006D): A4 07 02 05 00 C0 00 00 6D
        let refusal = [0x30, 0x0e, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa4, 0x07, 0x02, 0x05, 0x00, 0xc0, 0x00, 0x00, 0x6d];
        let r = parse_ts_request(&refusal).unwrap();
        assert_eq!(r.version, 6);
        assert_eq!(r.error_code, Some(STATUS_LOGON_FAILURE));
        assert!(parse_ts_request(&refusal[..10]).is_err());
    }

    /// sinkhole_responder.py _rdp_credssp, over any stream.
    async fn credssp_like_the_sinkhole<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) -> (String, String, String) {
        let first = read_ts_request(&mut s).await.unwrap();
        let r = parse_ts_request(&first).unwrap();
        assert_eq!(r.version, 6);
        assert_eq!(r.nego_token.unwrap()[8], 1, "NEGOTIATE");
        s.write_all(&ts_request(6, Some(&sinkhole_challenge()), None, None)).await.unwrap();
        let third = read_ts_request(&mut s).await.unwrap();
        let r = parse_ts_request(&third).unwrap();
        assert!(r.pub_key_auth);
        let identity = identity_as_the_sinkhole_reads_it(&r.nego_token.unwrap());
        s.write_all(&[0x30, 0x0e, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa4, 0x07, 0x02, 0x05, 0x00, 0xc0, 0x00, 0x00, 0x6d])
            .await
            .unwrap();
        identity
    }

    #[tokio::test]
    async fn credssp_runs_to_the_refusal() {
        let (mut client, server) = duplex(64 * 1024);
        let server = tokio::spawn(credssp_like_the_sinkhole(server));
        let mut notes = Vec::new();
        let result = credssp_exchange(&mut client, "sb-lab-user", "SIGNALBENCH-LAB", RDP_SINKHOLE_HOST, &mut notes)
            .await
            .unwrap();
        assert_eq!(result, NlaResult::Refused(STATUS_LOGON_FAILURE));
        assert_eq!(
            server.await.unwrap(),
            ("SIGNALBENCH-LAB".into(), "sb-lab-user".into(), "SIGNALBENCH".into())
        );
        assert!(notes.iter().any(|n| n.contains("NetBIOS SIGNALBENCH\\RDP")), "{notes:?}");
        assert!(notes.last().unwrap().contains("STATUS_LOGON_FAILURE"), "{notes:?}");
    }

    #[tokio::test]
    async fn oversized_and_silent_servers_are_bounded() {
        let (mut client, mut server) = duplex(1024);
        tokio::spawn(async move {
            server.write_all(&[0x30, 0x82, 0xff, 0xff]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        assert!(read_ts_request(&mut client).await.unwrap_err().contains("refused"));
        let (mut client, mut server) = duplex(1024);
        tokio::spawn(async move {
            server.write_all(&[0x03, 0x00, 0xff, 0xff]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        assert!(read_tpkt(&mut client).await.unwrap_err().contains("refused"));
    }

    /// The Connection Confirm sinkhole_responder.py _rdp_confirm sends for
    /// requested 0x3: CC, RDP_NEG_RSP flags 0x1f, PROTOCOL_HYBRID.
    const SINKHOLE_CONFIRM: [u8; 19] = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
    ];

    /// `attempt`, the code the technique runs, end to end against a stand-in
    /// for the sinkhole's RDP service: X.224, then TLS pinned to 1.2 with an
    /// RSA certificate (as sinkhole_responder.py pins its RDP context), then
    /// CredSSP to the refusal.
    #[tokio::test]
    async fn attempt_runs_x224_tls_12_and_credssp_to_the_refusal() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        const CERT: &[u8] = include_bytes!("testdata/rdp-test-cert.der");
        const KEY: &[u8] = include_bytes!("testdata/rdp-test-key.der");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(CERT.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut request = vec![0u8; 49];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(request, x224_connection_request("sb-lab-user"));
            tcp.write_all(&SINKHOLE_CONFIRM).await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            credssp_like_the_sinkhole(tls).await
        });
        let mut out = RdpAttempt::default();
        let result = timeout(
            Duration::from_secs(10),
            attempt("127.0.0.1", port, "sb-lab-user", "SIGNALBENCH-LAB", &mut out),
        )
        .await
        .expect("bounded");
        result.unwrap_or_else(|e| panic!("{e}: {:#?}", out.notes));
        assert_eq!(out.nla, Some(NlaResult::Refused(STATUS_LOGON_FAILURE)));
        assert_eq!(
            server.await.unwrap(),
            ("SIGNALBENCH-LAB".into(), "sb-lab-user".into(), "SIGNALBENCH".into())
        );
        let tls = out.notes.iter().find(|n| n.starts_with("TLS: ")).expect("a TLS note");
        assert!(tls.contains("TLSv1_2"), "{tls}");
        assert!(tls.contains(&hex::encode(Sha256::digest(CERT))), "{tls}");
    }

    #[tokio::test]
    async fn a_voltron_attacker_aims_at_the_sinkhole_not_the_victim() {
        let mut c = TechniqueConfig::default();
        c.parameters.insert("__voltron_role".into(), "Attacker".into());
        c.parameters.insert("__voltron_target_ip".into(), "192.0.2.7".into());
        let r = RdpLateralMovement {}.execute(&c, true).await.unwrap();
        assert!(r.message.contains("rdp.signalbench.sigre.xyz:3389"), "{}", r.message);
        assert!(!r.message.contains("192.0.2.7"), "{}", r.message);
        c.parameters.insert("target_host".into(), "rdp.lab.example".into());
        let r = RdpLateralMovement {}.execute(&c, true).await.unwrap();
        assert!(r.message.contains("rdp.lab.example:3389"), "{}", r.message);
    }

    #[tokio::test]
    async fn an_existing_log_file_is_never_overwritten_or_removed() {
        let dir = tempfile::tempdir().unwrap();
        let precious = dir.path().join("precious.txt");
        std::fs::write(&precious, "keep me").unwrap();
        let mut c = TechniqueConfig::default();
        c.parameters.insert("target_host".into(), "127.0.0.1".into());
        c.parameters.insert("target_port".into(), "9".into());
        c.parameters.insert("log_file".into(), precious.to_str().unwrap().into());
        let e = RdpLateralMovement {}.execute(&c, false).await.unwrap_err();
        assert!(e.contains("already exists"), "{e}");
        assert_eq!(std::fs::read_to_string(&precious).unwrap(), "keep me");
        // A protected artifact is not removed by cleanup.
        let pam = dir.path().join("pam_unix.so");
        std::fs::write(&pam, "module").unwrap();
        assert!(RdpLateralMovement {}.cleanup(&[pam.to_str().unwrap().into()]).await.is_err());
        assert!(pam.exists());
    }

    #[tokio::test]
    async fn a_log_kept_by_no_cleanup_does_not_stop_the_next_run() {
        // --no-cleanup keeps the default log; the next run with no log_file
        // logs to a new file beside it and leaves the kept one alone.
        let mut c = TechniqueConfig::default();
        c.parameters.insert("target_host".into(), "127.0.0.1".into());
        c.parameters.insert("target_port".into(), "9".into());
        let first = RdpLateralMovement {}.execute(&c, false).await.unwrap();
        let second = RdpLateralMovement {}.execute(&c, false).await.unwrap();
        assert_ne!(first.artifacts, second.artifacts);
        for r in [&first, &second] {
            let log = &r.artifacts[0];
            assert!(log.starts_with("/tmp/signalbench_t1021_001_rdp."), "{log}");
            assert!(std::fs::read_to_string(log).unwrap().contains("Technique ID: T1021.001"));
        }
        RdpLateralMovement {}.cleanup(&first.artifacts).await.unwrap();
        RdpLateralMovement {}.cleanup(&second.artifacts).await.unwrap();
        assert!(!std::path::Path::new(&second.artifacts[0]).exists());
    }

    #[tokio::test]
    async fn dry_run_sends_nothing_and_a_victim_does_nothing() {
        let c = TechniqueConfig::default();
        let r = RdpLateralMovement {}.execute(&c, true).await.unwrap();
        assert!(r.success && !r.cleanup_required);
        assert!(r.message.contains("rdp.signalbench.sigre.xyz:3389"), "{}", r.message);
        assert!(r.message.contains("nothing sent"));
        let mut v = TechniqueConfig::default();
        v.parameters.insert("__voltron_role".into(), "Victim".into());
        let r = RdpLateralMovement {}.execute(&v, false).await.unwrap();
        assert!(r.success && r.artifacts.is_empty());
        let mut bad = TechniqueConfig::default();
        bad.parameters.insert("username".into(), "a b".into());
        assert!(RdpLateralMovement {}.execute(&bad, true).await.is_err());
    }

    #[tokio::test]
    async fn the_x224_stage_stops_at_a_server_without_nla() {
        // A server that answers standard RDP security only: no TLS is tried.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 49];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, x224_connection_request("sb-lab-user"));
            s.write_all(&[0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00]).await.unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("rdp.log");
        let mut c = TechniqueConfig::default();
        c.parameters.insert("target_host".into(), "127.0.0.1".into());
        c.parameters.insert("target_port".into(), port.to_string());
        c.parameters.insert("log_file".into(), log.to_str().unwrap().into());
        let r = RdpLateralMovement {}.execute(&c, false).await.unwrap();
        assert!(!r.success);
        assert!(r.message.contains("standard RDP security only"), "{}", r.message);
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("Cookie: mstshash=sb-lab-user"), "{text}");
        RdpLateralMovement {}.cleanup(&r.artifacts).await.unwrap();
        assert!(!log.exists());
    }
}
