// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An RFB (VNC) viewer's opening exchange, for T1021.005 against the
//! sinkhole's VNC service (port 5900; sinkhole_responder.py handle_vnc) or
//! its Voltron victim, and for T1021.005-PROTO's attacker as far as
//! ServerInit (`open`).  Per RFC 6143, as a 3.8 viewer speaks it to a 3.8
//! server:
//!
//!   S->C "RFB 003.008\n"               C->S "RFB 003.008\n"
//!   S->C security types (01 02)        C->S 02 (VNC Authentication)
//!   S->C 16-byte challenge             C->S DES(challenge), key = password
//!   S->C SecurityResult 0 (OK)         C->S ClientInit 01 (shared)
//!   S->C ServerInit (size, pixel format, name)
//!   C->S SetEncodings [Raw, CopyRect, DesktopSize]
//!   C->S FramebufferUpdateRequest (full screen)    S->C FramebufferUpdate
//!   C->S PointerEvent, FramebufferUpdateRequest (incremental)
//!                                                  S->C FramebufferUpdate
//!
//! A server announcing less is answered at its own version (RFC 6143 7.1.1:
//! a client never asks for more than the server offers): 3.7 has no
//! SecurityResult after security type None and no failure reason; 3.3 has
//! the server choose the security type (a 32-bit value) and no failure
//! reason either.  A pixel format the RFC does not allow (bits per pixel
//! other than 8, 16 or 32) is refused, as real viewers refuse it -- except
//! 24, which the sinkhole's responder sends today: read as 3 bytes a pixel,
//! and noted.
//!
//! Every read is bounded in size and time: nothing a server sends can make
//! it allocate more than `MAX_UPDATE_BYTES` or wait more than the per-read
//! timeout.

use crate::logger::one_line;
use super::protocol_lateral_movement::vnc_des_encrypt;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

/// The client's highest ProtocolVersion: RFB 3.8, as TigerVNC and RealVNC
/// send it to a 3.8 (or later) server.
pub const CLIENT_VERSION: &[u8; 12] = b"RFB 003.008\n";
const HIGHEST: (u16, u16) = (3, 8);
/// Longest reason or desktop name read from a server.
const MAX_TEXT: usize = 4096;
/// Most rectangles read from one FramebufferUpdate.
const MAX_RECTS: usize = 64;
/// Most pixel bytes read from one FramebufferUpdate (and discarded).
const MAX_UPDATE_BYTES: u64 = 8 * 1024 * 1024;
/// Encodings offered: Raw (0), CopyRect (1), DesktopSize pseudo-encoding (-223).
const ENCODINGS: [i32; 3] = [0, 1, -223];

/// What one session established, for the technique's log and result.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RfbSession {
    pub server_version: String,
    pub client_version: String,
    pub security_type: u8,
    pub width: u16,
    pub height: u16,
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub desktop_name: String,
    pub updates: u32,
    pub pixel_bytes: u64,
    pub transcript: Vec<String>,
}

impl RfbSession {
    fn note(&mut self, line: impl Into<String>) {
        self.transcript.push(line.into());
    }
}

pub(super) async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
    wait: Duration,
    what: &str,
) -> Result<(), String> {
    match timeout(wait, stream.read_exact(buf)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("reading {what}: {e}")),
        Err(_) => Err(format!("reading {what}: no answer in {} s", wait.as_secs())),
    }
}

async fn read_u8<S: AsyncRead + Unpin>(s: &mut S, wait: Duration, what: &str) -> Result<u8, String> {
    let mut b = [0u8; 1];
    read_exact(s, &mut b, wait, what).await?;
    Ok(b[0])
}

async fn read_u32<S: AsyncRead + Unpin>(s: &mut S, wait: Duration, what: &str) -> Result<u32, String> {
    let mut b = [0u8; 4];
    read_exact(s, &mut b, wait, what).await?;
    Ok(u32::from_be_bytes(b))
}

/// A length-prefixed string (reason, desktop name), at most MAX_TEXT bytes
/// kept; a longer one is refused rather than read.
async fn read_text<S: AsyncRead + Unpin>(s: &mut S, wait: Duration, what: &str) -> Result<String, String> {
    let len = read_u32(s, wait, what).await? as usize;
    if len > MAX_TEXT {
        return Err(format!("{what} of {len} bytes refused (more than {MAX_TEXT})"));
    }
    let mut text = vec![0u8; len];
    read_exact(s, &mut text, wait, what).await?;
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// Read and discard `n` bytes in bounded chunks.
async fn discard<S: AsyncRead + Unpin>(s: &mut S, mut n: u64, wait: Duration) -> Result<(), String> {
    let mut chunk = vec![0u8; 16 * 1024];
    while n > 0 {
        let take = n.min(chunk.len() as u64) as usize;
        read_exact(s, &mut chunk[..take], wait, "framebuffer pixels").await?;
        n -= take as u64;
    }
    Ok(())
}

pub(super) async fn write_all<S: AsyncWrite + Unpin>(s: &mut S, bytes: &[u8], what: &str) -> Result<(), String> {
    s.write_all(bytes)
        .await
        .map_err(|e| format!("sending {what}: {e}"))
}

/// The version a client answers `banner` with: never above the server's
/// (RFC 6143 7.1.1) -- 3.8 for 3.8 and later (RealVNC's 4.x, Apple's
/// 3.889), 3.7 for 3.7, 3.3 for 3.3 to 3.6 (a 3.5 server speaks 3.3).  Older
/// than 3.3, or not an RFB banner: an error.
pub fn negotiate_version(banner: &[u8; 12]) -> Result<(u16, u16), String> {
    let not_rfb = || format!("not an RFB server (banner {:?})", String::from_utf8_lossy(banner));
    let text = std::str::from_utf8(banner).map_err(|_| not_rfb())?;
    if !text.is_ascii() || !text.starts_with("RFB ") || &text[7..8] != "." || !text.ends_with('\n') {
        return Err(not_rfb());
    }
    let number = |t: &str| {
        if t.bytes().all(|b| b.is_ascii_digit()) {
            t.parse::<u16>().map_err(|_| not_rfb())
        } else {
            Err(not_rfb())
        }
    };
    let (major, minor) = (number(&text[4..7])?, number(&text[8..11])?);
    match (major, minor) {
        (4.., _) | (3, 8..) => Ok(HIGHEST),
        (3, 7) => Ok((3, 7)),
        (3, 3..=6) => Ok((3, 3)),
        _ => Err(format!("RFB {major}.{minor} is older than 3.3: no version to speak")),
    }
}

/// SetEncodings (type 2): padding, count, then each encoding as a 32-bit
/// signed integer.
pub fn set_encodings() -> Vec<u8> {
    let mut msg = vec![2u8, 0];
    msg.extend_from_slice(&(ENCODINGS.len() as u16).to_be_bytes());
    for e in ENCODINGS {
        msg.extend_from_slice(&e.to_be_bytes());
    }
    msg
}

/// FramebufferUpdateRequest (type 3) for the whole `width` x `height` screen.
pub fn update_request(incremental: bool, width: u16, height: u16) -> [u8; 10] {
    let w = width.to_be_bytes();
    let h = height.to_be_bytes();
    [3, incremental as u8, 0, 0, 0, 0, w[0], w[1], h[0], h[1]]
}

/// PointerEvent (type 5): no button pressed, at (x, y).
pub fn pointer_event(x: u16, y: u16) -> [u8; 6] {
    let x = x.to_be_bytes();
    let y = y.to_be_bytes();
    [5, 0, x[0], x[1], y[0], y[1]]
}

/// Read server messages until one FramebufferUpdate has been read whole.
/// Bell and ServerCutText are read past; anything else ends the session.
pub(super) async fn read_update<S: AsyncRead + Unpin>(
    s: &mut S,
    session: &mut RfbSession,
    wait: Duration,
) -> Result<(), String> {
    let bytes_per_pixel = u64::from(session.bits_per_pixel).div_ceil(8);
    for _ in 0..8 {
        match read_u8(s, wait, "server message").await? {
            0 => {
                let mut head = [0u8; 3];
                read_exact(s, &mut head, wait, "FramebufferUpdate").await?;
                let rects = u16::from_be_bytes([head[1], head[2]]) as usize;
                if rects > MAX_RECTS {
                    return Err(format!("FramebufferUpdate of {rects} rectangles refused"));
                }
                let mut total: u64 = 0;
                for _ in 0..rects {
                    let mut r = [0u8; 12];
                    read_exact(s, &mut r, wait, "rectangle header").await?;
                    let w = u64::from(u16::from_be_bytes([r[4], r[5]]));
                    let h = u64::from(u16::from_be_bytes([r[6], r[7]]));
                    let encoding = i32::from_be_bytes([r[8], r[9], r[10], r[11]]);
                    let size = match encoding {
                        0 => w * h * bytes_per_pixel,
                        1 => 4,
                        -223 => 0,
                        other => return Err(format!("rectangle in encoding {other}, not offered")),
                    };
                    total += size;
                    if total > MAX_UPDATE_BYTES {
                        return Err(format!("FramebufferUpdate past {MAX_UPDATE_BYTES} bytes refused"));
                    }
                    discard(s, size, wait).await?;
                }
                session.updates += 1;
                session.pixel_bytes += total;
                session.note(format!(
                    "S->C FramebufferUpdate: {rects} rectangle(s), {total} pixel bytes"
                ));
                return Ok(());
            }
            2 => session.note("S->C Bell"),
            3 => {
                let mut pad = [0u8; 3];
                read_exact(s, &mut pad, wait, "ServerCutText").await?;
                let text = read_text(s, wait, "ServerCutText").await?;
                session.note(format!("S->C ServerCutText ({} bytes)", text.len()));
            }
            other => return Err(format!("server message type {other} not handled")),
        }
    }
    Err("no FramebufferUpdate among eight server messages".into())
}

/// The whole exchange over `stream`: the session as far as it got (its
/// `transcript` lists every step) and how it ended.
pub async fn run_session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    password: &str,
    wait: Duration,
) -> (RfbSession, Result<(), String>) {
    let mut session = RfbSession::default();
    let result = exchange(stream, password, wait, &mut session).await;
    (session, result)
}

/// ProtocolVersion to ServerInit: the session is open, nothing asked yet.
pub(super) async fn open<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    password: &str,
    wait: Duration,
    session: &mut RfbSession,
) -> Result<(), String> {
    // ProtocolVersion: the server's, at most 3.8
    let mut version = [0u8; 12];
    read_exact(s, &mut version, wait, "ProtocolVersion").await?;
    session.server_version = String::from_utf8_lossy(&version[..11]).into_owned();
    let (major, minor) = negotiate_version(&version)?;
    session.note(format!("S->C ProtocolVersion: {}", session.server_version));
    let reply = if (major, minor) == HIGHEST {
        String::from_utf8_lossy(CLIENT_VERSION).into_owned()
    } else {
        format!("RFB {major:03}.{minor:03}\n")
    };
    write_all(s, reply.as_bytes(), "ProtocolVersion").await?;
    session.client_version = reply.trim_end().to_string();
    session.note(format!("C->S ProtocolVersion: {}", session.client_version));

    let choice = if minor >= 7 {
        // Security, RFB 3.7 and 3.8: a count, then the types; the client chooses.
        let count = read_u8(s, wait, "security types").await?;
        if count == 0 {
            let reason = read_text(s, wait, "refusal reason").await?;
            return Err(format!("server refused the connection: {}", one_line(&reason)));
        }
        let mut types = vec![0u8; count as usize];
        read_exact(s, &mut types, wait, "security types").await?;
        session.note(format!("S->C security types: {types:?}"));
        let choice = if types.contains(&2) {
            2
        } else if types.contains(&1) {
            1
        } else {
            return Err(format!("no security type this client speaks offered: {types:?}"));
        };
        write_all(s, &[choice], "security type").await?;
        choice
    } else {
        // Security, RFB 3.3: the server chooses, as a 32-bit value.
        match read_u32(s, wait, "security type").await? {
            0 => {
                let reason = read_text(s, wait, "refusal reason").await?;
                return Err(format!("server refused the connection: {}", one_line(&reason)));
            }
            t @ (1 | 2) => {
                session.note(format!("S->C security type {t} (RFB 3.3: the server's choice)"));
                t as u8
            }
            other => return Err(format!("security type {other}, which this client does not speak")),
        }
    };
    session.security_type = choice;
    if choice == 2 {
        session.note("C->S security type 2 (VNC Authentication)");
        let mut challenge = [0u8; 16];
        read_exact(s, &mut challenge, wait, "VNC challenge").await?;
        session.note("S->C 16-byte VNC Authentication challenge");
        write_all(s, &vnc_des_encrypt(&challenge, password), "VNC response").await?;
        session.note("C->S DES-encrypted challenge response (lab password)");
    } else {
        session.note("C->S security type 1 (None)");
    }
    // SecurityResult: always in 3.8; before 3.8 only after VNC Authentication,
    // and a failure carries a reason only from 3.8.
    if minor >= 8 || choice == 2 {
        let result = read_u32(s, wait, "SecurityResult").await?;
        if result != 0 {
            let reason = if minor >= 8 {
                read_text(s, wait, "SecurityResult reason")
                    .await
                    .unwrap_or_else(|e| format!("(no reason: {e})"))
            } else {
                format!("(RFB {major}.{minor} sends no reason)")
            };
            return Err(format!("authentication refused (SecurityResult {result}): {}", one_line(&reason)));
        }
        session.note("S->C SecurityResult: OK");
    } else {
        session.note(format!("no SecurityResult after security type None in RFB {major}.{minor}"));
    }

    // ClientInit, ServerInit
    write_all(s, &[1], "ClientInit").await?;
    session.note("C->S ClientInit (shared)");
    let mut init = [0u8; 20];
    read_exact(s, &mut init, wait, "ServerInit").await?;
    session.width = u16::from_be_bytes([init[0], init[1]]);
    session.height = u16::from_be_bytes([init[2], init[3]]);
    session.bits_per_pixel = init[4];
    session.depth = init[5];
    session.desktop_name = read_text(s, wait, "desktop name").await?;
    if session.bits_per_pixel == 0 || session.width == 0 || session.height == 0 {
        return Err(format!(
            "ServerInit describes no screen ({}x{}, {} bpp)",
            session.width, session.height, session.bits_per_pixel
        ));
    }
    match session.bits_per_pixel {
        8 | 16 | 32 => {}
        24 => session.note(
            "ServerInit pixel format of 24 bits per pixel, which RFC 6143 7.4 does not allow \
             (8, 16 or 32): read as 3 bytes a pixel, as the server sends them",
        ),
        other => {
            return Err(format!(
                "ServerInit pixel format of {other} bits per pixel refused: RFC 6143 7.4 allows 8, 16 or 32"
            ))
        }
    }
    session.note(format!(
        "S->C ServerInit: {}x{}, {} bpp (depth {}), desktop {:?}",
        session.width, session.height, session.bits_per_pixel, session.depth, session.desktop_name
    ));
    Ok(())
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    password: &str,
    wait: Duration,
    session: &mut RfbSession,
) -> Result<(), String> {
    open(s, password, wait, session).await?;
    // A viewer's first requests
    write_all(s, &set_encodings(), "SetEncodings").await?;
    session.note("C->S SetEncodings: Raw, CopyRect, DesktopSize");
    write_all(s, &update_request(false, session.width, session.height), "FramebufferUpdateRequest").await?;
    session.note("C->S FramebufferUpdateRequest (full screen)");
    read_update(s, session, wait).await?;
    write_all(s, &pointer_event(session.width / 2, session.height / 2), "PointerEvent").await?;
    session.note("C->S PointerEvent (screen centre)");
    write_all(s, &update_request(true, session.width, session.height), "FramebufferUpdateRequest").await?;
    session.note("C->S FramebufferUpdateRequest (incremental)");
    read_update(s, session, wait).await?;
    let _ = s.shutdown().await;
    session.note("C->S close");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    /// The server side of sinkhole_responder.py's handle_vnc, byte for byte
    /// as far as a client sees it: banner, one security type (2), a challenge,
    /// OK whatever the response, ServerInit 1024x768 24 bpp, and a 100x100 raw
    /// rectangle (3 bytes a pixel) for every FramebufferUpdateRequest.
    async fn responder_like(mut s: tokio::io::DuplexStream, seen: tokio::sync::oneshot::Sender<Vec<u8>>) {
        let mut got = Vec::new();
        s.write_all(b"RFB 003.008\n").await.unwrap();
        let mut v = [0u8; 12];
        s.read_exact(&mut v).await.unwrap();
        got.extend_from_slice(&v);
        s.write_all(&[1, 2]).await.unwrap();
        let mut c = [0u8; 1];
        s.read_exact(&mut c).await.unwrap();
        got.push(c[0]);
        s.write_all(&[7u8; 16]).await.unwrap();
        let mut r = [0u8; 16];
        s.read_exact(&mut r).await.unwrap();
        got.extend_from_slice(&r);
        s.write_all(&[0, 0, 0, 0]).await.unwrap();
        s.read_exact(&mut c).await.unwrap();
        got.push(c[0]);
        let name = b"SignalBench VNC Server";
        let mut init = vec![4, 0, 3, 0, 24, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];
        init.extend_from_slice(&(name.len() as u32).to_be_bytes());
        init.extend_from_slice(name);
        s.write_all(&init).await.unwrap();
        serve_updates(&mut s, &mut got, 3).await;
        let _ = seen.send(got);
    }

    /// Client messages until the client goes: SetEncodings, PointerEvent,
    /// and a 100x100 raw rectangle of `bytes_per_pixel` for each
    /// FramebufferUpdateRequest.  What the client sent goes into `got`.
    async fn serve_updates(s: &mut tokio::io::DuplexStream, got: &mut Vec<u8>, bytes_per_pixel: usize) {
        let body = |t: u8| match t { 2 => 3, 3 => 9, 5 => 5, _ => 0 };
        loop {
            let mut t = [0u8; 1];
            if s.read_exact(&mut t).await.is_err() {
                break;
            }
            got.push(t[0]);
            let mut b = vec![0u8; body(t[0])];
            if s.read_exact(&mut b).await.is_err() {
                break;
            }
            got.extend_from_slice(&b);
            if t[0] == 2 {
                let n = u16::from_be_bytes([b[1], b[2]]) as usize;
                let mut e = vec![0u8; n * 4];
                s.read_exact(&mut e).await.unwrap();
                got.extend_from_slice(&e);
            }
            if t[0] == 3 {
                let mut u = vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 100, 0, 100, 0, 0, 0, 0];
                u.extend(std::iter::repeat_n(0u8, 100 * 100 * bytes_per_pixel));
                if s.write_all(&u).await.is_err() {
                    break;
                }
            }
        }
    }

    /// An RFC 6143 server announcing `banner` and then speaking RFB
    /// 3.`minor`: security type `security` (offered as a list from 3.7, chosen
    /// by the server as a 32-bit value in 3.3), a SecurityResult only where
    /// that version sends one, ServerInit at `bpp` bits per pixel, then
    /// updates.  Hands back what the client sent.
    async fn rfc_peer(
        mut s: tokio::io::DuplexStream,
        banner: &'static str,
        minor: u8,
        security: u8,
        bpp: u8,
        seen: tokio::sync::oneshot::Sender<Vec<u8>>,
    ) {
        let mut got = Vec::new();
        s.write_all(banner.as_bytes()).await.unwrap();
        let mut v = [0u8; 12];
        s.read_exact(&mut v).await.unwrap();
        got.extend_from_slice(&v);
        if minor >= 7 {
            s.write_all(&[1, security]).await.unwrap();
            let mut c = [0u8; 1];
            s.read_exact(&mut c).await.unwrap();
            got.push(c[0]);
        } else {
            s.write_all(&u32::from(security).to_be_bytes()).await.unwrap();
        }
        if security == 2 {
            s.write_all(&[7u8; 16]).await.unwrap();
            let mut r = [0u8; 16];
            s.read_exact(&mut r).await.unwrap();
            got.extend_from_slice(&r);
        }
        if minor >= 8 || security == 2 {
            s.write_all(&[0, 0, 0, 0]).await.unwrap();
        }
        let mut c = [0u8; 1];
        if s.read_exact(&mut c).await.is_ok() {
            got.push(c[0]);
            let name = b"RFC peer";
            let mut init = vec![4, 0, 3, 0, bpp, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];
            init.extend_from_slice(&(name.len() as u32).to_be_bytes());
            init.extend_from_slice(name);
            s.write_all(&init).await.unwrap();
            serve_updates(&mut s, &mut got, usize::from(bpp).div_ceil(8)).await;
        }
        let _ = seen.send(got);
    }

    /// What a viewer sends from ClientInit on: ClientInit, SetEncodings, the
    /// two update requests and the PointerEvent between them.
    fn viewer_tail() -> Vec<u8> {
        let mut want = vec![1];
        want.extend_from_slice(&set_encodings());
        want.extend_from_slice(&update_request(false, 1024, 768));
        want.extend_from_slice(&pointer_event(512, 384));
        want.extend_from_slice(&update_request(true, 1024, 768));
        want
    }

    #[test]
    fn vnc_authentication_matches_an_independent_des() {
        // From openssl (enc -des-ecb -nopad -K <the password's bytes
        // bit-reversed> -provider legacy), not from this code: a fault in
        // vnc_des_encrypt cannot also be in the expected bytes.
        let counting: [u8; 16] = std::array::from_fn(|i| i as u8);
        assert_eq!(hex::encode(vnc_des_encrypt(&[7u8; 16], "signalbench")), "e314b1fceba49529e314b1fceba49529");
        assert_eq!(hex::encode(vnc_des_encrypt(&counting, "signalbench")), "c6453050ff7816db69a38d236bed181b");
        assert_eq!(hex::encode(vnc_des_encrypt(&counting, "lab")), "31e2a603bce1c060ae4414672520ae78");
    }

    #[test]
    fn the_version_answered_is_never_above_the_servers() {
        assert_eq!(negotiate_version(b"RFB 003.008\n"), Ok((3, 8)));
        assert_eq!(negotiate_version(b"RFB 003.889\n"), Ok((3, 8)));
        assert_eq!(negotiate_version(b"RFB 004.001\n"), Ok((3, 8)));
        assert_eq!(negotiate_version(b"RFB 003.007\n"), Ok((3, 7)));
        assert_eq!(negotiate_version(b"RFB 003.005\n"), Ok((3, 3)));
        assert_eq!(negotiate_version(b"RFB 003.003\n"), Ok((3, 3)));
        for bad in [b"RFB 003.002\n", b"RFB 002.009\n", b"SSH-2.0-x\r\n\0", b"RFB 0x3.008\n", b"RFB 003.008 "] {
            assert!(negotiate_version(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[tokio::test]
    async fn speaks_rfb_33_where_the_server_chooses_the_security_type() {
        let (mut client, server) = duplex(64 * 1024);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(rfc_peer(server, "RFB 003.003\n", 3, 2, 32, tx));
        let (session, result) = run_session(&mut client, "signalbench", Duration::from_secs(5)).await;
        result.unwrap_or_else(|e| panic!("{e}: {:#?}", session.transcript));
        drop(client);
        assert_eq!(session.client_version, "RFB 003.003");
        assert_eq!(session.security_type, 2);
        assert_eq!((session.bits_per_pixel, session.pixel_bytes), (32, 2 * 100 * 100 * 4));
        // No security-type byte from the client: in 3.3 the server chose.
        let mut want = b"RFB 003.003\n".to_vec();
        want.extend_from_slice(&vnc_des_encrypt(&[7u8; 16], "signalbench"));
        want.extend(viewer_tail());
        assert_eq!(rx.await.unwrap(), want);
    }

    #[tokio::test]
    async fn speaks_rfb_37_with_no_security_result_after_none() {
        let (mut client, server) = duplex(64 * 1024);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(rfc_peer(server, "RFB 003.007\n", 7, 1, 16, tx));
        let (session, result) = run_session(&mut client, "x", Duration::from_secs(5)).await;
        result.unwrap_or_else(|e| panic!("{e}: {:#?}", session.transcript));
        drop(client);
        assert_eq!((session.client_version.as_str(), session.security_type), ("RFB 003.007", 1));
        assert!(session.transcript.iter().any(|n| n.contains("no SecurityResult after security type None in RFB 3.7")));
        assert_eq!(session.pixel_bytes, 2 * 100 * 100 * 2);
        let mut want = b"RFB 003.007\n".to_vec();
        want.push(1);
        want.extend(viewer_tail());
        assert_eq!(rx.await.unwrap(), want);
    }

    #[tokio::test]
    async fn a_later_server_is_answered_at_38() {
        for banner in ["RFB 004.001\n", "RFB 003.889\n"] {
            let (mut client, server) = duplex(64 * 1024);
            let (tx, rx) = tokio::sync::oneshot::channel();
            tokio::spawn(rfc_peer(server, banner, 8, 2, 32, tx));
            let (session, result) = run_session(&mut client, "signalbench", Duration::from_secs(5)).await;
            result.unwrap_or_else(|e| panic!("{banner:?}: {e}"));
            drop(client);
            assert_eq!(session.client_version, "RFB 003.008");
            assert_eq!(&rx.await.unwrap()[..12], CLIENT_VERSION);
        }
    }

    #[tokio::test]
    async fn a_failed_rfb_33_login_waits_for_no_reason() {
        let (mut client, mut server) = duplex(4096);
        tokio::spawn(async move {
            server.write_all(b"RFB 003.003\n").await.unwrap();
            let mut buf = [0u8; 16];
            server.read_exact(&mut buf[..12]).await.unwrap();
            server.write_all(&2u32.to_be_bytes()).await.unwrap();
            server.write_all(&[9u8; 16]).await.unwrap();
            server.read_exact(&mut buf).await.unwrap();
            server.write_all(&1u32.to_be_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let started = std::time::Instant::now();
        let err = run_session(&mut client, "x", Duration::from_secs(5)).await.1.unwrap_err();
        assert!(err.contains("SecurityResult 1") && err.contains("sends no reason"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    }

    #[tokio::test]
    async fn a_pixel_format_the_rfc_does_not_allow_is_refused() {
        let (mut client, server) = duplex(64 * 1024);
        let (tx, _rx) = tokio::sync::oneshot::channel();
        tokio::spawn(rfc_peer(server, "RFB 003.008\n", 8, 1, 12, tx));
        let err = run_session(&mut client, "x", Duration::from_secs(5)).await.1.unwrap_err();
        assert!(err.contains("12 bits per pixel refused"), "{err}");
    }

    #[tokio::test]
    async fn speaks_rfb_38_to_the_sinkhole_vnc_service() {
        let (mut client, server) = duplex(64 * 1024);
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(responder_like(server, tx));
        let (session, result) = run_session(&mut client, "signalbench", Duration::from_secs(5)).await;
        result.unwrap();
        drop(client);
        assert_eq!(session.server_version, "RFB 003.008");
        assert_eq!(session.security_type, 2);
        assert_eq!((session.width, session.height, session.bits_per_pixel), (1024, 768, 24));
        assert_eq!(session.desktop_name, "SignalBench VNC Server");
        assert_eq!(session.updates, 2);
        assert_eq!(session.pixel_bytes, 2 * 30_000);
        // The sinkhole's 24 bpp is outside RFC 6143 7.4: read, and noted.
        assert!(
            session.transcript.iter().any(|n| n.contains("24 bits per pixel, which RFC 6143 7.4 does not allow")),
            "{:#?}",
            session.transcript
        );
        let sent = rx.await.unwrap();
        let mut want = CLIENT_VERSION.to_vec();
        want.push(2);
        want.extend_from_slice(&vnc_des_encrypt(&[7u8; 16], "signalbench"));
        want.push(1);
        want.extend_from_slice(&set_encodings());
        want.extend_from_slice(&update_request(false, 1024, 768));
        want.extend_from_slice(&pointer_event(512, 384));
        want.extend_from_slice(&update_request(true, 1024, 768));
        assert_eq!(sent, want);
    }

    #[test]
    fn client_messages_are_rfc_6143_shaped() {
        assert_eq!(
            set_encodings(),
            vec![2, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0x21]
        );
        assert_eq!(update_request(false, 1024, 768), [3, 0, 0, 0, 0, 0, 4, 0, 3, 0]);
        assert_eq!(update_request(true, 1024, 768)[1], 1);
        assert_eq!(pointer_event(512, 384), [5, 0, 2, 0, 1, 128]);
    }

    #[tokio::test]
    async fn a_refusal_and_a_failed_login_are_reported_not_hung() {
        // Security count 0 with a reason.
        let (mut client, mut server) = duplex(4096);
        tokio::spawn(async move {
            server.write_all(b"RFB 003.008\n").await.unwrap();
            let mut v = [0u8; 12];
            server.read_exact(&mut v).await.unwrap();
            server.write_all(&[0, 0, 0, 0, 4]).await.unwrap();
            server.write_all(b"busy").await.unwrap();
        });
        let err = run_session(&mut client, "x", Duration::from_secs(2)).await.1.unwrap_err();
        assert!(err.contains("refused the connection: busy"), "{err}");

        // SecurityResult 1 with a reason.
        let (mut client, mut server) = duplex(4096);
        tokio::spawn(async move {
            server.write_all(b"RFB 003.008\n").await.unwrap();
            let mut buf = [0u8; 12];
            server.read_exact(&mut buf).await.unwrap();
            server.write_all(&[1, 2]).await.unwrap();
            server.read_exact(&mut buf[..1]).await.unwrap();
            server.write_all(&[9u8; 16]).await.unwrap();
            let mut r = [0u8; 16];
            server.read_exact(&mut r).await.unwrap();
            server.write_all(&[0, 0, 0, 1, 0, 0, 0, 6]).await.unwrap();
            server.write_all(b"denied").await.unwrap();
        });
        let (session, result) = run_session(&mut client, "x", Duration::from_secs(2)).await;
        let err = result.unwrap_err();
        assert!(err.contains("authentication refused (SecurityResult 1): denied"), "{err}");
        assert_eq!(session.security_type, 2);

        // A server that says nothing: bounded by the per-read timeout.
        let (mut client, _server) = duplex(4096);
        let started = std::time::Instant::now();
        let err = run_session(&mut client, "x", Duration::from_millis(200)).await.1.unwrap_err();
        assert!(err.contains("no answer"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn an_oversized_update_is_refused() {
        let (mut client, mut server) = duplex(64 * 1024);
        tokio::spawn(async move {
            server.write_all(b"RFB 003.008\n").await.unwrap();
            let mut buf = [0u8; 64];
            server.read_exact(&mut buf[..12]).await.unwrap();
            server.write_all(&[1, 1]).await.unwrap(); // None only
            server.read_exact(&mut buf[..1]).await.unwrap();
            server.write_all(&[0, 0, 0, 0]).await.unwrap();
            server.read_exact(&mut buf[..1]).await.unwrap();
            server
                .write_all(&[0xff, 0xff, 0xff, 0xff, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            // One raw rectangle 65535 x 65535 at 4 bytes a pixel.
            server
                .write_all(&[0, 0, 0, 1, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut sink = vec![0u8; 1024];
            while server.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
        });
        let (session, result) = run_session(&mut client, "x", Duration::from_secs(2)).await;
        let err = result.unwrap_err();
        assert!(err.contains("refused"), "{err}");
        assert_eq!(session.security_type, 1);
    }
}
