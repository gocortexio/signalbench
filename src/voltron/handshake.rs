// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Voltron protocol v2 handshake: versioned, mutually authenticated with the
//! pre-shared key, with fresh randomness from both ends and one key per
//! direction.
//!
//! ```text
//! ClientHello  C -> H  42 bytes  MAGIC[8] || version u16 || client_nonce[32]
//! ServerHello  H -> C  11 bytes  MAGIC[8] || version u16 || code u8
//!                      +64 bytes hive_nonce[32] || hive_proof[32]   (code 0 only)
//! Finished     C -> H  32 bytes  client_proof[32]
//!
//! TH           = ClientHello || ServerHello[0..43]   (85 bytes)
//! PRK          = HKDF-Extract(salt = TH, ikm = PSK)
//! auth_key     = HKDF-Expand(PRK, LABEL_AUTH)
//! key_c2h      = HKDF-Expand(PRK, LABEL_CLIENT_TO_HIVE)
//! key_h2c      = HKDF-Expand(PRK, LABEL_HIVE_TO_CLIENT)
//! hive_proof   = HMAC-SHA256(auth_key, LABEL_HIVE_PROOF || TH)
//! client_proof = HMAC-SHA256(auth_key, LABEL_CLIENT_PROOF || TH)
//! ```
//!
//! The hive reads only fixed-size fields before the client's proof is
//! verified, so nothing it allocates depends on a length the peer declared.
//! The client sends its proof before checking the hive's, so a pair holding
//! different keys is rejected on both ends with the same clear cause.
//! SignalBench 1.9.0 and earlier speak an unversioned handshake (implicitly
//! v1) with no magic; both directions of a 1.9.0/v2 pairing fail on the
//! magic check in the first bytes exchanged.

use crate::voltron::encrypted_channel::SessionKeys;
use crate::voltron::{PreSharedKey, VoltronError};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Version of the Voltron control-channel protocol this build speaks.
/// 1.9.0 and earlier have no version field; they are v1.
pub const VOLTRON_PROTOCOL_VERSION: u16 = 2;

/// First eight bytes of both hello messages.
pub const HANDSHAKE_MAGIC: [u8; 8] = *b"SBVOLTRN";

/// Deadline for the whole handshake, on both ends. The exchange is 149 bytes
/// in one and a half round trips and completes in milliseconds on a LAN;
/// 10 s tolerates a slow link or a loaded host while a silent peer frees its
/// slot on the hive quickly.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Deadline for a dialer's TCP connect, which otherwise waits for the
/// kernel's SYN retries (about two minutes).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const NONCE_LEN: usize = 32;
const PROOF_LEN: usize = 32;
const VERSION_LEN: usize = 2;
const CLIENT_HELLO_LEN: usize = HANDSHAKE_MAGIC.len() + VERSION_LEN + NONCE_LEN;
const SERVER_HEADER_LEN: usize = HANDSHAKE_MAGIC.len() + VERSION_LEN + 1;
const TRANSCRIPT_LEN: usize = CLIENT_HELLO_LEN + SERVER_HEADER_LEN + NONCE_LEN;

const CODE_ACCEPT: u8 = 0;
const CODE_UNSUPPORTED_VERSION: u8 = 1;
const CODE_BUSY: u8 = 2;

const LABEL_AUTH: &[u8] = b"signalbench-voltron-v2 auth";
const LABEL_CLIENT_TO_HIVE: &[u8] = b"signalbench-voltron-v2 client-to-hive";
const LABEL_HIVE_TO_CLIENT: &[u8] = b"signalbench-voltron-v2 hive-to-client";
const LABEL_HIVE_PROOF: &[u8] = b"signalbench-voltron-v2 hive proof";
const LABEL_CLIENT_PROOF: &[u8] = b"signalbench-voltron-v2 client proof";

type HmacSha256 = Hmac<Sha256>;

pub struct Handshake {
    psk: PreSharedKey,
    timeout: Duration,
    debug: bool,
}

impl Handshake {
    pub fn new(psk: PreSharedKey, debug: bool) -> Self {
        Handshake {
            psk,
            timeout: HANDSHAKE_TIMEOUT,
            debug,
        }
    }

    /// Replace the handshake deadline.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Initiator side: used by `voltron client`, `run` and `formed`.
    pub async fn client_handshake<S>(&self, stream: &mut S) -> Result<SessionKeys, VoltronError>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        match tokio::time::timeout(self.timeout, self.client_exchange(stream)).await {
            Ok(result) => result,
            Err(_) => Err(VoltronError::Timeout(format!(
                "the hive did not complete the handshake within {} s",
                self.timeout.as_secs_f32()
            ))),
        }
    }

    /// Responder side: used by `voltron server` for every accepted connection.
    pub async fn server_handshake<S>(&self, stream: &mut S) -> Result<SessionKeys, VoltronError>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        match tokio::time::timeout(self.timeout, self.server_exchange(stream)).await {
            Ok(result) => result,
            Err(_) => Err(VoltronError::Timeout(format!(
                "the peer did not complete the handshake within {} s",
                self.timeout.as_secs_f32()
            ))),
        }
    }

    async fn client_exchange<S>(&self, stream: &mut S) -> Result<SessionKeys, VoltronError>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let mut client_nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut client_nonce);

        let mut hello = [0u8; CLIENT_HELLO_LEN];
        hello[..8].copy_from_slice(&HANDSHAKE_MAGIC);
        hello[8..10].copy_from_slice(&VOLTRON_PROTOCOL_VERSION.to_be_bytes());
        hello[10..].copy_from_slice(&client_nonce);
        stream.write_all(&hello).await?;
        stream.flush().await?;

        if self.debug {
            log::debug!(
                " Sent ClientHello (protocol v{}, client nonce {})",
                VOLTRON_PROTOCOL_VERSION,
                hex::encode(client_nonce)
            );
        }

        let mut header = [0u8; SERVER_HEADER_LEN];
        stream.read_exact(&mut header).await?;

        if header[..8] != HANDSHAKE_MAGIC {
            return Err(VoltronError::LegacyPeer(format!(
                "the hive did not answer with the Voltron protocol v{} handshake: it runs \
                 an older SignalBench (1.8.7 and earlier speak the unversioned v1 handshake) \
                 or is not a Voltron hive; upgrade the hive",
                VOLTRON_PROTOCOL_VERSION
            )));
        }
        let hive_version = u16::from_be_bytes([header[8], header[9]]);
        if hive_version != VOLTRON_PROTOCOL_VERSION {
            return Err(VoltronError::VersionMismatch(format!(
                "the hive speaks Voltron protocol v{}, this build speaks v{}; upgrade the \
                 older end so both speak the same protocol version",
                hive_version, VOLTRON_PROTOCOL_VERSION
            )));
        }
        match header[10] {
            CODE_ACCEPT => {}
            CODE_BUSY => {
                return Err(VoltronError::HiveBusy(
                    "the hive is at its connection limit".to_string(),
                ))
            }
            CODE_UNSUPPORTED_VERSION => {
                return Err(VoltronError::VersionMismatch(format!(
                    "the hive refused protocol v{}",
                    VOLTRON_PROTOCOL_VERSION
                )))
            }
            other => {
                return Err(VoltronError::Protocol(format!(
                    "unknown handshake response code {}",
                    other
                )))
            }
        }

        let mut rest = [0u8; NONCE_LEN + PROOF_LEN];
        stream.read_exact(&mut rest).await?;
        let (hive_nonce, hive_proof) = rest.split_at(NONCE_LEN);

        let transcript = transcript(&hello, &header, hive_nonce);
        let keys = derive_keys(self.psk.secret_bytes(), &transcript);

        // Prove the PSK before checking the hive's proof, so a hive holding a
        // different key also sees the cause.
        let client_proof = compute_proof(&keys.auth, LABEL_CLIENT_PROOF, &transcript);
        stream.write_all(&client_proof).await?;
        stream.flush().await?;

        if !verify_proof(&keys.auth, LABEL_HIVE_PROOF, &transcript, hive_proof) {
            return Err(VoltronError::AuthenticationFailed(
                "the hive failed PSK verification: the hive and this host hold different \
                 pre-shared keys (compare the fingerprints both print at start-up)"
                    .to_string(),
            ));
        }

        if self.debug {
            log::debug!(
                " Handshake complete: hive nonce {}, hive proof verified",
                hex::encode(hive_nonce)
            );
        }

        Ok(SessionKeys::new(keys.client_to_hive, keys.hive_to_client))
    }

    async fn server_exchange<S>(&self, stream: &mut S) -> Result<SessionKeys, VoltronError>
    where
        S: AsyncReadExt + AsyncWriteExt + Unpin,
    {
        let mut hello = [0u8; CLIENT_HELLO_LEN];
        stream.read_exact(&mut hello[..8]).await?;
        if hello[..8] != HANDSHAKE_MAGIC {
            return Err(VoltronError::LegacyPeer(format!(
                "the peer did not open with the Voltron protocol v{} handshake: it runs \
                 an older SignalBench (1.8.7 and earlier speak the unversioned v1 handshake) \
                 and cannot join this hive, or is not a Voltron client; upgrade the peer",
                VOLTRON_PROTOCOL_VERSION
            )));
        }
        stream.read_exact(&mut hello[8..]).await?;

        let client_version = u16::from_be_bytes([hello[8], hello[9]]);
        if client_version != VOLTRON_PROTOCOL_VERSION {
            // Best effort: tell the peer which version this hive speaks.
            let _ = stream
                .write_all(&response_header(CODE_UNSUPPORTED_VERSION))
                .await;
            let _ = stream.flush().await;
            return Err(VoltronError::VersionMismatch(format!(
                "the peer speaks Voltron protocol v{}, this hive speaks v{}; upgrade the \
                 older end so both speak the same protocol version",
                client_version, VOLTRON_PROTOCOL_VERSION
            )));
        }

        let mut hive_nonce = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut hive_nonce);
        let header = response_header(CODE_ACCEPT);

        let transcript = transcript(&hello, &header, &hive_nonce);
        let keys = derive_keys(self.psk.secret_bytes(), &transcript);
        let hive_proof = compute_proof(&keys.auth, LABEL_HIVE_PROOF, &transcript);

        let mut reply = [0u8; SERVER_HEADER_LEN + NONCE_LEN + PROOF_LEN];
        reply[..SERVER_HEADER_LEN].copy_from_slice(&header);
        reply[SERVER_HEADER_LEN..SERVER_HEADER_LEN + NONCE_LEN].copy_from_slice(&hive_nonce);
        reply[SERVER_HEADER_LEN + NONCE_LEN..].copy_from_slice(&hive_proof);
        stream.write_all(&reply).await?;
        stream.flush().await?;

        if self.debug {
            log::debug!(
                " Sent ServerHello (protocol v{}, client nonce {}, hive nonce {})",
                VOLTRON_PROTOCOL_VERSION,
                hex::encode(&hello[10..]),
                hex::encode(hive_nonce)
            );
        }

        let mut client_proof = [0u8; PROOF_LEN];
        stream.read_exact(&mut client_proof).await?;
        if !verify_proof(&keys.auth, LABEL_CLIENT_PROOF, &transcript, &client_proof) {
            return Err(VoltronError::AuthenticationFailed(
                "the peer failed PSK verification: it holds a different pre-shared key \
                 (compare the fingerprints both print at start-up) or replayed a captured \
                 handshake"
                    .to_string(),
            ));
        }

        if self.debug {
            log::debug!(" Handshake complete: client proof verified");
        }

        Ok(SessionKeys::new(keys.hive_to_client, keys.client_to_hive))
    }
}

/// Connect to a hive and run the client handshake, both under deadlines.
pub async fn connect_and_handshake(
    server_addr: &str,
    psk: &PreSharedKey,
    debug: bool,
) -> Result<(TcpStream, SessionKeys), VoltronError> {
    let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(server_addr))
        .await
    {
        Ok(result) => result?,
        Err(_) => {
            return Err(VoltronError::Timeout(format!(
                "no TCP connection to {} within {} s",
                server_addr,
                CONNECT_TIMEOUT.as_secs()
            )))
        }
    };
    let keys = Handshake::new(psk.clone(), debug)
        .client_handshake(&mut stream)
        .await?;
    Ok((stream, keys))
}

/// The 11-byte reply a hive sends, without blocking, to a connection it
/// cannot admit; the client reports it as a transient condition.
pub fn busy_reply() -> [u8; SERVER_HEADER_LEN] {
    response_header(CODE_BUSY)
}

fn response_header(code: u8) -> [u8; SERVER_HEADER_LEN] {
    let mut header = [0u8; SERVER_HEADER_LEN];
    header[..8].copy_from_slice(&HANDSHAKE_MAGIC);
    header[8..10].copy_from_slice(&VOLTRON_PROTOCOL_VERSION.to_be_bytes());
    header[10] = code;
    header
}

fn transcript(
    hello: &[u8; CLIENT_HELLO_LEN],
    header: &[u8; SERVER_HEADER_LEN],
    hive_nonce: &[u8],
) -> [u8; TRANSCRIPT_LEN] {
    let mut th = [0u8; TRANSCRIPT_LEN];
    th[..CLIENT_HELLO_LEN].copy_from_slice(hello);
    th[CLIENT_HELLO_LEN..CLIENT_HELLO_LEN + SERVER_HEADER_LEN].copy_from_slice(header);
    th[CLIENT_HELLO_LEN + SERVER_HEADER_LEN..].copy_from_slice(hive_nonce);
    th
}

struct DerivedKeys {
    auth: [u8; 32],
    client_to_hive: [u8; 32],
    hive_to_client: [u8; 32],
}

fn derive_keys(psk: &[u8; 32], transcript: &[u8; TRANSCRIPT_LEN]) -> DerivedKeys {
    let hkdf = Hkdf::<Sha256>::new(Some(transcript), psk);
    let expand = |label: &[u8]| {
        let mut okm = [0u8; 32];
        hkdf.expand(label, &mut okm)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        okm
    };
    DerivedKeys {
        auth: expand(LABEL_AUTH),
        client_to_hive: expand(LABEL_CLIENT_TO_HIVE),
        hive_to_client: expand(LABEL_HIVE_TO_CLIENT),
    }
}

fn proof_mac(auth_key: &[u8; 32], label: &[u8], transcript: &[u8]) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(auth_key).expect("HMAC takes a key of any length");
    mac.update(label);
    mac.update(transcript);
    mac
}

fn compute_proof(auth_key: &[u8; 32], label: &[u8], transcript: &[u8]) -> [u8; PROOF_LEN] {
    let mut out = [0u8; PROOF_LEN];
    out.copy_from_slice(&proof_mac(auth_key, label, transcript).finalize().into_bytes());
    out
}

/// Constant-time comparison (hmac's verify_slice uses subtle).
fn verify_proof(auth_key: &[u8; 32], label: &[u8], transcript: &[u8], received: &[u8]) -> bool {
    proof_mac(auth_key, label, transcript)
        .verify_slice(received)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::voltron::test_support::Recorder;
    use std::time::Instant;
    use tokio::io::DuplexStream;

    async fn run_pair(
        client_psk: PreSharedKey,
        hive_psk: PreSharedKey,
    ) -> (
        Result<SessionKeys, VoltronError>,
        Result<SessionKeys, VoltronError>,
    ) {
        let (mut client_end, mut hive_end) = tokio::io::duplex(4096);
        let hive = tokio::spawn(async move {
            Handshake::new(hive_psk, false)
                .server_handshake(&mut hive_end)
                .await
        });
        let client = Handshake::new(client_psk, false)
            .client_handshake(&mut client_end)
            .await;
        (client, hive.await.unwrap())
    }

    /// Fail, rather than hang, if the handshake's own deadline never fires.
    async fn within<T>(limit: Duration, fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(limit, fut)
            .await
            .expect("the handshake deadline did not fire")
    }

    fn client_hello(version: u16) -> [u8; CLIENT_HELLO_LEN] {
        let mut hello = [0x11u8; CLIENT_HELLO_LEN];
        hello[..8].copy_from_slice(&HANDSHAKE_MAGIC);
        hello[8..10].copy_from_slice(&version.to_be_bytes());
        hello
    }

    async fn read_all(stream: &mut DuplexStream) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out).await;
        out
    }

    #[tokio::test]
    async fn handshake_succeeds_and_each_direction_has_its_own_key() {
        let psk = PreSharedKey::generate();
        let (client, hive) = run_pair(psk.clone(), psk).await;
        let (client, hive) = (client.unwrap(), hive.unwrap());

        assert_eq!(client.send_key(), hive.recv_key());
        assert_eq!(client.recv_key(), hive.send_key());
        assert_ne!(client.send_key(), client.recv_key());
    }

    #[tokio::test]
    async fn same_plaintext_in_both_directions_never_shares_key_and_nonce() {
        // Both senders start at counter 0. Had both directions shared a key,
        // the two frames would be byte-identical.
        let psk = PreSharedKey::generate();
        let (client, hive) = run_pair(psk.clone(), psk).await;
        let (mut c_tx, mut c_rx) = client.unwrap().into_channel(false);
        let (mut h_tx, mut h_rx) = hive.unwrap().into_channel(false);

        let mut c_frame = Vec::new();
        let mut h_frame = Vec::new();
        c_tx.send(&mut c_frame, b"same bytes").await.unwrap();
        h_tx.send(&mut h_frame, b"same bytes").await.unwrap();
        assert_eq!(c_frame[..16], h_frame[..16], "same length and counter");
        assert_ne!(c_frame, h_frame);

        assert_eq!(
            h_rx.recv(&mut std::io::Cursor::new(c_frame)).await.unwrap(),
            b"same bytes"
        );
        assert_eq!(
            c_rx.recv(&mut std::io::Cursor::new(h_frame)).await.unwrap(),
            b"same bytes"
        );
    }

    #[tokio::test]
    async fn frame_reflected_back_to_its_sender_is_rejected() {
        let psk = PreSharedKey::generate();
        let (client, _hive) = run_pair(psk.clone(), psk).await;
        let (mut tx, mut rx) = client.unwrap().into_channel(false);
        let mut frame = Vec::new();
        tx.send(&mut frame, b"reflected").await.unwrap();
        assert!(rx.recv(&mut std::io::Cursor::new(frame)).await.is_err());
    }

    #[tokio::test]
    async fn sessions_with_the_same_psk_get_fresh_keys() {
        let psk = PreSharedKey::generate();
        let (a, _) = run_pair(psk.clone(), psk.clone()).await;
        let (b, _) = run_pair(psk.clone(), psk).await;
        assert_ne!(a.unwrap().send_key(), b.unwrap().send_key());
    }

    #[test]
    fn keys_depend_on_both_nonces_and_the_version() {
        let psk = [42u8; 32];
        let hello = client_hello(VOLTRON_PROTOCOL_VERSION);
        let header = response_header(CODE_ACCEPT);
        let base = derive_keys(&psk, &transcript(&hello, &header, &[7u8; 32]));

        let mut hello2 = hello;
        hello2[CLIENT_HELLO_LEN - 1] ^= 1;
        let other_client = derive_keys(&psk, &transcript(&hello2, &header, &[7u8; 32]));
        let other_hive = derive_keys(&psk, &transcript(&hello, &header, &[8u8; 32]));
        let mut header2 = header;
        header2[9] ^= 1;
        let other_version = derive_keys(&psk, &transcript(&hello, &header2, &[7u8; 32]));

        for other in [&other_client, &other_hive, &other_version] {
            assert_ne!(base.auth, other.auth);
            assert_ne!(base.client_to_hive, other.client_to_hive);
            assert_ne!(base.hive_to_client, other.hive_to_client);
        }
        assert_ne!(base.client_to_hive, base.hive_to_client);
        assert_ne!(base.auth, base.client_to_hive);
    }

    #[tokio::test]
    async fn wrong_psk_is_rejected_on_both_sides() {
        let (client, hive) = run_pair(PreSharedKey::generate(), PreSharedKey::generate()).await;
        match client {
            Err(VoltronError::AuthenticationFailed(msg)) => {
                assert!(msg.contains("different pre-shared keys"), "{msg}")
            }
            other => panic!("client: expected AuthenticationFailed, got {:?}", other.err()),
        }
        match hive {
            Err(VoltronError::AuthenticationFailed(msg)) => {
                assert!(msg.contains("different pre-shared key"), "{msg}")
            }
            other => panic!("hive: expected AuthenticationFailed, got {:?}", other.err()),
        }
    }

    #[tokio::test]
    async fn replayed_client_handshake_is_rejected() {
        let psk = PreSharedKey::generate();
        let (client_end, mut hive_end) = tokio::io::duplex(4096);
        let hive_psk = psk.clone();
        let hive = tokio::spawn(async move {
            Handshake::new(hive_psk, false)
                .server_handshake(&mut hive_end)
                .await
        });
        let mut recorder = Recorder::new(client_end);
        Handshake::new(psk.clone(), false)
            .client_handshake(&mut recorder)
            .await
            .unwrap();
        hive.await.unwrap().unwrap();
        let captured = recorder.written().to_vec();
        assert_eq!(captured.len(), CLIENT_HELLO_LEN + PROOF_LEN);

        // Replay the captured ClientHello and proof to a fresh hive.
        let (mut attacker, mut hive_end) = tokio::io::duplex(4096);
        attacker.write_all(&captured).await.unwrap();
        let result = Handshake::new(psk, false)
            .server_handshake(&mut hive_end)
            .await;
        assert!(
            matches!(result, Err(VoltronError::AuthenticationFailed(_))),
            "{:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn replayed_hive_handshake_is_rejected() {
        let psk = PreSharedKey::generate();
        let (mut client_end, hive_end) = tokio::io::duplex(4096);
        let hive_psk = psk.clone();
        let hive = tokio::spawn(async move {
            let mut recorder = Recorder::new(hive_end);
            Handshake::new(hive_psk, false)
                .server_handshake(&mut recorder)
                .await
                .unwrap();
            recorder.written().to_vec()
        });
        Handshake::new(psk.clone(), false)
            .client_handshake(&mut client_end)
            .await
            .unwrap();
        let captured = hive.await.unwrap();
        assert_eq!(captured.len(), SERVER_HEADER_LEN + NONCE_LEN + PROOF_LEN);

        // A fake hive answers a fresh client with the captured ServerHello.
        let (mut client_end, mut fake_hive) = tokio::io::duplex(4096);
        let fake = tokio::spawn(async move {
            let mut hello = [0u8; CLIENT_HELLO_LEN];
            fake_hive.read_exact(&mut hello).await.unwrap();
            fake_hive.write_all(&captured).await.unwrap();
            read_all(&mut fake_hive).await
        });
        let result = Handshake::new(psk, false)
            .client_handshake(&mut client_end)
            .await;
        assert!(
            matches!(result, Err(VoltronError::AuthenticationFailed(_))),
            "{:?}",
            result.err()
        );
        drop(client_end);
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn hive_proof_reflected_as_client_proof_is_rejected() {
        let psk = PreSharedKey::generate();
        let (mut attacker, mut hive_end) = tokio::io::duplex(4096);
        let hive = tokio::spawn(async move {
            Handshake::new(psk, false)
                .server_handshake(&mut hive_end)
                .await
        });
        attacker
            .write_all(&client_hello(VOLTRON_PROTOCOL_VERSION))
            .await
            .unwrap();
        let mut reply = [0u8; SERVER_HEADER_LEN + NONCE_LEN + PROOF_LEN];
        attacker.read_exact(&mut reply).await.unwrap();
        attacker
            .write_all(&reply[SERVER_HEADER_LEN + NONCE_LEN..])
            .await
            .unwrap();
        let result = hive.await.unwrap();
        assert!(
            matches!(result, Err(VoltronError::AuthenticationFailed(_))),
            "{:?}",
            result.err()
        );
    }

    #[tokio::test]
    async fn hive_handshake_times_out_on_a_silent_peer() {
        let (_peer, mut hive_end) = tokio::io::duplex(4096);
        let started = Instant::now();
        let result = within(
            Duration::from_secs(3),
            Handshake::new(PreSharedKey::generate(), false)
                .with_timeout(Duration::from_millis(200))
                .server_handshake(&mut hive_end),
        )
        .await;
        assert!(matches!(result, Err(VoltronError::Timeout(_))));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn hive_handshake_times_out_on_a_peer_that_stalls_mid_hello() {
        let (mut peer, mut hive_end) = tokio::io::duplex(4096);
        peer.write_all(&client_hello(VOLTRON_PROTOCOL_VERSION)[..20])
            .await
            .unwrap();
        let result = within(
            Duration::from_secs(3),
            Handshake::new(PreSharedKey::generate(), false)
                .with_timeout(Duration::from_millis(200))
                .server_handshake(&mut hive_end),
        )
        .await;
        assert!(matches!(result, Err(VoltronError::Timeout(_))));
    }

    #[tokio::test]
    async fn hive_handshake_times_out_when_the_proof_never_comes() {
        let (mut peer, mut hive_end) = tokio::io::duplex(4096);
        peer.write_all(&client_hello(VOLTRON_PROTOCOL_VERSION))
            .await
            .unwrap();
        let result = within(
            Duration::from_secs(3),
            Handshake::new(PreSharedKey::generate(), false)
                .with_timeout(Duration::from_millis(200))
                .server_handshake(&mut hive_end),
        )
        .await;
        assert!(matches!(result, Err(VoltronError::Timeout(_))));
    }

    #[tokio::test]
    async fn client_handshake_times_out_on_a_silent_hive() {
        let (mut client_end, _hive) = tokio::io::duplex(4096);
        let result = within(
            Duration::from_secs(3),
            Handshake::new(PreSharedKey::generate(), false)
                .with_timeout(Duration::from_millis(200))
                .client_handshake(&mut client_end),
        )
        .await;
        assert!(matches!(result, Err(VoltronError::Timeout(_))));
    }

    /// The 1.9.0 client opens with 32 random bytes and waits for an HMAC.
    #[tokio::test]
    async fn legacy_client_is_rejected_at_once_with_a_clear_error() {
        let (mut old_client, mut hive_end) = tokio::io::duplex(4096);
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        old_client.write_all(&salt).await.unwrap();

        let started = Instant::now();
        let result = Handshake::new(PreSharedKey::generate(), false)
            .server_handshake(&mut hive_end)
            .await;
        assert!(started.elapsed() < Duration::from_secs(1), "must not wait");
        match result {
            Err(e @ VoltronError::LegacyPeer(_)) => {
                assert!(e.needs_operator());
                let msg = e.to_string();
                assert!(
                    msg.contains("an older SignalBench")
                        && msg.contains("1.8.7 and earlier")
                        && msg.contains("upgrade the peer"),
                    "{msg}"
                );
            }
            other => panic!("expected LegacyPeer, got {:?}", other.err()),
        }
        drop(hive_end);
        // Nothing was sent back that a 1.9.0 client could mistake for an HMAC.
        assert!(read_all(&mut old_client).await.is_empty());
    }

    /// The 1.9.0 hive reads 32 bytes as a salt and answers HMAC(psk, salt).
    #[tokio::test]
    async fn legacy_hive_is_rejected_at_once_with_a_clear_error() {
        let psk = PreSharedKey::generate();
        let old_psk = psk.clone();
        let (mut client_end, mut old_hive) = tokio::io::duplex(4096);
        let hive = tokio::spawn(async move {
            let mut salt = [0u8; 32];
            old_hive.read_exact(&mut salt).await.unwrap();
            let mut mac = HmacSha256::new_from_slice(old_psk.secret_bytes()).unwrap();
            mac.update(&salt);
            old_hive
                .write_all(&mac.finalize().into_bytes())
                .await
                .unwrap();
            read_all(&mut old_hive).await
        });

        let started = Instant::now();
        let result = Handshake::new(psk, false)
            .client_handshake(&mut client_end)
            .await;
        assert!(started.elapsed() < Duration::from_secs(1), "must not wait");
        match result {
            Err(e @ VoltronError::LegacyPeer(_)) => {
                assert!(e.needs_operator());
                let msg = e.to_string();
                assert!(
                    msg.contains("an older SignalBench")
                        && msg.contains("1.8.7 and earlier")
                        && msg.contains("upgrade the hive"),
                    "{msg}"
                );
            }
            other => panic!("expected LegacyPeer, got {:?}", other.err()),
        }
        drop(client_end);
        hive.await.unwrap();
    }

    #[tokio::test]
    async fn hive_rejects_another_protocol_version_and_says_which_it_speaks() {
        let (mut peer, mut hive_end) = tokio::io::duplex(4096);
        peer.write_all(&client_hello(VOLTRON_PROTOCOL_VERSION + 1))
            .await
            .unwrap();
        let result = Handshake::new(PreSharedKey::generate(), false)
            .server_handshake(&mut hive_end)
            .await;
        match result {
            Err(e @ VoltronError::VersionMismatch(_)) => {
                let msg = e.to_string();
                assert!(msg.contains("v3") && msg.contains("v2"), "{msg}");
            }
            other => panic!("expected VersionMismatch, got {:?}", other.err()),
        }
        drop(hive_end);
        assert_eq!(
            read_all(&mut peer).await,
            response_header(CODE_UNSUPPORTED_VERSION)
        );
    }

    #[tokio::test]
    async fn client_rejects_a_hive_on_another_protocol_version() {
        let (mut client_end, mut fake_hive) = tokio::io::duplex(4096);
        let hive = tokio::spawn(async move {
            let mut hello = [0u8; CLIENT_HELLO_LEN];
            fake_hive.read_exact(&mut hello).await.unwrap();
            let mut header = response_header(CODE_UNSUPPORTED_VERSION);
            header[8..10].copy_from_slice(&3u16.to_be_bytes());
            fake_hive.write_all(&header).await.unwrap();
        });
        let result = Handshake::new(PreSharedKey::generate(), false)
            .client_handshake(&mut client_end)
            .await;
        match result {
            Err(e @ VoltronError::VersionMismatch(_)) => {
                assert!(e.needs_operator());
                let msg = e.to_string();
                assert!(
                    msg.contains("hive speaks Voltron protocol v3") && msg.contains("v2"),
                    "{msg}"
                );
            }
            other => panic!("expected VersionMismatch, got {:?}", other.err()),
        }
        hive.await.unwrap();
    }

    #[tokio::test]
    async fn busy_reply_is_reported_as_transient() {
        let (mut client_end, mut fake_hive) = tokio::io::duplex(4096);
        fake_hive.write_all(&busy_reply()).await.unwrap();
        let result = Handshake::new(PreSharedKey::generate(), false)
            .client_handshake(&mut client_end)
            .await;
        match result {
            Err(e @ VoltronError::HiveBusy(_)) => assert!(!e.needs_operator()),
            other => panic!("expected HiveBusy, got {:?}", other.err()),
        }
    }

    #[test]
    fn only_key_and_version_errors_need_an_operator() {
        assert!(VoltronError::AuthenticationFailed(String::new()).needs_operator());
        assert!(VoltronError::VersionMismatch(String::new()).needs_operator());
        assert!(VoltronError::LegacyPeer(String::new()).needs_operator());
        assert!(!VoltronError::HiveBusy(String::new()).needs_operator());
        assert!(!VoltronError::Timeout(String::new()).needs_operator());
        let eof = VoltronError::Io(std::io::ErrorKind::UnexpectedEof.into());
        assert!(!eof.needs_operator());
    }

    /// The hive logs the release each client registers with, next to errors
    /// saying 1.9.0 and earlier cannot join; a v2 build must never report a
    /// release an operator would read as a v1 peer.
    #[test]
    fn this_build_reports_a_release_newer_than_every_v1_peer() {
        let version = env!("CARGO_PKG_VERSION");
        let parts: Vec<u64> = version
            .split(['.', '-', '+'])
            .take(3)
            .map(|p| p.parse().expect("numeric major.minor.patch"))
            .collect();
        assert!(
            (parts[0], parts[1], parts[2]) >= (1, 10, 0),
            "Voltron protocol v{} needs a release of 1.10.0 or later, not {}",
            VOLTRON_PROTOCOL_VERSION,
            version
        );
    }

    #[test]
    fn wire_sizes_match_the_documented_layout() {
        assert_eq!(CLIENT_HELLO_LEN, 42);
        assert_eq!(SERVER_HEADER_LEN, 11);
        assert_eq!(TRANSCRIPT_LEN, 85);
    }
}
