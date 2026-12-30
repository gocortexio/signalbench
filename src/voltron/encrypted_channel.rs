// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Framed ChaCha20-Poly1305 transport for the Voltron control channel.
//!
//! Wire format of one frame:
//!
//! ```text
//! len u32 BE || nonce[12] || ciphertext+tag
//! len   = 12 + ciphertext+tag length, at most MAX_FRAME_LEN
//! nonce = 0x00000000 || counter u64 BE
//! AAD   = the four len bytes
//! ```
//!
//! Each direction has its own key (derived in the handshake) and its own
//! counter, starting at 0. A `FrameSender` and a `FrameReceiver` are separate
//! types and neither is `Clone`, so a counter is owned by exactly one task.
//! The receiver accepts only the next counter in its direction: a replayed,
//! reordered or skipped frame is an error and the caller closes the
//! connection. A missing last frame is not detectable here (nothing follows
//! it); callers bound their waits instead (idle and reply deadlines).

use crate::voltron::VoltronError;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;

/// Largest value accepted in a frame's length field (nonce + ciphertext +
/// tag). Checked before anything is read into or allocated for the body.
/// Control messages are small: technique.run and execute_technique carry a
/// --params object (normally under 1 KB), technique.result a short error,
/// and clients.list about 110 bytes per hostname the hive has ever seen
/// (the map is not pruned), so 1 MiB holds roughly 9,500 hostnames. Nothing
/// over the limit is dropped silently: the hive answers a request whose
/// reply would not fit with a -32603 error, and refuses a technique.run
/// whose dispatch would not fit with -32602. 1 MiB matches the limit of the
/// older plaintext framing in protocol.rs.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Largest plaintext a sender accepts, so it never emits a frame the peer
/// must reject.
pub const MAX_PLAINTEXT_LEN: usize = MAX_FRAME_LEN - NONCE_SIZE - TAG_SIZE;

/// Keys for one end of a session, oriented to that end: `send_key` seals
/// what this end sends, `recv_key` opens what it receives.
pub struct SessionKeys {
    send_key: [u8; 32],
    recv_key: [u8; 32],
}

impl SessionKeys {
    pub(crate) fn new(send_key: [u8; 32], recv_key: [u8; 32]) -> Self {
        SessionKeys { send_key, recv_key }
    }

    /// Split into the sending and receiving halves of the channel.
    pub fn into_channel(self, debug: bool) -> (FrameSender, FrameReceiver) {
        let sender = FrameSender {
            cipher: ChaCha20Poly1305::new((&self.send_key).into()),
            next_counter: 0,
            debug,
        };
        let receiver = FrameReceiver {
            cipher: ChaCha20Poly1305::new((&self.recv_key).into()),
            next_counter: 0,
            debug,
        };
        if debug {
            log::debug!(" Encrypted channel initialised (one key per direction)");
        }
        (sender, receiver)
    }

    #[cfg(test)]
    pub(crate) fn send_key(&self) -> &[u8; 32] {
        &self.send_key
    }

    #[cfg(test)]
    pub(crate) fn recv_key(&self) -> &[u8; 32] {
        &self.recv_key
    }
}

/// Sending half: seals frames under this end's send key.
pub struct FrameSender {
    cipher: ChaCha20Poly1305,
    next_counter: u64,
    debug: bool,
}

/// Receiving half: opens frames under this end's receive key.
pub struct FrameReceiver {
    cipher: ChaCha20Poly1305,
    next_counter: u64,
    debug: bool,
}

impl FrameSender {
    /// Encrypt `plaintext` as the next frame and write it.
    pub async fn send<W>(&mut self, stream: &mut W, plaintext: &[u8]) -> Result<(), VoltronError>
    where
        W: AsyncWriteExt + Unpin,
    {
        if plaintext.len() > MAX_PLAINTEXT_LEN {
            return Err(VoltronError::MessageTooLarge(plaintext.len()));
        }

        let counter = self.next_counter;
        // The counter never wraps: a wrapped counter would reuse a nonce.
        self.next_counter = counter.checked_add(1).ok_or_else(|| {
            VoltronError::Protocol("Send counter exhausted; reconnect for new keys".to_string())
        })?;

        let nonce_bytes = counter_to_nonce(counter);
        let total_len = (NONCE_SIZE + plaintext.len() + TAG_SIZE) as u32;
        let header = total_len.to_be_bytes();

        let ciphertext = seal(&self.cipher, &header, &nonce_bytes, plaintext)?;

        if self.debug {
            log::debug!(
                " Sending frame: counter {}, {} plaintext bytes, {} on the wire",
                counter,
                plaintext.len(),
                4 + NONCE_SIZE + ciphertext.len()
            );
        }

        let mut frame = Vec::with_capacity(4 + NONCE_SIZE + ciphertext.len());
        frame.extend_from_slice(&header);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&ciphertext);
        stream.write_all(&frame).await.map_err(VoltronError::Io)?;
        stream.flush().await.map_err(VoltronError::Io)?;

        Ok(())
    }
}

impl FrameReceiver {
    /// Read, check and decrypt the next frame.
    pub async fn recv<R>(&mut self, stream: &mut R) -> Result<Vec<u8>, VoltronError>
    where
        R: AsyncReadExt + Unpin,
    {
        let mut header = [0u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .map_err(VoltronError::Io)?;
        let total_len = u32::from_be_bytes(header) as usize;

        // Bound the declared length before reading or allocating the body.
        if total_len > MAX_FRAME_LEN {
            return Err(VoltronError::MessageTooLarge(total_len));
        }
        if total_len < NONCE_SIZE + TAG_SIZE {
            return Err(VoltronError::Protocol(format!(
                "Invalid frame length: {} bytes (minimum {})",
                total_len,
                NONCE_SIZE + TAG_SIZE
            )));
        }

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        stream
            .read_exact(&mut nonce_bytes)
            .await
            .map_err(VoltronError::Io)?;

        let expected = self.next_counter;
        if nonce_bytes != counter_to_nonce(expected) {
            let (prefix, counter) = nonce_bytes.split_at(4);
            let received = u64::from_be_bytes(counter.try_into().expect("8 bytes"));
            return Err(VoltronError::Protocol(format!(
                "Out-of-sequence frame: counter {} (prefix {}), expected {}; \
                 replayed, reordered or skipped frames close the connection",
                received,
                hex::encode(prefix),
                expected
            )));
        }

        let mut ciphertext = vec![0u8; total_len - NONCE_SIZE];
        stream
            .read_exact(&mut ciphertext)
            .await
            .map_err(VoltronError::Io)?;

        let plaintext = open(&self.cipher, &header, &nonce_bytes, &ciphertext).ok_or_else(|| {
            VoltronError::Protocol(format!(
                "Frame {} failed authentication (tampered, replayed or wrong key)",
                expected
            ))
        })?;

        // Only an authenticated frame advances the counter.
        self.next_counter = expected.checked_add(1).ok_or_else(|| {
            VoltronError::Protocol("Receive counter exhausted; reconnect for new keys".to_string())
        })?;

        if self.debug {
            log::debug!(
                " Received frame: counter {}, {} plaintext bytes",
                expected,
                plaintext.len()
            );
        }

        Ok(plaintext)
    }
}

/// Encrypt one frame's body; the frame's length header is the associated data.
fn seal(
    cipher: &ChaCha20Poly1305,
    header: &[u8; 4],
    nonce: &[u8; NONCE_SIZE],
    plaintext: &[u8],
) -> Result<Vec<u8>, VoltronError> {
    let payload = Payload {
        msg: plaintext,
        aad: header,
    };
    cipher
        .encrypt(&Nonce::from(*nonce), payload)
        .map_err(|e| VoltronError::Protocol(format!("Encryption failed: {}", e)))
}

/// Decrypt one frame's body under its length header; None if it does not
/// authenticate.
fn open(
    cipher: &ChaCha20Poly1305,
    header: &[u8; 4],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let payload = Payload {
        msg: ciphertext,
        aad: header,
    };
    cipher.decrypt(&Nonce::from(*nonce), payload).ok()
}

/// Nonce for a counter: four zero bytes, then the counter big-endian.
fn counter_to_nonce(counter: u64) -> [u8; NONCE_SIZE] {
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    nonce_bytes[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pair(key_a: [u8; 32], key_b: [u8; 32]) -> (SessionKeys, SessionKeys) {
        (SessionKeys::new(key_a, key_b), SessionKeys::new(key_b, key_a))
    }

    /// Seal `messages` with a fresh sender and return each frame separately.
    async fn frames(keys: SessionKeys, messages: &[&[u8]]) -> Vec<Vec<u8>> {
        let (mut sender, _) = keys.into_channel(false);
        let mut out = Vec::new();
        for msg in messages {
            let mut buf = Vec::new();
            sender.send(&mut buf, msg).await.unwrap();
            out.push(buf);
        }
        out
    }

    #[tokio::test]
    async fn frames_round_trip_in_order() {
        let (a, b) = pair([1u8; 32], [2u8; 32]);
        let (mut tx, _) = a.into_channel(false);
        let (_, mut rx) = b.into_channel(false);

        let messages: [&[u8]; 3] = [b"Message 1", b"Message 2 is longer", b"3"];
        let mut wire = Vec::new();
        for msg in messages {
            tx.send(&mut wire, msg).await.unwrap();
        }
        let mut cursor = std::io::Cursor::new(wire);
        for expected in messages {
            assert_eq!(rx.recv(&mut cursor).await.unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn replayed_frame_is_rejected() {
        let (a, b) = pair([3u8; 32], [4u8; 32]);
        let f = frames(a, &[b"first", b"second"]).await;
        let (_, mut rx) = b.into_channel(false);

        let wire = [f[0].clone(), f[1].clone(), f[1].clone()].concat();
        let mut cursor = std::io::Cursor::new(wire);
        assert_eq!(rx.recv(&mut cursor).await.unwrap(), b"first");
        assert_eq!(rx.recv(&mut cursor).await.unwrap(), b"second");
        let err = rx.recv(&mut cursor).await.unwrap_err();
        assert!(
            err.to_string().contains("Out-of-sequence frame: counter 1"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn replayed_first_frame_is_rejected() {
        let (a, b) = pair([3u8; 32], [4u8; 32]);
        let f = frames(a, &[b"first"]).await;
        let (_, mut rx) = b.into_channel(false);

        let wire = [f[0].clone(), f[0].clone()].concat();
        let mut cursor = std::io::Cursor::new(wire);
        assert_eq!(rx.recv(&mut cursor).await.unwrap(), b"first");
        assert!(rx.recv(&mut cursor).await.is_err());
    }

    #[tokio::test]
    async fn reordered_frames_are_rejected() {
        let (a, b) = pair([5u8; 32], [6u8; 32]);
        let f = frames(a, &[b"zero", b"one", b"two"]).await;
        let (_, mut rx) = b.into_channel(false);

        let wire = [f[0].clone(), f[2].clone(), f[1].clone()].concat();
        let mut cursor = std::io::Cursor::new(wire);
        assert_eq!(rx.recv(&mut cursor).await.unwrap(), b"zero");
        let err = rx.recv(&mut cursor).await.unwrap_err();
        assert!(
            err.to_string().contains("counter 2") && err.to_string().contains("expected 1"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn skipped_frame_is_rejected() {
        let (a, b) = pair([7u8; 32], [8u8; 32]);
        let f = frames(a, &[b"zero", b"one"]).await;
        let (_, mut rx) = b.into_channel(false);

        let mut cursor = std::io::Cursor::new(f[1].clone());
        assert!(rx.recv(&mut cursor).await.is_err());
    }

    #[tokio::test]
    async fn replayed_frame_with_rewritten_nonce_fails_authentication() {
        // Rewriting the wire counter of a replayed frame to the expected value
        // gets past the sequence check, but the ciphertext was sealed under
        // the original nonce, so AEAD rejects it.
        let (a, b) = pair([9u8; 32], [10u8; 32]);
        let f = frames(a, &[b"run technique"]).await;
        let (_, mut rx) = b.into_channel(false);

        let mut replay = f[0].clone();
        replay[4 + 4..4 + 12].copy_from_slice(&1u64.to_be_bytes());
        let wire = [f[0].clone(), replay].concat();
        let mut cursor = std::io::Cursor::new(wire);
        rx.recv(&mut cursor).await.unwrap();
        let err = rx.recv(&mut cursor).await.unwrap_err();
        assert!(err.to_string().contains("failed authentication"), "{err}");
    }

    #[tokio::test]
    async fn truncated_frame_with_a_matching_length_fails_authentication() {
        // Shrinking len moves the tag boundary, so this fails whether or not
        // the header is bound as associated data (that is pinned below).
        let (a, b) = pair([11u8; 32], [12u8; 32]);
        let mut f = frames(a, &[b"abcdef"]).await.remove(0);
        f.pop();
        let len = u32::from_be_bytes(f[0..4].try_into().unwrap()) - 1;
        f[0..4].copy_from_slice(&len.to_be_bytes());
        let (_, mut rx) = b.into_channel(false);
        let mut cursor = std::io::Cursor::new(f);
        assert!(rx.recv(&mut cursor).await.is_err());
    }

    #[test]
    fn length_header_is_bound_as_associated_data() {
        // recv cannot show this: any other length reads a different body and
        // tag. Open the same nonce and ciphertext under the true header and
        // under another one.
        let cipher = ChaCha20Poly1305::new((&[24u8; 32]).into());
        let nonce = counter_to_nonce(0);
        let header = ((NONCE_SIZE + 6 + TAG_SIZE) as u32).to_be_bytes();
        let ciphertext = seal(&cipher, &header, &nonce, b"abcdef").unwrap();
        assert_eq!(
            open(&cipher, &header, &nonce, &ciphertext).as_deref(),
            Some(&b"abcdef"[..])
        );
        let other = ((NONCE_SIZE + 7 + TAG_SIZE) as u32).to_be_bytes();
        assert!(open(&cipher, &other, &nonce, &ciphertext).is_none());
    }

    #[tokio::test]
    async fn oversize_declared_length_is_rejected_before_the_body_is_read() {
        // The peer declares 4 GiB and then sends nothing more, keeping the
        // stream open. If the receiver allocated and read the declared body
        // it would wait here; it must fail at once instead.
        let (_, b) = pair([13u8; 32], [14u8; 32]);
        let (_, mut rx) = b.into_channel(false);
        let (mut peer, mut local) = tokio::io::duplex(64);
        peer.write_all(&u32::MAX.to_be_bytes()).await.unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), rx.recv(&mut local))
            .await
            .expect("oversize length must be rejected without reading the body");
        assert!(matches!(
            result,
            Err(VoltronError::MessageTooLarge(n)) if n == u32::MAX as usize
        ));
        drop(peer);
    }

    #[tokio::test]
    async fn length_one_over_the_cap_is_rejected() {
        let (_, b) = pair([15u8; 32], [16u8; 32]);
        let (_, mut rx) = b.into_channel(false);
        let (mut peer, mut local) = tokio::io::duplex(64);
        peer.write_all(&((MAX_FRAME_LEN + 1) as u32).to_be_bytes())
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), rx.recv(&mut local))
            .await
            .unwrap();
        assert!(matches!(result, Err(VoltronError::MessageTooLarge(_))));
    }

    #[tokio::test]
    async fn largest_allowed_plaintext_round_trips() {
        let (a, b) = pair([17u8; 32], [18u8; 32]);
        let (mut tx, _) = a.into_channel(false);
        let (_, mut rx) = b.into_channel(false);
        let big = vec![0x5au8; MAX_PLAINTEXT_LEN];
        let mut wire = Vec::new();
        tx.send(&mut wire, &big).await.unwrap();
        assert_eq!(wire.len(), 4 + MAX_FRAME_LEN);
        let mut cursor = std::io::Cursor::new(wire);
        assert_eq!(rx.recv(&mut cursor).await.unwrap(), big);
    }

    #[tokio::test]
    async fn sender_refuses_plaintext_over_the_cap() {
        let (a, _) = pair([19u8; 32], [20u8; 32]);
        let (mut tx, _) = a.into_channel(false);
        let mut wire = Vec::new();
        let result = tx.send(&mut wire, &vec![0u8; MAX_PLAINTEXT_LEN + 1]).await;
        assert!(matches!(result, Err(VoltronError::MessageTooLarge(_))));
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn undersize_length_is_rejected() {
        let (_, b) = pair([21u8; 32], [22u8; 32]);
        let (_, mut rx) = b.into_channel(false);
        let mut cursor = std::io::Cursor::new(((NONCE_SIZE + TAG_SIZE - 1) as u32).to_be_bytes());
        assert!(matches!(
            rx.recv(&mut cursor).await,
            Err(VoltronError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn wrong_key_fails() {
        let (a, _) = pair([1u8; 32], [2u8; 32]);
        let (_, c) = pair([3u8; 32], [4u8; 32]);
        let f = frames(a, &[b"Secret message"]).await;
        let (_, mut rx) = c.into_channel(false);
        let mut cursor = std::io::Cursor::new(f[0].clone());
        assert!(rx.recv(&mut cursor).await.is_err());
    }

    #[test]
    fn nonce_is_zero_prefix_then_counter() {
        assert_eq!(counter_to_nonce(0), [0u8; 12]);
        assert_eq!(counter_to_nonce(1)[11], 1);
        assert_eq!(&counter_to_nonce(u64::MAX)[..4], &[0u8; 4]);
        assert_ne!(counter_to_nonce(1), counter_to_nonce(2));
    }
}
