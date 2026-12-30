// SPDX-FileCopyrightText: GoCortexIO
// SPDX-License-Identifier: AGPL-3.0-or-later

use crate::safety::workdir::{file_has_access_acl, resolve_parent};
use crate::voltron::{trust, VoltronError};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Most bytes of a key file read (a key is 64 hex digits).
const MAX_KEY_FILE: u64 = 64 << 10;

/// Pre-shared key for Voltron Mode encryption
/// Uses 32-byte (256-bit) symmetric key for ChaCha20-Poly1305
#[derive(Clone)]
pub struct PreSharedKey {
    secret: [u8; 32],
}

impl PreSharedKey {
    /// Generate a new random pre-shared key
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);

        PreSharedKey { secret }
    }

    /// Load pre-shared key from hex-encoded file.  One that another user can
    /// change is refused; one that others can read is loaded, with a warning:
    /// they can run any technique on every endpoint.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, VoltronError> {
        let shown = path.as_ref().display();
        // Without waiting: a pipe nobody writes to would hold the run for ever.
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path.as_ref())
            .map_err(VoltronError::Io)?;
        // The open file's own metadata: what is read is what was checked.  A
        // pipe has an owner too: that of `--psk <(...)` is the caller's, 0600,
        // and one another user made where the key was expected is theirs.
        let meta = file.metadata().map_err(VoltronError::Io)?;
        if let Some(why) = trust::file_risk(&meta, || file_has_access_acl(&file)) {
            return Err(VoltronError::InvalidKeyFile(format!(
                "{shown} refused: {why}. Whoever has the key can run any technique on every endpoint: make a new \
                 one with `signalbench voltron keygen` if anyone else may have read it, then \
                 `chown $(id -u) {shown} && chmod 600 {shown}`"
            )));
        }
        if meta.is_file() && trust::others_can_read(&meta, || file_has_access_acl(&file)) {
            log::warn!(
                " The key file {shown} can be read by other users of this host (mode {:o}): any of them can run \
                 any technique on every endpoint, as root where its client is root. Run: chmod 600 {shown}",
                meta.mode() & 0o7777
            );
        }
        if !crate::config::pipe_ready(&file).map_err(VoltronError::Io)? {
            return Err(VoltronError::InvalidKeyFile(format!("{shown} is a pipe nobody wrote to")));
        }
        let mut content = String::new();
        file.take(MAX_KEY_FILE).read_to_string(&mut content).map_err(VoltronError::Io)?;

        // Remove whitespace and newlines
        let hex_str = content.trim().replace("\n", "").replace(" ", "");

        // Decode hex string
        let bytes = hex::decode(&hex_str)
            .map_err(|e| VoltronError::Protocol(format!("Invalid hex in PSK file: {}", e)))?;

        if bytes.len() != 32 {
            return Err(VoltronError::Protocol(format!(
                "PSK must be exactly 32 bytes, got {}",
                bytes.len()
            )));
        }

        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes);

        Ok(PreSharedKey { secret })
    }

    /// Save pre-shared key to hex-encoded file: a new file, the caller's and
    /// owner-only (0600) from its creation, renamed over whatever has the
    /// name -- a file another user made there first would stay theirs.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<(), VoltronError> {
        let refused = |why: String| VoltronError::InvalidKeyFile(format!("{} not written: {why}", path.as_ref().display()));
        let path = resolve_parent(path.as_ref()).map_err(refused)?;
        let dir = path.parent().unwrap_or(Path::new("/"));
        // In a sticky directory (/tmp) nobody else can replace the file.
        trust::only_ours(dir, true).map_err(refused)?;
        // Made with O_EXCL, mode 0600; gone if anything below fails.
        let mut file = tempfile::NamedTempFile::new_in(dir).map_err(VoltronError::Io)?;
        file.write_all(hex::encode(self.secret).as_bytes()).map_err(VoltronError::Io)?;
        file.persist(&path).map_err(|e| VoltronError::Io(e.error))?;
        Ok(())
    }

    /// Get the raw secret bytes (for cryptographic operations)
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Compute SHA-256 fingerprint of the PSK for verification/display
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.secret);
        let result = hasher.finalize();
        hex::encode(result)
    }

    /// Verify that two PSKs match by comparing fingerprints
    #[allow(dead_code)]
    pub fn matches(&self, other: &PreSharedKey) -> bool {
        self.secret == other.secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_generate_psk() {
        let psk1 = PreSharedKey::generate();
        let psk2 = PreSharedKey::generate();

        // Two random PSKs should be different
        assert!(!psk1.matches(&psk2));
    }

    #[test]
    fn test_save_and_load() {
        let psk = PreSharedKey::generate();
        let temp_file = NamedTempFile::new().unwrap();

        // Save PSK
        psk.save_to_file(temp_file.path()).unwrap();

        // Load PSK
        let loaded_psk = PreSharedKey::load_from_file(temp_file.path()).unwrap();

        // Should match
        assert!(psk.matches(&loaded_psk));
    }

    #[test]
    fn the_key_file_is_owner_only_new_or_not() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("new.psk");
        PreSharedKey::generate().save_to_file(&new).unwrap();
        assert_eq!(mode(&new), 0o600);
        let old = dir.path().join("old.psk");
        fs::write(&old, "x".repeat(200)).unwrap();
        fs::set_permissions(&old, fs::Permissions::from_mode(0o644)).unwrap();
        PreSharedKey::generate().save_to_file(&old).unwrap();
        assert_eq!(mode(&old), 0o600);
        assert_eq!(fs::read_to_string(&old).unwrap().len(), 64);
    }

    #[test]
    fn a_key_file_somebody_made_first_is_replaced_never_written_into() {
        // Whoever made it still has it open (or owns it): the key must go to
        // a new file.  A directory others could swap it in is refused.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("voltron.key");
        fs::write(&path, "").unwrap();
        let mut theirs = fs::File::open(&path).unwrap();
        PreSharedKey::generate().save_to_file(&path).unwrap();
        let mut read = String::new();
        theirs.read_to_string(&mut read).unwrap();
        assert_eq!(read, "", "the key was written into a file that was there");
        assert_eq!(fs::read_to_string(&path).unwrap().len(), 64);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1, "something was left beside the key");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        let e = PreSharedKey::generate().save_to_file(&path).unwrap_err().to_string();
        assert!(e.contains("not written: another user can change what is in"), "{e}");
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o1777)).unwrap();
        PreSharedKey::generate().save_to_file(&path).unwrap();
    }

    #[test]
    fn a_key_others_can_change_is_refused_and_one_they_can_read_is_loaded() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("voltron.key");
        PreSharedKey::generate().save_to_file(&path).unwrap();
        for (mode, taken) in [(0o600, true), (0o644, true), (0o666, false), (0o602, false)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let loaded = PreSharedKey::load_from_file(&path);
            assert_eq!(loaded.is_ok(), taken, "mode {mode:o}");
            if let Err(e) = loaded {
                assert!(e.to_string().contains("others may write to it") && e.to_string().contains("chmod 600"), "{e}");
            }
        }
    }

    /// rc3 C-6: a pipe was taken for the caller's whoever had made it, and one
    /// nobody writes to held the client for ever.
    #[test]
    fn a_pipe_others_can_write_to_is_refused_and_the_callers_own_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = (dir.path().join("voltron.key"), PreSharedKey::generate());
        let name = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a path that lives through the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let mode = |m| fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(m)).unwrap();
        mode(0o666);
        // nobody has it open: refused at once, not waited for
        let e = PreSharedKey::load_from_file(&path).err().expect("a pipe anyone can write to").to_string();
        assert!(e.contains("others may write to it"), "{e}");
        mode(0o600);
        let (to, hex) = (path.clone(), hex::encode(key.secret_bytes()));
        let writer = std::thread::spawn(move || fs::write(to, hex).unwrap());
        assert!(PreSharedKey::load_from_file(&path).unwrap().matches(&key));
        writer.join().unwrap();
    }

    #[test]
    fn test_fingerprint() {
        let psk = PreSharedKey::generate();
        let fp1 = psk.fingerprint();
        let fp2 = psk.fingerprint();

        // Fingerprint should be deterministic
        assert_eq!(fp1, fp2);

        // Should be 64 hex characters (32 bytes * 2)
        assert_eq!(fp1.len(), 64);
    }

    #[test]
    fn test_invalid_hex() {
        let temp_file = NamedTempFile::new().unwrap();
        fs::write(temp_file.path(), "not_valid_hex").unwrap();

        let result = PreSharedKey::load_from_file(temp_file.path());
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_length() {
        let temp_file = NamedTempFile::new().unwrap();
        // Only 16 bytes instead of 32
        let short_hex = hex::encode(&[0u8; 16]);
        fs::write(temp_file.path(), short_hex).unwrap();

        let result = PreSharedKey::load_from_file(temp_file.path());
        assert!(result.is_err());
    }
}
