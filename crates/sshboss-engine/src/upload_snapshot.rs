//! Bounded immutable upload capture, not a filesystem point-in-time snapshot.
//!
//! A capture's identity describes exactly the bytes read. Concurrent edits while
//! reading may produce a mixed sequence; this API does not establish identity of
//! the original pathname or authorize source deletion. No path or writable byte
//! handle is exposed. GUI resume must not be enabled merely because this exists.
use std::io::{self, Read};
use sshboss_crypto::digests::sha256_hex;
use zeroize::Zeroizing;

/// Deliberate initial memory bound; callers cannot opt into unbounded capture.
pub const MAX_UPLOAD_CAPTURE_BYTES: u64 = 16 * 1024 * 1024;

const CAPTURE_DOMAIN: &[u8] = b"SSHBoss upload capture v1\n";
// Allow bounded vault framing overhead, not arbitrarily large input records.
const MAX_SEALED_CAPTURE_BYTES: u64 = MAX_UPLOAD_CAPTURE_BYTES + 64 * 1024;

fn validate_binding(value: &str) -> Result<(), String> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("Upload capture requires a canonical operation SHA-256 identity.".into());
    }
    Ok(())
}

pub struct UploadSnapshot {
    bytes: Zeroizing<Vec<u8>>,
    sha256: String,
}

impl UploadSnapshot {
    /// Capture through EOF, enforcing the caller's bound during reading.
    /// Cancellation is checked before each read and once more before success.
    /// A blocked synchronous read itself cannot be interrupted by this callback.
    /// On any failure, captured bytes and the scratch buffer are zeroized.
    pub fn capture(
        source: &mut impl Read,
        max_bytes: u64,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<Self> {
        if max_bytes > MAX_UPLOAD_CAPTURE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Upload capture exceeds the supported memory bound."));
        }
        // Reserve once so growth cannot leave earlier plaintext allocations
        // behind when Vec reallocates. The hard cap bounds this reservation.
        let mut bytes = Zeroizing::new(Vec::with_capacity(max_bytes as usize));
        let mut buffer = Zeroizing::new([0u8; 64 * 1024]);
        loop {
            if cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Upload capture cancelled."));
            }
            // Read at most one byte beyond the limit, without overflowing u64
            // or retaining that byte in the completed snapshot.
            let capacity = ((max_bytes - bytes.len() as u64) + 1).min(buffer.len() as u64) as usize;
            let count = match source.read(&mut buffer[..capacity]) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if count == 0 { break; }
            if bytes.len() as u64 + count as u64 > max_bytes {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Upload source exceeds the capture limit."));
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        if cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Upload capture cancelled."));
        }
        let sha256 = sha256_hex(&bytes);
        Ok(Self { bytes, sha256 })
    }

    /// Encode captured bytes for an authenticated vault. `operation_sha256`
    /// must be an independently retained hash of canonical operation identity
    /// (account/endpoint, destination, binary mode and publication condition).
    /// A digest supplied by the record being restored is not an identity check.
    /// No plaintext fallback or file publication is performed here.
    pub fn seal(
        &self,
        operation_sha256: &str,
        vault: &dyn sshboss_platform::SecretVault,
    ) -> Result<Vec<u8>, String> {
        validate_binding(operation_sha256)?;
        if !vault.protects_session_store() {
            return Err("Upload capture recovery requires an authenticated password vault.".into());
        }
        let mut plaintext = Zeroizing::new(Vec::with_capacity(CAPTURE_DOMAIN.len() + 64 + 8 + 64 + self.bytes.len()));
        plaintext.extend_from_slice(CAPTURE_DOMAIN);
        plaintext.extend_from_slice(operation_sha256.as_bytes());
        plaintext.extend_from_slice(&self.len().to_be_bytes());
        plaintext.extend_from_slice(self.sha256.as_bytes());
        plaintext.extend_from_slice(&self.bytes);
        let sealed = vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
        if sealed.is_empty() || sealed.len() as u64 > MAX_SEALED_CAPTURE_BYTES {
            return Err("Invalid encrypted upload capture size.".into());
        }
        Ok(sealed)
    }

    /// Restore only a matching authenticated capture. The vault must bound its
    /// own decryption allocations; this API bounds ciphertext before opening it
    /// and plaintext immediately after opening it. No checkpoint is adopted and
    /// no mutation is authorized solely by successfully restoring bytes.
    pub fn restore(
        sealed: &[u8],
        operation_sha256: &str,
        vault: &dyn sshboss_platform::SecretVault,
    ) -> Result<Self, String> {
        validate_binding(operation_sha256)?;
        if !vault.protects_session_store() {
            return Err("Upload capture recovery requires an authenticated password vault.".into());
        }
        if sealed.is_empty() || sealed.len() as u64 > MAX_SEALED_CAPTURE_BYTES {
            return Err("Invalid encrypted upload capture size.".into());
        }
        let plaintext = vault.open_session_store(sealed).map_err(|e| e.to_string())?;
        let header_len = CAPTURE_DOMAIN.len() + 64 + 8 + 64;
        if plaintext.len() < header_len || plaintext.len() as u64 > header_len as u64 + MAX_UPLOAD_CAPTURE_BYTES {
            return Err("Invalid upload capture record size.".into());
        }
        if !plaintext.starts_with(CAPTURE_DOMAIN) {
            return Err("Invalid upload capture record domain.".into());
        }
        let binding_end = CAPTURE_DOMAIN.len() + 64;
        if &plaintext[CAPTURE_DOMAIN.len()..binding_end] != operation_sha256.as_bytes() {
            return Err("Upload capture belongs to another operation.".into());
        }
        let mut size_bytes = [0u8; 8];
        size_bytes.copy_from_slice(&plaintext[binding_end..binding_end + 8]);
        let size = u64::from_be_bytes(size_bytes);
        let bytes = &plaintext[header_len..];
        let digest = sha256_hex(bytes);
        if size != bytes.len() as u64
            || &plaintext[binding_end + 8..header_len] != digest.as_bytes()
        {
            return Err("Upload capture length or content identity mismatch.".into());
        }
        Ok(Self { bytes: Zeroizing::new(bytes.to_vec()), sha256: digest })
    }

    pub fn len(&self) -> u64 { self.bytes.len() as u64 }
    pub fn is_empty(&self) -> bool { self.bytes.is_empty() }
    pub fn sha256(&self) -> &str { &self.sha256 }
    /// Each retry starts at byte zero of the identical captured sequence.
    pub fn reader(&self) -> io::Cursor<&[u8]> { io::Cursor::new(self.bytes.as_slice()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use sshboss_platform::SecretVault;

    #[test]
    fn capture_is_independent_of_later_source_edits_and_retry_positions() {
        let mut source = b"original bytes".to_vec();
        let snapshot = UploadSnapshot::capture(&mut source.as_slice(), 100, || false).unwrap();
        source.fill(b'x');
        let mut first = snapshot.reader();
        let mut prefix = [0u8; 3];
        first.read_exact(&mut prefix).unwrap();
        let mut retry = Vec::new();
        snapshot.reader().read_to_end(&mut retry).unwrap();
        assert_eq!(retry, b"original bytes");
        assert_eq!(snapshot.len(), 14);
        assert_eq!(snapshot.sha256(), sha256_hex(b"original bytes"));
    }

    #[test]
    fn empty_exact_limit_and_overflow_have_distinct_outcomes() {
        assert!(UploadSnapshot::capture(&mut &b""[..], 0, || false).unwrap().is_empty());
        assert!(UploadSnapshot::capture(&mut &b"x"[..], 0, || false).is_err());
        assert_eq!(UploadSnapshot::capture(&mut &b"abc"[..], 3, || false).unwrap().len(), 3);
        assert!(UploadSnapshot::capture(&mut &b"abcd"[..], 3, || false).is_err());
        assert!(UploadSnapshot::capture(&mut &b""[..], MAX_UPLOAD_CAPTURE_BYTES + 1, || false).is_err());
    }

    #[test]
    fn cancellation_before_read_and_after_eof_refuses_capture() {
        assert!(UploadSnapshot::capture(&mut &b"abc"[..], 3, || true).is_err());
        let calls = Cell::new(0);
        let result = UploadSnapshot::capture(&mut &b"abc"[..], 3, || {
            calls.set(calls.get() + 1);
            calls.get() >= 3
        });
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    }

    struct TestVault;
    impl sshboss_platform::SecretVault for TestVault {
        fn load_master_key(&self, _: &std::path::Path) -> Result<Option<Zeroizing<[u8; 32]>>, sshboss_platform::PlatformError> { Ok(Some(Zeroizing::new([7; 32]))) }
        fn load_or_create_master_key(&self, _: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> { Ok(Zeroizing::new([7; 32])) }
        fn protects_session_store(&self) -> bool { true }
        fn seal_session_store(&self, bytes: &[u8]) -> Result<Vec<u8>, sshboss_platform::PlatformError> {
            sshboss_platform::password_vault::seal_blob_with_master_key(bytes, &[7; 32])
        }
        fn open_session_store(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, sshboss_platform::PlatformError> {
            sshboss_platform::password_vault::open_blob_with_master_key(bytes, &[7; 32])
        }
    }

    #[test]
    fn encrypted_capture_roundtrips_only_for_the_original_operation() {
        let snapshot = UploadSnapshot::capture(&mut &b"private captured bytes"[..], 100, || false).unwrap();
        let binding = sha256_hex(b"fixture operation identity");
        let sealed = snapshot.seal(&binding, &TestVault).unwrap();
        let restored = UploadSnapshot::restore(&sealed, &binding, &TestVault).unwrap();
        assert_eq!(restored.sha256(), snapshot.sha256());
        assert_eq!(restored.reader().into_inner(), snapshot.reader().into_inner());
        assert!(UploadSnapshot::restore(&sealed, &sha256_hex(b"different operation"), &TestVault).is_err());
        assert!(UploadSnapshot::restore(&sealed, "not a digest", &TestVault).is_err());
        assert!(snapshot.seal("not a digest", &TestVault).is_err());
        let mut changed = sealed.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(UploadSnapshot::restore(&changed, &binding, &TestVault).is_err());
        assert!(UploadSnapshot::restore(&sealed[..sealed.len() - 1], &binding, &TestVault).is_err());
    }

    #[test]
    fn authenticated_but_malformed_capture_records_are_refused() {
        let binding = sha256_hex(b"fixture operation identity");
        let snapshot = UploadSnapshot::capture(&mut &b"abc"[..], 3, || false).unwrap();
        let sealed = snapshot.seal(&binding, &TestVault).unwrap();
        let original = TestVault.open_session_store(&sealed).unwrap();
        for offset in [0, CAPTURE_DOMAIN.len() + 64, original.len() - 1] {
            let mut malformed = original.clone();
            malformed[offset] ^= 1;
            let sealed = TestVault.seal_session_store(&malformed).unwrap();
            assert!(UploadSnapshot::restore(&sealed, &binding, &TestVault).is_err());
        }
        let sealed = TestVault.seal_session_store(b"short authenticated record").unwrap();
        assert!(UploadSnapshot::restore(&sealed, &binding, &TestVault).is_err());
        assert!(UploadSnapshot::restore(&[], &binding, &TestVault).is_err());
        assert!(UploadSnapshot::restore(&vec![0; MAX_SEALED_CAPTURE_BYTES as usize + 1], &binding, &TestVault).is_err());
    }

    #[test]
    fn plaintext_and_locked_vault_paths_have_no_fallback() {
        struct RefusingVault(bool);
        impl sshboss_platform::SecretVault for RefusingVault {
            fn load_master_key(&self, _: &std::path::Path) -> Result<Option<Zeroizing<[u8; 32]>>, sshboss_platform::PlatformError> { Ok(None) }
            fn load_or_create_master_key(&self, _: &std::path::Path) -> Result<Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> { Err(sshboss_platform::PlatformError::SecretVault("locked fixture".into())) }
            fn protects_session_store(&self) -> bool { self.0 }
            // Default seal/open methods refuse: never substitute plaintext.
        }
        let snapshot = UploadSnapshot::capture(&mut &b"abc"[..], 3, || false).unwrap();
        let binding = sha256_hex(b"fixture operation identity");
        let sealed = snapshot.seal(&binding, &TestVault).unwrap();
        for protected in [false, true] {
            assert!(snapshot.seal(&binding, &RefusingVault(protected)).is_err());
            assert!(UploadSnapshot::restore(&sealed, &binding, &RefusingVault(protected)).is_err());
        }
    }

    #[test]
    fn read_failure_does_not_return_partial_capture() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::Other, "fixture read failure"))
            }
        }
        assert!(UploadSnapshot::capture(&mut Failing, 10, || false).is_err());
    }
}
