//! Durable capture/publication state, not a queue or remote reconciliation API.
//!
//! Callers supply an existing trusted app-private directory whose creation is
//! already durable, and an independently retained canonical operation digest.
//! Stable lock files must never be unlinked while any process may use this
//! directory. Old/noncooperating clients and same-account directory replacement
//! are outside the cooperative ownership guarantee. No cleanup or source delete.
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use fs2::FileExt;
use linscp_platform::SecretVault;
use zeroize::Zeroizing;
use crate::upload_snapshot::{UploadSnapshot, MAX_UPLOAD_CAPTURE_BYTES};

const DOMAIN: &[u8] = b"LinSCP upload operation v1\n";
const MAX_RECORD_BYTES: u64 = MAX_UPLOAD_CAPTURE_BYTES + 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationState {
    Prepared,
    Publishing,
    Published,
    /// Includes recovered Publishing: a crash cannot establish remote outcome.
    Unknown,
}

pub struct UploadOperation {
    path: PathBuf,
    identity: String,
    vault: Arc<dyn SecretVault>,
    _lease: File,
    sealed_capture: Vec<u8>,
    snapshot: UploadSnapshot,
    state: PublicationState,
    poisoned: bool,
}

fn lease(root: &Path, identity: &str) -> Result<(PathBuf, File), String> {
    if identity.len() != 64 || !identity.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("Invalid upload operation identity.".into());
    }
    let metadata = std::fs::symlink_metadata(root).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_dir() {
        return Err("Upload operation root must be a trusted private directory.".into());
    }
    let lock_path = root.join(format!("{identity}.lock"));
    let lock = match linscp_platform::create_private_file(&lock_path) {
        Ok(file) => file,
        Err(linscp_platform::PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists =>
            linscp_platform::open_private_file_no_follow(&lock_path).map_err(|e| e.to_string())?,
        Err(error) => return Err(error.to_string()),
    };
    lock.try_lock_exclusive().map_err(|_| "Upload operation is owned by another attempt.".to_string())?;
    Ok((root.join(format!("{identity}.upload")), lock))
}

impl UploadOperation {
    /// Create exactly once among cooperating writers. Existing records (even
    /// corrupt or dangling entries) are never replaced by creation.
    pub fn create(root: &Path, identity: &str, snapshot: UploadSnapshot, vault: Arc<dyn SecretVault>) -> Result<Self, String> {
        let (path, lock) = lease(root, identity)?;
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
            Err(error) => return Err(error.to_string()),
            Ok(_) => return Err("Upload operation already exists; recover it instead.".into()),
        }
        let sealed_capture = snapshot.seal(identity, vault.as_ref())?;
        let mut operation = Self { path, identity: identity.into(), vault, _lease: lock,
            sealed_capture, snapshot, state: PublicationState::Prepared, poisoned: false };
        operation.persist(PublicationState::Prepared)?;
        Ok(operation)
    }

    pub fn open(root: &Path, identity: &str, vault: Arc<dyn SecretVault>) -> Result<Self, String> {
        let (path, lock) = lease(root, identity)?;
        if !vault.protects_session_store() { return Err("Upload operation requires an authenticated vault.".into()); }
        let input = linscp_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?;
        let mut sealed = Vec::new();
        input.take(MAX_RECORD_BYTES + 1).read_to_end(&mut sealed).map_err(|e| e.to_string())?;
        if sealed.is_empty() || sealed.len() as u64 > MAX_RECORD_BYTES { return Err("Invalid upload operation size.".into()); }
        let plaintext = vault.open_session_store(&sealed).map_err(|e| e.to_string())?;
        let header = DOMAIN.len() + 64 + 1;
        if plaintext.len() <= header || plaintext.len() as u64 > MAX_RECORD_BYTES
            || !plaintext.starts_with(DOMAIN)
            || &plaintext[DOMAIN.len()..DOMAIN.len() + 64] != identity.as_bytes()
        { return Err("Invalid upload operation record or identity.".into()); }
        let state = match plaintext[header - 1] {
            0 => PublicationState::Prepared,
            1 | 3 => PublicationState::Unknown,
            2 => PublicationState::Published,
            _ => return Err("Invalid upload publication state.".into()),
        };
        let sealed_capture = plaintext[header..].to_vec();
        let snapshot = UploadSnapshot::restore(&sealed_capture, identity, vault.as_ref())?;
        Ok(Self { path, identity: identity.into(), vault, _lease: lock,
            sealed_capture, snapshot, state, poisoned: false })
    }

    pub fn state(&self) -> PublicationState { self.state }
    pub fn snapshot(&self) -> &UploadSnapshot { &self.snapshot }

    /// Must succeed before sending any potentially publishing request. A failed
    /// persistence attempt poisons this handle; reopen and inspect, never retry.
    pub fn begin_publication(&mut self) -> Result<(), String> {
        if self.poisoned || self.state != PublicationState::Prepared {
            return Err("Upload publication cannot be retried without reconciliation.".into());
        }
        self.persist(PublicationState::Publishing)
    }

    /// Confirm only a strictly validated remote response. Every unconfirmed
    /// outcome, including cancellation after begin, must use false. No method
    /// resets Unknown or Published to Prepared.
    pub fn finish_publication(&mut self, confirmed: bool) -> Result<(), String> {
        if self.poisoned || self.state != PublicationState::Publishing {
            return Err("No active upload publication can be finished.".into());
        }
        self.persist(if confirmed { PublicationState::Published } else { PublicationState::Unknown })
    }

    fn persist(&mut self, state: PublicationState) -> Result<(), String> {
        self.poisoned = true;
        // A failed replace/directory barrier may have persisted either state.
        // Never expose Prepared to callers after an indeterminate write.
        self.state = PublicationState::Unknown;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 65 + self.sealed_capture.len()));
        plaintext.extend_from_slice(DOMAIN);
        plaintext.extend_from_slice(self.identity.as_bytes());
        plaintext.push(match state { PublicationState::Prepared => 0, PublicationState::Publishing => 1,
            PublicationState::Published => 2, PublicationState::Unknown => 3 });
        plaintext.extend_from_slice(&self.sealed_capture);
        let sealed = self.vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
        if sealed.is_empty() || sealed.len() as u64 > MAX_RECORD_BYTES { return Err("Invalid upload operation size.".into()); }
        linscp_platform::write_private_file_atomic(&self.path, &sealed).map_err(|e| e.to_string())?;
        linscp_platform::sync_directory(self.path.parent().ok_or("Missing upload operation directory.")?)
            .map_err(|e| e.to_string())?;
        self.state = state;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use linscp_crypto::digests::sha256_hex;
    use linscp_platform::{password_vault::PasswordSecretVault, NativeSecretVault};

    fn fixture() -> (tempfile::TempDir, Arc<dyn SecretVault>, String) {
        let root = tempfile::tempdir().unwrap();
        linscp_platform::create_private_dir(root.path()).unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "operation fixture password", &NativeSecretVault::new()).unwrap();
        (root, Arc::new(vault), sha256_hex(b"canonical fixture operation"))
    }
    fn capture() -> UploadSnapshot {
        UploadSnapshot::capture(&mut &b"retained source bytes"[..], 100, || false).unwrap()
    }

    #[test]
    fn prepared_reopens_with_same_bytes_and_competing_adoption_is_refused() {
        let (root, vault, id) = fixture();
        let operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
        assert!(UploadOperation::open(root.path(), &id, vault.clone()).is_err());
        assert!(UploadOperation::create(root.path(), &id, capture(), vault.clone()).is_err());
        drop(operation);
        let operation = UploadOperation::open(root.path(), &id, vault.clone()).unwrap();
        assert_eq!(operation.state(), PublicationState::Prepared);
        assert_eq!(operation.snapshot().reader().into_inner(), b"retained source bytes");
        drop(operation);
        assert!(UploadOperation::create(root.path(), &id, capture(), vault).is_err());
    }

    #[test]
    fn crash_after_intent_is_unknown_and_never_automatically_retryable() {
        let (root, vault, id) = fixture();
        let mut operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
        operation.begin_publication().unwrap();
        assert_eq!(operation.state(), PublicationState::Publishing);
        assert!(operation.begin_publication().is_err());
        drop(operation); // Simulated restart boundary, not power-fault evidence.
        let mut operation = UploadOperation::open(root.path(), &id, vault.clone()).unwrap();
        assert_eq!(operation.state(), PublicationState::Unknown);
        assert!(operation.begin_publication().is_err());
        assert!(operation.finish_publication(true).is_err());
    }

    #[test]
    fn confirmed_and_unknown_results_survive_reopen_without_reset() {
        for confirmed in [false, true] {
            let (root, vault, id) = fixture();
            let mut operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
            assert!(operation.finish_publication(confirmed).is_err());
            operation.begin_publication().unwrap();
            operation.finish_publication(confirmed).unwrap();
            drop(operation);
            let mut operation = UploadOperation::open(root.path(), &id, vault).unwrap();
            assert_eq!(operation.state(), if confirmed { PublicationState::Published } else { PublicationState::Unknown });
            assert!(operation.begin_publication().is_err());
        }
    }

    #[test]
    fn corrupt_or_substituted_record_is_not_adopted_and_failed_write_poisons_handle() {
        let (root, vault, id) = fixture();
        let mut operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
        let path = root.path().join(format!("{id}.upload"));
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(operation.begin_publication().is_err());
        assert_eq!(operation.state(), PublicationState::Unknown);
        std::fs::remove_dir(&path).unwrap();
        assert!(operation.begin_publication().is_err(), "failed barrier must poison the handle");
        drop(operation);
        std::fs::write(&path, b"corrupt encrypted record").unwrap();
        assert!(UploadOperation::open(root.path(), &id, vault.clone()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt encrypted record");
        assert!(UploadOperation::create(root.path(), &id, capture(), vault).is_err());
    }
}
