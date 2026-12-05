//! Durable capture/publication state, not a queue or remote reconciliation API.
//!
//! Callers supply an existing trusted app-private directory whose creation is
//! already durable, and an independently retained canonical operation digest.
//! Stable lock files must never be unlinked while any process may use this
//! directory. Old/noncooperating clients and same-account directory replacement
//! are outside the cooperative ownership guarantee. No remote/source deletion.
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use fs2::FileExt;
use sshboss_platform::SecretVault;
use zeroize::Zeroizing;
use sshboss_proto::{RemoteSession, TransferRequest};
use sshboss_types::ProtocolScheme;
use sshboss_crypto::digests::sha256_hex;
use crate::upload_snapshot::{UploadSnapshot, MAX_UPLOAD_CAPTURE_BYTES};

const DOMAIN: &[u8] = b"SSHBoss upload operation v1\n";
const MAX_RECORD_BYTES: u64 = MAX_UPLOAD_CAPTURE_BYTES + 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicationState {
    Prepared,
    Publishing,
    Published,
    /// Matching destination observed, without attribution to this operation.
    DestinationVerified,
    /// Includes recovered Publishing: a crash cannot establish remote outcome.
    Unknown,
}

/// Canonical create-only binary S3 publication identity. `session_scope` is an
/// independently derived digest of endpoint/account selection (never secrets),
/// and `nonce` is a fresh random 256-bit operation ID retained by the queue.
/// The operation additionally requires equality with the supplied live session's
/// captured_upload_scope before any publication or reconciliation request.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadTarget {
    pub session_scope: String,
    pub remote_path: String,
    pub nonce: String,
}

impl UploadTarget {
    pub fn identity(&self) -> Result<String, String> {
        for digest in [&self.session_scope, &self.nonce] {
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err("Invalid upload target scope or nonce.".into());
            }
        }
        if !self.remote_path.starts_with('/') || self.remote_path.ends_with('/') || self.remote_path.chars().any(char::is_control) {
            return Err("Upload target must name an absolute object path.".into());
        }
        let canonical = serde_json::to_vec(&("S3 create-only binary upload v1", &self.session_scope,
            &self.remote_path, &self.nonce)).map_err(|e| e.to_string())?;
        Ok(sha256_hex(&canonical))
    }
}

// Aggregate final-record quota; not an OS quota or a bound on hostile writers.
const MAX_OPERATION_RECORDS: u64 = 64;
const MAX_OPERATION_STORAGE: u64 = 256 * 1024 * 1024;

fn quota_lease(root: &Path) -> Result<File, String> {
    let path = root.join(".upload-quota.lock");
    let file = match sshboss_platform::create_private_file(&path) {
        Ok(file) => file,
        Err(sshboss_platform::PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists =>
            sshboss_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?,
        Err(error) => return Err(error.to_string()),
    };
    file.try_lock_exclusive().map_err(|_| "Upload storage is busy; retry before publication.".to_string())?;
    Ok(file)
}

fn check_quota(root: &Path, target: &Path, replacement_size: u64) -> Result<(), String> {
    let (mut count, mut bytes) = (1u64, replacement_size);
    if bytes > MAX_OPERATION_STORAGE { return Err("Upload recovery storage quota exceeded.".into()); }
    for entry in std::fs::read_dir(root).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("upload") { continue; }
        let metadata = std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !metadata.file_type().is_file() { return Err("Unsafe entry in upload record storage.".into()); }
        if path == target { continue; }
        count = count.checked_add(1).ok_or("Upload record count overflow.")?;
        bytes = bytes.checked_add(metadata.len()).ok_or("Upload storage size overflow.")?;
        if count > MAX_OPERATION_RECORDS || bytes > MAX_OPERATION_STORAGE {
            return Err("Upload recovery storage quota exceeded; inspect retained operations.".into());
        }
    }
    Ok(())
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
    let lock = match sshboss_platform::create_private_file(&lock_path) {
        Ok(file) => file,
        Err(sshboss_platform::PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists =>
            sshboss_platform::open_private_file_no_follow(&lock_path).map_err(|e| e.to_string())?,
        Err(error) => return Err(error.to_string()),
    };
    lock.try_lock_exclusive().map_err(|_| "Upload operation is owned by another attempt.".to_string())?;
    match std::fs::symlink_metadata(root.join(format!("{identity}.retired"))) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => return Err(error.to_string()),
        Ok(_) => return Err("Upload operation was retired; its identity cannot be reused.".into()),
    }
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
        let input = sshboss_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?;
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
            4 => PublicationState::DestinationVerified,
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

    fn check_target(&self, target: &UploadTarget, session: &dyn RemoteSession) -> Result<(), String> {
        if session.scheme() != ProtocolScheme::S3 || target.identity()? != self.identity
            || session.captured_upload_scope().as_deref() != Some(target.session_scope.as_str()) {
            return Err("Upload session/target does not match the bound S3 operation.".into());
        }
        Ok(())
    }

    /// Integrates the durable barrier with create-only publication. Never calls
    /// ordinary upload, deletes a remote object or retries an unknown outcome.
    /// Session scope is validated before persisting intent or sending requests.
    pub async fn publish_create_only(&mut self, target: &UploadTarget, session: &dyn RemoteSession) -> Result<u64, String> {
        self.check_target(target, session)?;
        self.begin_publication()?;
        let size = self.snapshot.len();
        let result = session.upload_exclusive(&target.remote_path, TransferRequest::default(),
            &mut self.snapshot.reader(), Some(size), None).await;
        match result {
            Ok(bytes) if bytes == size => {
                self.finish_publication(true).map_err(|e| format!("Destination may be published; cannot persist confirmation: {e}"))?;
                Ok(bytes)
            }
            result => {
                let detail = match result { Ok(_) => "Unexpected confirmed byte count.".to_string(), Err(e) => e.to_string() };
                let persisted = self.finish_publication(false);
                Err(format!("Upload outcome unknown; inspect before retrying: {detail}; state persistence: {}",
                    if persisted.is_ok() { "retained".to_string() } else { persisted.unwrap_err() }))
            }
        }
    }

    /// Explicit, read-only reconciliation. Success means matching bytes were
    /// observed under a strong ETag, not attribution or ongoing remote ownership.
    /// Empty captures currently require manual inspection (prefix API forbids 0).
    pub async fn reconcile_destination(&mut self, target: &UploadTarget, session: &dyn RemoteSession) -> Result<(), String> {
        self.check_target(target, session)?;
        if self.poisoned || self.state != PublicationState::Unknown || self.snapshot.is_empty() {
            return Err("Upload outcome cannot be reconciled automatically in this state.".into());
        }
        let etag = session.s3_get_etag(&target.remote_path).await.map_err(|e| e.to_string())?
            .ok_or("Destination missing; outcome remains unknown.")?;
        let size = self.snapshot.len();
        session.verify_prefix_if_match(&target.remote_path, &etag, size, size,
            &mut self.snapshot.reader(), None, 0).await.map_err(|e| e.to_string())?;
        self.persist(PublicationState::DestinationVerified)
    }

    /// Explicit local retention cleanup, never automatic age-based cleanup.
    /// Consumes the handle; stable ownership/quota locks are deliberately kept.
    pub fn retire_confirmed(mut self) -> Result<(), String> {
        if self.poisoned || !matches!(self.state, PublicationState::Published | PublicationState::DestinationVerified) {
            return Err("Unresolved upload captures must be retained.".into());
        }
        let root = self.path.parent().ok_or("Missing upload operation directory.")?;
        let _quota = quota_lease(root)?;
        self.poisoned = true;
        // Persist a compact authenticated tombstone before deleting the bulky
        // capture, so stale queue records cannot recreate a Prepared operation.
        let marker = Zeroizing::new(format!("SSHBoss retired upload v1\n{}", self.identity).into_bytes());
        let sealed = self.vault.seal_session_store(&marker).map_err(|e| e.to_string())?;
        if sealed.is_empty() || sealed.len() > 64 * 1024 { return Err("Invalid retirement record size.".into()); }
        sshboss_platform::write_private_file_atomic(&self.path.with_extension("retired"), &sealed).map_err(|e| e.to_string())?;
        sshboss_platform::sync_directory(root).map_err(|e| e.to_string())?;
        std::fs::remove_file(&self.path).map_err(|e| e.to_string())?;
        sshboss_platform::sync_directory(root).map_err(|e| e.to_string())
    }

    fn persist(&mut self, state: PublicationState) -> Result<(), String> {
        self.persist_with_directory_sync(state, |root| sshboss_platform::sync_directory(root).map_err(|e| e.to_string()))
    }

    // Inject only the directory barrier in tests, not file replacement or
    // encryption. Production always uses the platform durability primitive.
    fn persist_with_directory_sync(&mut self, state: PublicationState,
        sync_directory: impl FnOnce(&Path) -> Result<(), String>) -> Result<(), String> {
        self.poisoned = true;
        // A failed replace/directory barrier may have persisted either state.
        // Never expose Prepared to callers after an indeterminate write.
        self.state = PublicationState::Unknown;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 65 + self.sealed_capture.len()));
        plaintext.extend_from_slice(DOMAIN);
        plaintext.extend_from_slice(self.identity.as_bytes());
        plaintext.push(match state { PublicationState::Prepared => 0, PublicationState::Publishing => 1,
            PublicationState::Published => 2, PublicationState::Unknown => 3, PublicationState::DestinationVerified => 4 });
        plaintext.extend_from_slice(&self.sealed_capture);
        let sealed = self.vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
        if sealed.is_empty() || sealed.len() as u64 > MAX_RECORD_BYTES { return Err("Invalid upload operation size.".into()); }
        let root = self.path.parent().ok_or("Missing upload operation directory.")?;
        let _quota = quota_lease(root)?;
        check_quota(root, &self.path, sealed.len() as u64)?;
        sshboss_platform::write_private_file_atomic(&self.path, &sealed).map_err(|e| e.to_string())?;
        sync_directory(root)?;
        self.state = state;
        self.poisoned = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_platform::{password_vault::PasswordSecretVault, NativeSecretVault};

    fn fixture() -> (tempfile::TempDir, Arc<dyn SecretVault>, String) {
        let root = tempfile::tempdir().unwrap();
        sshboss_platform::create_private_dir(root.path()).unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "operation fixture password", &NativeSecretVault::new()).unwrap();
        (root, Arc::new(vault), sha256_hex(b"canonical fixture operation"))
    }
    fn capture() -> UploadSnapshot {
        UploadSnapshot::capture(&mut &b"retained source bytes"[..], 100, || false).unwrap()
    }

    struct PublicationFixture {
        calls: std::sync::atomic::AtomicUsize,
        reads: std::sync::atomic::AtomicUsize,
        lost_reply: bool,
        matching: bool,
        scope: Option<String>,
    }
    #[async_trait::async_trait]
    impl RemoteSession for PublicationFixture {
        fn scheme(&self) -> ProtocolScheme { ProtocolScheme::S3 }
        fn captured_upload_scope(&self) -> Option<String> { self.scope.clone() }
        async fn pwd(&self) -> Result<String, sshboss_proto::ProtoError> { unreachable!() }
        async fn stat(&self, _: &str) -> Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> { unreachable!() }
        async fn list_dir(&self, _: &str) -> Result<Vec<sshboss_types::FileEntry>, sshboss_proto::ProtoError> { unreachable!() }
        async fn mkdir(&self, _: &str) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn remove_file(&self, _: &str) -> Result<(), sshboss_proto::ProtoError> { unreachable!("no deletion authorized") }
        async fn remove_dir(&self, _: &str) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn rename(&self, _: &str, _: &str) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn copy_file(&self, _: &str, _: &str) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn symlink(&self, _: &str, _: &str) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn chmod(&self, _: &str, _: u32) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn set_mtime(&self, _: &str, _: i64) -> Result<(), sshboss_proto::ProtoError> { unreachable!() }
        async fn checksum(&self, _: &str, _: &str) -> Result<String, sshboss_proto::ProtoError> { unreachable!() }
        async fn download(&self, _: &str, _: TransferRequest, _: &mut (dyn tokio::io::AsyncWrite + Unpin + Send), _: Option<&sshboss_proto::ProgressCallback>) -> Result<u64, sshboss_proto::ProtoError> { unreachable!() }
        async fn upload(&self, _: &str, _: TransferRequest, _: &mut (dyn tokio::io::AsyncRead + Unpin + Send), _: Option<u64>, _: Option<&sshboss_proto::ProgressCallback>) -> Result<u64, sshboss_proto::ProtoError> { unreachable!("no overwriting fallback") }
        async fn upload_exclusive(&self, _: &str, _: TransferRequest, source: &mut (dyn tokio::io::AsyncRead + Unpin + Send), size: Option<u64>, _: Option<&sshboss_proto::ProgressCallback>) -> Result<u64, sshboss_proto::ProtoError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut bytes = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(source, &mut bytes).await.unwrap();
            assert_eq!(bytes, b"retained source bytes");
            if self.lost_reply { Err(sshboss_proto::ProtoError::Transport("lost publication reply".into())) } else { Ok(size.unwrap()) }
        }
        async fn s3_get_etag(&self, _: &str) -> Result<Option<String>, sshboss_proto::ProtoError> { self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst); Ok(Some("\"fixture-etag\"".into())) }
        async fn verify_prefix_if_match(&self, _: &str, _: &str, prefix_len: u64, total_len: u64, _: &mut (dyn tokio::io::AsyncRead + Unpin + Send), _: Option<&str>, _: u32) -> Result<(), sshboss_proto::ProtoError> {
            assert_eq!(prefix_len, total_len);
            if self.matching { Ok(()) } else { Err(sshboss_proto::ProtoError::Transport("changed bytes".into())) }
        }
    }

    #[tokio::test]
    async fn publication_and_explicit_reconciliation_never_retry_or_attribute_matching_bytes() {
        for lost_reply in [false, true] {
            let (root, vault, _) = fixture();
            let target = UploadTarget { session_scope: sha256_hex(b"fixture scope"),
                remote_path: "/bucket/file".into(), nonce: sha256_hex(b"fixture nonce") };
            let id = target.identity().unwrap();
            let mut operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
            let session = PublicationFixture { reads: Default::default(), calls: Default::default(), lost_reply, matching: true, scope: Some(target.session_scope.clone()) };
            let mut wrong = target.clone();
            wrong.remote_path.push_str("-other");
            assert!(operation.publish_create_only(&wrong, &session).await.is_err());
            assert_eq!(session.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(operation.publish_create_only(&target, &session).await.is_err(), lost_reply);
            if lost_reply {
                assert_eq!(operation.state(), PublicationState::Unknown);
                let mismatch = PublicationFixture { reads: Default::default(), calls: Default::default(), lost_reply: true, matching: false, scope: Some(target.session_scope.clone()) };
                assert!(operation.reconcile_destination(&target, &mismatch).await.is_err());
                assert_eq!(operation.state(), PublicationState::Unknown);
                operation.reconcile_destination(&target, &session).await.unwrap();
                assert_eq!(operation.state(), PublicationState::DestinationVerified);
            } else { assert_eq!(operation.state(), PublicationState::Published); }
            assert!(operation.publish_create_only(&target, &session).await.is_err());
            assert_eq!(session.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            drop(operation);
            let operation = UploadOperation::open(root.path(), &id, vault.clone()).unwrap();
            operation.retire_confirmed().unwrap();
            assert!(UploadOperation::create(root.path(), &id, capture(), vault.clone()).is_err());
            assert!(UploadOperation::open(root.path(), &id, vault).is_err());
            assert!(root.path().join(format!("{id}.retired")).exists());
            assert!(!root.path().join(format!("{id}.upload")).exists());
            assert!(root.path().join(format!("{id}.lock")).exists());
        }
    }

    #[tokio::test]
    async fn wrong_or_missing_live_scope_refuses_before_network_or_state_mutation() {
        let (root, vault, _) = fixture();
        let target = UploadTarget { session_scope: sha256_hex(b"expected endpoint/account"),
            remote_path: "/bucket/file".into(), nonce: sha256_hex(b"scope refusal fixture nonce") };
        let identity = target.identity().unwrap();
        let mut operation = UploadOperation::create(root.path(), &identity, capture(), vault).unwrap();
        let path = root.path().join(format!("{identity}.upload"));
        for unknown in [false, true] {
            if unknown {
                operation.begin_publication().unwrap();
                operation.finish_publication(false).unwrap();
            }
            let before = std::fs::read(&path).unwrap();
            let state = operation.state();
            for scope in [None, Some(sha256_hex(b"different endpoint/account"))] {
                let session = PublicationFixture { reads: Default::default(), calls: Default::default(),
                    lost_reply: false, matching: true, scope };
                assert!(operation.publish_create_only(&target, &session).await.is_err());
                assert!(operation.reconcile_destination(&target, &session).await.is_err());
                assert_eq!(session.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(session.reads.load(std::sync::atomic::Ordering::SeqCst), 0);
                assert_eq!(operation.state(), state);
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
        }
    }

    #[tokio::test]
    async fn indexed_recovery_binds_reopened_record_to_live_session_without_network() {
        let (root, vault, _) = fixture();
        let target = UploadTarget { session_scope: sha256_hex(b"indexed recovery scope"),
            remote_path: "/bucket/file".into(), nonce: sha256_hex(b"indexed recovery nonce") };
        let identity = target.identity().unwrap();
        drop(crate::upload_recovery::create(root.path(), &target, capture(), vault.clone()).unwrap());
        let before = std::fs::read(root.path().join(format!("{identity}.upload"))).unwrap();
        for scope in [None, Some(sha256_hex(b"wrong scope"))] {
            let session = PublicationFixture { reads: Default::default(), calls: Default::default(), lost_reply: false, matching: true, scope };
            assert!(crate::upload_recovery::open_for_session(root.path(), &identity, &session, vault.clone()).is_err());
            assert_eq!(session.reads.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(session.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        }
        let session = PublicationFixture { reads: Default::default(), calls: Default::default(), lost_reply: false, matching: true, scope: Some(target.session_scope.clone()) };
        let (restored, operation) = crate::upload_recovery::open_for_session(root.path(), &identity, &session, vault).unwrap();
        assert_eq!(restored.nonce, target.nonce);
        assert_eq!(operation.state(), PublicationState::Prepared);
        assert_eq!(std::fs::read(root.path().join(format!("{identity}.upload"))).unwrap(), before);
    }

    #[test]
    fn quota_counts_records_and_bytes_but_allows_same_record_state_update() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target.upload");
        std::fs::write(&target, b"existing").unwrap();
        assert!(check_quota(root.path(), &target, 10).is_ok());
        for index in 0..MAX_OPERATION_RECORDS {
            std::fs::write(root.path().join(format!("{index}.upload")), b"x").unwrap();
        }
        assert!(check_quota(root.path(), &target, 10).is_err());
        assert!(check_quota(root.path(), &target, MAX_OPERATION_STORAGE).is_err());
    }

    #[test]
    fn unresolved_retention_cleanup_is_refused() {
        let (root, vault, id) = fixture();
        let operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
        assert!(operation.retire_confirmed().is_err());
        assert!(UploadOperation::open(root.path(), &id, vault).is_ok());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn process_death_preserves_capture_and_publication_boundaries() {
        use std::io::{BufRead as _, Write as _};
        const TEST: &str = "upload_operation::tests::process_death_preserves_capture_and_publication_boundaries";
        if let Some(root) = std::env::var_os("SSHBOSS_UPLOAD_OPERATION_CHILD_ROOT") {
            let root = PathBuf::from(root);
            let mode = std::env::var("SSHBOSS_UPLOAD_OPERATION_CHILD_MODE").unwrap();
            let vault = PasswordSecretVault::new();
            vault.unlock_or_setup(&root, "operation fixture password", &NativeSecretVault::new()).unwrap();
            let id = sha256_hex(b"canonical fixture operation");
            let mut operation = UploadOperation::open(&root, &id, Arc::new(vault)).unwrap();
            match mode.as_str() {
                "prepared" => {},
                "publishing" => operation.begin_publication().unwrap(),
                "published" | "unknown" => {
                    operation.begin_publication().unwrap();
                    operation.finish_publication(mode == "published").unwrap();
                },
                _ => panic!("invalid process-death fixture mode"),
            }
            println!("SSHBOSS_UPLOAD_OPERATION_READY");
            std::io::stdout().flush().unwrap();
            loop { std::thread::park(); }
        }
        for (mode, expected) in [
            ("prepared", PublicationState::Prepared),
            ("publishing", PublicationState::Unknown),
            ("published", PublicationState::Published),
            ("unknown", PublicationState::Unknown),
        ] {
            let (root, vault, id) = fixture();
            drop(UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap());
            let path = root.path().join(format!("{id}.upload"));
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env("SSHBOSS_UPLOAD_OPERATION_CHILD_ROOT", root.path())
                .env("SSHBOSS_UPLOAD_OPERATION_CHILD_MODE", mode)
                .stdout(std::process::Stdio::piped()).spawn().unwrap();
            let stdout = child.stdout.take().unwrap();
            let (send, receive) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                for line in std::io::BufReader::new(stdout).lines() {
                    match line {
                        Ok(line) if line.contains("SSHBOSS_UPLOAD_OPERATION_READY") => { let _ = send.send(true); return; },
                        Ok(_) => {}, Err(_) => break,
                    }
                }
                let _ = send.send(false);
            });
            let ready = receive.recv_timeout(std::time::Duration::from_secs(60)).unwrap_or(false);
            let refused = ready && UploadOperation::open(root.path(), &id, vault.clone()).is_err();
            let before = if ready { std::fs::read(&path).ok() } else { None };
            // Always kill/reap before asserting, including timeout/early failure.
            let _ = child.kill();
            let status = child.wait().unwrap();
            reader.join().unwrap();
            assert!(ready, "{mode}: child did not become ready: {status}");
            assert!(refused, "{mode}: competing lease acquisition must refuse");
            assert_eq!(std::fs::read(&path).unwrap(), before.unwrap());
            let mut recovered = UploadOperation::open(root.path(), &id, vault).unwrap();
            assert_eq!(recovered.state(), expected, "{mode}");
            assert_eq!(recovered.snapshot().reader().into_inner(), b"retained source bytes");
            if expected != PublicationState::Prepared {
                assert!(recovered.begin_publication().is_err(), "{mode}: never repeat publication");
            }
            assert!(root.path().join(format!("{id}.lock")).exists());
        }
    }

    #[tokio::test]
    async fn failed_directory_barrier_prevents_network_publication_and_recovers_unknown() {
        let (root, vault, _) = fixture();
        let target = UploadTarget { session_scope: sha256_hex(b"fixture scope"),
            remote_path: "/bucket/file".into(), nonce: sha256_hex(b"barrier failure nonce") };
        let id = target.identity().unwrap();
        let mut operation = UploadOperation::create(root.path(), &id, capture(), vault.clone()).unwrap();
        let failed = operation.persist_with_directory_sync(PublicationState::Publishing,
            |_| Err("injected directory sync failure".into()));
        assert!(failed.is_err());
        assert_eq!(operation.state(), PublicationState::Unknown);
        let session = PublicationFixture { calls: Default::default(), reads: Default::default(),
            lost_reply: false, matching: true, scope: Some(target.session_scope.clone()) };
        assert!(operation.publish_create_only(&target, &session).await.is_err());
        assert_eq!(session.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        drop(operation);
        let mut recovered = UploadOperation::open(root.path(), &id, vault).unwrap();
        assert_eq!(recovered.state(), PublicationState::Unknown);
        assert!(recovered.publish_create_only(&target, &session).await.is_err());
        assert_eq!(session.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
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
