//! Authenticated target/nonce index, separate from mutable publication records.
//! No session secrets, automatic publication, reconnect or unknown-state reset.
//! Root must already be trusted/private/durable. Same-account rollback of valid
//! old records is outside this cooperative ownership design.
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use fs2::FileExt;
use sshboss_platform::SecretVault;
use sshboss_proto::RemoteSession;
use sshboss_types::ProtocolScheme;
use zeroize::Zeroizing;
use crate::upload_operation::{UploadOperation, UploadTarget};
use crate::upload_snapshot::UploadSnapshot;

const DOMAIN: &[u8] = b"SSHBoss upload recovery target v1\n";
const MAX_TARGET_BYTES: u64 = 16 * 1024;
const MAX_TARGETS: usize = 64;
const MAX_DIRECTORY_ENTRIES: usize = 1024;

fn valid_identity(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn index_lease(root: &Path) -> Result<File, String> {
    if !std::fs::symlink_metadata(root).map_err(|e| e.to_string())?.file_type().is_dir() {
        return Err("Upload recovery root must be a trusted private directory.".into());
    }
    let path = root.join(".upload-index.lock");
    let file = match sshboss_platform::create_private_file(&path) {
        Ok(file) => file,
        Err(sshboss_platform::PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists =>
            sshboss_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?,
        Err(error) => return Err(error.to_string()),
    };
    file.try_lock_exclusive().map_err(|_| "Upload recovery index is busy.".to_string())?;
    Ok(file)
}

fn target_ids(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut targets = BTreeSet::new();
    let mut captures = BTreeSet::new();
    for (count, entry) in std::fs::read_dir(root).map_err(|e| e.to_string())?.enumerate() {
        if count >= MAX_DIRECTORY_ENTRIES { return Err("Upload recovery directory scan limit exceeded.".into()); }
        let path = entry.map_err(|e| e.to_string())?.path();
        let extension = path.extension().and_then(|v| v.to_str()).unwrap_or("");
        if !matches!(extension, "target" | "upload") { continue; }
        let identity = path.file_stem().and_then(|v| v.to_str()).ok_or("Invalid upload recovery filename.")?;
        if !valid_identity(identity) || !std::fs::symlink_metadata(&path).map_err(|e| e.to_string())?.file_type().is_file() {
            return Err("Unsafe upload recovery index entry.".into());
        }
        if extension == "target" { targets.insert(identity.to_string()); }
        else { captures.insert(identity.to_string()); }
        if targets.len() > MAX_TARGETS || captures.len() > MAX_TARGETS {
            return Err("Upload recovery record limit exceeded.".into());
        }
    }
    if !captures.is_subset(&targets) {
        return Err("Upload captures without a recovery target index require manual inspection.".into());
    }
    Ok(targets)
}

fn read_target(root: &Path, identity: &str, vault: &dyn SecretVault) -> Result<UploadTarget, String> {
    if !valid_identity(identity) || !vault.protects_session_store() {
        return Err("Upload recovery requires a valid identity and authenticated vault.".into());
    }
    let file = sshboss_platform::open_private_file_no_follow(&root.join(format!("{identity}.target")))
        .map_err(|e| e.to_string())?;
    let mut sealed = Vec::new();
    file.take(MAX_TARGET_BYTES + 1).read_to_end(&mut sealed).map_err(|e| e.to_string())?;
    if sealed.is_empty() || sealed.len() as u64 > MAX_TARGET_BYTES { return Err("Upload target record exceeds its bound.".into()); }
    let plain = vault.open_session_store(&sealed).map_err(|e| e.to_string())?;
    if plain.len() as u64 > MAX_TARGET_BYTES || !plain.starts_with(DOMAIN) {
        return Err("Invalid upload recovery target domain or size.".into());
    }
    let target: UploadTarget = serde_json::from_slice(&plain[DOMAIN.len()..]).map_err(|_| "Invalid upload recovery target.".to_string())?;
    if target.identity()? != identity { return Err("Upload recovery filename/target identity mismatch.".into()); }
    Ok(target)
}

/// Persist target/nonce before capture creation. Failure may leave an indexed
/// target without a capture, never permission to publish. Do not remove it as
/// rollback: another process may already have discovered it. Creation is not retry.
pub fn create(root: &Path, target: &UploadTarget, snapshot: UploadSnapshot, vault: Arc<dyn SecretVault>) -> Result<UploadOperation, String> {
    let identity = target.identity()?;
    {
        let _index = index_lease(root)?;
        if !vault.protects_session_store() { return Err("Upload recovery requires an authenticated vault.".into()); }
        let ids = target_ids(root)?;
        if ids.len() >= MAX_TARGETS { return Err("Upload recovery target quota exceeded.".into()); }
        let path = root.join(format!("{identity}.target"));
        let retired = root.join(format!("{identity}.retired"));
        for entry in [&path, &retired] {
            match std::fs::symlink_metadata(entry) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(error.to_string()),
                Ok(_) => return Err("Upload recovery identity already exists.".into()),
            }
        }
        let json = Zeroizing::new(serde_json::to_vec(target).map_err(|e| e.to_string())?);
        if json.len() as u64 + DOMAIN.len() as u64 > MAX_TARGET_BYTES / 2 { return Err("Upload recovery target is too large.".into()); }
        let mut plain = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + json.len()));
        plain.extend_from_slice(DOMAIN);
        plain.extend_from_slice(&json);
        let sealed = vault.seal_session_store(&plain).map_err(|e| e.to_string())?;
        if sealed.is_empty() || sealed.len() as u64 > MAX_TARGET_BYTES { return Err("Invalid encrypted target size.".into()); }
        sshboss_platform::write_private_file_atomic(&path, &sealed).map_err(|e| e.to_string())?;
        sshboss_platform::sync_directory(root).map_err(|e| e.to_string())?;
    }
    UploadOperation::create(root, &identity, snapshot, vault)
}

/// Bounded, authenticated listing. Does not adopt captures or issue network IO.
/// Caller must not turn an index entry (including a target-only orphan) into a
/// fresh upload. Errors are not an empty successful listing.
pub fn list(root: &Path, vault: &dyn SecretVault) -> Result<Vec<(String, UploadTarget)>, String> {
    let _index = index_lease(root)?;
    if !vault.protects_session_store() { return Err("Upload recovery requires an authenticated vault.".into()); }
    target_ids(root)?.into_iter().map(|id| {
        let target = read_target(root, &id, vault)?;
        Ok((id, target))
    }).collect()
}

/// Reopen only against a connected session deriving its own matching scope.
/// A valid index cannot authorize a wrong-account read, publication or delete.
pub fn open_for_session(root: &Path, identity: &str, session: &dyn RemoteSession, vault: Arc<dyn SecretVault>) -> Result<(UploadTarget, UploadOperation), String> {
    let target = {
        let _index = index_lease(root)?;
        read_target(root, identity, vault.as_ref())?
    };
    if session.scheme() != ProtocolScheme::S3 || session.captured_upload_scope().as_deref() != Some(target.session_scope.as_str()) {
        return Err("Connected session does not match the retained upload account/endpoint.".into());
    }
    let operation = UploadOperation::open(root, identity, vault)?;
    Ok((target, operation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_crypto::digests::sha256_hex;
    use sshboss_platform::{password_vault::PasswordSecretVault, NativeSecretVault};
    fn fixture() -> (tempfile::TempDir, Arc<dyn SecretVault>, UploadTarget) {
        let root = tempfile::tempdir().unwrap();
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(root.path(), "recovery index fixture", &NativeSecretVault::new()).unwrap();
        let target = UploadTarget { session_scope: sha256_hex(b"fixture scope"), remote_path: "/bucket/file".into(), nonce: sha256_hex(b"fixture nonce") };
        (root, Arc::new(vault), target)
    }
    fn snapshot() -> UploadSnapshot { UploadSnapshot::capture(&mut &b"captured"[..], 10, || false).unwrap() }

    #[test]
    fn target_index_survives_reopen_without_recreating_or_publishing() {
        let (root, vault, target) = fixture();
        let id = target.identity().unwrap();
        let operation = create(root.path(), &target, snapshot(), vault.clone()).unwrap();
        assert!(create(root.path(), &target, snapshot(), vault.clone()).is_err());
        drop(operation);
        let records = list(root.path(), vault.as_ref()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, id);
        assert_eq!(records[0].1.nonce, target.nonce);
        assert_eq!(records[0].1.remote_path, target.remote_path);
        let mut operation = UploadOperation::open(root.path(), &id, vault.clone()).unwrap();
        operation.begin_publication().unwrap();
        drop(operation);
        assert_eq!(UploadOperation::open(root.path(), &id, vault).unwrap().state(), crate::upload_operation::PublicationState::Unknown);
    }

    #[test]
    fn corrupt_or_misnamed_index_is_not_an_empty_success() {
        let (root, vault, target) = fixture();
        let id = target.identity().unwrap();
        drop(create(root.path(), &target, snapshot(), vault.clone()).unwrap());
        let path = root.path().join(format!("{id}.target"));
        let original = std::fs::read(&path).unwrap();
        sshboss_platform::write_private_file_atomic(&path, b"corrupt").unwrap();
        assert!(list(root.path(), vault.as_ref()).is_err());
        sshboss_platform::write_private_file_atomic(&path, &original).unwrap();
        let wrong = sha256_hex(b"wrong identity");
        std::fs::rename(&path, root.path().join(format!("{wrong}.target"))).unwrap();
        assert!(list(root.path(), vault.as_ref()).is_err());
        assert!(read_target(root.path(), &wrong, vault.as_ref()).is_err());
        assert!(read_target(root.path(), "../../escape", vault.as_ref()).is_err());
    }

    #[test]
    fn interrupted_creation_keeps_target_without_inventing_a_capture() {
        let (root, vault, target) = fixture();
        let id = target.identity().unwrap();
        // A directory at the capture path makes capture creation refuse after
        // the durable target write. It is never overwritten as error cleanup.
        std::fs::create_dir(root.path().join(format!("{id}.lock"))).unwrap();
        assert!(create(root.path(), &target, snapshot(), vault.clone()).is_err());
        assert_eq!(list(root.path(), vault.as_ref()).unwrap().len(), 1);
        assert!(UploadOperation::open(root.path(), &id, vault).is_err());
    }

    #[test]
    fn discovery_refuses_record_count_and_directory_scan_overflow() {
        let root = tempfile::tempdir().unwrap();
        for index in 0..=MAX_TARGETS {
            std::fs::write(root.path().join(format!("{:064x}.target", index)), b"fixture").unwrap();
        }
        assert!(target_ids(root.path()).is_err());
        let root = tempfile::tempdir().unwrap();
        for index in 0..=MAX_DIRECTORY_ENTRIES {
            std::fs::write(root.path().join(format!("unrelated-{index}")), b"").unwrap();
        }
        assert!(target_ids(root.path()).is_err());
    }

    #[test]
    fn legacy_capture_without_target_and_unsafe_entries_require_inspection() {
        let (root, vault, target) = fixture();
        let id = target.identity().unwrap();
        drop(UploadOperation::create(root.path(), &id, snapshot(), vault.clone()).unwrap());
        assert!(list(root.path(), vault.as_ref()).is_err());
        std::fs::remove_file(root.path().join(format!("{id}.upload"))).unwrap();
        std::fs::create_dir(root.path().join(format!("{id}.target"))).unwrap();
        assert!(list(root.path(), vault.as_ref()).is_err());
    }
}

/// Remove only the small index entry after the capture retirement barrier.
/// Tombstone and stable locks remain. A missing capture alone is not retirement.
pub fn remove_retired_target(root: &Path, identity: &str, vault: &dyn SecretVault) -> Result<(), String> {
    if !valid_identity(identity) { return Err("Invalid upload recovery identity.".into()); }
    let _index = index_lease(root)?;
    let retired = root.join(format!("{identity}.retired"));
    let marker = sshboss_platform::open_private_file_no_follow(&retired).map_err(|e| e.to_string())?;
    let mut sealed = Vec::new();
    marker.take(64 * 1024 + 1).read_to_end(&mut sealed).map_err(|e| e.to_string())?;
    if sealed.is_empty() || sealed.len() > 64 * 1024 || !vault.protects_session_store() { return Err("Invalid retirement marker.".into()); }
    let plain = vault.open_session_store(&sealed).map_err(|e| e.to_string())?;
    if plain.as_slice() != format!("SSHBoss retired upload v1\n{identity}").as_bytes() {
        return Err("Retirement marker identity mismatch.".into());
    }
    match std::fs::symlink_metadata(root.join(format!("{identity}.upload"))) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
        Err(error) => return Err(error.to_string()),
        Ok(_) => return Err("Retired capture cleanup is incomplete; index retained.".into()),
    }
    std::fs::remove_file(root.join(format!("{identity}.target"))).map_err(|e| e.to_string())?;
    sshboss_platform::sync_directory(root).map_err(|e| e.to_string())
}
