//! Durable encrypted undo journal for full-restore transactions.
//!
//! The backup restore path prepares this journal before modifying targets and
//! recovers it before exposing configuration after an interrupted restore. A
//! caller must hold the configuration lock and exclude other writers before
//! starting, committing, or recovering; this module alone cannot enforce that.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use sshboss_platform::SecretVault;
use zeroize::Zeroizing;

const JOURNAL: &str = ".full-restore-journal";
const CONTEXT: &[u8] = b"SSHBoss full restore undo journal v1\n";
const MAX_BYTES: usize = 64 * 1024 * 1024;
// At most three paths per backed-up key, plus all fixed stores.
const MAX_RECORDS: usize = 6000 + STORES.len();
// Do not include sessions.key: recovery must be able to unlock the same vault
// after a crash. Only the password-vault restore path may use this primitive.
const STORES: &[&str] = &[
    "sessions.ini", "workspaces.json", "bookmarks.json", "preferences.json",
    "accounts.ini", "sshhostkeys", "explorer-commands.json",
    "custom-commands.json", "monitor.json", "transfer-presets.ini", "auto-reconnect.json",
];

type Record = (String, Option<Zeroizing<Vec<u8>>>);

fn valid_key_name(name: &str) -> bool {
    let Some(leaf) = name.strip_prefix("keys/") else { return false; };
    let id = [".key.vault", ".tls.vault", ".label", ".pub"].iter().find_map(|suffix| leaf.strip_suffix(suffix));
    id.is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_name(name: &str) -> bool { STORES.contains(&name) || valid_key_name(name) }

fn read_file(path: &Path, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Cannot inspect {}: {e}", path.display())),
        Ok(m) if !m.file_type().is_file() || m.len() > limit as u64 => return Err(format!("Invalid restore target {}", path.display())),
        Ok(_) => {},
    }
    let file = sshboss_platform::open_private_file_no_follow(path).map_err(|e| e.to_string())?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > limit { return Err("Restore journal size limit exceeded.".into()); }
    Ok(Some(bytes))
}

fn check_key_directory(config: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(config.join("keys")) {
        Ok(meta) if meta.file_type().is_dir() => Ok(()),
        Ok(_) => Err("Vault key path is not a directory.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn snapshot(config: &Path, key_names: &[String]) -> Result<Vec<Record>, String> {
    if key_names.len() > MAX_RECORDS - STORES.len() { return Err("Too many restore journal records.".into()); }
    check_key_directory(config)?;
    let mut names: Vec<String> = STORES.iter().map(|name| (*name).to_string()).collect();
    let mut unique = BTreeSet::new();
    for name in key_names {
        if !valid_key_name(name) || !unique.insert(name.to_ascii_lowercase()) {
            return Err("Invalid or duplicate restore key path.".into());
        }
        names.push(name.clone());
    }
    let mut remaining = MAX_BYTES;
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let bytes = read_file(&config.join(&name), remaining)?;
        remaining -= bytes.as_ref().map_or(0, |bytes| bytes.len());
        entries.push((name, bytes));
    }
    Ok(entries)
}

fn encode(records: &[Record]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(CONTEXT);
    out.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for (name, value) in records {
        if !valid_name(name) || name.len() > u16::MAX as usize { return Err("Invalid journal record name.".into()); }
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        match value {
            None => out.push(0),
            Some(bytes) => {
                out.push(1);
                out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
        if out.len() > MAX_BYTES + 512 * 1024 { return Err("Restore journal size limit exceeded.".into()); }
    }
    Ok(out)
}

fn take<'a>(bytes: &mut &'a [u8], size: usize) -> Result<&'a [u8], String> {
    if bytes.len() < size { return Err("Truncated restore journal.".into()); }
    let (head, rest) = bytes.split_at(size);
    *bytes = rest;
    Ok(head)
}

fn decode(mut bytes: &[u8]) -> Result<Vec<Record>, String> {
    if take(&mut bytes, CONTEXT.len())? != CONTEXT { return Err("Invalid restore journal context.".into()); }
    let count = u32::from_le_bytes(take(&mut bytes, 4)?.try_into().map_err(|_| "Invalid count")?) as usize;
    if !(STORES.len()..=MAX_RECORDS).contains(&count) { return Err("Invalid restore journal record count.".into()); }
    let mut records = Vec::with_capacity(count);
    let mut names = BTreeSet::new();
    let mut total = 0usize;
    for index in 0..count {
        let len = u16::from_le_bytes(take(&mut bytes, 2)?.try_into().map_err(|_| "Invalid name length")?) as usize;
        let name = std::str::from_utf8(take(&mut bytes, len)?).map_err(|_| "Invalid restore journal name")?.to_string();
        if !valid_name(&name) || !names.insert(name.to_ascii_lowercase()) ||
            (index < STORES.len() && name != STORES[index]) ||
            (index >= STORES.len() && !valid_key_name(&name)) {
            return Err("Invalid or duplicate restore journal record.".into());
        }
        let flag = take(&mut bytes, 1)?[0];
        let value = match flag {
            0 => None,
            1 => {
                let len = u64::from_le_bytes(take(&mut bytes, 8)?.try_into().map_err(|_| "Invalid data length")?);
                let len = usize::try_from(len).map_err(|_| "Invalid data length")?;
                total = total.checked_add(len).ok_or("Restore journal size limit exceeded")?;
                if total > MAX_BYTES { return Err("Restore journal size limit exceeded.".into()); }
                Some(Zeroizing::new(take(&mut bytes, len)?.to_vec()))
            }
            _ => return Err("Invalid restore journal record flag.".into()),
        };
        records.push((name, value));
    }
    if !bytes.is_empty() { return Err("Unexpected trailing restore journal data.".into()); }
    Ok(records)
}

fn sync_keys_if_present(config: &Path) -> Result<(), String> {
    check_key_directory(config)?;
    if config.join("keys").exists() {
        sshboss_platform::sync_directory(&config.join("keys")).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Create and flush a complete encrypted journal before changing any target.
/// `key_names` must include every key and metadata path that restore can create.
/// Never replace an existing journal. A caller must recover it first.
pub(crate) fn prepare(config: &Path, vault: &dyn SecretVault, key_names: &[String]) -> Result<(), String> {
    if !vault.protects_session_store() || vault.load_master_key(config).map_err(|e| e.to_string())?.is_none() {
        return Err("Unlock the password vault before preparing restore.".into());
    }
    sshboss_platform::create_private_dir(config).map_err(|e| e.to_string())?;
    // Probe the durability barrier before publishing anything: platforms
    // without a directory sync implementation must fail without a journal.
    sshboss_platform::sync_directory(config).map_err(|e| format!("Restore durability is unavailable: {e}"))?;
    if pending(config)? { return Err("A previous restore requires recovery first.".into()); }
    let records = snapshot(config, key_names)?;
    let plaintext = encode(&records)?;
    let ciphertext = vault.seal_session_store(&plaintext).map_err(|e| e.to_string())?;
    use rand::RngCore;
    let mut random = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut random);
    let temp = config.join(format!(".full-restore-journal-{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    sshboss_platform::write_exclusive_private_file(&temp, &ciphertext).map_err(|e| e.to_string())?;
    if let Err(e) = sshboss_platform::publish_no_replace(&temp, &config.join(JOURNAL)) {
        let _ = std::fs::remove_file(&temp);
        return Err(format!("Cannot publish restore journal: {e}"));
    }
    // If this fails, leave the journal in place and do not mutate targets.
    sshboss_platform::sync_directory(config).map_err(|e| format!("Cannot sync restore journal: {e}"))
}

/// Durably add ownership of absent material paths to an existing journal.
/// The caller excludes all cooperating writers and must not create any target
/// until this returns success. Existing records are never re-snapshotted: the
/// original stores and earlier ownership intents must survive every extension.
/// A failed publication/barrier means no new material may be written; recovery
/// can safely use either whole journal version, since targets remain absent.
pub(crate) fn reserve_new_material(
    config: &Path,
    vault: &dyn SecretVault,
    key_names: &[String],
) -> Result<(), String> {
    reserve_new_material_with(config, vault, key_names,
        |path, bytes| sshboss_platform::write_private_file_atomic(path, bytes).map_err(|e| e.to_string()),
        |path| sshboss_platform::sync_directory(path).map_err(|e| e.to_string()))
}

// Injectable I/O boundaries keep failure tests on the actual reservation path.
// Production always uses atomic replacement followed by directory sync.
fn reserve_new_material_with(
    config: &Path,
    vault: &dyn SecretVault,
    key_names: &[String],
    publish: impl FnOnce(&Path, &[u8]) -> Result<(), String>,
    sync: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    check_key_directory(config)?;
    let journal = config.join(JOURNAL);
    let sealed = read_file(&journal, MAX_BYTES + 1024 * 1024)?
        .ok_or("Prepare the merge journal before reserving material paths.")?;
    let plaintext = vault.open_session_store(&sealed)
        .map_err(|e| format!("Cannot authenticate merge journal: {e}"))?;
    let mut records = decode(&plaintext)?;
    if key_names.len() > MAX_RECORDS - records.len() {
        return Err("Too many restore journal records.".into());
    }
    let mut names: BTreeSet<String> = records.iter().map(|(name, _)| name.to_ascii_lowercase()).collect();
    for name in key_names {
        if !valid_key_name(name) || !names.insert(name.to_ascii_lowercase()) {
            return Err("Invalid or already reserved merge material path.".into());
        }
        if read_file(&config.join(name), MAX_BYTES)?.is_some() {
            return Err(format!("Merge material target already exists: {name}"));
        }
        records.push((name.clone(), None));
    }
    if key_names.is_empty() { return Ok(()); }
    let encoded = encode(&records)?;
    let ciphertext = vault.seal_session_store(&encoded).map_err(|e| e.to_string())?;
    publish(&journal, &ciphertext)
        .map_err(|e| format!("Cannot publish merge material reservations: {e}"))?;
    sync(config).map_err(|e| format!("Cannot sync merge material reservations: {e}"))
}

// Persist restored store directory entries before removing any newly created
// key. Otherwise power loss could resurrect the new sessions file after its
// newly referenced key has already been durably deleted. The journal stays in
// place on barrier failure and recovery can be repeated.
fn rollback_records(
    config: &Path,
    records: Vec<Record>,
    sync_stores: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    // decode has already validated the fixed store prefix.
    let (stores, keys) = records.split_at(STORES.len());
    for (name, original) in stores {
        restore_record(config, name, original)?;
    }
    sync_stores()?;
    for (name, original) in keys {
        restore_record(config, name, original)?;
    }
    Ok(())
}

// Armed only by the subprocess fixture; production has no crash control.
#[cfg(test)]
std::thread_local! {
    static RECOVERY_RECORD_CRASH_STOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

fn restore_record(config: &Path, name: &str, original: &Option<Zeroizing<Vec<u8>>>) -> Result<(), String> {
    let path = config.join(name);
    let current = read_file(&path, MAX_BYTES)?;
    if current.as_deref().map(Vec::as_slice) == original.as_deref().map(Vec::as_slice) { return Ok(()); }
    match original {
        Some(bytes) => sshboss_platform::write_private_file_atomic(&path, bytes).map_err(|e| format!("Cannot recover {name}: {e}")),
        None => std::fs::remove_file(&path).map_err(|e| format!("Cannot remove {name}: {e}")),
    }?;
    #[cfg(test)]
    if RECOVERY_RECORD_CRASH_STOP.with(|stop| stop.get() == Some(name)) {
        // Flush directory metadata before notifying the parent. This tests
        // process death after a real record mutation, not power loss.
        sshboss_platform::sync_directory(path.parent().unwrap()).map_err(|e| e.to_string())?;
        use std::io::Write as _;
        println!("SSHBOSS_SELECTIVE_READY");
        std::io::stdout().flush().unwrap();
        loop { std::thread::park(); }
    }
    Ok(())
}

/// Recover the old configuration idempotently. Journal removal is last, and
/// failure at any stage leaves it available for another recovery attempt.
pub(crate) fn recover(config: &Path, vault: &dyn SecretVault) -> Result<bool, String> {
    let Some(sealed) = read_file(&config.join(JOURNAL), MAX_BYTES + 1024 * 1024)? else { return Ok(false); };
    if !vault.protects_session_store() { return Err("A password vault is required to recover a restore.".into()); }
    let plaintext = vault.open_session_store(&sealed).map_err(|e| format!("Cannot decrypt restore journal: {e}"))?;
    let records = decode(&plaintext)?;
    check_key_directory(config)?;
    rollback_records(config, records, || {
        sshboss_platform::sync_directory(config).map_err(|e| e.to_string())
    })?;
    sync_keys_if_present(config)?;
    sshboss_platform::sync_directory(config).map_err(|e| e.to_string())?;
    std::fs::remove_file(config.join(JOURNAL)).map_err(|e| e.to_string())?;
    sshboss_platform::sync_directory(config).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Finish a restore only after all target file data and metadata are durable.
/// If an error occurs before journal removal, recovery must roll it back.
pub(crate) fn commit(config: &Path, vault: &dyn SecretVault) -> Result<(), String> {
    let path = config.join(JOURNAL);
    let sealed = read_file(&path, MAX_BYTES + 1024 * 1024)?.ok_or("Restore journal is missing.")?;
    let plaintext = vault.open_session_store(&sealed).map_err(|e| format!("Cannot authenticate restore journal: {e}"))?;
    decode(&plaintext)?;
    sync_keys_if_present(config)?;
    sshboss_platform::sync_directory(config).map_err(|e| e.to_string())?;
    std::fs::remove_file(path).map_err(|e| e.to_string())?;
    sshboss_platform::sync_directory(config).map_err(|e| e.to_string())
}

pub(crate) fn pending(config: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(config.join(JOURNAL)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sshboss_platform::{password_vault::PasswordSecretVault, NativeSecretVault};

    fn vault_at(path: &Path) -> PasswordSecretVault {
        let vault = PasswordSecretVault::new();
        vault.unlock_or_setup(path, "vault password for journal", &NativeSecretVault::new()).unwrap();
        vault
    }

    #[test]
    fn rejects_bad_names_duplicates_and_truncated_records() {
        let temp = tempfile::tempdir().unwrap();
        assert!(snapshot(temp.path(), &["keys/../../sessions.key".into()]).is_err());
        let key = "keys/0123456789abcdef0123456789abcdef.key.vault".to_string();
        assert!(snapshot(temp.path(), &[key.clone(), key.to_uppercase()]).is_err());
        let entries = snapshot(temp.path(), &[key]).unwrap();
        let encoded = encode(&entries).unwrap();
        assert!(decode(&encoded[..encoded.len() - 1]).is_err());
        assert_eq!(decode(&encoded).unwrap().len(), STORES.len() + 1);
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn encrypted_journal_recovers_after_vault_reopen_and_cleans_up_new_keys() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::write(root.join("sessions.ini"), b"private original session").unwrap();
        std::fs::write(root.join("workspaces.json"), b"private original workspace").unwrap();
        std::fs::write(root.join("auto-reconnect.json"), b"old reconnect intentions").unwrap();
        let key = "keys/0123456789abcdef0123456789abcdef.key.vault".to_string();
        prepare(root, &vault, &[key.clone()]).unwrap();
        assert!(pending(root).unwrap());
        let bytes = std::fs::read(root.join(JOURNAL)).unwrap();
        assert!(!bytes.windows(b"private original session".len()).any(|s| s == b"private original session"));
        std::fs::write(root.join("sessions.ini"), b"new session").unwrap();
        std::fs::write(root.join("bookmarks.json"), b"new bookmarks").unwrap();
        std::fs::remove_file(root.join("auto-reconnect.json")).unwrap();
        std::fs::create_dir(root.join("keys")).unwrap();
        std::fs::write(root.join(&key), b"new key").unwrap();
        drop(vault);
        let reopened = vault_at(root);
        assert!(recover(root, &reopened).unwrap());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"private original session");
        assert_eq!(std::fs::read(root.join("workspaces.json")).unwrap(), b"private original workspace");
        assert_eq!(std::fs::read(root.join("auto-reconnect.json")).unwrap(), b"old reconnect intentions");
        assert!(!root.join("bookmarks.json").exists());
        assert!(!root.join(key).exists());
        assert!(!pending(root).unwrap());
        assert!(!recover(root, &reopened).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn incremental_material_reservations_preserve_original_stores_and_shared_keys() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::create_dir(root.join("keys")).unwrap();
        let shared = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key.vault";
        let added_metadata = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub".to_string();
        let new_tls = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.tls.vault".to_string();
        std::fs::write(root.join(shared), b"existing shared encrypted key").unwrap();
        std::fs::write(root.join("sessions.ini"), b"original sessions").unwrap();
        prepare(root, &vault, &[]).unwrap();
        reserve_new_material(root, &vault, &[added_metadata.clone()]).unwrap();
        std::fs::write(root.join(&added_metadata), b"new public metadata").unwrap();
        // A later extension must not take a new snapshot of changed stores or
        // forget the earlier path merely because it has now been created.
        std::fs::write(root.join("sessions.ini"), b"changed sessions").unwrap();
        reserve_new_material(root, &vault, &[new_tls.clone()]).unwrap();
        std::fs::write(root.join(&new_tls), b"new encrypted TLS material").unwrap();
        drop(vault);
        let reopened = vault_at(root);
        assert!(recover(root, &reopened).unwrap());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"original sessions");
        assert_eq!(std::fs::read(root.join(shared)).unwrap(), b"existing shared encrypted key");
        assert!(!root.join(added_metadata).exists());
        assert!(!root.join(new_tls).exists());
        assert!(!recover(root, &reopened).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn material_reservation_rejects_existing_invalid_and_duplicate_paths_without_publication() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::create_dir(root.join("keys")).unwrap();
        let existing = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.label".to_string();
        let new = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pub".to_string();
        std::fs::write(root.join(&existing), b"existing label").unwrap();
        assert!(reserve_new_material(root, &vault, &[new.clone()]).is_err());
        prepare(root, &vault, &[]).unwrap();
        let before = std::fs::read(root.join(JOURNAL)).unwrap();
        for paths in [vec![new.clone(), existing.clone()],
                      vec![new.clone(), new.to_uppercase()],
                      vec!["keys/../../sessions.key".into()],
                      vec!["sessions.ini".into()]] {
            assert!(reserve_new_material(root, &vault, &paths).is_err());
            assert_eq!(std::fs::read(root.join(JOURNAL)).unwrap(), before);
            assert!(!root.join(&new).exists());
        }
        reserve_new_material(root, &vault, &[new.clone()]).unwrap();
        let reserved = std::fs::read(root.join(JOURNAL)).unwrap();
        assert!(reserve_new_material(root, &vault, &[new]).is_err());
        assert_eq!(std::fs::read(root.join(JOURNAL)).unwrap(), reserved);
        assert_eq!(std::fs::read(root.join(existing)).unwrap(), b"existing label");
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn material_reservation_commit_retains_material_and_corrupt_journal_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        let key = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key.vault".to_string();
        prepare(root, &vault, &[]).unwrap();
        reserve_new_material(root, &vault, &[key.clone()]).unwrap();
        std::fs::create_dir(root.join("keys")).unwrap();
        std::fs::write(root.join(&key), b"encrypted key").unwrap();
        commit(root, &vault).unwrap();
        assert!(!recover(root, &vault).unwrap());
        assert_eq!(std::fs::read(root.join(key)).unwrap(), b"encrypted key");
        prepare(root, &vault, &[]).unwrap();
        let corrupted = b"not an authenticated journal";
        std::fs::write(root.join(JOURNAL), corrupted).unwrap();
        let new = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pub".to_string();
        assert!(reserve_new_material(root, &vault, &[new.clone()]).is_err());
        assert_eq!(std::fs::read(root.join(JOURNAL)).unwrap(), corrupted);
        assert!(!root.join(new).exists());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn public_material_reservation_requires_matching_configuration_lock() {
        let temp = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let vault = vault_at(temp.path());
        let wrong_lock = sshboss_platform::ConfigDirectoryLock::try_acquire(other.path()).unwrap();
        prepare(temp.path(), &vault, &[]).unwrap();
        let before = std::fs::read(temp.path().join(JOURNAL)).unwrap();
        let key = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub".to_string();
        assert!(crate::backup::reserve_selective_merge_material(temp.path(), &vault, &wrong_lock, &[key.clone()]).is_err());
        assert_eq!(std::fs::read(temp.path().join(JOURNAL)).unwrap(), before);
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(temp.path()).unwrap();
        crate::backup::reserve_selective_merge_material(temp.path(), &vault, &lock, &[key]).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn material_reservation_publication_and_barrier_failures_remain_recoverable() {
        for failure in ["before-replace", "after-replace", "directory-sync"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let vault = vault_at(root);
            std::fs::create_dir(root.join("keys")).unwrap();
            std::fs::write(root.join("sessions.ini"), b"original sessions").unwrap();
            prepare(root, &vault, &[]).unwrap();
            let first = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub".to_string();
            reserve_new_material(root, &vault, &[first.clone()]).unwrap();
            std::fs::write(root.join(&first), b"earlier reserved public key").unwrap();
            std::fs::write(root.join("sessions.ini"), b"changed sessions").unwrap();
            let before = std::fs::read(root.join(JOURNAL)).unwrap();
            let next = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.tls.vault".to_string();
            let mut sync_called = false;
            let result = reserve_new_material_with(root, &vault, &[next.clone()],
                |path, bytes| {
                    if failure == "before-replace" { return Err("injected pre-publication failure".into()); }
                    sshboss_platform::write_private_file_atomic(path, bytes).map_err(|e| e.to_string())?;
                    if failure == "after-replace" { return Err("injected uncertain publication".into()); }
                    Ok(())
                },
                |_| { sync_called = true; Err("injected directory sync failure".into()) });
            let error = result.unwrap_err();
            assert!(error.contains("injected"), "{failure}: {error}");
            assert_eq!(sync_called, failure == "directory-sync");
            // The caller must NOT create the newly requested file on error.
            assert!(!root.join(&next).exists());
            let current = std::fs::read(root.join(JOURNAL)).unwrap();
            if failure == "before-replace" { assert_eq!(current, before); }
            let plain = vault.open_session_store(&current).unwrap();
            let records = decode(&plain).unwrap();
            assert!(records.iter().any(|(name, _)| name == &first));
            assert_eq!(records.iter().any(|(name, _)| name == &next), failure != "before-replace");
            drop(vault);
            let reopened = vault_at(root);
            assert!(recover(root, &reopened).unwrap());
            assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"original sessions");
            assert!(!root.join(&first).exists());
            assert!(!root.join(next).exists());
            assert!(!pending(root).unwrap());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn selective_merge_recovery_matrix_covers_partial_material_and_store_publication() {
        const SHARED: &str = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key.vault";
        let names: Vec<String> = [
            "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub",
            "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.key.vault",
            "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.label",
            "keys/cccccccccccccccccccccccccccccccc.tls.vault",
        ].iter().map(|name| (*name).to_string()).collect();
        // Each point models persisted state at a boundary, not process kill
        // or power loss. The final two points publish one/all config stores.
        for boundary in 0..=names.len() + 2 {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            let vault = vault_at(root);
            std::fs::create_dir(root.join("keys")).unwrap();
            std::fs::write(root.join(SHARED), b"shared encrypted key").unwrap();
            for name in STORES {
                std::fs::write(root.join(name), format!("original {name}")).unwrap();
            }
            let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
            crate::backup::prepare_selective_merge(root, &vault, &lock).unwrap();
            crate::backup::reserve_selective_merge_material(root, &vault, &lock, &names).unwrap();
            for (index, name) in names.iter().enumerate().take(boundary.min(names.len())) {
                // Include empty and truncated files: the reservation owns the
                // pathname even when write_all/sync never completed.
                let bytes = if index == 0 { &b""[..] } else { &b"partial encrypted bytes"[..] };
                std::fs::write(root.join(name), bytes).unwrap();
            }
            if boundary > names.len() {
                std::fs::write(root.join(STORES[0]), b"changed store").unwrap();
            }
            if boundary > names.len() + 1 {
                for name in STORES { std::fs::write(root.join(name), b"changed store").unwrap(); }
            }
            drop(vault);
            let reopened = vault_at(root);
            assert!(crate::backup::recover_interrupted_restore(root, &reopened, &lock).unwrap(), "boundary {boundary}");
            for name in STORES {
                assert_eq!(std::fs::read(root.join(name)).unwrap(), format!("original {name}").as_bytes(), "boundary {boundary}: {name}");
            }
            assert_eq!(std::fs::read(root.join(SHARED)).unwrap(), b"shared encrypted key");
            assert!(names.iter().all(|name| !root.join(name).exists()), "boundary {boundary}");
            assert!(!pending(root).unwrap());
            assert!(!recover(root, &reopened).unwrap());
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn selective_material_recovery_refuses_unsafe_target_then_retries_idempotently() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::create_dir(root.join("keys")).unwrap();
        let first = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.pub".to_string();
        let blocked = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.tls.vault".to_string();
        std::fs::write(root.join("sessions.ini"), b"original sessions").unwrap();
        prepare(root, &vault, &[]).unwrap();
        reserve_new_material(root, &vault, &[first.clone(), blocked.clone()]).unwrap();
        std::fs::write(root.join(&first), b"new public key").unwrap();
        std::fs::create_dir(root.join(&blocked)).unwrap();
        std::fs::write(root.join(&blocked).join("unowned"), b"do not recurse").unwrap();
        std::fs::write(root.join("sessions.ini"), b"new sessions").unwrap();
        assert!(recover(root, &vault).is_err());
        assert!(pending(root).unwrap());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"original sessions");
        assert!(!root.join(&first).exists(), "earlier cleanup can already have completed");
        assert_eq!(std::fs::read(root.join(&blocked).join("unowned")).unwrap(), b"do not recurse");
        // Only the fixture owner removes the substituted tree. Recovery must
        // not recursively delete unknown contents to obtain a passing result.
        std::fs::remove_file(root.join(&blocked).join("unowned")).unwrap();
        std::fs::remove_dir(root.join(&blocked)).unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let outside = tempfile::tempdir().unwrap();
            let sentinel = outside.path().join("unowned-tls");
            std::fs::write(&sentinel, b"external original bytes").unwrap();
            let journal = std::fs::read(root.join(JOURNAL)).unwrap();
            for target in [sentinel.clone(), outside.path().join("absent-tls")] {
                std::os::unix::fs::symlink(&target, root.join(&blocked)).unwrap();
                assert!(recover(root, &vault).is_err(), "symlink substitution must fail closed");
                assert!(pending(root).unwrap());
                assert_eq!(std::fs::read(root.join(JOURNAL)).unwrap(), journal);
                assert!(std::fs::symlink_metadata(root.join(&blocked)).unwrap().file_type().is_symlink());
                assert_eq!(std::fs::read(&sentinel).unwrap(), b"external original bytes");
                assert!(!outside.path().join("absent-tls").exists());
                assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"original sessions");
                assert!(!root.join(&first).exists());
                // Only the fixture owner removes the substitution, never
                // recovery. Includes a dangling link where Path::exists lies.
                std::fs::remove_file(root.join(&blocked)).unwrap();
            }
        }
        drop(vault);
        let reopened = vault_at(root);
        assert!(recover(root, &reopened).unwrap());
        assert!(!pending(root).unwrap());
        assert!(!recover(root, &reopened).unwrap());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn selective_material_process_death_after_partial_write_recovers_on_reopen() {
        use std::io::{BufRead, Write};
        const KEY: &str = "keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.key.vault";
        const META: &str = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.pub";
        const SHARED: &str = "keys/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.key.vault";
        const ENV: &str = "SSHBOSS_SELECTIVE_MATERIAL_CRASH_ROOT";
        if let Ok(root) = std::env::var(ENV) {
            let root = Path::new(&root);
            let vault = vault_at(root);
            let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
            let stage = std::env::var("SSHBOSS_SELECTIVE_CRASH_STAGE").unwrap();
            if stage == "recovery-key" || stage == "recovery-meta" {
                let target = if stage == "recovery-key" { KEY } else { META };
                RECOVERY_RECORD_CRASH_STOP.with(|stop| stop.set(Some(target)));
                crate::backup::recover_interrupted_restore(root, &vault, &lock).unwrap();
                panic!("recovery material-removal boundary was not reached: {stage}");
            }
            if stage == "recovery" {
                let sealed = read_file(&root.join(JOURNAL), MAX_BYTES + 1024 * 1024).unwrap().unwrap();
                let plaintext = vault.open_session_store(&sealed).unwrap();
                rollback_records(root, decode(&plaintext).unwrap(), || {
                    // Signal only after the real store durability barrier.
                    sshboss_platform::sync_directory(root).unwrap();
                    println!("SSHBOSS_SELECTIVE_READY");
                    std::io::stdout().flush().unwrap();
                    loop { std::thread::park(); }
                }).unwrap();
                unreachable!();
            }
            crate::backup::prepare_selective_merge(root, &vault, &lock).unwrap();
            crate::backup::reserve_selective_merge_material(root, &vault, &lock,
                &[KEY.to_string(), META.to_string()]).unwrap();
            // Keep a partial file open across termination. Its target was
            // durably reserved before creation. Publish its owned metadata
            // separately so recovery death can leave cleanup partly complete.
            let mut partial = sshboss_platform::create_private_file(&root.join(KEY)).unwrap();
            partial.write_all(b"partial encrypted material").unwrap();
            partial.sync_all().unwrap();
            sshboss_platform::write_exclusive_private_file(&root.join(META), b"new owned public metadata").unwrap();
            sshboss_platform::sync_directory(&root.join("keys")).unwrap();
            sshboss_platform::write_private_file_atomic(&root.join("sessions.ini"), b"new sessions").unwrap();
            println!("SSHBOSS_SELECTIVE_READY");
            std::io::stdout().flush().unwrap();
            loop { std::thread::park(); }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::create_dir(root.join("keys")).unwrap();
        std::fs::write(root.join(SHARED), b"shared original").unwrap();
        std::fs::write(root.join("sessions.ini"), b"original sessions").unwrap();
        drop(vault);
        for stage in ["staging", "recovery", "recovery-key", "recovery-meta"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "restore_journal::tests::selective_material_process_death_after_partial_write_recovers_on_reopen", "--nocapture"])
                .env(ENV, root).env("SSHBOSS_SELECTIVE_CRASH_STAGE", stage).stdout(std::process::Stdio::piped()).spawn().unwrap();
            let stdout = child.stdout.take().unwrap();
            let (send, receive) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                for line in std::io::BufReader::new(stdout).lines() {
                    match line {
                        Ok(line) if line.contains("SSHBOSS_SELECTIVE_READY") => { let _ = send.send(true); return; },
                        Ok(_) => {},
                        Err(_) => break,
                    }
                }
                let _ = send.send(false);
            });
            let ready = receive.recv_timeout(std::time::Duration::from_secs(90)).unwrap_or(false);
            // Always reap the child, including timeout or fixture assertion failure.
            let _ = child.kill();
            let status = child.wait().unwrap();
            reader.join().unwrap();
            assert!(ready, "child {stage} failed to reach selective crash boundary: {status}");
            assert_eq!(root.join(KEY).is_file(), matches!(stage, "staging" | "recovery"), "{stage}");
            assert_eq!(std::fs::read(root.join(SHARED)).unwrap(), b"shared original", "{stage}");
            if stage == "recovery-meta" {
                assert!(!root.join(META).exists());
                assert_eq!(std::fs::read_dir(root.join("keys")).unwrap().count(), 1,
                    "only the shared original should remain before journal removal");
            } else {
                assert_eq!(std::fs::read(root.join(META)).unwrap(), b"new owned public metadata", "{stage}");
            }
            assert!(pending(root).unwrap());
            let expected: &[u8] = if stage == "staging" { b"new sessions" } else { b"original sessions" };
            assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), expected);
        }
        let reopened = vault_at(root);
        let lock = sshboss_platform::ConfigDirectoryLock::try_acquire(root).unwrap();
        assert!(crate::backup::recover_interrupted_restore(root, &reopened, &lock).unwrap());
        assert!(!root.join(KEY).exists());
        assert!(!root.join(META).exists());
        assert_eq!(std::fs::read(root.join(SHARED)).unwrap(), b"shared original");
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"original sessions");
        assert!(!pending(root).unwrap());
        assert!(!crate::backup::recover_interrupted_restore(root, &reopened, &lock).unwrap());
    }

    // Real subprocess termination exercises persistence across process death;
    // it does not simulate power loss or cover every publication boundary.
    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn interrupted_restore_and_interrupted_recovery_are_retryable() {
        use std::io::{BufRead, Write};
        const KEY: &str = "keys/0123456789abcdef0123456789abcdef.key.vault";
        if let Ok(root) = std::env::var("SSHBOSS_JOURNAL_CHILD_ROOT") {
            let root = Path::new(&root);
            let vault = vault_at(root);
            match std::env::var("SSHBOSS_JOURNAL_CHILD_STAGE").unwrap().as_str() {
                "restore" => {
                    prepare(root, &vault, &[KEY.to_string()]).unwrap();
                    sshboss_platform::write_private_file_atomic(&root.join("sessions.ini"), b"new sessions").unwrap();
                    std::fs::create_dir(root.join("keys")).unwrap();
                    sshboss_platform::write_exclusive_private_file(&root.join(KEY), b"new key").unwrap();
                }
                "recovery" => {
                    let sealed = read_file(&root.join(JOURNAL), MAX_BYTES + 1024 * 1024).unwrap().unwrap();
                    let plaintext = vault.open_session_store(&sealed).unwrap();
                    rollback_records(root, decode(&plaintext).unwrap(), || {
                        println!("SSHBOSS_CHILD_READY");
                        std::io::stdout().flush().unwrap();
                        loop { std::thread::park(); }
                    }).unwrap();
                    unreachable!();
                }
                _ => panic!("unknown child stage"),
            }
            println!("SSHBOSS_CHILD_READY");
            std::io::stdout().flush().unwrap();
            loop { std::thread::park(); }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::write(root.join("sessions.ini"), b"old sessions").unwrap();
        drop(vault);
        for stage in ["restore", "recovery"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "restore_journal::tests::interrupted_restore_and_interrupted_recovery_are_retryable", "--nocapture"])
                .env("SSHBOSS_JOURNAL_CHILD_ROOT", root)
                .env("SSHBOSS_JOURNAL_CHILD_STAGE", stage)
                .stdout(std::process::Stdio::piped())
                .spawn().unwrap();
            let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut ready = false;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 { break; }
                if line.contains("SSHBOSS_CHILD_READY") { ready = true; break; }
            }
            if ready { child.kill().unwrap(); }
            let status = child.wait().unwrap();
            assert!(ready, "child {stage} did not reach its crash boundary: {status}");
            assert!(pending(root).unwrap());
            assert!(root.join(KEY).exists());
        }
        let vault = vault_at(root);
        assert!(recover(root, &vault).unwrap());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"old sessions");
        assert!(!root.join(KEY).exists());
        assert!(!pending(root).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn failed_store_barrier_keeps_new_keys_and_journal_for_retry() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        let key = "keys/0123456789abcdef0123456789abcdef.key.vault".to_string();
        std::fs::write(root.join("sessions.ini"), b"old sessions").unwrap();
        prepare(root, &vault, &[]).unwrap();
        reserve_new_material(root, &vault, &[key.clone()]).unwrap();
        std::fs::write(root.join("sessions.ini"), b"new sessions").unwrap();
        std::fs::create_dir(root.join("keys")).unwrap();
        std::fs::write(root.join(&key), b"new key").unwrap();
        let sealed = read_file(&root.join(JOURNAL), MAX_BYTES + 1024 * 1024).unwrap().unwrap();
        let plaintext = vault.open_session_store(&sealed).unwrap();
        let records = decode(&plaintext).unwrap();
        assert!(rollback_records(root, records, || Err("injected sync failure".into())).is_err());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"old sessions");
        assert!(root.join(&key).exists());
        assert!(pending(root).unwrap());
        assert!(recover(root, &vault).unwrap());
        assert!(!root.join(&key).exists());
        assert!(!pending(root).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn tampered_journal_never_modifies_target_and_is_retained() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::write(root.join("sessions.ini"), b"original").unwrap();
        prepare(root, &vault, &[]).unwrap();
        std::fs::write(root.join("sessions.ini"), b"current").unwrap();
        let path = root.join(JOURNAL);
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(recover(root, &vault).is_err());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"current");
        assert!(pending(root).unwrap());
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[test]
    fn commit_keeps_new_state_and_removes_journal() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let vault = vault_at(root);
        std::fs::write(root.join("sessions.ini"), b"old").unwrap();
        prepare(root, &vault, &[]).unwrap();
        sshboss_platform::write_private_file_atomic(&root.join("sessions.ini"), b"new").unwrap();
        commit(root, &vault).unwrap();
        assert!(!pending(root).unwrap());
        assert_eq!(std::fs::read(root.join("sessions.ini")).unwrap(), b"new");
    }
}
