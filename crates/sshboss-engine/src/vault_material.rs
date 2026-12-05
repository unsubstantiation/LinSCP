//! Materialize managed SSH/TLS material only for the duration of a connection.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use sshboss_platform::{SecretVault, write_exclusive_private_file};
use rand::RngCore;
use crate::vault_keys::valid_id as valid_vault_key_id;

const LOCAL_VAULT_KEY_PREFIX: &str = "vaultkey://";
const LOCAL_VAULT_TLS_PREFIX: &str = "vaulttls://";
const TLS_VAULT_BLOB_LIMIT: u64 = 384 * 1024;

/// Materialized secret material this process could not delete, with the reason,
/// waiting for the service to report it.
///
/// Every removal here happens in a `Drop` or on an error path, where there is no
/// `Result` left to hand back: the connection has already finished or already
/// failed for its own reason. Absorbing the removal's result anyway is what made
/// a decrypted private key that outlives the connection that needed it
/// invisible - the vault looks locked, the session looks closed, and the file is
/// still on disk with nothing anywhere that knows its path. The next vault
/// unlock's recovery scan is the only thing that tries again, and it does not
/// report a refusal either, so this slot is what makes the leftover nameable.
///
/// Kept process-wide rather than per stage because the report has to reach the
/// service, which is many frames away from a `Drop` inside the engine.
static UNWIPED_MATERIAL: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());

/// Records secret material that could not be removed, once per path.
///
/// Public because the removal happens in a `Drop` deep inside the engine and the
/// report belongs to the host: this is the only channel between the two, and a
/// host that deletes vault material of its own can report through the same slot.
pub fn note_unwiped_secret_material(path: &Path, reason: &str) {
    let mut slot = UNWIPED_MATERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.iter().any(|(recorded, _)| recorded == path) {
        return;
    }
    slot.push((path.to_path_buf(), reason.to_string()));
}

/// Records a refused removal, unless the material is already gone.
///
/// `NotFound` is not a leftover: a stage another process's recovery scan already
/// took is the normal case, and reporting it would put a line in the user's log
/// for every connection that raced one.
fn note_unwiped_material(path: &Path, error: &std::io::Error) {
    if error.kind() == std::io::ErrorKind::NotFound {
        return;
    }
    note_unwiped_secret_material(path, &error.to_string());
}

/// Removes one piece of materialized secret material, recording a refusal.
fn remove_secret_material(path: &Path) {
    if let Err(error) = std::fs::remove_file(path) {
        note_unwiped_material(path, &error);
    }
}

/// Takes everything that could not be removed, oldest first, and empties the
/// slot.
///
/// The service drains this from its dispatch hook, beside the lost-connection
/// note, so a leftover is reported by the next call the page makes rather than
/// never. Draining is what keeps the report to one line per leftover: the slot
/// records a path once, and taking it removes the record.
pub fn take_unwiped_secret_material() -> Vec<(PathBuf, String)> {
    std::mem::take(&mut *UNWIPED_MATERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
}

fn read_public_optional(path: &Path) -> Result<String, String> {
    let Some(bytes) = crate::vault_keys::read_file(path, 32 * 1024)? else { return Ok(String::new()); };
    String::from_utf8(bytes).map_err(|_| "Saved SSH public key is not UTF-8".into())
}

// Every stage has an owner lock beside its directory. A persistent coordinator
// serializes creation, recovery and deletion so a scanner cannot race a new
// owner or unlink a lock while another process is acquiring it.
struct StageDirectory { root: PathBuf, dir: PathBuf, lock_path: PathBuf, owner: Option<std::fs::File> }

fn stage_root(config_root: &Path) -> PathBuf { config_root.join("tmp").join("unlocked-keys") }

fn coordinator(root: &Path) -> Result<std::fs::File, String> {
    sshboss_platform::create_private_dir(root).map_err(|e| e.to_string())?;
    let path = root.join(".coordinator.lock");
    match write_exclusive_private_file(&path, b"") {
        Ok(()) | Err(sshboss_platform::PlatformError::AlreadyExists(_)) => {},
        Err(e) => return Err(e.to_string()),
    }
    let file = sshboss_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(file)
}

fn is_stage_name(name: &str) -> bool {
    name.strip_prefix("stage-").is_some_and(|suffix| suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// Recover only the new, lock-protected stage format. Legacy PID directories
/// lack ownership locks and cannot safely be identified as abandoned.
pub fn recover_abandoned_vault_material(config_root: &Path) -> Result<(), String> {
    let root = stage_root(config_root);
    match std::fs::symlink_metadata(&root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("Cannot inspect credential stage directory: {e}")),
        Ok(metadata) if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() => return Err("Credential stage root is not a directory".into()),
        Ok(_) => {},
    }
    let _coordinator = coordinator(&root)?;
    for entry in std::fs::read_dir(&root).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(stage) = name.strip_suffix(".lock") else { continue };
        if !is_stage_name(stage) { continue; }
        let lock_path = entry.path();
        let owner = match sshboss_platform::open_private_file_no_follow(&lock_path) { Ok(file) => file, Err(_) => continue };
        if owner.try_lock().is_err() { continue; }
        let dir = root.join(stage);
        let removed = match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Ok(metadata) if metadata.file_type().is_dir() && !metadata.file_type().is_symlink() => std::fs::remove_dir_all(&dir).is_ok(),
            _ => false,
        };
        drop(owner);
        if removed {
            std::fs::remove_file(lock_path).map_err(|e| format!("Cannot remove credential stage lock: {e}"))?;
        } else {
            return Err(format!("Cannot safely remove abandoned credential stage {}", dir.display()));
        }
    }
    Ok(())
}

impl StageDirectory {
    fn create(config_root: &Path) -> Result<Self, String> {
        let root = stage_root(config_root);
        let _coordinator = coordinator(&root)?;
        for _ in 0..8 {
            let mut random = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut random);
            let name = format!("stage-{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>());
            let dir = root.join(&name);
            let lock_path = root.join(format!("{name}.lock"));
            match write_exclusive_private_file(&lock_path, b"") {
                Err(sshboss_platform::PlatformError::AlreadyExists(_)) => continue,
                Err(e) => return Err(e.to_string()),
                Ok(()) => {},
            }
            let mut created = false;
            let result = (|| -> Result<std::fs::File, String> {
                let owner = sshboss_platform::open_private_file_no_follow(&lock_path).map_err(|e| e.to_string())?;
                owner.try_lock().map_err(|e| e.to_string())?;
                std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
                created = true;
                sshboss_platform::create_private_dir(&dir).map_err(|e| e.to_string())?;
                Ok(owner)
            })();
            match result {
                Ok(owner) => return Ok(Self { root: root.clone(), dir, lock_path, owner: Some(owner) }),
                Err(e) => { if created { let _ = std::fs::remove_dir_all(&dir); } let _ = std::fs::remove_file(&lock_path); return Err(e); }
            }
        }
        Err("Cannot create a private credential stage.".into())
    }
}

impl Drop for StageDirectory {
    fn drop(&mut self) {
        // Removing the material needs no coordination, and gating it on the
        // coordinator meant a coordinator that could not be taken left the
        // decrypted key material on disk and reported nothing at all - the report
        // was inside the same block. This stage's own ownership lock is still
        // held here, so no recovery scan and no new owner can be looking at this
        // directory; coordination only ever guarded the lock file's deletion.
        {
            let removal = std::fs::remove_dir_all(&self.dir);
            if let Err(error) = &removal {
                // The directory is where the decrypted material was written, so a
                // refusal can leave the whole stage behind rather than one file.
                // It is reported only while something is still in there: an empty
                // directory left behind is litter, and calling it decrypted key
                // material would send the user looking for a file that is not
                // there. A directory that cannot be listed is reported, because
                // then there is no way to know it is empty.
                let holds_material = std::fs::read_dir(&self.dir)
                    .map(|mut entries| entries.next().is_some())
                    .unwrap_or(true);
                if self.dir.exists() && holds_material {
                    note_unwiped_material(&self.dir, error);
                }
            }
        }
        let removed = !self.dir.exists();
        // Windows cannot unlink an open lock file. Coordination prevents a
        // new owner or cleanup scan between releasing and deleting it.
        let coordinator_lock = coordinator(&self.root).ok();
        drop(self.owner.take());
        if removed {
            // Without a coordinator the empty lock file stays, and
            // `recover_abandoned_vault_material` takes it on its next pass: it
            // holds no material by then, so there is nothing a user has to hear
            // about, and a line in the log for it would be noise.
            if let Some(_coordinator) = coordinator_lock {
                let _ = std::fs::remove_file(&self.lock_path);
            }
        }
    }
}

pub struct TemporaryVaultKeys { paths: Vec<PathBuf>, stage: Option<StageDirectory> }
impl Drop for TemporaryVaultKeys {
    fn drop(&mut self) {
        for path in &self.paths {
            remove_secret_material(path);
        }
    }
}

pub fn materialize_vault_key_paths(
    spec: &mut crate::url_and_raw::ParsedSiteSpec,
    config_root: &Path,
    vault: &dyn SecretVault,
) -> Result<TemporaryVaultKeys, String> {
    let needs_stage = spec.session.keyfile.as_deref().is_some_and(|v| v.starts_with(LOCAL_VAULT_KEY_PREFIX))
        || spec.session.tunnel.as_ref().and_then(|t| t.keyfile.as_deref()).is_some_and(|v| v.starts_with(LOCAL_VAULT_KEY_PREFIX))
        || ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"].iter()
            .any(|field| spec.raw_fields.get(*field).is_some_and(|v| v.starts_with(LOCAL_VAULT_TLS_PREFIX)));
    let mut temporary = TemporaryVaultKeys { paths: Vec::new(), stage: if needs_stage { Some(StageDirectory::create(config_root)?) } else { None } };
    if let Some(stage) = temporary.stage.as_ref() {
        materialize_one_vault_key(&mut spec.session.keyfile, config_root, vault, &stage.dir, &mut temporary.paths)?;
        if let Some(tunnel) = spec.session.tunnel.as_mut() {
            materialize_one_vault_key(&mut tunnel.keyfile, config_root, vault, &stage.dir, &mut temporary.paths)?;
        }
        for field in ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"] {
            materialize_one_vault_tls_blob(field, &mut spec.raw_fields, config_root, vault, &stage.dir, &mut temporary.paths)?;
        }
    }
    Ok(temporary)
}

fn materialize_one_vault_tls_blob(
    field: &str,
    raw_fields: &mut BTreeMap<String, String>,
    config_root: &Path,
    vault: &dyn SecretVault,
    temp_dir: &Path,
    created: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let Some(reference) = raw_fields.get(field).cloned() else { return Ok(()); };
    let Some(id) = reference.strip_prefix(LOCAL_VAULT_TLS_PREFIX) else { return Ok(()); };
    if !valid_vault_key_id(id) {
        return Err(format!("Saved vault TLS reference in '{field}' is invalid."));
    }
    let plaintext = match vault.read_vault_material(config_root, sshboss_platform::VaultMaterialKind::Tls, id).map_err(|e| e.to_string())? {
        sshboss_platform::VaultMaterialRead::Plaintext(bytes) => bytes,
        sshboss_platform::VaultMaterialRead::Missing => return Err("Saved TLS material is no longer in the vault.".into()),
        sshboss_platform::VaultMaterialRead::Unhandled => {
            let encrypted_path = config_root.join("keys").join(format!("{id}.tls.vault"));
            let metadata = std::fs::metadata(&encrypted_path)
                .map_err(|error| format!("Cannot read saved TLS material: {error}"))?;
            if metadata.len() > TLS_VAULT_BLOB_LIMIT + 64 {
                return Err("Encrypted TLS material file is unexpectedly large.".to_string());
            }
            let encrypted = std::fs::read(&encrypted_path)
                .map_err(|error| format!("Cannot read saved TLS material: {error}"))?;
            vault.open_session_store(&encrypted).map_err(|error| error.to_string())?
        }
    };
    if plaintext.is_empty() || plaintext.len() as u64 > TLS_VAULT_BLOB_LIMIT {
        return Err("Invalid saved TLS material size.".into());
    }
    for _ in 0..8 {
        let mut random = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut random);
        let suffix = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let path = temp_dir.join(format!("{id}-{suffix}.pem"));
        match write_exclusive_private_file(&path, &plaintext) {
            Ok(()) => {
                created.push(path.clone());
                raw_fields.insert(field.to_string(), path.to_string_lossy().into_owned());
                return Ok(());
            }
            Err(sshboss_platform::PlatformError::AlreadyExists(_)) => continue,
            Err(error) => {
                // The write can fail after the bytes are on disk - tightening the
                // permissions is part of it - so this removal is the only thing
                // standing between a failed write and a plaintext certificate.
                remove_secret_material(&path);
                return Err(error.to_string());
            }
        }
    }
    Err("Cannot materialize temporary TLS certificate file.".to_string())
}

fn materialize_one_vault_key(
    keyfile: &mut Option<String>,
    config_root: &Path,
    vault: &dyn SecretVault,
    temp_dir: &Path,
    created: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let Some(reference) = keyfile.as_deref() else { return Ok(()); };
    let Some(id) = reference.strip_prefix(LOCAL_VAULT_KEY_PREFIX) else { return Ok(()); };
    if !valid_vault_key_id(id) {
        return Err("Saved encrypted SSH key reference is invalid.".to_string());
    }
    let plaintext = match vault.read_vault_material(config_root, sshboss_platform::VaultMaterialKind::SshPrivate, id).map_err(|e| e.to_string())? {
        sshboss_platform::VaultMaterialRead::Plaintext(bytes) => bytes,
        sshboss_platform::VaultMaterialRead::Missing => return Err("Saved encrypted SSH key is no longer in the vault.".into()),
        sshboss_platform::VaultMaterialRead::Unhandled => {
            let encrypted_path = config_root.join("keys").join(format!("{id}.key.vault"));
            let metadata = std::fs::metadata(&encrypted_path)
                .map_err(|error| format!("Cannot read encrypted SSH key: {error}"))?;
            if metadata.len() > 1024 * 1024 {
                return Err("Encrypted SSH key file is unexpectedly large.".to_string());
            }
            let encrypted = std::fs::read(&encrypted_path)
                .map_err(|error| format!("Cannot read encrypted SSH key: {error}"))?;
            vault.open_session_store(&encrypted).map_err(|error| error.to_string())?
        }
    };
    if plaintext.is_empty() || plaintext.len() > 1024 * 1024 { return Err("Invalid saved SSH key size.".into()); }
    let public = match vault.read_vault_material(config_root, sshboss_platform::VaultMaterialKind::SshPublic, id).map_err(|e| e.to_string())? {
        sshboss_platform::VaultMaterialRead::Plaintext(bytes) => {
            if bytes.len() > 32 * 1024 { return Err("Saved SSH public key is unexpectedly large.".into()); }
            std::str::from_utf8(&bytes).map_err(|_| "Saved SSH public key is not UTF-8")?.to_owned()
        }
        sshboss_platform::VaultMaterialRead::Missing => String::new(),
        sshboss_platform::VaultMaterialRead::Unhandled => {
            let source = config_root.join("keys").join(format!("{id}.pub"));
            read_public_optional(&source)?
        }
    };
    for _ in 0..8 {
        let mut random = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut random);
        let suffix = random.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let path = temp_dir.join(format!("{id}-{suffix}.key"));
        match write_exclusive_private_file(&path, &plaintext) {
            Ok(()) => created.push(path.clone()),
            Err(sshboss_platform::PlatformError::AlreadyExists(_)) => continue,
            Err(error) => {
                remove_secret_material(&path);
                return Err(error.to_string());
            }
        }
        if !public.is_empty() {
            let public_path = PathBuf::from(format!("{}.pub", path.display()));
            match write_exclusive_private_file(&public_path, public.as_bytes()) {
                Ok(()) => created.push(public_path),
                Err(sshboss_platform::PlatformError::AlreadyExists(_)) => {
                    // Taken out of `created` below, so the `TemporaryVaultKeys`
                    // drop will never see this path: this removal is the last one
                    // that knows it holds a decrypted private key.
                    remove_secret_material(&path);
                    created.retain(|created_path| created_path != &path);
                    continue;
                }
                Err(error) => {
                    remove_secret_material(&public_path);
                    remove_secret_material(&path);
                    created.retain(|created_path| created_path != &path);
                    return Err(error.to_string());
                }
            }
        }
        *keyfile = Some(path.to_string_lossy().into_owned());
        return Ok(());
    }
    Err("Cannot create a temporary SSH key file.".to_string())
}


#[cfg(test)]
mod unwiped_material_tests {
    use super::*;

    /// A decrypted key that survives the connection that needed it is the one
    /// failure here a user has to hear about, so what could not be removed is
    /// kept for the service to report, taking it empties the slot, and material
    /// that is already gone is not reported as a leftover.
    #[test]
    fn material_that_cannot_be_removed_is_kept_for_the_service_to_report() {
        let root = tempfile::tempdir().unwrap();
        // A directory is the only thing `remove_file` refuses on every host a
        // case runs on without needing another user's permissions.
        let stuck = root.path().join("stuck.key");
        std::fs::create_dir(&stuck).unwrap();
        let gone = root.path().join("never-materialized.key");
        drop(TemporaryVaultKeys {
            paths: vec![stuck.clone(), gone.clone()],
            stage: None,
        });

        let unwiped = take_unwiped_secret_material();
        assert!(
            unwiped.iter().any(|(path, reason)| path == &stuck && !reason.is_empty()),
            "a key that outlived its connection was not recorded: {unwiped:?}"
        );
        assert!(
            !unwiped.iter().any(|(path, _)| path == &gone),
            "material that was already gone was reported as a leftover: {unwiped:?}"
        );
        // One report per leftover: the drain is what makes that true.
        assert!(
            !take_unwiped_secret_material().iter().any(|(path, _)| path == &stuck),
            "taking the slot did not empty it"
        );
    }
}

#[cfg(test)]
mod stage_tests {
    use super::*;
    #[test]
    fn recovery_does_not_touch_live_other_process_and_recovers_after_crash() {
        use std::time::{Duration, Instant};
        const CHILD: &str = "SSHBOSS_CREDENTIAL_STAGE_TEST_CHILD";
        if let Some(path) = std::env::var_os(CHILD) {
            let root = PathBuf::from(path);
            let stage = StageDirectory::create(&root).unwrap();
            std::fs::write(stage.dir.join("secret"), b"active").unwrap();
            std::fs::write(root.join("ready"), stage.dir.to_string_lossy().as_bytes()).unwrap();
            loop { std::thread::sleep(Duration::from_millis(50)); }
        }
        let root = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact").arg("vault_material::stage_tests::recovery_does_not_touch_live_other_process_and_recovers_after_crash")
            .env(CHILD, root.path()).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !root.path().join("ready").exists() && Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() { break; }
            std::thread::sleep(Duration::from_millis(50));
        }
        let ready = std::fs::read_to_string(root.path().join("ready"));
        let live_preserved = if let Ok(path) = &ready {
            recover_abandoned_vault_material(root.path()).is_ok() && Path::new(path).join("secret").exists()
        } else { false };
        let _ = child.kill();
        let _ = child.wait();
        let path = ready.expect("child did not create its stage");
        assert!(live_preserved, "recovery removed a live process stage");
        recover_abandoned_vault_material(root.path()).unwrap();
        assert!(!Path::new(&path).exists());
    }

    #[test]
    fn recovery_removes_only_abandoned_stages() {
        let root = tempfile::tempdir().unwrap();
        let live = StageDirectory::create(root.path()).unwrap();
        std::fs::write(live.dir.join("secret"), b"live").unwrap();
        let abandoned = StageDirectory::create(root.path()).unwrap();
        let dir = abandoned.dir.clone();
        let lock = abandoned.lock_path.clone();
        std::fs::write(dir.join("secret"), b"abandoned").unwrap();
        // Simulate process death: OS releases the owner lock, but Drop cleanup
        // has not removed the directory or lock file.
        let mut abandoned = std::mem::ManuallyDrop::new(abandoned);
        drop(abandoned.owner.take());
        let legacy = stage_root(root.path()).join("12345");
        std::fs::create_dir(&legacy).unwrap();
        recover_abandoned_vault_material(root.path()).unwrap();
        assert!(!dir.exists() && !lock.exists());
        assert!(live.dir.join("secret").exists());
        assert!(legacy.exists());
        drop(live);
        assert!(!stage_root(root.path()).read_dir().unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("stage-")));
    }

    /// A coordinator that cannot be taken decides nothing about the material.
    ///
    /// The removal used to sit inside the coordinator's `if let Ok(..)`, so a root
    /// the coordinator could not use left the decrypted key on disk and said
    /// nothing at all - the report was inside the same block. The root is
    /// retargeted under a regular file because a runner cannot make the real one
    /// unreadable, and `create_private_dir` under a file fails the same way on
    /// every host, with no symlink privilege and no second user. What survives is
    /// the empty lock file, which the next recovery pass takes; that is asserted
    /// too, because "it self-heals" is the whole reason leaving it is not reported.
    ///
    /// This case does not touch the unwiped-material slot: the slot is
    /// process-wide, and draining it here could take the entry
    /// `material_that_cannot_be_removed_is_kept_for_the_service_to_report` is
    /// about to assert on. That a removed stage records nothing is structural -
    /// the report is inside the removal's `Err` arm.
    #[test]
    fn a_stage_dropped_without_a_coordinator_still_removes_its_material() {
        let root = tempfile::tempdir().unwrap();
        let mut stage = StageDirectory::create(root.path()).unwrap();
        std::fs::write(stage.dir.join("secret"), b"decrypted").unwrap();
        let dir = stage.dir.clone();
        let lock = stage.lock_path.clone();
        let blocker = root.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        stage.root = blocker.join("unlocked-keys");
        drop(stage);
        assert!(
            !dir.exists(),
            "the decrypted material survived a coordinator that could not be taken"
        );
        assert!(lock.exists(), "the lock was unlinked without the coordination that guards it");
        recover_abandoned_vault_material(root.path()).unwrap();
        assert!(!lock.exists(), "recovery left a coordinator-less stage's lock behind");
    }
}
