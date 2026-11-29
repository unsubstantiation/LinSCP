//! Materialize managed SSH/TLS material only for the duration of a connection.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use linscp_platform::{SecretVault, write_exclusive_private_file};
use rand::RngCore;
use crate::vault_keys::valid_id as valid_vault_key_id;

const LOCAL_VAULT_KEY_PREFIX: &str = "vaultkey://";
const LOCAL_VAULT_TLS_PREFIX: &str = "vaulttls://";
const TLS_VAULT_BLOB_LIMIT: u64 = 384 * 1024;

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
    linscp_platform::create_private_dir(root).map_err(|e| e.to_string())?;
    let path = root.join(".coordinator.lock");
    match write_exclusive_private_file(&path, b"") {
        Ok(()) | Err(linscp_platform::PlatformError::AlreadyExists(_)) => {},
        Err(e) => return Err(e.to_string()),
    }
    let file = linscp_platform::open_private_file_no_follow(&path).map_err(|e| e.to_string())?;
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
        let owner = match linscp_platform::open_private_file_no_follow(&lock_path) { Ok(file) => file, Err(_) => continue };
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
                Err(linscp_platform::PlatformError::AlreadyExists(_)) => continue,
                Err(e) => return Err(e.to_string()),
                Ok(()) => {},
            }
            let mut created = false;
            let result = (|| -> Result<std::fs::File, String> {
                let owner = linscp_platform::open_private_file_no_follow(&lock_path).map_err(|e| e.to_string())?;
                owner.try_lock().map_err(|e| e.to_string())?;
                std::fs::create_dir(&dir).map_err(|e| e.to_string())?;
                created = true;
                linscp_platform::create_private_dir(&dir).map_err(|e| e.to_string())?;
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
        if let Ok(_coordinator) = coordinator(&self.root) {
            let removed = std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists();
            // Windows cannot unlink an open lock file. Coordination prevents a
            // new owner or cleanup scan between releasing and deleting it.
            drop(self.owner.take());
            if removed { let _ = std::fs::remove_file(&self.lock_path); }
        }
    }
}

pub struct TemporaryVaultKeys { paths: Vec<PathBuf>, stage: Option<StageDirectory> }
impl Drop for TemporaryVaultKeys {
    fn drop(&mut self) {
        for path in &self.paths { let _ = std::fs::remove_file(path); }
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
    let plaintext = match vault.read_vault_material(config_root, linscp_platform::VaultMaterialKind::Tls, id).map_err(|e| e.to_string())? {
        linscp_platform::VaultMaterialRead::Plaintext(bytes) => bytes,
        linscp_platform::VaultMaterialRead::Missing => return Err("Saved TLS material is no longer in the vault.".into()),
        linscp_platform::VaultMaterialRead::Unhandled => {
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
            Err(linscp_platform::PlatformError::AlreadyExists(_)) => continue,
            Err(error) => {
                let _ = std::fs::remove_file(&path);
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
    let plaintext = match vault.read_vault_material(config_root, linscp_platform::VaultMaterialKind::SshPrivate, id).map_err(|e| e.to_string())? {
        linscp_platform::VaultMaterialRead::Plaintext(bytes) => bytes,
        linscp_platform::VaultMaterialRead::Missing => return Err("Saved encrypted SSH key is no longer in the vault.".into()),
        linscp_platform::VaultMaterialRead::Unhandled => {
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
    let public = match vault.read_vault_material(config_root, linscp_platform::VaultMaterialKind::SshPublic, id).map_err(|e| e.to_string())? {
        linscp_platform::VaultMaterialRead::Plaintext(bytes) => {
            if bytes.len() > 32 * 1024 { return Err("Saved SSH public key is unexpectedly large.".into()); }
            std::str::from_utf8(&bytes).map_err(|_| "Saved SSH public key is not UTF-8")?.to_owned()
        }
        linscp_platform::VaultMaterialRead::Missing => String::new(),
        linscp_platform::VaultMaterialRead::Unhandled => {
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
            Err(linscp_platform::PlatformError::AlreadyExists(_)) => continue,
            Err(error) => {
                let _ = std::fs::remove_file(&path);
                return Err(error.to_string());
            }
        }
        if !public.is_empty() {
            let public_path = PathBuf::from(format!("{}.pub", path.display()));
            match write_exclusive_private_file(&public_path, public.as_bytes()) {
                Ok(()) => created.push(public_path),
                Err(linscp_platform::PlatformError::AlreadyExists(_)) => {
                    let _ = std::fs::remove_file(&path);
                    created.retain(|created_path| created_path != &path);
                    continue;
                }
                Err(error) => {
                    let _ = std::fs::remove_file(&public_path);
                    let _ = std::fs::remove_file(&path);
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
mod stage_tests {
    use super::*;
    #[test]
    fn recovery_does_not_touch_live_other_process_and_recovers_after_crash() {
        use std::time::{Duration, Instant};
        const CHILD: &str = "LINSCP_CREDENTIAL_STAGE_TEST_CHILD";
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
}
