//! Encrypted application container file operations.
//!
//! A stable sidecar lock coordinates cooperating processes across atomic
//! replacements. The directory must be trusted against arbitrary renames by
//! other users; neither this lock nor pathname checks defeat hostile writers
//! with directory write access. Plaintext is never written to disk.
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::{container_cipher, PlatformError};

#[cfg(unix)]
fn create_owner_file(path: &Path) -> Result<File, PlatformError> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)?)
}

#[cfg(windows)]
fn create_owner_file(path: &Path) -> Result<File, PlatformError> {
    crate::windows::create_container_private_file(path)
}

#[cfg(not(any(unix, windows)))]
fn create_owner_file(_path: &Path) -> Result<File, PlatformError> {
    Err(PlatformError::Unsupported("Secure container files are not supported on this platform".into()))
}

// Add actionable context only for actual permission failures. Do not turn
// contention, corruption, or wrong passwords into misleading location errors.
fn creation_error(error: PlatformError, parent: &Path) -> PlatformError {
    match error {
        PlatformError::Io(ref e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            PlatformError::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
                format!("Cannot create the application vault or lock in {}: {e}. Run the portable executable from a writable, trusted folder; move the existing sshboss.dat with it. Do not run as administrator to work around this.", parent.display())))
        }
        other => other,
    }
}

fn invalid(message: &str) -> PlatformError {
    PlatformError::Io(std::io::Error::other(message))
}

// A failed publication may already have replaced the vault (for example if
// the directory flush failed). Preserve the original error and disclose any
// ciphertext stage that could not be removed; never suggest retry is harmless.
fn publication_failure(error: PlatformError, stage: &Path, cleanup: std::io::Result<()>) -> PlatformError {
    let cleanup_note = match cleanup {
        Ok(()) => String::new(),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => format!(" Encrypted temporary file '{}' could not be removed: {e}. Inspect it only after all application instances are closed.", stage.display()),
    };
    PlatformError::Io(std::io::Error::other(format!(
        "Application vault publication failed or durability could not be confirmed; the vault may already have changed. Reopen and verify it before retrying: {error}.{cleanup_note}"
    )))
}

/// Exclusive access to a container. Keep the guard while reading and updating.
/// The lock file is persistent and must not be unlinked while clients may run.
pub struct ContainerFile {
    path: PathBuf,
    parent: PathBuf,
    _lock: File,
}

impl ContainerFile {
    /// Acquire the stable sidecar lock without altering or creating the parent.
    pub fn try_acquire(path: &Path) -> Result<Self, PlatformError> {
        let name = path.file_name().ok_or_else(|| invalid("Container requires a file name"))?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let parent = std::fs::canonicalize(parent)?;
        if !parent.is_dir() { return Err(invalid("Container parent is not a directory")); }
        let path = parent.join(name);
        let mut lock_name = name.to_os_string();
        lock_name.push(".lock");
        let lock_path = parent.join(lock_name);
        let lock = match create_owner_file(&lock_path) {
            Ok(file) => file,
            Err(PlatformError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => crate::open_private_file_no_follow(&lock_path).map_err(|e| creation_error(e, &parent))?,
            Err(e) => return Err(creation_error(e, &parent)),
        };
        lock.try_lock().map_err(|e| invalid(&format!("Cannot acquire container lock: {e}")))?;
        Ok(Self { path, parent, _lock: lock })
    }

    fn read_envelope(&self) -> Result<Vec<u8>, PlatformError> {
        let file = crate::open_private_file_no_follow(&self.path)?;
        let max = container_cipher::MAX_PLAINTEXT + 8 + 16 + 12 + 16;
        let mut bytes = Vec::new();
        file.take(max as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > max { return Err(invalid("Application vault exceeds size limit")); }
        Ok(bytes)
    }

    /// Read and authenticate an existing file, with a hard limit before decryption.
    pub fn open(&self, password: &str) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        container_cipher::open(&self.read_envelope()?, password)
    }

    /// Authenticate once, retaining only the derived key and file lock.
    /// Consuming the guard on error releases the lock; no password is retained.
    pub fn unlock(self, password: &str) -> Result<(UnlockedContainer, Zeroizing<Vec<u8>>), PlatformError> {
        let (key, plaintext) = container_cipher::unlock(&self.read_envelope()?, password)?;
        Ok((UnlockedContainer { file: self, key }, plaintext))
    }

    /// Create a new container without replacing an existing file.
    pub fn create(&self, password: &str, value: &[u8]) -> Result<(), PlatformError> {
        let encrypted = container_cipher::seal(value, password)?;
        self.publish(&encrypted, false)
    }

    /// Authenticate the existing container before replacing it; a wrong password
    /// or damaged file cannot be silently overwritten by this operation.
    pub fn save(&self, password: &str, value: &[u8]) -> Result<(), PlatformError> {
        let _existing = self.open(password)?;
        let encrypted = container_cipher::seal(value, password)?;
        self.publish(&encrypted, true)
    }

    fn publish(&self, encrypted: &[u8], replace: bool) -> Result<(), PlatformError> {
        let mut random = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut random);
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let temp = self.parent.join(format!(".sshboss-container-{suffix}.tmp"));
        let mut file = create_owner_file(&temp).map_err(|e| creation_error(e, &self.parent))?;
        let result = (|| -> Result<(), PlatformError> {
            file.write_all(encrypted)?;
            file.sync_all()?;
            drop(file);
            if replace { crate::atomic_replace_file(&temp, &self.path)?; }
            else { crate::publish_no_replace(&temp, &self.path)?; }
            // Failure here means publication may have succeeded, but durable
            // directory metadata could not be confirmed; report it explicitly.
            crate::sync_directory(&self.parent)?;
            Ok(())
        })();
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(publication_failure(error, &temp, std::fs::remove_file(&temp))),
        }
    }
}

/// An authenticated, exclusively locked container session. Drop to erase its
/// key and release the file lock. The key is never exposed to callers.
pub struct UnlockedContainer {
    file: ContainerFile,
    key: container_cipher::UnlockedKey,
}

impl UnlockedContainer {
    pub fn path(&self) -> &Path { &self.file.path }

    /// Verify a password without replacing the active key or retaining it.
    pub fn verify_password(&self, password: &str) -> Result<(), PlatformError> {
        let envelope = self.file.read_envelope()?;
        self.key.open(&envelope)?;
        container_cipher::open(&envelope, password)?;
        Ok(())
    }

    pub fn open(&self) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        self.key.open(&self.file.read_envelope()?)
    }

    /// Authenticate the old envelope before atomic replacement. The original
    /// salt stays fixed for this session; each replacement gets a fresh nonce.
    pub fn save(&mut self, value: &[u8]) -> Result<(), PlatformError> {
        self.save_with(value, |file, bytes| file.publish(bytes, true))
    }

    fn save_with(&mut self, value: &[u8], publish: impl FnOnce(&ContainerFile, &[u8]) -> Result<(), PlatformError>) -> Result<(), PlatformError> {
        let _old = self.open()?;
        let encrypted = self.key.seal(value)?;
        publish(&self.file, &encrypted)
    }

    /// Verify the current password, then publish a fresh salt/key atomically.
    /// The boolean marks a publication error: replacement might have happened,
    /// so callers MUST drop this session and force an unlock before reuse.
    pub fn change_password(&mut self, current: &str, new: &str) -> Result<(), (PlatformError, bool)> {
        self.change_password_with(current, new, |file, bytes| file.publish(bytes, true))
    }

    fn change_password_with(&mut self, current: &str, new: &str, publish: impl FnOnce(&ContainerFile, &[u8]) -> Result<(), PlatformError>) -> Result<(), (PlatformError, bool)> {
        let existing = self.file.read_envelope().map_err(|e| (e, false))?;
        let plaintext = self.key.open(&existing).map_err(|e| (e, false))?;
        container_cipher::open(&existing, current).map_err(|e| (e, false))?;
        let encrypted = container_cipher::seal(&plaintext, new).map_err(|e| (e, false))?;
        let (key, _) = container_cipher::unlock(&encrypted, new).map_err(|e| (e, false))?;
        publish(&self.file, &encrypted).map_err(|e| (e, true))?;
        self.key = key;
        Ok(())
    }

    /// Erase the key but retain the stable file lock for a later unlock.
    pub fn lock(self) -> ContainerFile {
        self.file
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_failure_preserves_error_and_reports_retained_ciphertext() {
        let stage = Path::new(".sshboss-container-test.tmp");
        let error = publication_failure(invalid("simulated flush failure"), stage,
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated cleanup failure"))).to_string();
        assert!(error.contains("simulated flush failure"), "{error}");
        assert!(error.contains("simulated cleanup failure"), "{error}");
        assert!(error.contains(".sshboss-container-test.tmp"), "{error}");
        assert!(error.contains("may already have changed"), "{error}");
        let missing = publication_failure(invalid("publish"), stage,
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))).to_string();
        assert!(!missing.contains("could not be removed"), "{missing}");
    }

    #[test]
    fn interrupted_publication_reopens_complete_old_or_new_container() {
        let dir = std::env::temp_dir().join(format!("sshboss-publish-fault-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("sshboss.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("test password", b"old complete snapshot").unwrap();
        let (mut session, _) = file.unlock("test password").ok().unwrap();
        assert!(session.save_with(b"new complete snapshot", |_, _| {
            Err(PlatformError::Io(std::io::Error::other("injected before publication")))
        }).is_err());
        drop(session);
        let file = ContainerFile::try_acquire(&path).unwrap();
        let (mut session, old) = file.unlock("test password").ok().unwrap();
        assert_eq!(old.as_slice(), b"old complete snapshot");
        assert!(session.save_with(b"new complete snapshot", |file, bytes| {
            file.publish(bytes, true)?;
            Err(PlatformError::Io(std::io::Error::other("injected after publication")))
        }).is_err());
        drop(session);
        let file = ContainerFile::try_acquire(&path).unwrap();
        assert_eq!(file.open("test password").unwrap().as_slice(), b"new complete snapshot");
        drop(file);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rekey_reports_uncertainty_after_publication() {
        let dir = std::env::temp_dir().join(format!("sshboss-rekey-fault-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let file = ContainerFile::try_acquire(&dir.join("sshboss.dat")).unwrap();
        file.create("old password", b"secret").unwrap();
        let (mut session, _) = file.unlock("old password").ok().unwrap();
        let (_, uncertain) = session.change_password_with("old password", "new password", |file, bytes| {
            file.publish(bytes, true)?;
            Err(PlatformError::Io(std::io::Error::other("injected durability failure")))
        }).unwrap_err();
        assert!(uncertain);
        drop(session);
        let reopened = ContainerFile::try_acquire(&dir.join("sshboss.dat")).unwrap();
        assert!(reopened.open("old password").is_err());
        assert_eq!(reopened.open("new password").unwrap().as_slice(), b"secret");
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn password_change_authenticates_and_preserves_data() {
        let dir = std::env::temp_dir().join(format!("sshboss-rekey-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("sshboss.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("old password", b"secret").unwrap();
        let (mut session, _) = file.unlock("old password").ok().unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(session.change_password("wrong password", "new password").is_err());
        assert!(session.change_password("old password", "short").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        session.change_password("old password", "new password").unwrap();
        assert_ne!(std::fs::read(&path).unwrap(), before);
        assert_eq!(session.open().unwrap().as_slice(), b"secret");
        session.save(b"updated").unwrap();
        drop(session);
        let file = ContainerFile::try_acquire(&path).unwrap();
        assert!(file.open("old password").is_err());
        assert_eq!(file.open("new password").unwrap().as_slice(), b"updated");
        drop(file);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unlocked_session_saves_without_retaining_password_and_rejects_swapped_file() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-session-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let file = ContainerFile::try_acquire(&path).unwrap();
        file.create("test password", b"first").unwrap();
        let (mut session, first) = file.unlock("test password").ok().unwrap();
        assert_eq!(first.as_slice(), b"first");
        assert!(ContainerFile::try_acquire(&path).is_err());
        session.save(b"second").unwrap();
        let second = std::fs::read(&path).unwrap();
        session.save(b"second").unwrap();
        let third = std::fs::read(&path).unwrap();
        assert_ne!(second, third, "each save has a new nonce");
        assert_eq!(session.open().unwrap().as_slice(), b"second");
        // A replacement from a different password derivation cannot be overwritten.
        let swapped = container_cipher::seal(b"foreign", "test password").unwrap();
        std::fs::write(&path, &swapped).unwrap();
        assert!(session.open().is_err());
        assert!(session.save(b"must not replace").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), swapped);
        let locked = session.lock();
        assert!(locked.open("wrong password").is_err());
        drop(locked);
        let (reopened, value) = ContainerFile::try_acquire(&path).unwrap().unlock("test password").ok().unwrap();
        assert_eq!(value.as_slice(), b"foreign");
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn unwritable_application_directory_reports_portable_location() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sshboss-container-readonly-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = ContainerFile::try_acquire(&dir.join("sshboss.dat"));
        // Privileged users can bypass filesystem mode bits. CI runs unprivileged.
        if let Err(error) = &result {
            let message = error.to_string();
            assert!(message.contains("writable, trusted folder"), "{message}");
            assert!(message.contains(&dir.display().to_string()), "{message}");
            assert!(!dir.join("sshboss.dat").exists());
            assert!(!dir.join("sshboss.dat.lock").exists());
        } else {
            eprintln!("Skipping permission assertion: process bypasses directory mode bits");
        }
        drop(result);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o555);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn create_save_lock_and_failure_preserve_data() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        assert!(ContainerFile::try_acquire(&path).is_err());
        container.create("test password", b"secret").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(!before.windows(6).any(|w| w == b"secret"));
        assert!(container.create("test password", b"replacement").is_err());
        assert!(container.save("wrong password", b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        container.save("test password", b"updated").unwrap();
        assert_eq!(container.open("test password").unwrap().as_slice(), b"updated");
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o755);
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(container);
        assert_eq!(ContainerFile::try_acquire(&path).unwrap().open("test password").unwrap().as_slice(), b"updated");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn container_lock_excludes_another_process() {
        use std::time::{Duration, Instant};
        const CHILD: &str = "SSHBOSS_CONTAINER_LOCK_TEST_CHILD";
        if let Some(root) = std::env::var_os(CHILD) {
            let dir = PathBuf::from(root);
            let _guard = ContainerFile::try_acquire(&dir.join("vault.dat")).unwrap();
            std::fs::write(dir.join("ready"), b"ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            while !dir.join("release").exists() {
                assert!(Instant::now() < deadline, "parent did not release child");
                std::thread::sleep(Duration::from_millis(20));
            }
            return;
        }
        let dir = std::env::temp_dir().join(format!("sshboss-container-process-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact").arg("container_file::tests::container_lock_excludes_another_process")
            .env(CHILD, &dir).spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.join("ready").exists() && Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() { break; }
            std::thread::sleep(Duration::from_millis(20));
        }
        let ready = dir.join("ready").exists();
        let excluded = ready && ContainerFile::try_acquire(&dir.join("vault.dat")).is_err();
        // An abrupt termination must release the OS lock without unlinking it.
        if ready { child.kill().unwrap(); }
        let status = child.wait().unwrap();
        assert!(ready && excluded && !status.success(), "child lock was not exclusive");
        drop(ContainerFile::try_acquire(&dir.join("vault.dat")).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn container_refuses_hardlinked_vault() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-links-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"original").unwrap();
        let before = std::fs::read(&path).unwrap();
        match std::fs::hard_link(&path, dir.join("alias")) {
            Ok(()) => {
                assert!(container.open("test password").is_err());
                assert!(container.save("test password", b"modified").is_err());
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied) => {},
            Err(e) => panic!("hard link creation failed: {e}"),
        }
        drop(container);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn abandoned_encrypted_stage_does_not_replace_existing_container() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-stage-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"original").unwrap();
        let stage = dir.join(".interrupted.tmp");
        let mut file = create_owner_file(&stage).unwrap();
        file.write_all(&container_cipher::seal(b"new content", "test password").unwrap()).unwrap();
        file.sync_all().unwrap();
        drop(file); // Simulate termination before atomic publication.
        drop(container);
        let reopened = ContainerFile::try_acquire(&path).unwrap();
        assert_eq!(reopened.open("test password").unwrap().as_slice(), b"original");
        drop(reopened);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_file_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("sshboss-container-damage-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("vault.dat");
        let container = ContainerFile::try_acquire(&path).unwrap();
        container.create("test password", b"secret").unwrap();
        let mut damaged = std::fs::read(&path).unwrap();
        *damaged.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &damaged).unwrap();
        assert!(container.save("test password", b"replacement").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
        drop(container);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
