//! Stage SSH keys in memory for atomic session/container updates.
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use rand::RngCore;
use crate::session_store::StoredSite;
use crate::vault_keys::valid_id as valid_vault_key_id;
const LOCAL_VAULT_KEY_PREFIX: &str = "vaultkey://";
const OFFLINEOTP_SSH_SUFFIX: &str = " [SSHBoss SSH key]";
const OFFLINEOTP_TUNNEL_SUFFIX: &str = " [SSHBoss jump-host key]";

/// How many examples of unrecorded key metadata are kept for the report. Every
/// refusal is counted, so "and N more" is honest, while the log line stays short
/// enough for a 500-entry ring that a single bad import could otherwise fill.
const UNRECORDED_METADATA_EXAMPLE_LIMIT: usize = 4;

/// The other half of a stored key pair, or its label, that this process could
/// not put in the vault, with the reason, waiting for the service to report it.
///
/// Keeping a key in the vault is optional: a session may point at a key file on
/// disk instead. What the vault offers is an encrypted copy of the *pair*, and
/// the pair is what the user sees - the public line as a fingerprint, the label
/// as the name the entry is listed under. Nobody here is trying to derive a
/// public key from a private one as an end in itself: a user who supplies both
/// halves has both stored, and reading the private half is only the last resort
/// for completing a pair the user handed over half of. That is where this record
/// comes from. Completing a pair needs to read the private key, reading an
/// encrypted one needs its passphrase, and no path in this crate is given one,
/// so an encrypted PEM or an encrypted PuTTY PPK is stored as the private half
/// alone. That half is everything authentication needs, which is why nothing
/// here fails an import. What was silent before was the difference between an
/// entry that holds one half of a pair and a key that simply has no comment:
/// both looked like `SSH key 4f2a9c1b` with no fingerprint and no explanation.
///
/// The sidecar writes can fail on their own too, on a full or read-only
/// configuration directory, after the private half is stored and the import has
/// already answered.
///
/// Kept process-wide for the reason the neighbouring slots are: the refusal
/// happens in a free function many frames below the handler that could report
/// it, with no `Result` left to carry it - the import succeeded.
static UNRECORDED_KEY_METADATA: Mutex<(usize, Vec<(String, String)>)> = Mutex::new((0, Vec::new()));

/// Records the half of a pair, or the label, that could not be stored, naming
/// the key it belongs to.
///
/// Every refusal is counted, so a key that loses both its public file and its
/// label counts twice and the report's own wording counts refusals rather than
/// keys. Examples are bounded by `UNRECORDED_METADATA_EXAMPLE_LIMIT` and the
/// rest are counted, which is the shape the neighbouring attribute slot uses.
///
/// `subject` is whatever the caller knows the key by - the file name the user
/// picked, a session's key label, a vault id - and is the only part of the
/// record that identifies it, because the key text itself must never be quoted
/// into a log. `reason` comes from this crate or from the operating system; both
/// are fixed-wording messages, which is why the report does not censor them:
/// censoring is what removes a password from a path, and mangling a path here
/// would cost the user the one detail that says which key is affected.
pub fn note_unrecorded_key_metadata(subject: &str, reason: &str) {
    // A key with no name of its own is still one the user has to be able to
    // find, so the record says what it is rather than quoting empty quotes.
    let subject = if subject.trim().is_empty() { "an unnamed SSH key" } else { subject.trim() };
    let mut slot = UNRECORDED_KEY_METADATA
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    slot.0 += 1;
    let already_listed = slot
        .1
        .iter()
        .any(|(listed_subject, listed_reason)| listed_subject == subject && listed_reason == reason);
    if !already_listed && slot.1.len() < UNRECORDED_METADATA_EXAMPLE_LIMIT {
        slot.1.push((subject.to_string(), reason.to_string()));
    }
}

/// Takes every recorded refusal, oldest first, and empties the slot.
///
/// The service drains this from its dispatch hook beside the unwiped-material
/// and unapplied-attribute notes, so the page's next poll carries it. Draining
/// is what keeps one import to one line.
pub fn take_unrecorded_key_metadata() -> (usize, Vec<(String, String)>) {
    std::mem::take(
        &mut *UNRECORDED_KEY_METADATA
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

/// Completes a stored pair by reading its public line out of the private half,
/// or says why it cannot.
///
/// This is the last resort, behind a `.pub` file beside the key and behind a
/// public key the interchange record already carries. No passphrase is available
/// to this crate, so an encrypted private half will not yield its partner. The
/// reason says only what is known - that the attempt was made without a
/// passphrase, and what the parser answered - rather than naming encryption as
/// the cause, because a damaged file fails the same call and only the parser can
/// tell the two apart. Empty text is a record carrying only a public key, which
/// has no partner to read and is not a failure.
pub fn derive_public_ssh_key(raw_key_text: &str) -> Result<String, String> {
    let trimmed = raw_key_text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.starts_with("PuTTY-User-Key-File-") {
        return sshboss_crypto::ppk::ppk_authorized_keys_line(trimmed, "")
            .map_err(|error| format!("reading the public half without a passphrase failed ({error})"));
    }
    if trimmed.starts_with("-----BEGIN ") {
        return sshboss_proto::ssh::extract_openssh_public_key_line(trimmed, None)
            .map_err(|error| format!("reading the public half without a passphrase failed ({error})"));
    }
    Err("the stored key text is not a private key format this build can read a public key from"
        .to_string())
}

/// Completes the pair for a key the caller names, recording the reason when the
/// other half cannot be read and returning an empty string so the caller's own
/// logic for a key stored on its own is unchanged.
pub fn derive_public_ssh_key_or_note(subject: &str, raw_key_text: &str) -> String {
    match derive_public_ssh_key(raw_key_text) {
        Ok(public) => public,
        Err(reason) => {
            note_unrecorded_key_metadata(subject, &reason);
            String::new()
        }
    }
}

fn sanitize_vault_key_label(raw: &str) -> String {
    let without_suffix = raw
        .strip_suffix(OFFLINEOTP_SSH_SUFFIX)
        .or_else(|| raw.strip_suffix(OFFLINEOTP_TUNNEL_SUFFIX))
        .unwrap_or(raw);
    without_suffix
        .chars()
        .filter(|character| !character.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(128)
        .collect::<String>()
}

fn derive_vault_key_label(explicit_label: &str, public_key: &str, id: &str) -> String {
    let explicit = sanitize_vault_key_label(explicit_label);
    if !explicit.is_empty() {
        return explicit;
    }
    if !public_key.is_empty() {
        let mut fields = public_key.split_whitespace();
        if let Some(algorithm) = fields.next() {
            let _blob = fields.next();
            let comment = sanitize_vault_key_label(&fields.collect::<Vec<_>>().join(" "));
            if !comment.is_empty() {
                return comment;
            }
            let alg_clean = sanitize_vault_key_label(algorithm);
            if !alg_clean.is_empty() {
                return alg_clean;
            }
        }
    }
    format!("SSH key {}", &id[..id.len().min(8)])
}
fn constant_time_bytes_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&lhs, &rhs) in left.iter().zip(right.iter()) {
        diff |= lhs ^ rhs;
    }
    diff == 0
}
fn read_bounded_key(path: &Path, limit: u64) -> Result<String, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|error| format!("Cannot read SSH key '{}': {error}", path.display()))?;
    if metadata.len() > limit {
        return Err(format!("SSH key '{}' exceeds OfflineOTP's 32 KiB per-key limit.", path.display()));
    }
    use std::io::Read as _;
    let file = std::fs::File::open(path)
        .map_err(|error| format!("Cannot read SSH key '{}': {error}", path.display()))?;
    let mut bytes = Vec::with_capacity((limit + 1) as usize);
    file.take(limit + 1).read_to_end(&mut bytes)
        .map_err(|error| format!("Cannot read SSH key '{}': {error}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("SSH key '{}' exceeds OfflineOTP's 32 KiB per-key limit.", path.display()));
    }
    String::from_utf8(bytes).map_err(|_| format!("SSH key '{}' is not UTF-8 text.", path.display()))
}

fn read_bounded_key_optional(path: &Path, limit: u64) -> Result<String, String> {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.len() <= limit => read_bounded_key(path, limit)
            .map_err(|error| error.replace("SSH key", "SSH public key")),
        Ok(_) => Err(format!("SSH key '{}' exceeds OfflineOTP's 32 KiB per-key limit.", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("Cannot read SSH public key '{}': {error}", path.display())),
    }
}

pub struct StagedSessionKey {
    pub id: String,
    pub private: zeroize::Zeroizing<Vec<u8>>,
    pub label: String,
    pub public: String,
}

impl StagedSessionKey {
    pub fn as_import(&self) -> sshboss_platform::VaultMaterialImport<'_> {
        sshboss_platform::VaultMaterialImport::Ssh { id: &self.id, private: &self.private, label: &self.label, public_key: &self.public }
    }
}

// Stage plaintext in zeroizing memory; the backend validates all existing
// references and commits the new keys and session store in one replacement.
pub fn stage_session_ssh_keys(site: &mut StoredSite, staged: &mut Vec<StagedSessionKey>) -> Result<(), String> {
    site.extra_fields.retain(|key, _| {
        let key = key.to_ascii_lowercase();
        !key.contains("keyfile") && !key.ends_with("private_key_file")
    });
    for reference in [&mut site.private_key, &mut site.tunnel.keyfile] {
        let Some(path) = reference.as_deref() else { continue };
        if let Some(id) = path.strip_prefix(LOCAL_VAULT_KEY_PREFIX) {
            if !valid_vault_key_id(id) { return Err("Saved encrypted SSH key reference is invalid.".into()); }
            continue;
        }
        let source = PathBuf::from(sshboss_platform::terminal::expand_tilde(path));
        if source.extension().and_then(|ext| ext.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("pub")) { continue; }
        let metadata = std::fs::metadata(&source).map_err(|e| format!("Cannot read private SSH key '{}': {e}", source.display()))?;
        if !metadata.is_file() || metadata.len() > 1024 * 1024 { return Err(format!("Private SSH key '{}' is not a regular file under 1 MiB.", source.display())); }
        use std::io::Read as _;
        let file = std::fs::File::open(&source).map_err(|e| format!("Cannot read private SSH key '{}': {e}", source.display()))?;
        let mut private = zeroize::Zeroizing::new(Vec::new());
        file.take(1024 * 1024 + 1).read_to_end(&mut private).map_err(|e| e.to_string())?;
        if private.is_empty() || private.len() > 1024 * 1024 { return Err("Invalid private SSH key size.".into()); }
        if let Some(existing) = staged.iter().find(|key| constant_time_bytes_eq(&key.private, &private)) {
            *reference = Some(format!("{LOCAL_VAULT_KEY_PREFIX}{}", existing.id));
            continue;
        }
        let mut public_path = source.as_os_str().to_os_string();
        public_path.push(".pub");
        let mut public = read_bounded_key_optional(&PathBuf::from(public_path), 32 * 1024)?;
        if public.is_empty() {
            if let Ok(text) = std::str::from_utf8(&private) {
                public = derive_public_ssh_key_or_note(&source.display().to_string(), text);
            }
        }
        let mut random = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut random);
        let id = random.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let name = source.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let label = derive_vault_key_label(name, &public, &id);
        *reference = Some(format!("{LOCAL_VAULT_KEY_PREFIX}{id}"));
        staged.push(StagedSessionKey { id, private, label, public });
    }
    Ok(())
}


/// TLS certificate and private-key files are copied into the same transaction
/// as their referring session. No plaintext staging files are created.
pub struct StagedTlsMaterial {
    id: String,
    bytes: zeroize::Zeroizing<Vec<u8>>,
}

impl StagedTlsMaterial {
    pub fn as_import(&self) -> sshboss_platform::VaultMaterialImport<'_> {
        sshboss_platform::VaultMaterialImport::Tls { id: &self.id, data: &self.bytes }
    }
}

pub fn stage_session_tls_material(site: &mut StoredSite, staged: &mut Vec<StagedTlsMaterial>) -> Result<(), String> {
    const LIMIT: u64 = 384 * 1024;
    for field in ["ca_certificate_file", "tls_certificate_file", "certificate", "tls_certificate_key_file"] {
        let Some(value) = site.extra_fields.get_mut(field) else { continue };
        if value.is_empty() { continue; }
        if let Some(id) = value.strip_prefix("vaulttls://") {
            if !valid_vault_key_id(id) { return Err(format!("Invalid saved TLS reference in '{field}'")); }
            continue;
        }
        let path = PathBuf::from(sshboss_platform::terminal::expand_tilde(value));
        let metadata = std::fs::metadata(&path).map_err(|e| format!("Cannot read TLS material '{}': {e}", path.display()))?;
        if !metadata.is_file() || metadata.len() > LIMIT { return Err(format!("TLS material '{}' is not a regular file under 384 KiB", path.display())); }
        use std::io::Read as _;
        let file = std::fs::File::open(&path).map_err(|e| format!("Cannot read TLS material '{}': {e}", path.display()))?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        file.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        if bytes.is_empty() || bytes.len() as u64 > LIMIT { return Err("Invalid TLS material size".into()); }
        if let Some(existing) = staged.iter().find(|entry| constant_time_bytes_eq(&entry.bytes, &bytes)) {
            *value = format!("vaulttls://{}", existing.id);
            continue;
        }
        let mut random = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut random);
        let id = random.iter().map(|b| format!("{b:02x}")).collect::<String>();
        *value = format!("vaulttls://{id}");
        staged.push(StagedTlsMaterial { id, bytes });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container_credentials::{ContainerSessionVault, CredentialContainer};
    use crate::session_store::SessionStore;
    use sshboss_types::ProtocolScheme;

    #[test]
    fn a_public_key_that_cannot_be_read_is_recorded_with_its_reason_and_drained() {
        // This case is the only recorder in this test binary, so the counts are its
        // own; draining first keeps a leftover from an earlier case out of them.
        let _ = take_unrecorded_key_metadata();
        let marker = format!("sshboss-unrecorded-{}", std::process::id());

        // A record that carries only a public key has nothing to derive from, and
        // that is not a failure: reporting it would put a line in the log for every
        // public-key-only entry an import contains.
        assert_eq!(derive_public_ssh_key(""), Ok(String::new()));
        assert_eq!(derive_public_ssh_key_or_note(&marker, ""), "");
        assert_eq!(take_unrecorded_key_metadata().0, 0, "empty key text was reported");

        // Text that is not a private key format says so in words a user can act on.
        let reason = derive_public_ssh_key("ssh-rsa AAAAB3 not a private key").unwrap_err();
        assert!(reason.contains("not a private key format"), "{reason}");
        // A truncated PuTTY header reaches the parser, and the reason it gives is
        // carried out rather than flattened into an empty string.
        let ppk = derive_public_ssh_key("PuTTY-User-Key-File-2: truncated\n").unwrap_err();
        assert!(ppk.contains("without a passphrase"), "{ppk}");

        // A key with no name of its own still has to be findable in the report.
        note_unrecorded_key_metadata("   ", "reading the public half without a passphrase failed");
        note_unrecorded_key_metadata(
            &format!("{marker}-one"),
            "reading the public half without a passphrase failed (PPK integrity check failed)",
        );
        // The same key losing both sidecars is two refusals, which is why the
        // report counts refusals rather than keys.
        note_unrecorded_key_metadata(
            &format!("{marker}-one"),
            "writing the label file '/cfg/keys/ab.label': Read-only file system (os error 30)",
        );
        for index in 0..5 {
            note_unrecorded_key_metadata(
                &format!("{marker}-tree-{index}"),
                "reading the public half without a passphrase failed",
            );
        }

        let (total, examples) = take_unrecorded_key_metadata();
        assert_eq!(total, 8, "{examples:?}");
        assert_eq!(examples.len(), UNRECORDED_METADATA_EXAMPLE_LIMIT, "{examples:?}");
        assert!(
            examples.iter().any(|(subject, _)| subject == "an unnamed SSH key"),
            "{examples:?}"
        );
        assert!(
            examples.iter().any(|(subject, reason)| {
                subject == &format!("{marker}-one") && reason.contains("integrity check failed")
            }),
            "{examples:?}"
        );
        assert!(
            examples.iter().any(|(subject, reason)| {
                subject == &format!("{marker}-one") && reason.contains("writing the label file")
            }),
            "{examples:?}"
        );
        // Named examples are bounded and the rest are counted, so one import of a
        // tree of encrypted keys cannot fill a 500-entry log with identical lines.
        assert!(
            !examples.iter().any(|(subject, _)| subject == &format!("{marker}-tree-4")),
            "{examples:?}"
        );
        // Taking the record is what keeps the report to one line per batch.
        let (total_after, examples_after) = take_unrecorded_key_metadata();
        assert_eq!(total_after, 0, "taking the slot did not empty it");
        assert!(examples_after.is_empty(), "{examples_after:?}");
    }

    #[test]
    fn tls_material_is_committed_atomically_with_session() {
        let root = tempfile::tempdir().unwrap();
        let source = tempfile::tempdir().unwrap();
        let pem = source.path().join("client.pem");
        std::fs::write(&pem, b"private certificate material").unwrap();
        let path = root.path().join("app.dat");
        let file = CredentialContainer::acquire(&path).unwrap();
        file.create("test password").unwrap();
        let vault = ContainerSessionVault::new(root.path(), file.unlock("test password").ok().unwrap()).unwrap();
        let mut site = StoredSite::new("tls", ProtocolScheme::Ftps, "example.test");
        site.extra_fields.insert("tls_certificate_file".into(), pem.to_string_lossy().into_owned());
        site.extra_fields.insert("tls_certificate_key_file".into(), pem.to_string_lossy().into_owned());
        let mut staged = Vec::new();
        stage_session_tls_material(&mut site, &mut staged).unwrap();
        assert_eq!(staged.len(), 1);
        let reference = site.extra_fields["tls_certificate_key_file"].clone();
        let id = reference.strip_prefix("vaulttls://").unwrap();
        let mut store = SessionStore::new();
        store.upsert(site);
        store.save_with_materials(root.path(), &vault, &[staged[0].as_import()]).unwrap();
        assert_eq!(vault.read_tls_material(id).unwrap().as_slice(), b"private certificate material");
        assert_eq!(SessionStore::load_from_dir(root.path(), &vault).unwrap().find("tls").unwrap().extra_fields["tls_certificate_file"], reference);
        assert!(!root.path().join("keys").exists());
        let before = std::fs::read(&path).unwrap();
        let mut invalid = StoredSite::new("bad", ProtocolScheme::Ftps, "example.test");
        invalid.extra_fields.insert("tls_certificate_key_file".into(), source.path().join("missing").to_string_lossy().into_owned());
        assert!(stage_session_tls_material(&mut invalid, &mut Vec::new()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}
