//! OS-isolated local filesystem, configuration directory, secret-vault, and
//! directory-watcher abstractions (`linux`, `windows`, and `android`).
//!
//! No crate outside `sshboss-platform` and `sshboss-tauri` may depend directly
//! on Win32, POSIX, or Android platform APIs.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sshboss_types::{FileEntry, LocalRootEntry};
use rand::RngCore;
use thiserror::Error;
use zeroize::Zeroizing;

pub mod cli_args;
pub mod url_registration;
pub mod desktop;
pub mod password_vault;
pub mod container_cipher;
pub mod container_file;
pub mod gssapi_sys;
pub mod gui_os;
pub mod terminal;
pub mod watcher;

/// Whether synchronization must conservatively detect case aliases on the
/// host filesystem. This is not a complete model of filesystem-specific rules.
pub fn sync_paths_case_insensitive() -> bool {
    cfg!(windows)
}

/// Refuse names that Win32 can alias or cannot safely open. Other platforms
/// still enforce common single-component validation in the synchronization engine.
pub fn is_sync_filename_supported(name: &str) -> bool {
    if !cfg!(windows) { return true; }
    if name.ends_with(['.', ' ']) || name.contains(['<', '>', '"', '|', '?', '*']) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        | "COM¹" | "COM²" | "COM³" | "LPT¹" | "LPT²" | "LPT³")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9')) {
        return false;
    }
    true
}

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "linux")]
use linux as sys;

#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
use windows as sys;

pub mod android;
#[cfg(target_os = "android")]
use android as sys;

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
mod fallback_unix {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};

    use sshboss_types::LocalRootEntry;

    use crate::PlatformError;

    pub fn default_config_dir() -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(".config")
            .join("sshboss")
    }

    pub fn list_roots() -> Vec<LocalRootEntry> {
        vec![LocalRootEntry {
            path: "/".to_string(),
            label: "/".to_string(),
            kind: "posix".to_string(),
            read_only: false,
        }]
    }

    pub fn format_permissions(_meta: &std::fs::Metadata) -> String {
        String::new()
    }

    pub fn set_mode(_path: &Path, _mode: u32) -> Result<(), PlatformError> {
        Ok(())
    }

    pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }

    pub fn open_private_temp_file(path: &Path) -> Result<File, PlatformError> {
        Ok(OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?)
    }

    pub fn create_exclusive_private_file(path: &Path, content: &[u8]) -> Result<(), PlatformError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    PlatformError::AlreadyExists(path.display().to_string())
                } else {
                    PlatformError::Io(err)
                }
            })?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn sync_directory(_path: &Path) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Directory durability is not implemented on this platform".to_string()))
    }

    pub fn atomic_replace(temp_path: &Path, target_path: &Path) -> Result<(), PlatformError> {
        std::fs::rename(temp_path, target_path)?;
        Ok(())
    }

    pub fn open_regular_file_no_follow(path: &Path) -> Option<File> {
        let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return None;
        }
        Some(file)
    }

    pub fn create_private_file(path: &Path) -> Result<File, PlatformError> {
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?)
    }

    pub fn create_fifo(_path: &Path) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("no FIFO on this platform".to_string()))
    }

    pub fn ssh_agent_missing_reason() -> Option<&'static str> {
        None
    }

    pub async fn connect_ssh_agent() -> Result<Option<Box<dyn crate::AsyncStream>>, PlatformError> {
        Ok(None)
    }
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
use fallback_unix as sys;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

const MASTER_KEY_LEN: usize = 32;

/// User-facing reason reported when SSH agent authentication fails on a
/// platform that has no agent at all. Linux and Windows builds probe for an
/// agent socket instead, so they report no static reason.
pub const SSH_AGENT_MISSING_MESSAGE: &str = "SSH agent authentication is not available on Android: the platform has no agent. Use a private key file instead.";

/// Largest single document the granted-folder policy allows (64 MiB). Reads and
/// writes stream across the bridge in 1 MiB (`SAF_CHUNK_BYTES`) chunks when
/// supported (`readUriChunk`, `beginWriteUri`, `appendUriChunk`), while callers
/// keep this explicit per-document bound via `stat` before staging or publishing
/// and refuse larger documents naming the cap and the app-storage workaround.
pub const MAX_SAF_DOCUMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Names the document, its size and the bridge cap when a file is too large
/// to cross into or out of a granted folder. Every refusal that enforces
/// `MAX_SAF_DOCUMENT_BYTES` uses this sentence so the cap reads the same
/// from copies, transfers and synchronization.
pub fn saf_document_too_large(name: &str, size: u64) -> String {
    format!(
        "'{name}' is larger than a granted folder can carry ({} bytes; maximum 64 MiB per file). Move it to app storage first.",
        size
    )
}

/// Names a granted document in a message a person has to act on.
///
/// A provider chooses its own document ids. Shared storage happens to use the
/// path (`primary:Download/report.pdf`), so a URI leaf reads like a file name;
/// Drive and most third-party providers hand out an opaque token
/// (`1a2B3c4D…`) that appears nowhere in the folder the user is looking at,
/// and the URI carries it percent-encoded on top of that. A refusal built from
/// the URI leaf therefore names something the reader cannot find.
///
/// `reported` is the display name the provider itself gave - a `FileEntry`
/// from `stat_uri` or `list_tree` - and it wins whenever it is usable. A name
/// carrying a control character is not: it reaches a log line or a dialog, and
/// a provider is not trusted to keep either readable, so the decoded URI leaf
/// is used instead. `parse_saf_document_uri` refuses control characters in
/// every decoded segment, which makes that fallback safe.
pub fn saf_display_name(reported: &str, uri: &str) -> String {
    let reported = reported.trim();
    if !reported.is_empty() && !reported.chars().any(char::is_control) {
        return reported.to_string();
    }
    let decoded = parse_saf_document_uri(uri).map(|parsed| parsed.leaf_name()).unwrap_or_default();
    if decoded.is_empty() { uri.to_string() } else { decoded }
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("Filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Target file already exists: {0}")]
    AlreadyExists(String),
    #[error("Unsupported local URI or path: {0}")]
    UnsupportedUri(String),
    #[error("Secret vault error: {0}")]
    SecretVault(String),
    #[error("Directory watcher error: {0}")]
    Watch(String),
    #[error("Not supported on this platform: {0}")]
    Unsupported(String),
    /// The platform supports the operation but withholds it from this process
    /// or account until a requirement is met. Kept apart from [`Self::Unsupported`]
    /// because "not supported on this platform" tells a user to give up, while
    /// this tells them what to change.
    #[error("Operating system requirement: {0}")]
    Requirement(String),
}

/// Bidirectional async byte stream (e.g. Unix `SSH_AUTH_SOCK`, Windows
/// `\\.\pipe\openssh-ssh-agent`, or an in-memory duplex channel) usable by
/// platform-neutral protocol crates without exposing OS socket types.
pub trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<T> AsyncStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

/// Connects to the host OS SSH agent if one is reachable (`SSH_AUTH_SOCK` on
/// Linux, `\\.\pipe\openssh-ssh-agent` on Windows, `None` on Android).
pub async fn connect_system_ssh_agent() -> Result<Option<Box<dyn AsyncStream>>, PlatformError> {
    sys::connect_ssh_agent().await
}

/// Platform-neutral local filesystem contract consumed by the transfer engine,
/// synchronizer, CLI, and Commander UI.
pub trait LocalFs: Send + Sync {
    fn list_roots(&self) -> Result<Vec<LocalRootEntry>, PlatformError>;
    fn list_dir(&self, path: &str) -> Result<Vec<FileEntry>, PlatformError>;
    fn stat(&self, path: &str) -> Result<FileEntry, PlatformError>;
    fn mkdir_all(&self, path: &str) -> Result<(), PlatformError>;
    fn remove_file(&self, path: &str) -> Result<(), PlatformError>;
    fn remove_dir_all(&self, path: &str) -> Result<(), PlatformError>;
    fn rename(&self, from: &str, to: &str) -> Result<(), PlatformError>;
    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, PlatformError>;
    fn write_bytes_atomic(&self, path: &str, data: &[u8]) -> Result<(), PlatformError>;
    fn set_mtime(&self, path: &str, mtime: i64) -> Result<(), PlatformError>;
    fn set_permissions_mode(&self, path: &str, mode: u32) -> Result<(), PlatformError>;

    /// Streams `source` (`content://` or OS path) into `dest_path` without holding
    /// the entire file in memory when backed by a chunked SAF bridge.
    fn stage_to_file(&self, source: &str, dest_path: &Path) -> Result<u64, PlatformError> {
        let bytes = self.read_bytes(source)?;
        if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest_path, &bytes)?;
        Ok(bytes.len() as u64)
    }

    /// Streams `staged_path` into `dest` (`content://` or OS path) without holding
    /// the entire file in memory when backed by a chunked SAF bridge.
    fn publish_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError> {
        let bytes = std::fs::read(staged_path)?;
        self.write_bytes_atomic(dest, &bytes)?;
        Ok(bytes.len() as u64)
    }

    /// Copies a single regular file between any two `LocalFs` paths (`content://` or OS)
    /// in bounded chunks.
    fn copy_streamed(&self, source: &str, dest: &str) -> Result<u64, PlatformError> {
        let bytes = self.read_bytes(source)?;
        self.write_bytes_atomic(dest, &bytes)?;
        Ok(bytes.len() as u64)
    }
}

/// Optional storage override for the decoded session INI. `Unhandled` keeps
/// the legacy filesystem implementation; handled backends must fail closed.
pub enum SessionIniRead {
    Unhandled,
    Missing,
    Plaintext(Zeroizing<String>),
}

/// Optional virtual storage for a domain-separated protected file.
pub enum ProtectedFileRead {
    Unhandled,
    Missing,
    Plaintext(Zeroizing<Vec<u8>>),
}

/// Material referenced by a saved session and resolved by its vault backend.
#[derive(Clone, Copy)]
pub enum VaultMaterialKind { SshPrivate, SshPublic, Tls }

pub enum VaultMaterialRead {
    Unhandled,
    Missing,
    Plaintext(Zeroizing<Vec<u8>>),
}

/// Public SSH key metadata returned by a vault backend.
pub struct VaultSshKeyInfo {
    pub id: String,
    pub label: String,
}

pub struct VaultSshKeyImport {
    pub id: String,
    pub label: String,
    pub deduplicated: bool,
}

/// Borrowed material staged for one atomic session-store update. Callers retain
/// ownership of sensitive bytes and should zeroize them after use.
pub enum VaultMaterialImport<'a> {
    Ssh { id: &'a str, private: &'a [u8], label: &'a str, public_key: &'a str },
    Tls { id: &'a str, data: &'a [u8] },
    PublicKey { id: &'a str, public_key: &'a str },
}

/// Compare and replace a protected domain as part of the session transaction.
/// `expected` is None only when the record was absent at the snapshot.
pub struct VaultProtectedChange<'a> {
    pub domain: &'a str,
    pub expected: Option<&'a [u8]>,
    pub value: &'a [u8],
}

/// Metadata for one logical category within an encrypted application container.
pub struct ContainerCleanupEntry {
    pub id: String,
    pub exists: bool,
    pub bytes: usize,
}

/// Platform-neutral `sessions.key` master-key vault. The key file itself is an
/// owner-only private file; secrecy comes from the password wrap (`SSHBOSSVLT1`),
/// which is the only wrapping on every build.
pub trait SecretVault: Send + Sync {
    fn load_master_key(&self, config_dir: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError>;
    fn load_or_create_master_key(&self, config_dir: &Path) -> Result<Zeroizing<[u8; 32]>, PlatformError>;
    /// Backends may store session INI in an authenticated container instead of
    /// `sessions.ini`. A handled write must be atomic and refuse locked access.
    fn read_session_ini(&self, _config_dir: &Path) -> Result<SessionIniRead, PlatformError> {
        Ok(SessionIniRead::Unhandled)
    }
    fn write_session_ini(&self, _config_dir: &Path, _text: &str) -> Result<bool, PlatformError> {
        Ok(false)
    }
    /// True only if session/material updates can be published as one transaction.
    fn supports_session_material_transactions(&self) -> bool { false }
    /// The old full-backup codec operates on separate files. Virtual storage
    /// backends must opt out until a compatible backup/restore exists.
    fn supports_legacy_full_backup(&self) -> bool { true }
    /// Atomically publish sessions and new referenced material, or return false
    /// without side effects when unsupported. Errors must not trigger fallback.
    fn write_session_ini_with_materials(&self, _config_dir: &Path, _text: &str, _materials: &[VaultMaterialImport<'_>], _protected: &[VaultProtectedChange<'_>]) -> Result<bool, PlatformError> {
        Ok(false)
    }
    /// A handled backend must authenticate data, preserve domain separation,
    /// validate the requested location and fail closed when locked.
    fn read_protected_file(&self, _path: &Path, _domain: &str) -> Result<ProtectedFileRead, PlatformError> {
        Ok(ProtectedFileRead::Unhandled)
    }
    fn write_protected_file(&self, _path: &Path, _domain: &str, _value: &[u8]) -> Result<bool, PlatformError> {
        Ok(false)
    }
    /// Remove a virtual protected record. A backend returning false has not
    /// handled the request; errors must never trigger a filesystem fallback.
    fn remove_protected_file(&self, _path: &Path, _domain: &str) -> Result<bool, PlatformError> { Ok(false) }
    /// Enumerate a supported class of protected records, without exposing data.
    /// None means this backend does not handle the class.
    fn list_protected_domains(&self, _config_dir: &Path, _prefix: &str) -> Result<Option<Vec<String>>, PlatformError> { Ok(None) }
    /// List and atomically remove supported logical cleanup categories.
    /// None means the backend does not implement container cleanup.
    fn container_cleanup_catalog(&self, _config_dir: &Path) -> Result<Option<Vec<ContainerCleanupEntry>>, PlatformError> { Ok(None) }
    fn container_cleanup(&self, _config_dir: &Path, _ids: &[String]) -> Result<Option<Vec<ContainerCleanupEntry>>, PlatformError> { Ok(None) }
    /// Export and replace a validated container snapshot in memory. Implementations
    /// must retain device-local recovery records and publish restore atomically.
    fn export_container_snapshot(&self, _config_dir: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, PlatformError> { Ok(None) }
    fn restore_container_snapshot(&self, _config_dir: &Path, _snapshot: &[u8]) -> Result<bool, PlatformError> { Ok(false) }
    /// Reject export destinations that would overwrite live container state or its lock.
    fn validate_container_export_destination(&self, _path: &Path) -> Result<(), PlatformError> { Ok(()) }
    /// Optional virtual key-material lookup; handled backends must not fall
    /// back to unrelated filesystem material for missing or locked entries.
    fn read_vault_material(&self, _config_dir: &Path, _kind: VaultMaterialKind, _id: &str) -> Result<VaultMaterialRead, PlatformError> {
        Ok(VaultMaterialRead::Unhandled)
    }
    /// None means the legacy filesystem implementation must handle the call.
    fn list_vault_ssh_keys(&self, _config_dir: &Path) -> Result<Option<Vec<VaultSshKeyInfo>>, PlatformError> { Ok(None) }
    /// IDs of public-only keys, excluding public halves of private keys.
    fn list_vault_public_keys(&self, _config_dir: &Path) -> Result<Option<Vec<String>>, PlatformError> { Ok(None) }
    fn import_vault_ssh_key(&self, _config_dir: &Path, _id: &str, _private: &[u8], _label: &str, _public: &str) -> Result<Option<VaultSshKeyImport>, PlatformError> { Ok(None) }
    /// Some(false) indicates a handled request whose key was not found.
    fn delete_vault_ssh_key(&self, _config_dir: &Path, _id: &str) -> Result<Option<bool>, PlatformError> { Ok(None) }
    /// The local password vault protects the entire session store, not just secrets.
    fn protects_session_store(&self) -> bool { false }
    fn seal_session_store(&self, _plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Err(PlatformError::SecretVault("This vault cannot encrypt session metadata".into()))
    }
    fn open_session_store(&self, _encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        Err(PlatformError::SecretVault("Unlock the local vault to read encrypted sessions".into()))
    }
}

/// Vault lifecycle used by the Commander service. Implementations may keep a
/// derived key while unlocked but must never retain the supplied password.
pub trait ServiceSecretVault: SecretVault {
    fn status(&self, config_dir: &Path) -> Result<&'static str, PlatformError>;
    fn unlock_or_setup(&self, config_dir: &Path, password: &str, legacy: &dyn SecretVault) -> Result<(), PlatformError>;
    fn lock(&self) -> Result<(), PlatformError>;
    /// Atomically re-encrypt a supported unlocked vault. Unsupported backends
    /// must not fall back to another storage format.
    fn change_password(&self, _config_dir: &Path, _current: &str, _new: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Changing this vault password is not supported".into()))
    }
    fn seal_local_blob(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError> {
        self.seal_session_store(plaintext)
    }
    fn open_local_blob(&self, encrypted: &[u8]) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
        self.open_session_store(encrypted)
    }
}

#[derive(Default)]
pub struct NativeLocalFs {
    /// Android Storage Access Framework bridge. On every other platform this is
    /// `None`, but the field and the `content://` paths below exist everywhere so
    /// the same code can be unit-tested against a mock bridge on a desktop host.
    saf: Option<std::sync::Arc<dyn android::SafBridge>>,
}

impl NativeLocalFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Local filesystem that can also reach user-granted SAF document trees.
    pub fn with_saf(saf: std::sync::Arc<dyn android::SafBridge>) -> Self {
        Self { saf: Some(saf) }
    }

    /// The registered SAF bridge, if the shell installed one.
    pub fn saf_bridge(&self) -> Option<&std::sync::Arc<dyn android::SafBridge>> {
        self.saf.as_ref()
    }
}

/// A `content://` tree or document URI split into the pieces `DocumentsContract`
/// needs: the authority, the granted tree id, and the document ids below it.
///
/// Only the URI structure is inspected here - never the decoded path segments -
/// so a document id that happens to contain `/` or `:` cannot be mistaken for a
/// traversal, and a name is always passed to the bridge as a single component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafDocumentPath<'a> {
    pub authority: &'a str,
    /// The granted tree id, as it appears after `/tree/` (`primary:Documents`).
    pub tree: &'a str,
    /// Document ids below the tree, outermost first.
    pub documents: Vec<&'a str>,
}

impl<'a> SafDocumentPath<'a> {
    /// The URI of the granted tree itself.
    pub fn tree_uri(&self) -> String {
        format!("content://{}/tree/{}", self.authority, self.tree)
    }

    /// The URI of the directory holding this document, or the tree when the
    /// URI names the tree itself.
    pub fn parent_uri(&self) -> String {
        let mut uri = self.tree_uri();
        for document in self.documents.iter().take(self.documents.len().saturating_sub(1)) {
            uri.push_str("/document/");
            uri.push_str(document);
        }
        uri
    }

    /// The URI's own leaf: a document id, or the tree id for a bare tree URI.
    pub fn leaf(&self) -> &'a str {
        self.documents.last().copied().unwrap_or(self.tree)
    }

    /// The leaf name with Android's `%XX` escapes resolved (`primary%3ADocs`).
    pub fn leaf_name(&self) -> String {
        percent_decode_saf(self.leaf())
    }
}

/// Escapes URI-reserved characters (`%`, `?`, `#`, `/`) in a single SAF child
/// display name so appending `/document/<encoded>` preserves literal `%XX`,
/// `?`, and `#` characters across `Uri.parse` and `percent_decode_saf`.
pub fn encode_saf_segment(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            '/' => out.push_str("%2F"),
            _ => out.push(ch),
        }
    }
    out
}

fn saf_segment_has_dot_traversal(decoded: &str) -> bool {
    decoded.is_empty()
        || decoded.chars().any(char::is_control)
        || decoded
            .split(['/', '\\', ':'])
            .any(|part| part == "." || part == "..")
}

/// Parses `content://authority/tree/<tree>[/document/<id>[/document/<id>...]]`.
pub fn parse_saf_document_uri(uri: &str) -> Result<SafDocumentPath<'_>, PlatformError> {
    let unsupported = || PlatformError::UnsupportedUri(uri.to_string());
    if uri.contains('\0')
        || uri.contains('?')
        || uri.contains('#')
        || uri.chars().any(char::is_control)
    {
        return Err(unsupported());
    }
    let rest = uri.strip_prefix("content://").ok_or_else(unsupported)?;
    let (authority, path) = rest.split_once('/').ok_or_else(unsupported)?;
    if authority.is_empty() || authority == "." || authority == ".." {
        return Err(unsupported());
    }
    let tree_and_rest = path.strip_prefix("tree/").ok_or_else(unsupported)?;
    let (tree, tail) = match tree_and_rest.split_once('/') {
        Some((tree, tail)) => (tree, tail),
        None => (tree_and_rest, ""),
    };
    if tree.is_empty() || saf_segment_has_dot_traversal(&percent_decode_saf(tree)) {
        return Err(unsupported());
    }
    let mut documents = Vec::new();
    if !tail.is_empty() {
        let document = tail.strip_prefix("document/").ok_or_else(unsupported)?;
        for segment in document.split("/document/") {
            if segment.is_empty() || saf_segment_has_dot_traversal(&percent_decode_saf(segment)) {
                return Err(unsupported());
            }
            documents.push(segment);
        }
    }
    Ok(SafDocumentPath { authority, tree, documents })
}

fn saf_mkdir_all(bridge: &dyn android::SafBridge, path: &str) -> Result<(), PlatformError> {
    let parsed = parse_saf_document_uri(path)?;
    // The bridge creates one directory below a parent, so walk from the granted
    // tree down. An intermediate directory is created once, never twice, and an
    // existing one is accepted by the bridge.
    let mut parent = parsed.tree_uri();
    for document in &parsed.documents {
        let name = percent_decode_saf(document);
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        parent = bridge.mkdir_uri(&parent, &name)?;
    }
    Ok(())
}

fn saf_write_bytes(
    bridge: &dyn android::SafBridge,
    path: &str,
    data: &[u8],
) -> Result<(), PlatformError> {
    let parsed = parse_saf_document_uri(path)?;
    if parsed.documents.is_empty() {
        // A granted tree is a directory; writing over it would replace a whole
        // subtree with one file.
        return Err(PlatformError::UnsupportedUri(path.to_string()));
    }
    let name = parsed.leaf_name();
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(PlatformError::UnsupportedUri(path.to_string()));
    }
    bridge.write_uri_bytes(&parsed.parent_uri(), &name, data)?;
    Ok(())
}

fn saf_rename(
    bridge: &dyn android::SafBridge,
    from: &str,
    to: &str,
) -> Result<(), PlatformError> {
    let parsed = parse_saf_document_uri(from)?;
    if parsed.documents.is_empty() {
        return Err(PlatformError::UnsupportedUri(from.to_string()));
    }
    if to.is_empty()
        || to.starts_with("content://")
        || to.contains('/')
        || to.contains('\\')
        || to.chars().any(char::is_control)
        || to == "."
        || to == ".."
    {
        return Err(PlatformError::UnsupportedUri(to.to_string()));
    }
    bridge.rename_uri(from, to)?;
    Ok(())
}

/// Decodes the `%XX` escapes Android writes into a document id (`primary%3A`).
fn percent_decode_saf(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (
                (bytes[index + 1] as char).to_digit(16),
                (bytes[index + 2] as char).to_digit(16),
            ) {
                out.push(((high << 4) | low) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn resolve_os_path(path: &str) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        windows::to_extended_length_path(Path::new(path))
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from(path)
    }
}

fn entry_from_symlink_meta(
    name: String,
    full_path: &Path,
    meta: &std::fs::Metadata,
) -> FileEntry {
    let file_type = meta.file_type();
    let is_symlink = file_type.is_symlink();
    let (is_dir, broken_link, effective_size) = if is_symlink {
        match std::fs::metadata(full_path) {
            Ok(target_meta) => {
                let dir = target_meta.is_dir();
                (dir, false, if dir { 0 } else { target_meta.len() })
            }
            Err(_) => (false, true, 0),
        }
    } else {
        let dir = file_type.is_dir();
        (dir, false, if dir { 0 } else { meta.len() })
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    #[cfg(unix)]
    let (owner, group) = {
        use std::os::unix::fs::MetadataExt;
        (Some(meta.uid().to_string()), Some(meta.gid().to_string()))
    };
    #[cfg(not(unix))]
    let (owner, group) = (None, None);
    FileEntry {
        name,
        size: effective_size,
        is_dir,
        is_symlink,
        broken_link,
        date: if mtime > 0 {
            gui_os::format_listing_date(mtime)
        } else {
            String::new()
        },
        mtime,
        permissions: sys::format_permissions(meta),
        owner,
        group,
    }
}

impl LocalFs for NativeLocalFs {
    fn list_roots(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
        // Each target collects its own roots and tree grants; a grant the
        // shell cannot enumerate is left out rather than hiding the roots that
        // did resolve.
        #[cfg(target_os = "android")]
        {
            sys::list_roots(self.saf.as_deref())
        }
        #[cfg(not(target_os = "android"))]
        {
            // Only a host with a SAF bridge (a test on a desktop) can have
            // granted trees on top of its own filesystem roots.
            let mut roots = sys::list_roots();
            if let Some(bridge) = self.saf.as_deref() {
                roots.extend(bridge.granted_trees()?);
            }
            Ok(roots)
        }
    }

    fn list_dir(&self, path: &str) -> Result<Vec<FileEntry>, PlatformError> {
        if path.starts_with("content://") {
            let _ = parse_saf_document_uri(path)?;
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.list_tree(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }

        let resolved = resolve_os_path(path);
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&resolved)? {
            let item = item?;
            let item_path = item.path();
            let meta = std::fs::symlink_metadata(&item_path)?;
            let name = item.file_name().to_string_lossy().into_owned();
            entries.push(entry_from_symlink_meta(name, &item_path, &meta));
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    fn stat(&self, path: &str) -> Result<FileEntry, PlatformError> {
        if path.starts_with("content://") {
            let _ = parse_saf_document_uri(path)?;
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.stat_uri(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        let resolved = resolve_os_path(path);
        let meta = std::fs::symlink_metadata(&resolved)?;
        let name = Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string());
        Ok(entry_from_symlink_meta(name, &resolved, &meta))
    }

    fn mkdir_all(&self, path: &str) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            if let Some(bridge) = self.saf.as_deref() {
                return saf_mkdir_all(bridge, path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        std::fs::create_dir_all(resolve_os_path(path))?;
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            let parsed = parse_saf_document_uri(path)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(path.to_string()));
            }
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.delete_uri(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        let resolved = resolve_os_path(path);
        #[cfg(windows)]
        {
            match std::fs::remove_file(&resolved) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if std::fs::symlink_metadata(&resolved)
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                    {
                        std::fs::remove_dir(&resolved)?;
                        return Ok(());
                    }
                    return Err(err.into());
                }
            }
        }
        #[cfg(not(windows))]
        {
            std::fs::remove_file(resolved)?;
            Ok(())
        }
    }

    fn remove_dir_all(&self, path: &str) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            let parsed = parse_saf_document_uri(path)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(path.to_string()));
            }
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.delete_uri(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        std::fs::remove_dir_all(resolve_os_path(path))?;
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), PlatformError> {
        if from.starts_with("content://") || to.starts_with("content://") {
            if let Some(bridge) = self.saf.as_deref() {
                return saf_rename(bridge, from, to);
            }
            return Err(PlatformError::UnsupportedUri(from.to_string()));
        }
        sys::atomic_replace(Path::new(from), Path::new(to))
    }

    fn read_bytes(&self, path: &str) -> Result<Vec<u8>, PlatformError> {
        if path.starts_with("content://") {
            let parsed = parse_saf_document_uri(path)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(path.to_string()));
            }
            if let Some(bridge) = self.saf.as_deref() {
                return bridge.read_uri_bytes(path);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        Ok(std::fs::read(resolve_os_path(path))?)
    }

    fn write_bytes_atomic(&self, path: &str, data: &[u8]) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            // A SAF document has no pathname to rename onto, so the bridge
            // writes the bytes itself instead of stage-then-rename.
            if let Some(bridge) = self.saf.as_deref() {
                return saf_write_bytes(bridge, path, data);
            }
            return Err(PlatformError::UnsupportedUri(path.to_string()));
        }
        let target = Path::new(path);
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(
            ".{}.tmp.{}.{}",
            target
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default(),
            std::process::id(),
            seq
        );
        let temp_path = parent.join(temp_name);
        {
            let mut f = std::fs::File::create(resolve_os_path(&temp_path.to_string_lossy()))?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        if let Err(err) = sys::atomic_replace(&temp_path, target) {
            let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
            return Err(err);
        }
        Ok(())
    }

    fn set_mtime(&self, path: &str, mtime: i64) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            // `DocumentsContract` has no last-modified column the caller can
            // write, so preserving a timestamp fails loudly instead of
            // reporting a transfer as complete when it was not preserved.
            return Err(PlatformError::UnsupportedUri(
                "Timestamps cannot be set on a granted Android folder.".to_string(),
            ));
        }
        let target = resolve_os_path(path);
        let file = terminal::open_path_for_set_times(&target)?;
        let times = std::fs::FileTimes::new()
            .set_modified(terminal::system_time_from_unix_secs(mtime));
        file.set_times(times)?;
        Ok(())
    }

    fn set_permissions_mode(&self, path: &str, mode: u32) -> Result<(), PlatformError> {
        if path.starts_with("content://") {
            return Err(PlatformError::UnsupportedUri(
                "POSIX permissions do not exist on a granted Android folder.".to_string(),
            ));
        }
        sys::set_mode(Path::new(path), mode)
    }

    fn stage_to_file(&self, source: &str, dest_path: &Path) -> Result<u64, PlatformError> {
        if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
        }
        if source.starts_with("content://") {
            let parsed = parse_saf_document_uri(source)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(source.to_string()));
            }
            let Some(bridge) = self.saf.as_deref() else {
                return Err(PlatformError::UnsupportedUri(source.to_string()));
            };
            let mut out = sys::open_private_temp_file(&resolve_os_path(&dest_path.to_string_lossy()))?;
            let mut offset = 0u64;
            loop {
                let chunk = bridge.read_uri_chunk(source, offset, android::SAF_CHUNK_BYTES)?;
                if chunk.is_empty() {
                    break;
                }
                out.write_all(&chunk)?;
                let len = chunk.len();
                offset = offset.saturating_add(len as u64);
                if len < android::SAF_CHUNK_BYTES {
                    break;
                }
            }
            out.sync_all()?;
            return Ok(offset);
        }
        let mut src = std::fs::File::open(resolve_os_path(source))?;
        let mut out = sys::open_private_temp_file(&resolve_os_path(&dest_path.to_string_lossy()))?;
        let written = std::io::copy(&mut src, &mut out)?;
        out.sync_all()?;
        Ok(written)
    }

    fn publish_from_file(&self, staged_path: &Path, dest: &str) -> Result<u64, PlatformError> {
        if dest.starts_with("content://") {
            let Some(bridge) = self.saf.as_deref() else {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            };
            if !bridge.supports_chunked_write() {
                let bytes = std::fs::read(resolve_os_path(&staged_path.to_string_lossy()))?;
                saf_write_bytes(bridge, dest, &bytes)?;
                return Ok(bytes.len() as u64);
            }
            let parsed = parse_saf_document_uri(dest)?;
            if parsed.documents.is_empty() {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            }
            let name = parsed.leaf_name();
            if name.is_empty() || name == "." || name == ".." || name.contains('/') {
                return Err(PlatformError::UnsupportedUri(dest.to_string()));
            }
            // The stage is opened before the destination is created. Opening a
            // granted document for writing truncates it - that is what the
            // provider's `"wt"` output stream does - so a stage that is missing
            // or unreadable has to fail while the destination still holds the
            // bytes it held before this download was attempted.
            let mut src = std::fs::File::open(resolve_os_path(&staged_path.to_string_lossy()))?;
            let target_uri = bridge.begin_write_uri(&parsed.parent_uri(), &name)?;
            let mut buf = vec![0u8; android::SAF_CHUNK_BYTES];
            let mut total = 0u64;
            loop {
                use std::io::Read as _;
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                bridge.append_uri_chunk(&target_uri, &buf[..n])?;
                total = total.saturating_add(n as u64);
            }
            return Ok(total);
        }
        let mut src = std::fs::File::open(resolve_os_path(&staged_path.to_string_lossy()))?;
        let target = Path::new(dest);
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_path = parent.join(format!(
            ".{}.tmp.{}.{}",
            target.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(),
            std::process::id(),
            seq
        ));
        let written = {
            let mut out = std::fs::File::create(resolve_os_path(&temp_path.to_string_lossy()))?;
            let w = std::io::copy(&mut src, &mut out)?;
            out.sync_all()?;
            w
        };
        if let Err(err) = sys::atomic_replace(&temp_path, target) {
            let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
            return Err(err);
        }
        Ok(written)
    }

    fn copy_streamed(&self, source: &str, dest: &str) -> Result<u64, PlatformError> {
        if !source.starts_with("content://") && !dest.starts_with("content://") {
            return self.publish_from_file(Path::new(source), dest);
        }
        let Some(bridge) = self.saf.as_deref() else {
            return Err(PlatformError::UnsupportedUri(
                if source.starts_with("content://") { source } else { dest }.to_string(),
            ));
        };
        if dest.starts_with("content://") && !bridge.supports_chunked_write() {
            let bytes = self.read_bytes(source)?;
            self.write_bytes_atomic(dest, &bytes)?;
            return Ok(bytes.len() as u64);
        }
        if source.starts_with("content://") && !dest.starts_with("content://") {
            let target = Path::new(dest);
            let parent = target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let temp_path = parent.join(format!(
                ".{}.tmp.{}.{}",
                target.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(),
                std::process::id(),
                seq
            ));
            let written = self.stage_to_file(source, &temp_path)?;
            if let Err(err) = sys::atomic_replace(&temp_path, target) {
                let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
                return Err(err);
            }
            return Ok(written);
        }
        if !source.starts_with("content://") && dest.starts_with("content://") {
            return self.publish_from_file(Path::new(source), dest);
        }
        let parsed_src = parse_saf_document_uri(source)?;
        if parsed_src.documents.is_empty() {
            return Err(PlatformError::UnsupportedUri(source.to_string()));
        }
        let parsed = parse_saf_document_uri(dest)?;
        if parsed.documents.is_empty() {
            return Err(PlatformError::UnsupportedUri(dest.to_string()));
        }
        let name = parsed.leaf_name();
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(PlatformError::UnsupportedUri(dest.to_string()));
        }
        // The source's first chunk is read before the destination is created,
        // because opening a granted document for writing truncates it. A source
        // that was deleted, whose grant was revoked or whose provider simply
        // refuses the read therefore fails the copy while the destination still
        // holds the bytes it held before, instead of leaving an empty document
        // where the copy was meant to land.
        let first = bridge.read_uri_chunk(source, 0, android::SAF_CHUNK_BYTES)?;
        let target_uri = bridge.begin_write_uri(&parsed.parent_uri(), &name)?;
        let mut offset = 0u64;
        if !first.is_empty() {
            bridge.append_uri_chunk(&target_uri, &first)?;
            offset = first.len() as u64;
        }
        if first.len() < android::SAF_CHUNK_BYTES {
            return Ok(offset);
        }
        loop {
            let chunk = bridge.read_uri_chunk(source, offset, android::SAF_CHUNK_BYTES)?;
            if chunk.is_empty() {
                break;
            }
            bridge.append_uri_chunk(&target_uri, &chunk)?;
            let len = chunk.len();
            offset = offset.saturating_add(len as u64);
            if len < android::SAF_CHUNK_BYTES {
                break;
            }
        }
        Ok(offset)
    }
}

/// Static reason a platform reports when it has no SSH agent to ask, or
/// `None` when the build probes for an agent socket instead.
pub fn ssh_agent_missing_reason() -> Option<&'static str> {
    sys::ssh_agent_missing_reason()
}

/// Default per-user configuration directory (`~/.config/sshboss` on Linux,
/// `%APPDATA%\SSHBoss` on Windows, app-private `config` on Android).
pub fn default_config_dir() -> PathBuf {
    if let Some(override_dir) = std::env::var_os("SSHBOSS_CONFIG_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_dir);
    }
    sys::default_config_dir()
}

/// Alias used by `CommanderService` for the active per-user config directory.
pub fn config_dir() -> PathBuf {
    default_config_dir()
}

/// Whether a process identifier is still live; used to reap private per-process
/// key material left behind by an unclean shutdown.
pub fn process_is_running(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    { return windows::process_is_running(pid); }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    { return Path::new("/proc").join(pid.to_string()).exists(); }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "android")))]
    { let _ = pid; true }
}

/// Atomically writes sensitive configuration files (`sessions.ini`,
/// `sessions.key`, `sshhostkeys`) with owner-only permissions.
pub fn write_private_file_atomic(target: &Path, content: &[u8]) -> Result<(), PlatformError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    sys::ensure_private_dir(parent)?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sshboss".to_string());
    let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut file = sys::open_private_temp_file(&temp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
    }

    if let Err(err) = sys::atomic_replace(&temp_path, target) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(err);
    }
    Ok(())
}

/// Atomically writes a sensitive file (such as an encrypted backup export)
/// with owner-only (`0600` / owner-only DACL) file permissions into an
/// arbitrary user directory WITHOUT altering the parent directory's existing
/// permissions or Windows DACL.
pub fn write_owner_only_file_atomic(target: &Path, content: &[u8]) -> Result<(), PlatformError> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(resolve_os_path(&parent.to_string_lossy()))?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sshboss".to_string());
    let temp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    {
        let mut file = sys::open_private_temp_file(&resolve_os_path(&temp_path.to_string_lossy()))?;
        file.write_all(content)?;
        file.sync_all()?;
    }

    if let Err(err) = sys::atomic_replace(&temp_path, target) {
        let _ = std::fs::remove_file(resolve_os_path(&temp_path.to_string_lossy()));
        return Err(err);
    }
    Ok(())
}

/// Atomically replaces `target_path` with `temp_path` on the same filesystem
/// (handling Windows `MOVEFILE_REPLACE_EXISTING` and extended-length paths).
pub fn atomic_replace_file(temp_path: &Path, target_path: &Path) -> Result<(), PlatformError> {
    sys::atomic_replace(temp_path, target_path)
}

/// Publishes `source` at `target` when, and only when, nothing exists there.
///
/// Publication happens on the destination's filesystem, so a crash leaves
/// either no file or the whole file - never a half-written one - and a
/// concurrent actor that created `target` first is reported as
/// [`PlatformError::AlreadyExists`] instead of being overwritten.
///
/// The no-replace move is the one primitive: a hard link is not. A link fails
/// on filesystems that do not support them (FAT, some network shares) and on
/// Android's own storage, where they are unavailable by policy, and the
/// fallback that would replace the destination is exactly what must not
/// happen. `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING` on Windows,
/// `renameat2(RENAME_NOREPLACE)` on Linux and Android, and `renamex_np` on
/// macOS all answer `EEXIST`/`ERROR_ALREADY_EXISTS` for an occupied name and
/// never replace it.
pub fn publish_no_replace(source: &Path, target: &Path) -> Result<(), PlatformError> {
    match gui_os::rename_no_replace(source, target) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(PlatformError::AlreadyExists(target.display().to_string()))
        }
        Err(error) => Err(PlatformError::Io(error)),
    }
}

/// Creates `path` (and missing parent directories) with owner-only (`0700` on Unix) permissions.
pub fn create_private_dir(path: &Path) -> Result<(), PlatformError> {
    sys::ensure_private_dir(path)
}

/// Flush directory metadata for durable rename/create/delete ordering.
/// Fails closed on filesystems or platforms that cannot provide this barrier.
pub fn sync_directory(path: &Path) -> Result<(), PlatformError> {
    sys::sync_directory(path)
}

/// Creates a brand-new owner-only file (`O_CREAT | O_EXCL`, `0600` on Unix),
/// refusing to overwrite an existing file (used by `ConvertPpkToOpenSsh`).
pub fn write_exclusive_private_file(target: &Path, content: &[u8]) -> Result<(), PlatformError> {
    sys::create_exclusive_private_file(target, content)
}

/// Opens an existing file for read/write that the caller locks or truncates,
/// refusing symbolic links, reparse points, special files, and files that are
/// hard-linked more than once. `None` means "not a private, ordinary file".
pub fn open_private_file_no_follow(target: &Path) -> Result<std::fs::File, PlatformError> {
    sys::open_regular_file_no_follow(target)
        .ok_or_else(|| PlatformError::Io(std::io::Error::other(
            "not an ordinary, singly-linked file")))
}

/// Creates a brand-new owner-only file (`0600` on Unix) for content the caller
/// writes and locks itself; unlike `write_exclusive_private_file` the handle
/// stays open, so the caller keeps an exclusive `flock` for its lifetime.
pub fn create_private_file(target: &Path) -> Result<std::fs::File, PlatformError> {
    sys::create_private_file(target)
}

/// An advisory, interprocess exclusive lock for one configuration directory.
/// The persistent lock file must never be renamed or unlinked: all cooperating
/// processes must lock the same file for the full duration of their access.
/// This does not protect against older clients or arbitrary external writers.
pub struct ConfigDirectoryLock {
    _file: std::fs::File,
    root: PathBuf,
}

impl ConfigDirectoryLock {
    /// Try to acquire the lock without waiting. Dropping the returned guard,
    /// including on normal process termination, releases the OS lock. The OS
    /// also releases it if the process is killed.
    pub fn try_acquire(config_dir: &Path) -> Result<Self, PlatformError> {
        Self::acquire(config_dir, false)
    }

    /// Do not alter permissions of an existing configuration directory.
    pub fn try_acquire_preserving_directory(config_dir: &Path) -> Result<Self, PlatformError> {
        Self::acquire(config_dir, true)
    }

    fn acquire(config_dir: &Path, preserve_directory: bool) -> Result<Self, PlatformError> {
        if preserve_directory && config_dir.is_dir() {
            // In particular this may be the application directory.
        } else {
            create_private_dir(config_dir)?;
        }
        let path = config_dir.join(".configuration.lock");
        let file = match std::fs::symlink_metadata(&path) {
            Ok(_) => open_private_file_no_follow(&path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match create_private_file(&path) {
                    Ok(file) => file,
                    // Another cooperating process may create it first.
                    Err(PlatformError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => open_private_file_no_follow(&path)?,
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(PlatformError::Io(e)),
        };
        file.try_lock().map_err(|error| PlatformError::Io(std::io::Error::other(
            format!("Cannot acquire configuration directory lock: {error}"))))?;
        let root = std::fs::canonicalize(config_dir).map_err(PlatformError::Io)?;
        Ok(Self { _file: file, root })
    }

    /// Check that this guard was acquired for this configuration directory.
    pub fn covers_directory(&self, config_dir: &Path) -> bool {
        std::fs::canonicalize(config_dir).is_ok_and(|path| path == self.root)
    }
}

const INSTANCE_IPC_FILE: &str = ".instance-ipc";

/// What one automation request may carry, and the wire cap that covers its
/// base64 expansion. Both are enforced on each side: the client refuses to
/// send more, the server stops reading at the wire cap.
pub const AUTOMATION_MAX_REQUEST: usize = 1 << 20;
const AUTOMATION_MAX_WIRE: usize = (AUTOMATION_MAX_REQUEST / 3 + 1) * 4 + 128;

type AutomationHandler = std::sync::Arc<dyn Fn(&str) -> (u16, String) + Send + Sync>;

fn constant_time_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Owner-authenticated loopback IPC listener used by the primary desktop window
/// so launching `sshboss-gui` a second time activates/restores the existing
/// window instead of failing with a configuration directory lock error.
pub struct SingleInstanceServer {
    endpoint_file: PathBuf,
    addr: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl SingleInstanceServer {
    pub fn start<F>(config_dir: &Path, on_activate: F) -> Result<Self, PlatformError>
    where
        F: Fn() + Send + Sync + 'static,
    {
        Self::start_with_urls(config_dir, move |url| {
            if url.is_some() { return false; }
            on_activate();
            true
        })
    }

    /// Authenticated activation with an optional untrusted URL. The callback must
    /// return false if it cannot retain the URL; credentials are never written to disk.
    pub fn start_with_urls<F>(config_dir: &Path, on_activate: F) -> Result<Self, PlatformError>
    where
        F: Fn(Option<String>) -> bool + Send + Sync + 'static,
    {
        Self::start_with(config_dir, on_activate, None)
    }

    /// The same authenticated channel, plus one request/response command for
    /// local automation. `on_request` receives the envelope text the caller
    /// sent and returns the status and payload to send back; what it may reach
    /// is the service's decision, not this transport's.
    pub fn start_with_automation<F, G>(
        config_dir: &Path,
        on_activate: F,
        on_request: G,
    ) -> Result<Self, PlatformError>
    where
        F: Fn(Option<String>) -> bool + Send + Sync + 'static,
        G: Fn(&str) -> (u16, String) + Send + Sync + 'static,
    {
        let handler: AutomationHandler = std::sync::Arc::new(on_request);
        Self::start_with(config_dir, on_activate, Some(handler))
    }

    fn start_with<F>(
        config_dir: &Path,
        on_activate: F,
        on_request: Option<AutomationHandler>,
    ) -> Result<Self, PlatformError>
    where
        F: Fn(Option<String>) -> bool + Send + Sync + 'static,
    {
        create_private_dir(config_dir)?;
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        let mut raw_token = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *raw_token);
        let token_hex = Zeroizing::new(
            raw_token
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
        let endpoint_file = config_dir.join(INSTANCE_IPC_FILE);
        let record = Zeroizing::new(format!("{addr} {}\n", token_hex.as_str()));
        write_private_file_atomic(&endpoint_file, record.as_bytes())?;

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let expected_activate = Zeroizing::new(format!("ACTIVATE {}", token_hex.as_str()));
        let expected_request = Zeroizing::new(format!("REQUEST {}", token_hex.as_str()));
        std::thread::Builder::new()
            .name("sshboss-single-instance".to_string())
            .spawn(move || {
                use std::io::{BufRead, BufReader, Read, Write as _};
                for incoming in listener.incoming() {
                    if stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        continue;
                    };
                    // A request may carry a large envelope; the cap below is what
                    // bounds the read, so the timeout only has to stop a peer that
                    // never finishes sending.
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
                    let mut line = Zeroizing::new(String::new());
                    let read_ok = {
                        let mut reader = BufReader::new((&stream).take(AUTOMATION_MAX_WIRE as u64));
                        reader.read_line(&mut line).is_ok() && line.ends_with('\n')
                    };
                    if !read_ok { continue; }
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                    let Some((command, rest)) = trimmed.split_once(' ') else { continue; };
                    let (token, encoded) = rest.split_once(' ').unwrap_or((rest, ""));
                    let expected = match command {
                        "ACTIVATE" => &expected_activate,
                        "REQUEST" => &expected_request,
                        _ => continue,
                    };
                    let auth = Zeroizing::new(format!("{command} {token}"));
                    if !constant_time_bytes_eq(auth.as_bytes(), expected.as_bytes()) { continue; }
                    if command == "REQUEST" {
                        let Some(handler) = on_request.as_ref() else {
                            // A build with no automation handler still tells a
                            // client holding the right token why, because the
                            // token already proves it is the user's own process.
                            let _ = stream.write_all(b"ERR unsupported\n");
                            let _ = stream.flush();
                            continue;
                        };
                        let Some(bytes) = BASE64.decode(encoded).ok() else {
                            let _ = stream.write_all(b"ERR bad-envelope\n");
                            let _ = stream.flush();
                            continue;
                        };
                        let Ok(envelope) = String::from_utf8(bytes) else {
                            let _ = stream.write_all(b"ERR bad-envelope\n");
                            let _ = stream.flush();
                            continue;
                        };
                        let (status, payload) = handler(&envelope);
                        let reply = Zeroizing::new(format!("OK {status} {}\n", BASE64.encode(payload.as_bytes())));
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.flush();
                        continue;
                    }
                    let url = if encoded.is_empty() { None } else {
                        let Ok(bytes) = BASE64.decode(encoded) else { continue; };
                        let Ok(value) = String::from_utf8(bytes) else { continue; };
                        if !cli_args::is_session_url(&value) { continue; }
                        Some(value)
                    };
                    if on_activate(url) {
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                    }
                }
            })
            .map_err(PlatformError::Io)?;

        Ok(Self {
            endpoint_file,
            addr,
            stop,
        })
    }
}

impl Drop for SingleInstanceServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = std::fs::remove_file(&self.endpoint_file);
        let _ = std::net::TcpStream::connect_timeout(
            &self.addr,
            std::time::Duration::from_millis(50),
        );
    }
}

/// Signals an already-running primary desktop instance for `config_dir` to show
/// and focus its main window, returning `true` when the primary acknowledged.
pub fn try_signal_running_instance(config_dir: &Path) -> bool {
    try_signal_running_instance_with_url(config_dir, None)
}

/// Read the running instance's endpoint and token. The file is opened without
/// following a symlink and must already be owner-only, so a token another
/// account planted is not a token this process will use.
fn read_instance_endpoint(config_dir: &Path) -> Option<(std::net::SocketAddr, Zeroizing<String>)> {
    use std::io::Read;
    let endpoint_file = config_dir.join(INSTANCE_IPC_FILE);
    let mut file = open_private_file_no_follow(&endpoint_file).ok()?;
    let mut contents = Zeroizing::new(String::new());
    file.read_to_string(&mut contents).ok()?;
    let mut parts = contents.split_whitespace();
    let (Some(addr_str), Some(token)) = (parts.next(), parts.next()) else {
        return None;
    };
    if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let addr = addr_str.parse::<std::net::SocketAddr>().ok()?;
    if !addr.ip().is_loopback() {
        return None;
    }
    Some((addr, Zeroizing::new(token.to_string())))
}

/// Deliver a URL in memory over the authenticated channel, never via the endpoint file.
pub fn try_signal_running_instance_with_url(config_dir: &Path, url: Option<&str>) -> bool {
    if url.is_some_and(|value| !cli_args::is_session_url(value)) { return false; }
    use std::io::{BufRead, BufReader};
    let Some((addr, token)) = read_instance_endpoint(config_dir) else {
        return false;
    };
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(350))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(350)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(350)));
    let msg = Zeroizing::new(match url {
        Some(value) => format!("ACTIVATE {} {}\n", token.as_str(), BASE64.encode(value)),
        None => format!("ACTIVATE {}\n", token.as_str()),
    });
    if stream.write_all(msg.as_bytes()).is_err() || stream.flush().is_err() {
        return false;
    }
    let mut reply = String::new();
    let mut reader = BufReader::new(stream);
    reader.read_line(&mut reply).is_ok() && reply.trim() == "OK"
}

/// Send one automation request to the running instance for `config_dir` and
/// return its status and payload.
///
/// This is the whole client protocol: read the endpoint file, connect to the
/// loopback address it names, present the token, send a base64 envelope, read
/// one line of status and one line of base64 payload. A wrapper in another
/// language has to do the same three things and nothing else; none of them
/// requires a build of this crate.
pub fn automation_request(config_dir: &Path, envelope: &str) -> Result<(u16, String), PlatformError> {
    use std::io::{BufRead, BufReader};
    if envelope.len() > AUTOMATION_MAX_REQUEST {
        return Err(PlatformError::Unsupported(
            "An automation request must be 1 MiB or smaller.".to_string(),
        ));
    }
    let (addr, token) = read_instance_endpoint(config_dir).ok_or_else(|| {
        PlatformError::Unsupported(
            "No running instance is published for this configuration directory.".to_string(),
        )
    })?;
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(350))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(30)));
    let wire = Zeroizing::new(format!("REQUEST {} {}\n", token.as_str(), BASE64.encode(envelope)));
    stream.write_all(wire.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let trimmed = status_line.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed == "ERR unsupported" {
        return Err(PlatformError::Unsupported(
            "This build has no automation channel.".to_string(),
        ));
    }
    if trimmed == "ERR bad-envelope" {
        return Err(PlatformError::Unsupported(
            "The instance refused the envelope as unreadable.".to_string(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("OK ") else {
        return Err(PlatformError::Unsupported(
            "The instance did not answer the automation request.".to_string(),
        ));
    };
    // The status and the payload share one line: `OK <status> <base64>`. Reading
    // a second line here would wait for a reply the server never sends, so the
    // split is the protocol, not a convenience.
    let (status_text, encoded) = rest.split_once(' ').unwrap_or((rest, ""));
    let status = status_text.parse::<u16>().map_err(|_| {
        PlatformError::Unsupported("The instance answered with a status this client cannot read.".to_string())
    })?;
    let bytes = BASE64.decode(encoded).map_err(|_| {
        PlatformError::Unsupported("The instance answered with a payload this client cannot read.".to_string())
    })?;
    let payload = String::from_utf8(bytes).map_err(|_| {
        PlatformError::Unsupported("The instance answered with a payload that is not UTF-8.".to_string())
    })?;
    Ok((status, payload))
}

/// Creates a FIFO at `target` for tests that must prove a special file is
/// refused. Only Unix can make one, so Windows reports `Unsupported` and the
/// caller skips the assertion instead of pretending the case is covered.
pub fn create_fifo_fixture(target: &Path) -> Result<(), PlatformError> {
    sys::create_fifo(target)
}

/// Legacy master-key loader: reads `sessions.key` in the formats old builds
/// wrote (raw bytes or base64). The vault itself is password-only on every
/// build — the hardware-backed wrappers were never wired and have been
/// removed rather than left as dead surface.
#[derive(Default)]
pub struct NativeSecretVault {}

impl NativeSecretVault {
    pub fn new() -> Self {
        Self::default()
    }
}

fn decode_stored_master_key(raw_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
    if raw_bytes.starts_with(b"SSHBOSSVLT1") || raw_bytes.starts_with(b"SSHBOSSKST1") {
        return Err(PlatformError::SecretVault(
            "sessions.key is protected by the local vault; unlock it in SSHBoss Commander first".to_string(),
        ));
    }
    if raw_bytes.len() == MASTER_KEY_LEN {
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(raw_bytes);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw_bytes)
        .map_err(|_| PlatformError::SecretVault("Invalid master key encoding".to_string()))?
        .trim();

    let decoded = Zeroizing::new(
        BASE64
            .decode(text.as_bytes())
            .map_err(|_| PlatformError::SecretVault("Invalid base64 master key".to_string()))?,
    );
    if decoded.len() != MASTER_KEY_LEN {
        return Err(PlatformError::SecretVault(
            "Invalid sessions.key length".to_string(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl SecretVault for NativeSecretVault {
    fn load_master_key(
        &self,
        config_dir: &Path,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, PlatformError> {
        let key_path = config_dir.join("sessions.key");
        let raw = match std::fs::read(&key_path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(PlatformError::Io(err)),
        };
        let key = decode_stored_master_key(&raw)?;
        Ok(Some(key))
    }

    fn load_or_create_master_key(
        &self,
        config_dir: &Path,
    ) -> Result<Zeroizing<[u8; 32]>, PlatformError> {
        if let Some(existing) = self.load_master_key(config_dir)? {
            return Ok(existing);
        }
        let mut generated = Zeroizing::new([0u8; 32]);
        rand::thread_rng().fill_bytes(&mut *generated);
        let key_path = config_dir.join("sessions.key");

        // New legacy keys are plain base64: the hardware-backed wrappers were
        // never wired and have been removed, so there is nothing to wrap with.
        let encoded = format!("{}\n", BASE64.encode(*generated));
        write_private_file_atomic(&key_path, encoded.as_bytes())?;
        Ok(generated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_lock_excludes_other_handles_until_released() {
        let root = std::env::temp_dir().join(format!("sshboss-config-lock-{}-{}", std::process::id(), rand::random::<u64>()));
        let first = ConfigDirectoryLock::try_acquire(&root).unwrap();
        assert!(ConfigDirectoryLock::try_acquire(&root).is_err());
        drop(first);
        let next = ConfigDirectoryLock::try_acquire(&root).unwrap();
        drop(next);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn configuration_lock_rejects_non_regular_lock_file() {
        let root = std::env::temp_dir().join(format!("sshboss-config-lock-bad-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(root.join(".configuration.lock")).unwrap();
        assert!(ConfigDirectoryLock::try_acquire(&root).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn single_instance_server_activates_callback_and_cleans_up_on_drop() {
        let root = std::env::temp_dir().join(format!(
            "sshboss-single-instance-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        assert!(!try_signal_running_instance(&root));
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_cb = hits.clone();
        let server = SingleInstanceServer::start(&root, move || {
            hits_cb.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();
        assert!(try_signal_running_instance(&root));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        drop(server);
        assert!(!try_signal_running_instance(&root));
        let _ = std::fs::remove_dir_all(root);
    }

    /// The automation command is the documented protocol: an authenticated
    /// envelope in, one status and one payload out. This case drives it over a
    /// real loopback socket, the way a wrapper in another language would.
    #[test]
    fn automation_requests_round_trip_and_refuse_a_wrong_token() {
        let root = std::env::temp_dir().join(format!(
            "sshboss-automation-{}-{}", std::process::id(), rand::random::<u64>()
        ));
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = seen.clone();
        let server = SingleInstanceServer::start_with_automation(
            &root,
            |_url| true,
            move |envelope| {
                captured.lock().unwrap().push(envelope.to_string());
                (200, r#"{"status":200,"payload":{"ok":true}}"#.to_string())
            },
        )
        .unwrap();
        let (status, payload) = automation_request(&root, r#"{"method":"GET","path":"/api/status"}"#).unwrap();
        assert_eq!(status, 200);
        assert_eq!(payload, r#"{"status":200,"payload":{"ok":true}}"#);
        assert_eq!(*seen.lock().unwrap(), vec![r#"{"method":"GET","path":"/api/status"}"#.to_string()]);

        // A wrong token gets no answer at all, so a process that cannot read the
        // endpoint file cannot learn whether the channel is there.
        let record = std::fs::read_to_string(root.join(INSTANCE_IPC_FILE)).unwrap();
        let addr: std::net::SocketAddr = record.split_whitespace().next().unwrap().parse().unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.write_all(b"REQUEST deadbeef {\"method\":\"GET\"}\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
        assert!(reply.is_empty());
        assert_eq!(seen.lock().unwrap().len(), 1);

        drop(server);
        // With the endpoint gone there is no instance to address, which the
        // client reports instead of connecting to a stale address.
        assert!(automation_request(&root, r#"{"method":"GET","path":"/api/status"}"#).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    /// A server started for activation alone answers nothing to a request: the
    /// token is right, and the build still has no automation channel.
    #[test]
    fn a_server_without_a_handler_reports_unsupported_instead_of_dropping() {
        let root = std::env::temp_dir().join(format!(
            "sshboss-automation-absent-{}-{}", std::process::id(), rand::random::<u64>()
        ));
        let server = SingleInstanceServer::start(&root, || {}).unwrap();
        let error = automation_request(&root, r#"{"method":"GET","path":"/api/status"}"#).unwrap_err();
        assert!(error.to_string().contains("no automation channel"), "{error}");
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }

    /// An envelope the transport cannot read is refused before any handler runs,
    /// and the client is told which of the two refusals it received.
    #[test]
    fn an_unreadable_envelope_never_reaches_the_handler() {
        let root = std::env::temp_dir().join(format!(
            "sshboss-automation-bad-{}-{}", std::process::id(), rand::random::<u64>()
        ));
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = calls.clone();
        let server = SingleInstanceServer::start_with_automation(
            &root,
            |_url| true,
            move |_envelope| {
                counted.fetch_add(1, Ordering::SeqCst);
                (200, "{}".to_string())
            },
        )
        .unwrap();
        let record = std::fs::read_to_string(root.join(INSTANCE_IPC_FILE)).unwrap();
        let mut parts = record.split_whitespace();
        let addr: std::net::SocketAddr = parts.next().unwrap().parse().unwrap();
        let token = parts.next().unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.write_all(format!("REQUEST {token} not-base64!\n").as_bytes()).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
        assert_eq!(reply.trim(), "ERR bad-envelope");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn single_instance_delivers_urls_only_to_authenticated_listener() {
        let root = std::env::temp_dir().join(format!("sshboss-url-ipc-{}-{}", std::process::id(), rand::random::<u64>()));
        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = received.clone();
        let server = SingleInstanceServer::start_with_urls(&root, move |url| {
            captured.lock().unwrap().push(url);
            true
        }).unwrap();
        let url = "sftp://user:secret@example.test/path%20name";
        assert!(try_signal_running_instance_with_url(&root, Some(url)));
        assert!(!try_signal_running_instance_with_url(&root, Some("javascript://evil")));
        assert_eq!(*received.lock().unwrap(), vec![Some(url.to_string())]);
        let record = std::fs::read_to_string(root.join(INSTANCE_IPC_FILE)).unwrap();
        assert!(!record.contains("secret"));
        let addr: std::net::SocketAddr = record.split_whitespace().next().unwrap().parse().unwrap();
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        stream.write_all(b"ACTIVATE wrong c2Z0cDovL2V4YW1wbGUudGVzdA==\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        std::io::Read::read_to_string(&mut stream, &mut reply).unwrap();
        assert!(reply.is_empty());
        assert_eq!(received.lock().unwrap().len(), 1);
        drop(server);
        let _ = std::fs::remove_dir_all(root);
    }

    /// In-memory SAF tree. It is deliberately strict: a name containing a
    /// separator is refused, so a caller that passes a path instead of a single
    /// component fails the test instead of silently creating a document id.
    #[derive(Default)]
    struct MockSaf {
        documents: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
    }

    impl android::SafBridge for MockSaf {
        fn request_tree(&self) -> Result<Option<String>, PlatformError> {
            Ok(Some(
                "content://mock.tree/tree/primary%3ADownload".to_string(),
            ))
        }
        fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
            Ok(vec![LocalRootEntry {
                path: "content://mock.tree/tree/primary%3ADownload".to_string(),
                label: "Downloads (SAF)".to_string(),
                kind: "saf_tree".to_string(),
                read_only: false,
            }])
        }
        fn list_tree(&self, _tree_uri: &str) -> Result<Vec<sshboss_types::FileEntry>, PlatformError> {
            Ok(self
                .documents
                .lock()
                .unwrap()
                .iter()
                .map(|(uri, data)| sshboss_types::FileEntry {
                    name: uri.rsplit('/').next().unwrap_or_default().to_string(),
                    size: data.len() as u64,
                    is_dir: false,
                    is_symlink: false,
                    broken_link: false,
                    date: String::new(),
                    mtime: 0,
                    permissions: String::new(),
                    owner: None,
                    group: None,
                })
                .collect())
        }
        fn stat_uri(&self, uri: &str) -> Result<sshboss_types::FileEntry, PlatformError> {
            self.documents
                .lock()
                .unwrap()
                .iter()
                .find(|(name, _)| name == uri)
                .map(|(_, data)| sshboss_types::FileEntry {
                    name: uri.rsplit('/').next().unwrap_or_default().to_string(),
                    size: data.len() as u64,
                    is_dir: false,
                    is_symlink: false,
                    broken_link: false,
                    date: String::new(),
                    mtime: 0,
                    permissions: String::new(),
                    owner: None,
                    group: None,
                })
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))
        }
        fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
            self.documents
                .lock()
                .unwrap()
                .iter()
                .find(|(name, _)| name == uri)
                .map(|(_, data)| data.clone())
                .ok_or_else(|| PlatformError::UnsupportedUri(uri.to_string()))
        }
        fn write_uri_bytes(
            &self,
            parent_uri: &str,
            name: &str,
            data: &[u8],
        ) -> Result<String, PlatformError> {
            if name.is_empty() || name.contains('/') || name.contains(char::is_control) {
                return Err(PlatformError::UnsupportedUri(name.to_string()));
            }
            // The real adapter builds the URI it reports with `Uri.appendPath`,
            // so a name is stored escaped; a fixture that spliced the raw name
            // in would hide a caller's encoding mistake instead of catching it.
            let uri = format!("{parent_uri}/document/{}", encode_saf_segment(name));
            let mut docs = self.documents.lock().unwrap();
            if let Some((_, existing)) = docs.iter_mut().find(|(n, _)| n == &uri) {
                *existing = data.to_vec();
            } else {
                docs.push((uri.clone(), data.to_vec()));
            }
            Ok(uri)
        }
        fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
            let mut docs = self.documents.lock().unwrap();
            let Some((_, existing)) = docs.iter_mut().find(|(n, _)| n == uri) else {
                return Err(PlatformError::UnsupportedUri(uri.to_string()));
            };
            existing.extend_from_slice(data);
            Ok(())
        }
        fn supports_chunked_write(&self) -> bool {
            true
        }
        fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
            if name.is_empty() || name.contains('/') {
                return Err(PlatformError::UnsupportedUri(name.to_string()));
            }
            Ok(format!("{parent_uri}/document/{}", encode_saf_segment(name)))
        }
        fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
            self.documents.lock().unwrap().retain(|(name, _)| name != uri);
            Ok(())
        }
        fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
            if new_name.contains('/') {
                return Err(PlatformError::UnsupportedUri(new_name.to_string()));
            }
            let mut documents = self.documents.lock().unwrap();
            let Some((name, _)) = documents.iter_mut().find(|(name, _)| name == uri) else {
                return Err(PlatformError::UnsupportedUri(uri.to_string()));
            };
            let parent = name.rsplit_once('/').map(|(parent, _)| parent).unwrap_or_default().to_string();
            *name = format!("{parent}/document/{new_name}");
            Ok(name.clone())
        }
    }

    #[test]
    fn saf_trees_are_local_roots_and_support_the_whole_file_lifecycle() {
        let bridge = std::sync::Arc::new(MockSaf::default());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let roots = fs.list_roots().unwrap();
        assert!(
            roots.iter().any(|root| root.kind == "saf_tree"),
            "a granted tree has to appear next to the app's own roots: {roots:?}"
        );

        let tree = "content://mock.tree/tree/primary%3ADownload";
        let created = format!("{tree}/document/photos");
        fs.mkdir_all(&created).expect("mkdir inside a granted tree");

        let file = format!("{created}/document/note.txt");
        let bytes = b"granted folder bytes";
        fs.write_bytes_atomic(&file, bytes).expect("write");
        assert_eq!(fs.read_bytes(&file).unwrap(), bytes);
        // A size is bytes, so it comes from the fixture instead of a hand count.
        assert_eq!(fs.stat(&file).unwrap().size, bytes.len() as u64);

        // A rename inside a granted tree names one entry: `LocalFs` accepts a
        // bare new name and nothing else, so a name carrying a path cannot
        // escape the directory the caller is looking at.
        assert!(fs.rename(&file, "photos/escaped.txt").is_err());
        assert!(fs.rename(&file, "..").is_err());
        // The move itself is the provider's, and the bridge reports the id the
        // document has afterwards. The claim worth asserting is that the
        // document is at the returned id and the previous id no longer
        // resolves - not a guess at how a provider spells a document id.
        let renamed_uri = android::SafBridge::rename_uri(&*bridge, &file, "renamed.txt")
            .expect("the bridge renames a document inside a granted tree");
        assert_eq!(fs.read_bytes(&renamed_uri).unwrap(), bytes);
        assert!(fs.stat(&file).is_err(), "the renamed document's old id must be gone");
        assert!(
            fs.read_bytes("renamed.txt").is_err(),
            "a bare name is not a document id; LocalFs takes URIs or paths"
        );

        fs.remove_file(&renamed_uri).unwrap();
        assert!(fs.stat(&renamed_uri).is_err());

        // An encoded separator in the leaf decodes to a path, so it is refused
        // before it can reach the bridge as a document name - and the
        // POSIX-only attributes fail closed instead of pretending to work.
        assert!(fs.write_bytes_atomic(&format!("{created}/document/evil%2Fname.txt"), b"x").is_err());
        assert!(fs.write_bytes_atomic(tree, b"x").is_err(), "a granted tree is not a file");
        assert!(fs.set_mtime(&file, 1_700_000_000).is_err());
        assert!(fs.set_permissions_mode(&file, 0o644).is_err());
    }

    #[test]
    fn atomic_private_write_and_local_fs_operations_round_trip() {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-platform-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let fs = NativeLocalFs::new();
        fs.mkdir_all(&dir.to_string_lossy()).unwrap();

        let target = dir.join("sessions.ini");
        write_private_file_atomic(&target, b"[demo]\nhost=example.com\n").expect("write v1");
        write_private_file_atomic(&target, b"[demo]\nhost=updated.example.com\n")
            .expect("replace v2");

        let body = fs.read_bytes(&target.to_string_lossy()).expect("read back");
        assert_eq!(body, b"[demo]\nhost=updated.example.com\n");

        fs.set_mtime(&target.to_string_lossy(), 1_700_000_000)
            .expect("set mtime");
        let st = fs.stat(&target.to_string_lossy()).expect("stat");
        assert_eq!(st.mtime, 1_700_000_000);
        assert!(!st.date.is_empty(), "local stat must format modification date");
        #[cfg(unix)]
        {
            assert!(st.owner.is_some() && st.group.is_some());
            let sub = dir.join("real_subdir");
            std::fs::create_dir_all(&sub).unwrap();
            std::fs::write(sub.join("inside.txt"), b"keep").unwrap();
            let dir_link = dir.join("subdir_link");
            std::os::unix::fs::symlink(&sub, &dir_link).unwrap();
            let link_st = fs.stat(&dir_link.to_string_lossy()).unwrap();
            assert!(link_st.is_symlink && link_st.is_dir && !link_st.broken_link);
            fs.remove_file(&dir_link.to_string_lossy()).unwrap();
            assert!(!dir_link.exists());
            assert!(sub.join("inside.txt").exists(), "unlinking a directory symlink must keep target intact");
        }

        // Exclusive private write refuses to overwrite an existing file
        let excl_err = write_exclusive_private_file(&target, b"clobber").unwrap_err();
        assert!(matches!(excl_err, PlatformError::AlreadyExists(_)));

        // SecretVault round-trip
        let vault = NativeSecretVault::new();
        let k1 = vault.load_or_create_master_key(&dir).expect("create master key");
        let k2 = vault.load_master_key(&dir).expect("load master key").unwrap();
        assert_eq!(*k1, *k2);

        fs.remove_dir_all(&dir.to_string_lossy()).unwrap();
    }

    #[test]
    fn no_replace_publication_never_overwrites_and_reports_a_conflict() {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-publish-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let staged = dir.join("staged");
        std::fs::write(&staged, b"new bytes").unwrap();
        let target = dir.join("target");

        publish_no_replace(&staged, &target).expect("fresh destination is published");
        assert_eq!(std::fs::read(&target).unwrap(), b"new bytes");

        // A second publication onto the same name is refused, not merged, and
        // the bytes already there stay untouched.
        std::fs::write(&staged, b"replacement").unwrap();
        let error = publish_no_replace(&staged, &target).unwrap_err();
        assert!(matches!(error, PlatformError::AlreadyExists(_)), "{error}");
        assert_eq!(std::fs::read(&target).unwrap(), b"new bytes");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saf_document_uris_split_into_tree_parent_and_leaf() {
        let tree = parse_saf_document_uri(
            "content://com.android.externalstorage.documents/tree/primary%3ADownload",
        )
        .unwrap();
        assert_eq!(tree.authority, "com.android.externalstorage.documents");
        assert_eq!(tree.tree, "primary%3ADownload");
        assert!(tree.documents.is_empty());
        assert_eq!(tree.leaf(), "primary%3ADownload");
        assert_eq!(tree.tree_uri(), "content://com.android.externalstorage.documents/tree/primary%3ADownload");

        let nested = parse_saf_document_uri(
            "content://com.android.externalstorage.documents/tree/primary%3ADownload/document/primary%3ADownload%2Fphotos/document/inner",
        )
        .unwrap();
        assert_eq!(nested.documents, vec!["primary%3ADownload%2Fphotos", "inner"]);
        assert_eq!(nested.leaf(), "inner");
        // The parent keeps the encoded document id exactly as Android wrote it.
        assert_eq!(
            nested.parent_uri(),
            "content://com.android.externalstorage.documents/tree/primary%3ADownload/document/primary%3ADownload%2Fphotos"
        );
        assert_eq!(nested.leaf_name(), "inner");
    }

    #[test]
    fn saf_document_uris_reject_non_tree_and_traversal_forms() {
        for bad in [
            "file:///sdcard/Download",
            "content://authority/document/only",
            "content://authority/tree/",
            "content://authority/tree/primary%3ADownload/document/",
            "content://authority/tree/primary%3ADownload/../../etc",
            "content://authority/tree/primary%3ADownload/document/a\0b",
        ] {
            assert!(
                parse_saf_document_uri(bad).is_err(),
                "{bad} must not be accepted as a SAF tree"
            );
        }
    }

    #[test]
    fn ssh_agent_missing_message_names_platform_and_key_fallback() {
        assert!(SSH_AGENT_MISSING_MESSAGE.contains("Android"));
        assert!(SSH_AGENT_MISSING_MESSAGE.contains("private key"));
        #[cfg(not(target_os = "android"))]
        assert_eq!(ssh_agent_missing_reason(), None);
        #[cfg(target_os = "android")]
        assert_eq!(
            ssh_agent_missing_reason(),
            Some(SSH_AGENT_MISSING_MESSAGE)
        );
    }

    #[test]
    fn saf_chunked_stage_publish_and_streamed_copy_across_multi_chunk_payload() {
        let bridge = std::sync::Arc::new(MockSaf::default());
        let fs = NativeLocalFs::with_saf(bridge);
        let dir = std::env::temp_dir().join(format!(
            "sshboss-saf-chunk-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 2.5 MiB payload crosses three 1 MiB SAF chunks (`SAF_CHUNK_BYTES`).
        let total = android::SAF_CHUNK_BYTES * 2 + (512 * 1024);
        let payload: Vec<u8> = (0..total).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let local_src = dir.join("source.bin");
        std::fs::write(&local_src, &payload).unwrap();

        let tree = "content://mock.tree/tree/primary%3ADownload";
        let saf_a = format!("{tree}/document/multi_a.bin");
        let saf_b = format!("{tree}/document/multi_b.bin");

        let published = fs.publish_from_file(&local_src, &saf_a).expect("chunked publish");
        assert_eq!(published, total as u64);
        assert_eq!(fs.stat(&saf_a).unwrap().size, total as u64);

        let copied = fs.copy_streamed(&saf_a, &saf_b).expect("streamed SAF->SAF copy");
        assert_eq!(copied, total as u64);
        assert_eq!(fs.stat(&saf_b).unwrap().size, total as u64);

        let local_roundtrip = dir.join("roundtrip.bin");
        let staged = fs.stage_to_file(&saf_b, &local_roundtrip).expect("chunked stage");
        assert_eq!(staged, total as u64);
        assert_eq!(std::fs::read(&local_roundtrip).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saf_uri_parser_allows_double_dots_in_names_and_rejects_traversal_and_raw_providers() {
        let tree = "content://mock.tree/tree/primary%3ADownload";
        // Legitimate filenames containing consecutive dots must not be rejected.
        let double_dot = format!("{tree}/document/notes..txt");
        assert_eq!(
            parse_saf_document_uri(&double_dot).unwrap().leaf_name(),
            "notes..txt"
        );
        // Special URI characters round-trip through encode_saf_segment -> leaf_name.
        let tricky = "budget_50%#1?.csv";
        let encoded_uri = format!("{tree}/document/{}", encode_saf_segment(tricky));
        assert_eq!(
            parse_saf_document_uri(&encoded_uri).unwrap().leaf_name(),
            tricky
        );

        // Actual dot-segment traversal (literal or percent-encoded) must be rejected.
        assert!(parse_saf_document_uri(&format!("{tree}/document/..")).is_err());
        assert!(parse_saf_document_uri(&format!("{tree}/document/%2e%2e")).is_err());
        assert!(parse_saf_document_uri(&format!("{tree}/document/sub%2F..%2Fsecret")).is_err());
        assert!(parse_saf_document_uri("content://com.android.contacts/contacts/1").is_err());

        // NativeLocalFs refuses non-tree providers and refuses deleting/renaming the tree root.
        let fs = NativeLocalFs::with_saf(std::sync::Arc::new(MockSaf::default()));
        assert!(fs.stat("content://com.android.contacts/contacts/1").is_err());
        assert!(fs.read_bytes("content://com.android.contacts/contacts/1").is_err());
        assert!(fs.remove_file(tree).is_err());
        assert!(fs.remove_dir_all(tree).is_err());
        assert!(fs.rename(tree, "renamed").is_err());
    }

    #[test]
    fn write_owner_only_file_atomic_preserves_parent_directory_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "sshboss-owner-file-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let target = dir.join("export.sshbossbak");
        write_owner_only_file_atomic(&target, b"encrypted-payload").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"encrypted-payload");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o755, "parent folder mode must not be tightened to 0700");
            assert_eq!(file_mode, 0o600, "exported file itself must remain 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two granted trees on one provider, so cross-tree work has two separate
    /// grants to be wrong about rather than one bridge that serves everything.
    const OPAQUE_TREE_A: &str = "content://opaque.provider.test/tree/grant%3Aone";
    const OPAQUE_TREE_B: &str = "content://opaque.provider.test/tree/grant%3Atwo";

    struct ProviderDoc {
        /// The display name the provider reports: what a listing and a `stat`
        /// show, and what no caller is allowed to invent from a URI.
        display_name: String,
        /// `None` is a folder.
        bytes: Option<Vec<u8>>,
        /// A provider that reports no timestamp reports `0`, which a caller has
        /// to treat as unknown rather than as the epoch.
        mtime: i64,
        /// A size the provider reports that disagrees with the bytes it hands
        /// over, which no caller can detect without reading the document.
        reported_size: Option<u64>,
    }

    /// A DocumentsProvider fixture with the properties the emulator's
    /// external-storage provider does not have, so the paths only a different
    /// provider reaches can be exercised without a device:
    ///
    /// * document ids are opaque tokens unrelated to names, and both an id URI
    ///   and a display-name URI resolve - by id first, then by name among the
    ///   parent's own children with the first match winning, exactly as the
    ///   adapter's `resolveDocument` does. The walk is parent by parent, so an
    ///   id only ever resolves for a direct child of the grant and a descendant's
    ///   id is refused, which is what keeps a URI inside its pane;
    /// * what a create or a listing hands back is therefore a URI built from the
    ///   display name, never from an id, so no caller above the bridge can hold
    ///   the provider's own handle on a nested document;
    /// * two children may share one display name, which no name can separate;
    /// * a grant can be revoked mid-operation, and every call then fails
    ///   instead of answering with an empty listing or a zero size;
    /// * a document may be listed and then refused when it is opened;
    /// * a create whose name a concurrent writer took between the adapter's
    ///   lookup and the provider's create is stored under a different display
    ///   name, the way `createDocument` renames it;
    /// * metadata the provider does not report is absent, not invented.
    ///
    /// Like the real adapter it truncates on `begin_write_uri`, so a caller that
    /// creates a destination before it knows its source is readable destroys the
    /// destination whether or not the copy then succeeds.
    #[derive(Default)]
    struct ProviderSaf {
        docs: std::sync::Mutex<std::collections::HashMap<String, ProviderDoc>>,
        /// Parent key to child ids in creation order. The parent key of a tree
        /// root is the tree URI itself, which keeps the two grants apart.
        children: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
        next_id: std::sync::Mutex<u64>,
        revoked: std::sync::atomic::AtomicBool,
        /// Ids a read or write refuses: a provider that lists a document and
        /// then will not open it.
        unreadable: std::sync::Mutex<std::collections::HashSet<String>>,
        /// Names a concurrent writer took after the caller's listing, so the
        /// adapter's lookup misses and the provider's create renames.
        contested: std::sync::Mutex<std::collections::HashSet<String>>,
        /// Whole-document reads served: the call whose peak resident set is the
        /// size of the document, which a streamed path must never fall back to.
        whole_reads: std::sync::atomic::AtomicUsize,
        /// The largest chunk any caller asked for, which is the bound on what a
        /// streamed transfer holds at one time.
        largest_chunk: std::sync::atomic::AtomicUsize,
    }

    impl ProviderSaf {
        fn new() -> Self {
            let bridge = ProviderSaf::default();
            for tree in [OPAQUE_TREE_A, OPAQUE_TREE_B] {
                bridge.children.lock().unwrap().insert(tree.to_string(), Vec::new());
            }
            bridge
        }

        fn revoked_error(uri: &str) -> PlatformError {
            PlatformError::Unsupported(format!(
                "The permission for '{uri}' was taken away; grant the folder again."
            ))
        }

        fn is_revoked(&self) -> bool {
            self.revoked.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Withdraws the grant, as the user revoking it from system settings
        /// does while an operation is in flight.
        fn revoke(&self) {
            self.revoked.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn new_id(&self) -> String {
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            // Deliberately unrelated to any name, and not a path either.
            format!("{:08x}{:08x}", *next, 0x5a5a_5a5au64 ^ *next)
        }

        fn mark_unreadable(&self, uri: &str) {
            let id = self.resolve(uri).expect("the document is there to be refused");
            self.unreadable.lock().unwrap().insert(id);
        }

        /// Records that another writer took `name` after the caller last looked,
        /// so a create under it is stored as `name (1)`.
        fn contest_name(&self, name: &str) {
            self.contested.lock().unwrap().insert(name.to_string());
        }

        fn is_contested(&self, name: &str) -> bool {
            self.contested.lock().unwrap().contains(name)
        }

        fn set_reported_size(&self, uri: &str, size: u64) {
            let id = self.resolve(uri).expect("the document is there to be sized");
            self.docs.lock().unwrap().get_mut(&id).unwrap().reported_size = Some(size);
        }

        fn set_mtime(&self, uri: &str, mtime: i64) {
            let id = self.resolve(uri).expect("the document is there to be dated");
            self.docs.lock().unwrap().get_mut(&id).unwrap().mtime = mtime;
        }

        fn bytes_of(&self, uri: &str) -> Option<Vec<u8>> {
            let id = self.resolve(uri).ok()?;
            self.docs.lock().unwrap().get(&id)?.bytes.clone()
        }

        /// Reads a document by the display name the provider gave it, without
        /// resolving a URI or consulting the grant: the oracle a test uses to
        /// see where bytes actually landed when the caller's own handle cannot.
        fn stored(&self, display_name: &str) -> Option<Vec<u8>> {
            self.docs
                .lock()
                .unwrap()
                .values()
                .find(|doc| doc.display_name == display_name)
                .and_then(|doc| doc.bytes.clone())
        }

        /// How many whole-document reads were served.
        fn whole_reads(&self) -> usize {
            self.whole_reads.load(std::sync::atomic::Ordering::Relaxed)
        }

        /// The largest chunk length any caller asked for.
        fn largest_chunk(&self) -> usize {
            self.largest_chunk.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn child_count(&self, parent: &str) -> usize {
            self.children.lock().unwrap().get(parent).map(|kids| kids.len()).unwrap_or(0)
        }

        /// Adds a document under `parent` (a tree URI or a folder URI) and
        /// returns the URI the application holds for it, which is built from the
        /// display name: a listing reports names, never ids, so a name chain is
        /// the only handle anything above the bridge ever has.
        fn seed(&self, parent: &str, name: &str, bytes: Option<Vec<u8>>) -> String {
            let id = self.new_id();
            self.seed_with_id(parent, &id, name, bytes)
        }

        /// Seed a document whose id the fixture did not choose. A provider is
        /// free to hand out an id that spells a path, a query or a percent
        /// escape, and each of those has to arrive as one escaped segment of a
        /// URI and resolve to exactly that document.
        fn seed_with_id(
            &self,
            parent: &str,
            id: &str,
            name: &str,
            bytes: Option<Vec<u8>>,
        ) -> String {
            self.docs.lock().unwrap().insert(
                id.to_string(),
                ProviderDoc { display_name: name.to_string(), bytes, mtime: 0, reported_size: None },
            );
            let parent_key = self.parent_key(parent);
            self.children.lock().unwrap().entry(parent_key).or_default().push(id.to_string());
            Self::name_uri(parent, name)
        }

        fn seed_file(&self, parent: &str, name: &str, bytes: &[u8]) -> String {
            self.seed(parent, name, Some(bytes.to_vec()))
        }

        fn seed_folder(&self, parent: &str, name: &str) -> String {
            let uri = self.seed(parent, name, None);
            let id = self.resolve(&uri).unwrap();
            // A folder is also a parent, keyed by its own id.
            self.children.lock().unwrap().insert(id, Vec::new());
            uri
        }

        /// The key a folder's children are filed under: the tree URI for a
        /// grant, the document id for a folder.
        fn parent_key(&self, parent: &str) -> String {
            let is_grant = { self.children.lock().unwrap().contains_key(parent) };
            if is_grant {
                parent.to_string()
            } else {
                self.resolve(parent).expect("the parent folder exists")
            }
        }

        /// The provider's own URI for a document id: the granted tree plus that
        /// id, with none of the parent chain in it, because an opaque id has no
        /// chain to spell. `resolveDocument` builds exactly this, and so does
        /// `DocumentsContract.renameDocument`. It is *not* what a create returns
        /// to the application, and for a document that is not a direct child of
        /// the grant it does not resolve at all: the walk is parent by parent,
        /// so a descendant's id cannot be used to jump the pane boundary.
        fn uri_for(&self, anywhere_in_tree: &str, id: &str) -> String {
            let parsed = parse_saf_document_uri(anywhere_in_tree).expect("a granted tree URI");
            format!("{}/document/{}", parsed.tree_uri(), encode_saf_segment(id))
        }

        /// The provider's own URI for the document an application URI addresses,
        /// which is the handle the application can never build for itself.
        fn id_uri(&self, uri: &str) -> String {
            let id = self.resolve(uri).expect("the document is there to be identified");
            self.uri_for(uri, &id)
        }

        /// The provider's own URI for the `nth` child of `parent` that reports
        /// `name`. Two children may report one display name, and then the id is
        /// the only way to tell them apart - which is why the fixture offers it
        /// and the application cannot.
        fn nth_id_uri(&self, parent: &str, name: &str, nth: usize) -> String {
            let key = self.parent_key(parent);
            let kids = self.children.lock().unwrap().get(&key).cloned().unwrap_or_default();
            let id = {
                let docs = self.docs.lock().unwrap();
                kids.iter()
                    .filter(|id| docs.get(*id).map(|doc| doc.display_name == name).unwrap_or(false))
                    .nth(nth)
                    .cloned()
            }
            .unwrap_or_else(|| panic!("no document named '{name}' under '{parent}'"));
            self.uri_for(parent, &id)
        }

        /// The name-based URI the application builds for a child, which is what
        /// every caller in this repository passes around.
        fn name_uri(parent_uri: &str, name: &str) -> String {
            format!("{}/document/{}", parent_uri, encode_saf_segment(name))
        }

        /// Resolves a URI - id-based or name-based - to the provider's document
        /// id, walking from the granted tree down. A name is only ever matched
        /// among the children of the folder it was reached through, so a
        /// descendant's id cannot be used to jump the pane boundary.
        fn resolve(&self, uri: &str) -> Result<String, PlatformError> {
            if self.is_revoked() {
                return Err(Self::revoked_error(uri));
            }
            let parsed = parse_saf_document_uri(uri)?;
            let tree = parsed.tree_uri();
            let granted = { self.children.lock().unwrap().contains_key(&tree) };
            if !granted {
                return Err(PlatformError::Unsupported(format!("No grant for '{tree}'")));
            }
            let mut parent = tree;
            for segment in &parsed.documents {
                let wanted = percent_decode_saf(segment);
                let kids = self.children.lock().unwrap().get(&parent).cloned().unwrap_or_default();
                let found = {
                    let docs = self.docs.lock().unwrap();
                    kids.iter()
                        .find(|id| id.as_str() == wanted)
                        .or_else(|| {
                            kids.iter().find(|id| {
                                docs.get(*id).map(|doc| doc.display_name == wanted).unwrap_or(false)
                            })
                        })
                        .cloned()
                };
                parent = found.ok_or_else(|| {
                    PlatformError::Unsupported(format!("no document named '{wanted}' in this folder"))
                })?;
            }
            Ok(parent)
        }

        fn entry_for(&self, id: &str) -> Result<FileEntry, PlatformError> {
            let docs = self.docs.lock().unwrap();
            let doc = docs
                .get(id)
                .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
            Ok(FileEntry {
                name: doc.display_name.clone(),
                size: doc
                    .reported_size
                    .unwrap_or_else(|| doc.bytes.as_ref().map(|bytes| bytes.len() as u64).unwrap_or(0)),
                is_dir: doc.bytes.is_none(),
                is_symlink: false,
                broken_link: false,
                // No provider reports POSIX attributes, an owner or a formatted
                // date through `DocumentsContract`, so none are invented here.
                date: String::new(),
                mtime: doc.mtime,
                permissions: String::new(),
                owner: None,
                group: None,
            })
        }

        /// Creates a document under `parent_key`, honouring a contested name the
        /// way `createDocument` does: the bytes are stored, under a display name
        /// that is not the one that was asked for. Returns the provider's id.
        fn create(&self, parent_key: &str, name: &str, bytes: Option<Vec<u8>>) -> String {
            let stored = if self.is_contested(name) {
                // `createDocument` does not fail on a collision: it picks the
                // next free name, so a second writer gets `(1)` and a third
                // `(2)`, and the caller is told about neither.
                let taken: std::collections::HashSet<String> =
                    self.docs.lock().unwrap().values().map(|doc| doc.display_name.clone()).collect();
                (1u32..)
                    .map(|n| format!("{name} ({n})"))
                    .find(|candidate| !taken.contains(candidate))
                    .unwrap_or_else(|| name.to_string())
            } else {
                name.to_string()
            };
            let id = self.new_id();
            let is_folder = bytes.is_none();
            self.docs.lock().unwrap().insert(
                id.clone(),
                ProviderDoc { display_name: stored, bytes, mtime: 0, reported_size: None },
            );
            self.children.lock().unwrap().entry(parent_key.to_string()).or_default().push(id.clone());
            if is_folder {
                self.children.lock().unwrap().insert(id.clone(), Vec::new());
            }
            id
        }

        fn find_child(&self, parent_key: &str, name: &str) -> Option<String> {
            let kids = self.children.lock().unwrap().get(parent_key).cloned().unwrap_or_default();
            let docs = self.docs.lock().unwrap();
            kids.iter()
                .find(|id| docs.get(*id).map(|doc| doc.display_name == name).unwrap_or(false))
                .cloned()
        }
    }

    impl android::SafBridge for ProviderSaf {
        fn request_tree(&self) -> Result<Option<String>, PlatformError> {
            Ok(Some(OPAQUE_TREE_A.to_string()))
        }
        fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError> {
            if self.is_revoked() {
                // A revoked grant disappears from the roots the app offers. That
                // is not an error: the app has to render the loss, not fail.
                return Ok(Vec::new());
            }
            Ok([OPAQUE_TREE_A, OPAQUE_TREE_B]
                .iter()
                .map(|tree| LocalRootEntry {
                    path: tree.to_string(),
                    label: format!("Grant {}", if *tree == OPAQUE_TREE_A { "one" } else { "two" }),
                    kind: "saf_tree".to_string(),
                    read_only: false,
                })
                .collect())
        }
        fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError> {
            let parent = self.resolve(tree_uri)?;
            let kids = self.children.lock().unwrap().get(&parent).cloned().unwrap_or_default();
            let mut entries: Vec<FileEntry> = kids.iter().map(|id| self.entry_for(id)).collect::<Result<_, _>>()?;
            // The adapter sorts a listing by display name, which is not the
            // order the provider's ids happen to be stored in.
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(entries)
        }
        fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError> {
            self.entry_for(&self.resolve(uri)?)
        }
        fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError> {
            self.whole_reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let id = self.resolve(uri)?;
            if self.unreadable.lock().unwrap().contains(&id) {
                return Err(PlatformError::Unsupported(format!(
                    "The provider refused to open '{uri}'."
                )));
            }
            self.docs
                .lock()
                .unwrap()
                .get(&id)
                .and_then(|doc| doc.bytes.clone())
                .ok_or_else(|| PlatformError::Unsupported(format!("'{uri}' is not a document")))
        }
        /// Answers one chunk without materialising the document, which is what
        /// the real adapter does with `openInputStream` and a skip: the default
        /// implementation buffers the whole file to slice it, and that is the
        /// difference between a copy that fits in memory and one that does not.
        fn read_uri_chunk(&self, uri: &str, offset: u64, length: usize) -> Result<Vec<u8>, PlatformError> {
            if length == 0 {
                return Ok(Vec::new());
            }
            self.largest_chunk.fetch_max(length, std::sync::atomic::Ordering::Relaxed);
            let id = self.resolve(uri)?;
            if self.unreadable.lock().unwrap().contains(&id) {
                return Err(PlatformError::Unsupported(format!(
                    "The provider refused to open '{uri}'."
                )));
            }
            let docs = self.docs.lock().unwrap();
            let doc = docs
                .get(&id)
                .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
            let bytes = doc
                .bytes
                .as_ref()
                .ok_or_else(|| PlatformError::Unsupported(format!("'{uri}' is not a document")))?;
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            if start >= bytes.len() {
                return Ok(Vec::new());
            }
            let end = start.saturating_add(length).min(bytes.len());
            Ok(bytes[start..end].to_vec())
        }
        fn write_uri_bytes(&self, parent_uri: &str, name: &str, data: &[u8]) -> Result<String, PlatformError> {
            let parent = self.resolve(parent_uri)?;
            // A contested name is the race: the adapter looked, saw nothing, and
            // the provider's create then collided with the other writer's.
            let existing = if self.is_contested(name) {
                None
            } else {
                self.find_child(&parent, name)
            };
            if let Some(id) = existing {
                let is_folder = {
                    let mut docs = self.docs.lock().unwrap();
                    let doc = docs
                        .get_mut(&id)
                        .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
                    if doc.bytes.is_none() {
                        true
                    } else {
                        // Replacing a document keeps its id and its display name.
                        doc.bytes = Some(data.to_vec());
                        false
                    }
                };
                if is_folder {
                    return Err(PlatformError::Unsupported(format!(
                        "a folder already has that name: {name}"
                    )));
                }
            } else {
                self.create(&parent, name, Some(data.to_vec()));
            }
            // The adapter returns the app's own parent-relative URI, not the
            // provider's flattened document id, so that the chunk appends that
            // follow resolve through the same parent. What it therefore reports
            // is the name that was asked for, whether or not the provider used
            // it - see `a_concurrent_creator_takes_the_name…`.
            Ok(Self::name_uri(parent_uri, name))
        }
        fn begin_write_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
            // Opening a granted document for writing truncates it, which is what
            // the provider's "wt" output stream does.
            self.write_uri_bytes(parent_uri, name, &[])
        }
        fn append_uri_chunk(&self, uri: &str, data: &[u8]) -> Result<(), PlatformError> {
            let id = self.resolve(uri)?;
            if self.unreadable.lock().unwrap().contains(&id) {
                return Err(PlatformError::Unsupported(format!(
                    "The provider refused to write '{uri}'."
                )));
            }
            let mut docs = self.docs.lock().unwrap();
            let doc = docs
                .get_mut(&id)
                .ok_or_else(|| PlatformError::Unsupported(format!("no document '{id}'")))?;
            let bytes = doc
                .bytes
                .as_mut()
                .ok_or_else(|| PlatformError::Unsupported("cannot append to a folder".to_string()))?;
            bytes.extend_from_slice(data);
            Ok(())
        }
        fn supports_chunked_write(&self) -> bool {
            true
        }
        fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
            let parent = self.resolve(parent_uri)?;
            let existing = self.find_child(&parent, name);
            if let Some(id) = existing {
                let is_file = {
                    self.docs.lock().unwrap().get(&id).map(|doc| doc.bytes.is_some()).unwrap_or(false)
                };
                if is_file {
                    return Err(PlatformError::Unsupported(format!(
                        "an item already has that name: {name}"
                    )));
                }
            } else {
                self.create(&parent, name, None);
            }
            // As with a write: the adapter keeps the structured parent chain so
            // nested operations below this folder still resolve.
            Ok(Self::name_uri(parent_uri, name))
        }
        fn delete_uri(&self, uri: &str) -> Result<(), PlatformError> {
            let id = self.resolve(uri)?;
            let mut children = self.children.lock().unwrap();
            for kids in children.values_mut() {
                kids.retain(|kid| *kid != id);
            }
            // Drop the document and everything below it.
            let mut pending = vec![id];
            let mut doomed: Vec<String> = Vec::new();
            while let Some(current) = pending.pop() {
                if let Some(kids) = children.remove(&current) {
                    pending.extend(kids);
                }
                doomed.push(current);
            }
            let mut docs = self.docs.lock().unwrap();
            for gone in &doomed {
                docs.remove(gone);
            }
            Ok(())
        }
        fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError> {
            let id = self.resolve(uri)?;
            self.docs.lock().unwrap().get_mut(&id).unwrap().display_name = new_name.to_string();
            // `DocumentsContract.renameDocument` answers with the provider's own
            // tree-based URI for the renamed document, and a provider is free to
            // give it a new id: shared storage does, because there the id *is*
            // the path. This one keeps its id, which no caller may assume
            // either way. Nothing above the bridge uses the answer - `saf_rename`
            // discards it - because the app's next URI for this document is the
            // one it builds from the new display name.
            Ok(self.uri_for(uri, &id))
        }
    }

    /// The display names a listing reports, in the order the adapter sorted
    /// them. Ids never appear here, which is the whole point: nothing above the
    /// bridge can build one.
    fn names(fs: &NativeLocalFs, uri: &str) -> Vec<String> {
        fs.list_dir(uri).unwrap().iter().map(|entry| entry.name.clone()).collect()
    }

    /// A provider whose ids are opaque still has to be usable through the
    /// name-based URIs the application builds, and every user-facing message has
    /// to name the document the provider reported rather than an id.
    #[test]
    fn an_opaque_provider_resolves_names_and_ids_and_never_leaks_its_ids_into_messages() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());

        // What a listing gives the application to hold: a URI built from the
        // display name, because a listing reports names and never ids.
        let by_name = bridge.seed_file(OPAQUE_TREE_A, "budget.xlsx", b"spreadsheet");
        assert_eq!(by_name, ProviderSaf::name_uri(OPAQUE_TREE_A, "budget.xlsx"));
        assert_eq!(fs.read_bytes(&by_name).unwrap(), b"spreadsheet");
        assert_eq!(fs.stat(&by_name).unwrap().name, "budget.xlsx");

        // The provider's own handle on the same document carries an id with
        // nothing of the name in it, and it resolves too - a direct child's id
        // is listed under the grant, which is the shared-storage shape winning.
        let by_id = bridge.id_uri(&by_name);
        assert!(by_id.contains("/document/"), "{by_id}");
        assert!(!by_id.contains("budget"), "{by_id}");
        assert_eq!(fs.read_bytes(&by_id).unwrap(), b"spreadsheet");

        // A nested document is reachable the same way a listing reaches it: one
        // name segment per level, each resolved against that folder's children.
        let folder = bridge.seed_folder(OPAQUE_TREE_A, "2026");
        let nested = bridge.seed_file(&folder, "january.pdf", b"report");
        assert_eq!(fs.read_bytes(&nested).unwrap(), b"report");
        let listed = fs.list_dir(&folder).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].name, "january.pdf");

        // Its id does not resolve. The walk is parent by parent, so a
        // descendant's opaque id is not a child of the grant and the adapter
        // refuses it: that refusal is what keeps a URI from jumping the pane
        // boundary, and it is why nothing above the bridge can hold an id URI
        // for a nested document at all.
        let nested_id = bridge.id_uri(&nested);
        assert!(!nested_id.contains("2026"), "an opaque id spells no chain: {nested_id}");
        assert!(
            fs.stat(&nested_id).is_err(),
            "a descendant's id is not a child of the grant: {nested_id}"
        );

        // Every message about an over-cap document names the display name, and
        // falls back to the decoded URI leaf only when the provider gave none.
        bridge.set_reported_size(&by_name, MAX_SAF_DOCUMENT_BYTES + 1);
        let info = fs.stat(&by_name).unwrap();
        let refusal = saf_document_too_large(&saf_display_name(&info.name, &by_name), info.size);
        assert!(refusal.contains("budget.xlsx"), "{refusal}");
        assert!(!refusal.contains("/document/"), "a refusal must not quote an id: {refusal}");
        let nameless = saf_display_name("", &by_id);
        assert_eq!(nameless, by_id.rsplit('/').next().unwrap(), "the fallback is the decoded leaf");
        // A name the provider tainted with a control character is not usable in
        // a message either: it reaches a dialog or a log line, and nothing
        // obliges a provider to keep either printable. The decoded URI leaf
        // stands in for it, and the parser has already refused any leaf that
        // carries a control character of its own.
        assert_eq!(saf_display_name("budget\u{7}.xlsx", &by_name), "budget.xlsx");
    }

    /// A grant withdrawn mid-operation has to fail closed on every call. The
    /// dangerous answer is not an error but an empty listing or a zero size: a
    /// synchronizer reading either one concludes the user emptied the folder,
    /// and a mirror run deletes the other side to match.
    #[test]
    fn a_revoked_grant_fails_closed_on_every_operation_instead_of_reporting_an_empty_folder() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        bridge.seed_file(OPAQUE_TREE_A, "keep.txt", b"still here");
        let file = ProviderSaf::name_uri(OPAQUE_TREE_A, "keep.txt");
        let folder = ProviderSaf::name_uri(OPAQUE_TREE_A, "anything");
        let stage = std::env::temp_dir().join(format!(
            "sshboss-revoked-stage-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&stage);

        assert_eq!(
            fs.list_roots().unwrap().iter().filter(|root| root.kind == "saf_tree").count(),
            2,
            "both grants are offered as local roots"
        );
        assert!(fs.stat(&file).is_ok());

        bridge.revoke();

        // The grants are gone from the roots the app offers.
        assert!(
            !fs.list_roots().unwrap().iter().any(|root| root.kind == "saf_tree"),
            "a revoked tree must not still be offered as a local root"
        );
        // And nothing answers as if the folder were merely empty.
        let listing = fs.list_dir(OPAQUE_TREE_A).unwrap_err().to_string();
        assert!(listing.contains("taken away"), "{listing}");
        let across = ProviderSaf::name_uri(OPAQUE_TREE_B, "copy.txt");
        for attempt in [
            fs.stat(&file).map(|_| ()),
            fs.read_bytes(&file).map(|_| ()),
            fs.write_bytes_atomic(&file, b"replacement").map(|_| ()),
            fs.mkdir_all(&folder).map(|_| ()),
            fs.remove_file(&file),
            fs.remove_dir_all(&folder),
            fs.rename(&file, "moved.txt"),
            fs.copy_streamed(&file, &across).map(|_| ()),
            fs.stage_to_file(&file, &stage).map(|_| ()),
            fs.publish_from_file(&stage, &across).map(|_| ()),
        ] {
            let error = attempt.unwrap_err().to_string();
            assert!(error.contains("taken away"), "a revoked grant must say so: {error}");
        }
        // The document was never touched, and staging it left no bytes behind.
        assert_eq!(bridge.stored("keep.txt").as_deref(), Some(b"still here".as_slice()));
        assert_eq!(bridge.child_count(OPAQUE_TREE_B), 0, "nothing was created in the other grant");
        assert_eq!(
            std::fs::metadata(&stage).map(|meta| meta.len()).unwrap_or(0),
            0,
            "a refused stage is empty, not a short read published as a whole file"
        );
        let _ = std::fs::remove_file(&stage);
    }

    /// A provider may list a document and then refuse to open it. The refusal
    /// has to reach the caller as an error: a short read published as a complete
    /// file is worse than no file.
    #[test]
    fn a_document_that_is_listed_and_then_refused_fails_the_whole_read() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let payload: Vec<u8> = (0..android::SAF_CHUNK_BYTES * 2).map(|index| (index % 251) as u8).collect();
        bridge.seed_file(OPAQUE_TREE_A, "large.bin", &payload);
        let source = ProviderSaf::name_uri(OPAQUE_TREE_A, "large.bin");
        assert_eq!(fs.list_dir(OPAQUE_TREE_A).unwrap()[0].name, "large.bin");
        assert_eq!(fs.stat(&source).unwrap().size, payload.len() as u64);

        bridge.mark_unreadable(&source);
        let error = fs.read_bytes(&source).unwrap_err().to_string();
        assert!(error.contains("refused to open"), "{error}");

        // A copy through the same refusal creates nothing at the destination,
        // in this grant or the other one.
        let dest = ProviderSaf::name_uri(OPAQUE_TREE_B, "large.bin");
        let copy = fs.copy_streamed(&source, &dest).unwrap_err().to_string();
        assert!(copy.contains("refused to open"), "{copy}");
        assert!(fs.stat(&dest).is_err(), "a failed copy must not create a destination document");
        assert_eq!(bridge.child_count(OPAQUE_TREE_B), 0, "the other grant stays empty");
    }

    /// The ordering that protects a destination: a SAF write truncates the
    /// document it opens, so a source that turns out to be unreadable has to fail
    /// *before* the destination is created. Otherwise a failed copy leaves an
    /// empty document where the previous one was, which reads to the user as a
    /// copy that destroyed their file.
    #[test]
    fn a_copy_whose_source_cannot_be_read_leaves_the_destination_it_was_going_to_replace() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        bridge.seed_file(OPAQUE_TREE_A, "source.bin", b"fresh bytes");
        let source = ProviderSaf::name_uri(OPAQUE_TREE_A, "source.bin");
        let dest = ProviderSaf::name_uri(OPAQUE_TREE_A, "previous.bin");
        bridge.seed_file(OPAQUE_TREE_A, "previous.bin", b"what the user already had");

        bridge.mark_unreadable(&source);
        let error = fs.copy_streamed(&source, &dest).unwrap_err().to_string();
        assert!(error.contains("refused to open"), "{error}");
        assert_eq!(
            bridge.bytes_of(&dest).as_deref(),
            Some(b"what the user already had".as_slice()),
            "the destination keeps its bytes when the source cannot be read"
        );

        // The same ordering holds for publishing a staged download: a stage that
        // vanished must not truncate the document it was meant to fill.
        let staged = std::env::temp_dir().join(format!(
            "sshboss-missing-stage-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&staged);
        let publish = fs.publish_from_file(&staged, &dest).unwrap_err();
        assert!(matches!(&publish, PlatformError::Io(_)), "{publish}");
        assert_eq!(
            bridge.bytes_of(&dest).as_deref(),
            Some(b"what the user already had".as_slice()),
            "a missing stage must not empty the destination document"
        );

        // And a stage that is readable still publishes whole, so the reordering
        // did not turn the streamed path into a one-chunk copy.
        let real = std::env::temp_dir().join(format!(
            "sshboss-real-stage-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let payload: Vec<u8> = (0..android::SAF_CHUNK_BYTES * 2 + 4096).map(|index| (index % 199) as u8).collect();
        std::fs::write(&real, &payload).unwrap();
        let fresh = ProviderSaf::name_uri(OPAQUE_TREE_B, "published.bin");
        assert_eq!(fs.publish_from_file(&real, &fresh).unwrap(), payload.len() as u64);
        assert_eq!(bridge.bytes_of(&fresh).unwrap(), payload);
        let _ = std::fs::remove_file(&real);
    }

    /// The other side of the same ordering: once the destination *is* opened,
    /// nothing protects it. The provider's output stream truncates on open and
    /// there is no rollback, so a write that fails part way through leaves a
    /// document holding neither the bytes it had nor the bytes it was being
    /// given. Reading the source first narrows that window to the write itself;
    /// it cannot close it, which is why granted-folder publication is documented
    /// as not atomic rather than as a staged replacement.
    #[test]
    fn a_write_that_fails_after_the_destination_is_opened_leaves_it_holding_neither_version() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let dest = bridge.seed_file(OPAQUE_TREE_A, "target.bin", b"the bytes the user had");
        let stage = std::env::temp_dir().join(format!(
            "sshboss-interrupted-publish-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let payload: Vec<u8> = (0..android::SAF_CHUNK_BYTES + 4096).map(|index| (index % 211) as u8).collect();
        std::fs::write(&stage, &payload).unwrap();

        // The provider accepts the create and then refuses its own stream, as
        // one that runs out of space or loses access mid-write does.
        bridge.mark_unreadable(&dest);
        let error = fs.publish_from_file(&stage, &dest).unwrap_err().to_string();
        assert!(error.contains("refused to write"), "{error}");
        assert_eq!(
            bridge.stored("target.bin").as_deref(),
            Some(b"".as_slice()),
            "the document was truncated when it was opened and nothing rolled it back"
        );
        // The folder still lists the document afterwards, at the size the
        // truncation left it: what the user sees is an empty file with the name
        // of the file they had, and the error is the only thing that says why.
        let listed = fs.list_dir(OPAQUE_TREE_A).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].name, "target.bin");
        assert_eq!(listed[0].size, 0);
        let _ = std::fs::remove_file(&stage);
    }

    /// What bounds the heap for a granted-folder transfer is not a measurement
    /// of the process but the size of the requests it makes: a streamed path
    /// asks the provider for one chunk at a time and never for the whole
    /// document. Both halves matter. The default `read_uri_chunk` buffers the
    /// entire document in order to slice it, so a bridge that does not override
    /// it turns every streamed copy into a whole-file read, and a caller that
    /// reaches for `read_uri_bytes` instead does the same directly - which is
    /// what a fixture delegating its own chunk override to `read_uri_bytes`
    /// did here until the delegation was removed.
    #[test]
    fn a_streamed_transfer_asks_for_one_chunk_at_a_time_and_never_for_the_whole_document() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let payload: Vec<u8> =
            (0..android::SAF_CHUNK_BYTES * 3 + 17).map(|index| (index % 251) as u8).collect();
        let source = bridge.seed_file(OPAQUE_TREE_A, "large.bin", &payload);
        let stage = std::env::temp_dir().join(format!(
            "sshboss-chunk-bound-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&stage);

        // The three streamed paths: a granted copy across two grants, staging a
        // granted source in a private file, and publishing that file back.
        let across = ProviderSaf::name_uri(OPAQUE_TREE_B, "large.bin");
        assert_eq!(fs.copy_streamed(&source, &across).unwrap(), payload.len() as u64);
        assert_eq!(fs.stage_to_file(&source, &stage).unwrap(), payload.len() as u64);
        let published = ProviderSaf::name_uri(OPAQUE_TREE_B, "published.bin");
        assert_eq!(fs.publish_from_file(&stage, &published).unwrap(), payload.len() as u64);

        assert_eq!(
            bridge.whole_reads(),
            0,
            "a streamed path must not read the whole document to move it"
        );
        assert_eq!(
            bridge.largest_chunk(),
            android::SAF_CHUNK_BYTES,
            "one chunk is the most any caller asked the provider for"
        );
        assert_eq!(bridge.bytes_of(&across).unwrap(), payload);
        assert_eq!(bridge.bytes_of(&published).unwrap(), payload);
        let _ = std::fs::remove_file(&stage);
    }

    /// Metadata a provider does not report stays absent. Inventing a size, a
    /// timestamp or an owner would put a claim in the properties dialog and in
    /// the synchronizer's comparison criteria that nothing measured.
    #[test]
    fn metadata_a_provider_does_not_report_is_absent_rather_than_invented() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let by_name = bridge.seed_file(OPAQUE_TREE_A, "notes.txt", b"0123456789A");
        // The same document under the provider's own handle: both have to carry
        // exactly the metadata the provider reports, and no more.
        let by_id = bridge.id_uri(&by_name);

        for uri in [&by_id, &by_name] {
            let info = fs.stat(uri).unwrap();
            assert_eq!(info.name, "notes.txt", "the display name is the provider's");
            assert_eq!(info.size, 11, "a real size is the document's own length");
            assert_eq!(info.mtime, 0, "a provider that reports no date reports none");
            assert!(info.date.is_empty(), "{:?}", info.date);
            assert!(info.permissions.is_empty(), "{:?}", info.permissions);
            assert!(info.owner.is_none() && info.group.is_none());
            assert!(!info.is_symlink && !info.broken_link && !info.is_dir);
        }

        // A size the provider reports wrongly is undetectable without reading the
        // document, so it is the cap check's business and nobody else's: callers
        // judge on the reported size before they spend the memory.
        bridge.set_reported_size(&by_name, MAX_SAF_DOCUMENT_BYTES + 1);
        assert_eq!(fs.stat(&by_name).unwrap().size, MAX_SAF_DOCUMENT_BYTES + 1);
        assert_eq!(bridge.bytes_of(&by_name).unwrap().len(), 11);

        // A timestamp the provider does report is carried unchanged, because the
        // synchronizer's time criteria compares it against the peer's.
        bridge.set_mtime(&by_name, 1_791_875_271);
        assert_eq!(fs.stat(&by_name).unwrap().mtime, 1_791_875_271);

        // A folder reports as one, with no size to misread as a document's.
        let folder = ProviderSaf::name_uri(OPAQUE_TREE_A, "archive");
        fs.mkdir_all(&folder).unwrap();
        let info = fs.stat(&folder).unwrap();
        assert!(info.is_dir && info.size == 0, "{info:?}");
    }

    /// Two children of one folder may share a display name, which no provider
    /// contract forbids. A name then addresses only the first of them, so the
    /// second is unreachable by name and a name-based caller silently works on
    /// the wrong document. That is a limit to record, not something to paper
    /// over with a rename.
    #[test]
    fn duplicate_display_names_resolve_to_the_first_document_and_the_second_is_unreachable_by_name() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        bridge.seed_file(OPAQUE_TREE_A, "report.pdf", b"the first report");
        bridge.seed_file(OPAQUE_TREE_A, "report.pdf", b"the second report");
        // The ids are the only handles that tell them apart, and a listing - the
        // only place a caller could get an id from - reports names.
        let first = bridge.nth_id_uri(OPAQUE_TREE_A, "report.pdf", 0);
        let second = bridge.nth_id_uri(OPAQUE_TREE_A, "report.pdf", 1);
        assert_ne!(first, second, "the provider gave them different ids");
        let fs = NativeLocalFs::with_saf(bridge.clone());

        let by_name = ProviderSaf::name_uri(OPAQUE_TREE_A, "report.pdf");
        assert_eq!(
            fs.read_bytes(&by_name).unwrap(),
            b"the first report",
            "a name resolves to the first matching child, like the adapter's findChild"
        );
        // The id is the only handle on the second one, and an id is only
        // reachable from a listing - which reports names, not ids.
        assert_eq!(fs.read_bytes(&second).unwrap(), b"the second report");
        assert_eq!(
            names(&fs, OPAQUE_TREE_A),
            vec!["report.pdf".to_string(), "report.pdf".to_string()],
            "a listing cannot tell them apart either"
        );
        // Writing by name replaces the first and leaves the second alone: what
        // the user sees is a save that did not save the file they meant.
        fs.write_bytes_atomic(&by_name, b"replacement").unwrap();
        assert_eq!(bridge.bytes_of(&first).as_deref(), Some(b"replacement".as_slice()));
        assert_eq!(bridge.bytes_of(&second).as_deref(), Some(b"the second report".as_slice()));
    }

    /// A create whose name a concurrent writer took between the adapter's lookup
    /// and the provider's create is stored under a display name nobody asked for,
    /// while the adapter reports the name it requested. The caller therefore
    /// believes it wrote the document it named, and reading that name back hands
    /// it the other writer's bytes. This pins the divergence as the known
    /// outcome: nothing in SAF lets Rust detect it, which is why granted-folder
    /// publication is documented as neither atomic nor exactly once.
    #[test]
    fn a_concurrent_creator_takes_the_name_and_the_requested_uri_then_reads_the_other_writers_document() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        // The other writer's document, created after our last listing.
        bridge.seed_file(OPAQUE_TREE_A, "fresh.dat", b"what the other writer stored");
        bridge.contest_name("fresh.dat");
        let by_name = ProviderSaf::name_uri(OPAQUE_TREE_A, "fresh.dat");

        // The adapter's lookup missed it, so the provider renamed ours - and a
        // create still reports the name that was asked for, because the URI it
        // hands back is the app's own parent-relative one, not the provider's.
        let reported =
            android::SafBridge::write_uri_bytes(&*bridge, OPAQUE_TREE_A, "fresh.dat", b"our bytes")
                .unwrap();
        assert_eq!(reported, by_name, "a create reports the name it was asked for");

        assert_eq!(
            fs.read_bytes(&by_name).unwrap(),
            b"what the other writer stored",
            "the name the caller wrote to now resolves to the other writer's document"
        );
        assert_eq!(bridge.stored("fresh.dat (1)").as_deref(), Some(b"our bytes".as_slice()));
        assert_eq!(
            names(&fs, OPAQUE_TREE_A),
            vec!["fresh.dat".to_string(), "fresh.dat (1)".to_string()],
            "both documents are visible, and only one of them is ours"
        );

        // The streamed path a download takes makes the divergence worse. The
        // adapter returns the app's name URI from `begin_write_uri` so that the
        // appends that follow resolve through the same parent, and each of them
        // therefore resolves the contested name afresh: the chunks land in the
        // other writer's document, while the one the provider created for this
        // publication keeps the empty bytes `begin_write_uri` truncated it to.
        let stage = std::env::temp_dir().join(format!(
            "sshboss-contested-stage-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&stage, b"published bytes").unwrap();
        assert_eq!(fs.publish_from_file(&stage, &by_name).unwrap(), 15);
        assert_eq!(
            bridge.stored("fresh.dat").as_deref(),
            Some(b"what the other writer storedpublished bytes".as_slice()),
            "the appends resolved the contested name to the other writer's document"
        );
        assert_eq!(
            bridge.stored("fresh.dat (1)").as_deref(),
            Some(b"our bytes".as_slice()),
            "the earlier write is untouched: it is a different document again"
        );
        assert_eq!(
            bridge.stored("fresh.dat (2)").as_deref(),
            Some(b"".as_slice()),
            "the document this publication created is the one that stayed empty"
        );
        assert_eq!(
            names(&fs, OPAQUE_TREE_A),
            vec![
                "fresh.dat".to_string(),
                "fresh.dat (1)".to_string(),
                "fresh.dat (2)".to_string()
            ],
            "three documents are visible and nothing above the bridge can say which one was written"
        );
        let _ = std::fs::remove_file(&stage);
    }

    /// A provider chooses its own document ids, and nothing says they have to
    /// look like anything. An id that spells a path, a query or a percent escape
    /// is legal, so what has to hold is that it stays *one* document: the adapter
    /// escapes it into a single segment, it resolves to itself and to nothing
    /// else, and one decode is exactly what it takes to get it back. A display
    /// name is escaped the same way, which is what makes a name that spells a
    /// traversal a refusal rather than an address above the grant.
    #[test]
    fn an_id_that_spells_a_path_a_query_or_a_percent_is_still_one_document() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let hostile = [
            ("primary:Download/secret.txt", "spelled-path.pdf", &b"the path-shaped id"[..]),
            ("doc?version=2#fragment", "spelled-query.pdf", &b"the query-shaped id"[..]),
            ("100%25", "spelled-percent.pdf", &b"the percent-shaped id"[..]),
        ];
        for (id, name, bytes) in hostile {
            bridge.seed_with_id(OPAQUE_TREE_A, id, name, Some(bytes.to_vec()));
        }

        // A listing reports display names. None of the ids is visible in it, and
        // none of them leaked into a segment boundary: sorted by name.
        assert_eq!(
            names(&fs, OPAQUE_TREE_A),
            vec![
                "spelled-path.pdf".to_string(),
                "spelled-percent.pdf".to_string(),
                "spelled-query.pdf".to_string()
            ]
        );

        for (id, name, bytes) in hostile {
            let provider_uri = bridge.uri_for(OPAQUE_TREE_A, id);
            let parsed = parse_saf_document_uri(&provider_uri).unwrap_or_else(|error| {
                panic!("the provider's own URI for '{id}' is refused: {error}")
            });
            assert_eq!(parsed.tree_uri(), OPAQUE_TREE_A, "id {id}");
            assert_eq!(
                parsed.documents.len(),
                1,
                "an id is one segment, not a chain: {provider_uri}"
            );
            assert_eq!(percent_decode_saf(parsed.documents[0]), id, "one decode returns the id");
            assert_eq!(fs.read_bytes(&provider_uri).unwrap(), bytes, "id {id}");
            assert_eq!(
                fs.read_bytes(&ProviderSaf::name_uri(OPAQUE_TREE_A, name)).unwrap(),
                bytes,
                "the name URI the application builds reaches the same document"
            );
        }

        // One decode is what an id means, and the id space is not closed under
        // re-escaping: decoding the percent-shaped id twice names a document the
        // provider does not have, so the read fails instead of finding a sibling.
        let twice = percent_decode_saf("100%25");
        assert_eq!(twice, "100%");
        assert!(fs
            .read_bytes(&ProviderSaf::name_uri(OPAQUE_TREE_A, &twice))
            .is_err());

        // The same escaping is what keeps a hostile *name* inside the grant.
        let before = bridge.child_count(OPAQUE_TREE_A);
        let escape = ProviderSaf::name_uri(OPAQUE_TREE_A, "../escape.pdf");
        assert!(parse_saf_document_uri(&escape).is_err(), "{escape} parsed");
        assert!(fs.write_bytes_atomic(&escape, b"above the grant").is_err());
        assert!(fs.read_bytes(&escape).is_err());
        assert!(fs.remove_file(&escape).is_err());
        assert_eq!(bridge.child_count(OPAQUE_TREE_A), before, "nothing was created");
        assert_eq!(
            bridge.stored("spelled-path.pdf").as_deref(),
            Some(b"the path-shaped id".as_slice())
        );
    }

    /// A URI carrying a raw character the parser refuses - a question mark, a
    /// fragment, a NUL, a control character - is not a document URI, and none of
    /// them can be repaired into one. The answer has to be a refusal on every
    /// operation rather than a guess: nothing is read, nothing is written, and
    /// no document appears anywhere in the grant.
    #[test]
    fn a_uri_carrying_a_raw_character_the_parser_refuses_changes_nothing() {
        let bridge = std::sync::Arc::new(ProviderSaf::new());
        let fs = NativeLocalFs::with_saf(bridge.clone());
        let seeded = bridge.seed_file(OPAQUE_TREE_A, "keep.pdf", b"original");
        let provider_uri = bridge.id_uri(&seeded);
        let name_uri = ProviderSaf::name_uri(OPAQUE_TREE_A, "keep.pdf");

        for raw in ["?", "#", "\0", "\u{7}"] {
            // Appended to a URI that was valid, and concatenated by a caller
            // that built a document URI without escaping the name.
            let unescaped = format!("{OPAQUE_TREE_A}/document/new{raw}name.pdf");
            for uri in [format!("{provider_uri}{raw}"), format!("{name_uri}{raw}"), unescaped] {
                assert!(parse_saf_document_uri(&uri).is_err(), "{uri:?} parsed");
                assert!(fs.read_bytes(&uri).is_err(), "read {uri:?}");
                assert!(fs.write_bytes_atomic(&uri, b"replacement").is_err(), "write {uri:?}");
                assert!(fs.remove_file(&uri).is_err(), "remove {uri:?}");
                assert!(fs.stat(&uri).is_err(), "stat {uri:?}");
                assert!(fs.list_dir(&uri).is_err(), "list {uri:?}");
            }
        }

        assert_eq!(
            bridge.stored("keep.pdf").as_deref(),
            Some(b"original".as_slice()),
            "the document no malformed URI addressed is untouched"
        );
        assert_eq!(names(&fs, OPAQUE_TREE_A), vec!["keep.pdf".to_string()]);
        assert_eq!(bridge.child_count(OPAQUE_TREE_A), 1);
    }
}
