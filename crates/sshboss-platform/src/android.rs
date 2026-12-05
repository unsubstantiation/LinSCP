//! Android-specific app-private filesystem paths and the Storage Access
//! Framework (`content://`) bridge contract.

use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::fs::Permissions;
use std::io::Write;
// The SAF bridge is compiled on every host so a desktop build can test the
// `content://` paths; only a real Unix host can enforce POSIX modes, so those
// calls stay behind `cfg(unix)` and the portable fallbacks take over.
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use sshboss_types::{FileEntry, LocalRootEntry};

use crate::PlatformError;

/// Default chunk size (1 MiB) for streaming Storage Access Framework reads/writes
/// across the Android plugin bridge so multi-megabyte transfers never materialize
/// a full Base64 JSON buffer in the JVM or Rust heap.
pub const SAF_CHUNK_BYTES: usize = 1024 * 1024;

/// Bytes and a provider-issued immutable-version token captured in one read.
/// A bridge must not construct this by reading bytes and then statting the URI.
/// Tokens are opaque provider secrets: do not log or expose them to UI code.
pub struct VersionedSafRead {
    pub bytes: zeroize::Zeroizing<Vec<u8>>,
    pub version: zeroize::Zeroizing<String>,
}

/// An atomic conditional delete's observed outcome. Unknown must never be
/// retried destructively without reconciliation against durable operation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionalSafDeleteOutcome {
    Deleted,
    VersionMismatch,
    AlreadyAbsent,
    Unknown,
}

/// Bridge implemented by the Tauri Android plugin to enumerate and operate on
/// user-granted Storage Access Framework (`content://`) document trees without
/// leaking JNI types into shared Rust crates.
///
/// The contract below is what a `DocumentsProvider` actually offers, which is
/// considerably less than a filesystem offers. Every caller has to hold these
/// limits, because none of them can be repaired in Rust:
///
/// * **Document ids belong to the provider.** Shared storage happens to use the
///   path as the id (`primary:Download/report.pdf`), so a URI leaf looks like a
///   file name. Drive and most third-party providers hand out an opaque token
///   instead. The adapter therefore resolves a name against the provider's own
///   child listing before it builds a URI, and the URI a create returns is the
///   provider's: its shape says nothing about the name that was requested, so
///   callers must not compare the two, and user-facing messages have to name
///   the document with [`crate::saf_display_name`] rather than with a URI leaf.
/// * **A display name is not a key.** `createDocument` is free to store the
///   bytes under a different name when the requested one is taken, which is
///   what happens when a second writer creates the same name concurrently, and
///   a folder may list two entries that share one display name. Neither can be
///   addressed entry-by-entry through a name, so nothing here is exactly once
///   and no write can be reported as having landed where it was asked to.
/// * **Publication is not atomic.** `begin_write_uri` opens the destination
///   with truncation the way the provider's `"wt"` stream does, so there is no
///   point in the sequence at which a reader sees either the old document or
///   the new one and nothing in between. Callers that can choose the order read
///   the source first, so a source that fails leaves the destination alone.
/// * **Access can be withdrawn at any moment.** The user can revoke a grant
///   while an operation is in flight, and the provider can refuse a document it
///   listed a moment earlier. Every method must then return its error: an
///   implementation that answered a revoked tree with an empty listing or a
///   zero size would tell the synchronizer that the user emptied the folder,
///   and a mirror run would delete the other side to match.
/// * **Metadata is optional.** A provider may report no size, an mtime of `0`
///   for a document it has not dated, and no permissions, owner or date string,
///   because `DocumentsContract` guarantees none of them. POSIX-only attributes
///   are refused outright rather than emulated.
pub trait SafBridge: Send + Sync {
    /// Opens the system document picker and waits for the user's answer.
    ///
    /// `Ok(None)` means the user cancelled. The plugin keeps the pending
    /// activity-result callback; Rust only sees the decision.
    fn request_tree(&self) -> Result<Option<String>, PlatformError>;
    /// Every tree whose permission the app still holds, including trees granted
    /// in an earlier run, so a persisted root is still listed after a restart.
    ///
    /// A revoked tree drops out of this list. That is the only signal a caller
    /// gets: a tab opened over it keeps its URI, and the operations below are
    /// what report the withdrawal.
    fn granted_trees(&self) -> Result<Vec<LocalRootEntry>, PlatformError>;
    fn list_tree(&self, tree_uri: &str) -> Result<Vec<FileEntry>, PlatformError>;
    fn stat_uri(&self, uri: &str) -> Result<FileEntry, PlatformError>;
    fn read_uri_bytes(&self, uri: &str) -> Result<Vec<u8>, PlatformError>;
    /// Creates or replaces the document `name` under `parent_uri` and returns
    /// the URI the provider gave it, which is not necessarily `parent_uri` plus
    /// `name` - see the trait documentation on document ids and display names.
    fn write_uri_bytes(&self, parent_uri: &str, name: &str, data: &[u8]) -> Result<String, PlatformError>;
    /// Creates the folder `name` under `parent_uri`, or accepts the one that is
    /// already there, and returns the URI the provider gave it.
    fn mkdir_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError>;
    fn delete_uri(&self, uri: &str) -> Result<(), PlatformError>;
    /// Delete only the exact document version represented by a provider-issued
    /// token captured with the copied bytes. Implementations must perform an
    /// atomic compare/delete, not stat-then-delete, and must reject expired or
    /// mismatched tokens. URI, size, mtime or content hash alone is not a token.
    /// A lost reply or indeterminate provider failure must return Unknown, not
    /// a definitive refusal. AlreadyAbsent does not prove this operation deleted
    /// the source. No shipped provider implements this guarantee yet. Never fall back to
    /// delete_uri on Unsupported, conflict or an unknown/lost delete response.
    fn delete_uri_if_version(&self, _uri: &str, _version: &str) -> Result<ConditionalSafDeleteOutcome, PlatformError> {
        Err(PlatformError::Unsupported("Provider does not support version-conditional document deletion.".into()))
    }

    /// Capture bytes and their immutable version together. Default refusal
    /// performs no ordinary read: ordinary bytes cannot authorize deletion.
    /// Implementations must enforce max_bytes during the read, not afterward.
    fn read_uri_versioned(&self, _uri: &str, _max_bytes: u64) -> Result<VersionedSafRead, PlatformError> {
        Err(PlatformError::Unsupported("Provider does not support version-bound document reads.".into()))
    }

    fn rename_uri(&self, uri: &str, new_name: &str) -> Result<String, PlatformError>;

    /// Reads up to `length` bytes starting at `offset` from a `content://` URI.
    /// Returning fewer than `length` bytes (or empty) signals EOF.
    ///
    /// The default implementation buffers the **whole document** and slices it,
    /// which is what a bridge that only has `read_uri_bytes` can do. Anything
    /// that serves documents near the cap has to override this and stream, or
    /// the peak resident set for one copy is the size of the largest document
    /// times the number of concurrent transfers.
    fn read_uri_chunk(&self, uri: &str, offset: u64, length: usize) -> Result<Vec<u8>, PlatformError> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let all = self.read_uri_bytes(uri)?;
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= all.len() {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(length).min(all.len());
        Ok(all[start..end].to_vec())
    }

    /// Creates or truncates a document under `parent_uri` and returns its URI
    /// for subsequent `append_uri_chunk` calls.
    ///
    /// The truncation is the provider's, not a choice this crate makes: opening
    /// a granted document for writing hands back an empty one. A caller that
    /// still has to find out whether its source is readable must do that first.
    fn begin_write_uri(&self, parent_uri: &str, name: &str) -> Result<String, PlatformError> {
        self.write_uri_bytes(parent_uri, name, &[])
    }

    /// Appends a chunk of bytes to a document previously opened with `begin_write_uri`.
    fn append_uri_chunk(&self, uri: &str, _data: &[u8]) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported(format!(
            "Chunked SAF append is not implemented by this bridge for '{uri}'"
        )))
    }

    /// Whether this bridge implements `begin_write_uri` + `append_uri_chunk`.
    fn supports_chunked_write(&self) -> bool {
        false
    }
}

/// Bridge for staging incoming Android Share Sheet intents (`ACTION_SEND` /
/// `ACTION_SEND_MULTIPLE`).
pub trait ShareBridge: Send + Sync {
    /// Peek without consuming; paths are acknowledged only after manifest publication.
    fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError>;
    fn acknowledge_share_paths(&self, paths: &[PathBuf]) -> Result<(), PlatformError>;
    fn stage_uris(&self, uris: &[String]) -> Result<Vec<PathBuf>, PlatformError>;
    /// Allocate, populate and hand out one private outgoing-share batch.
    fn prepare_export(&self) -> Result<PathBuf, PlatformError>;
    fn stage_local_export(&self, batch: &std::path::Path, directory: &str, names: &[String]) -> Result<(), PlatformError>;
    fn open_export(&self, batch: &std::path::Path, names: &[String]) -> Result<(), PlatformError>;
    fn discard_export(&self, batch: &std::path::Path) -> Result<(), PlatformError>;
}

/// Opens a safe external URI through Android's package resolver. This is used
/// for Android RDP/VNC/SPICE viewer apps and ordinary web URLs; the native
/// plugin validates the scheme and never starts a shell command.
pub trait ExternalUriBridge: Send + Sync {
    fn open_external_uri(&self, uri: &str) -> Result<(), PlatformError>;
}

/// Bridge for the Android `ForegroundService` that keeps the process alive
/// while transfers or `keepuptodate` watches are active.
pub trait ForegroundServiceBridge: Send + Sync {
    fn start(&self, title: &str, ongoing_transfers: usize) -> Result<(), PlatformError>;
    fn update_progress(&self, bytes_done: u64, bytes_total: u64) -> Result<(), PlatformError>;
    fn stop(&self) -> Result<(), PlatformError>;
    fn is_running(&self) -> bool;
}

/// Hardware-backed `AndroidKeyStore` AES-256-GCM key wrapper for binding the
/// local vault envelope (`SSHBOSSKST1`) to the device keystore so offline copies
/// of `sessions.key` cannot be attacked outside AndroidKeyStore.
pub trait KeystoreBridge: Send + Sync {
    fn wrap_key(&self, plaintext: &[u8]) -> Result<Vec<u8>, PlatformError>;
    fn unwrap_key(&self, wrapped: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>, PlatformError>;
}

/// Bridge for reading and writing UTF-8 text on Android's `ClipboardManager`
/// when WebView `navigator.clipboard` access is restricted.
pub trait ClipboardBridge: Send + Sync {
    fn read_text(&self) -> Result<String, PlatformError>;
    fn write_text(&self, text: &str) -> Result<(), PlatformError>;
}

pub fn default_config_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SSHBOSS_ANDROID_FILES_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join("config");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".config").join("sshboss");
    }
    std::env::temp_dir().join("sshboss")
}

pub fn app_files_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("SSHBOSS_ANDROID_FILES_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    std::env::temp_dir().join("sshboss-files")
}

pub fn list_roots(saf: Option<&dyn SafBridge>) -> Result<Vec<LocalRootEntry>, PlatformError> {
    let app_root = app_files_dir();
    let mut roots = vec![LocalRootEntry {
        path: app_root.to_string_lossy().into_owned(),
        label: "App Storage".to_string(),
        kind: "app_private".to_string(),
        read_only: false,
    }];
    if let Some(bridge) = saf {
        roots.extend(bridge.granted_trees()?);
    }
    Ok(roots)
}

#[cfg(unix)]
pub fn format_permissions(meta: &std::fs::Metadata) -> String {
    format!("{:04o}", meta.mode() & 0o7777)
}

#[cfg(not(unix))]
pub fn format_permissions(meta: &std::fs::Metadata) -> String {
    if meta.permissions().readonly() {
        "r--r--r--".to_string()
    } else {
        "rw-rw-rw-".to_string()
    }
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> Result<(), PlatformError> {
    std::fs::set_permissions(path, Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

#[cfg(not(unix))]
pub fn set_mode(path: &Path, mode: u32) -> Result<(), PlatformError> {
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_readonly((mode & 0o200) == 0);
    std::fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(unix)]
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    let existed = dir.exists();
    std::fs::create_dir_all(dir)?;
    if let Err(err) = std::fs::set_permissions(dir, Permissions::from_mode(0o700)) {
        if !existed || err.kind() != std::io::ErrorKind::PermissionDenied {
            return Err(PlatformError::Io(err));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn ensure_private_dir(dir: &Path) -> Result<(), PlatformError> {
    std::fs::create_dir_all(dir)?;
    Ok(())
}

/// Options for a file only this app may read (`0600`). Elsewhere the app-private
/// directory is the guard, so the mode request simply does not apply.
#[cfg_attr(not(unix), allow(unused_mut))]
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

pub fn open_private_temp_file(path: &Path) -> Result<File, PlatformError> {
    let file = private_options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    Ok(file)
}

pub fn create_exclusive_private_file(path: &Path, content: &[u8]) -> Result<(), PlatformError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = private_options()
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
    if let Err(err) = file.write_all(content).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(path);
        return Err(PlatformError::Io(err));
    }
    Ok(())
}

/// Android is Unix underneath, but an app may not create a FIFO or a device
/// node in its own directory, so the `O_NOFOLLOW`/link-count inspection of
/// `linux.rs` is enough here too.
#[cfg(unix)]
pub fn open_regular_file_no_follow(path: &Path) -> Option<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & libc::S_IFMT != libc::S_IFREG {
        return None;
    }
    Some(file)
}

#[cfg(not(unix))]
pub fn open_regular_file_no_follow(path: &Path) -> Option<File> {
    // No `O_NOFOLLOW` here, so the link count is checked after the open the way
    // the Windows backend does it.
    let file = OpenOptions::new().read(true).write(true).open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    Some(file)
}

/// Creates a FIFO (`mkfifo`) so a test can prove a special file is refused.
#[cfg(unix)]
pub fn create_fifo(path: &Path) -> Result<(), PlatformError> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| PlatformError::Unsupported("path contains a NUL byte".to_string()))?;
    // SAFETY: `name` is a NUL-terminated C string and the mode is a plain int.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } == 0 {
        Ok(())
    } else {
        Err(PlatformError::Io(std::io::Error::last_os_error()))
    }
}

#[cfg(not(unix))]
pub fn create_fifo(_path: &Path) -> Result<(), PlatformError> {
    Err(PlatformError::Unsupported(
        "this host cannot create a FIFO".to_string(),
    ))
}

/// Creates a file that only this app may read (`0600`).
pub fn create_private_file(path: &Path) -> Result<File, PlatformError> {
    Ok(private_options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)?)
}

pub fn sync_directory(path: &Path) -> Result<(), PlatformError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

pub fn atomic_replace(temp_path: &Path, target_path: &Path) -> Result<(), PlatformError> {
    std::fs::rename(temp_path, target_path)?;
    Ok(())
}

pub fn ssh_agent_missing_reason() -> Option<&'static str> {
    Some(crate::SSH_AGENT_MISSING_MESSAGE)
}

pub async fn connect_ssh_agent() -> Result<Option<Box<dyn crate::AsyncStream>>, PlatformError> {
    Ok(None)
}

