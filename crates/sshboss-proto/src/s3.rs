//! Pure-Rust Amazon S3 / S3-compatible object storage client (`S3Session`
//! implementing `RemoteSession`) built on `reqwest` + `tls.rs` +
//! `sshboss_crypto::sigv4` + XXE-safe `roxmltree`, porting `S3Client.{h,cpp}`:
//! - Bucket (`ListAllMyBuckets`) and prefix (`ListObjectsV2`) directory listings
//! - `HEAD` stat, zero-byte `key/` folder markers, `CopyObject` / `UploadPartCopy`
//! - Resumable Multipart Upload (`CreateMultipartUpload`, `UploadPart` skipping
//!   verified completed parts on retry, `CompleteMultipartUpload`, and automatic
//!   `AbortMultipartUpload` on non-resumable error)
//! - Byte-range `GET` resume and full S3 Object Versioning (`ListObjectVersions`,
//!   `?versionId=` stat, download, and delete)

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use fs2::FileExt;
use rand::{Rng, RngCore};
use sshboss_crypto::digests::{compute_digest_hex, DigestAlgorithm, DigestHasher};
use sshboss_crypto::sigv4::{region_from_s3_host, sign_s3_request, S3SignParams};
use sshboss_types::{FileEntry, ProtocolScheme};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::listing::format_utc_timestamp;
use crate::proxy::ProxyConfig;
use crate::sftp::HasherAsyncSink;
use crate::ssh::SshConnectConfig;
use crate::tls::{build_rustls_client_config, TlsSettings};
use crate::tunnel::{Socks5JumpRelay, SshJumpTunnel};
use crate::webdav::{build_reqwest_proxy, parse_http_date, reject_xxe_declarations};
use crate::{ProgressCallback, ProtoError, RateLimiter, RemoteSession, TransferRequest};

pub const DEFAULT_MULTIPART_THRESHOLD: u64 = 16 * 1024 * 1024;
pub const DEFAULT_MIN_PART_SIZE: u64 = 8 * 1024 * 1024;

// Shared by checkpoint cleanup and live-session capture adoption. Never include
// a password, secret key or bearer token in a persisted/logged scope value.
fn endpoint_account_scope(cfg: &S3ConnectConfig, region: &str) -> String {
    let identity = format!("{}\0{}\0{}\0{}\0{}\0{}", cfg.use_https, cfg.host.to_lowercase(), cfg.port, region, cfg.path_style, cfg.access_key_id);
    compute_digest_hex(DigestAlgorithm::Sha256, identity.as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3ObjectVersion {
    pub key: String,
    pub version_id: String,
    pub is_latest: bool,
    pub is_delete_marker: bool,
    pub size: u64,
    pub mtime: i64,
}

/// Resumable checkpoint for an in-flight S3 multipart upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartCheckpoint {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub total_size: u64,
    pub part_size: u64,
    /// `part_number (1..=10000) -> ETag`
    pub completed_parts: BTreeMap<u32, String>,
    /// SHA-256 of the source bytes for each confirmed part. Older sidecars
    /// have no hashes and their parts must be sent again, not trusted.
    #[serde(default)]
    pub completed_part_sha256: BTreeMap<u32, String>,
    /// Persisted before completion. A lost response requires reconciliation,
    /// never automatic upload-ID adoption, abort, or a fresh overwrite.
    #[serde(default)]
    pub completion_started: bool,
}

fn confirm_multipart_response(xml: &str, bucket: &str, key: &str) -> Result<(), ProtoError> {
    reject_xxe_declarations(xml)?;
    let document = roxmltree::Document::parse(xml)
        .map_err(|_| ProtoError::Transport("S3 multipart completion response is malformed; destination may exist.".into()))?;
    let root = document.root_element();
    let field = |name| {
        let mut nodes = root.children().filter(|n| n.is_element() && n.tag_name().name() == name);
        let first = nodes.next()?;
        if nodes.next().is_some() || first.children().any(|n| n.is_element()) { return None; }
        first.text()
    };
    if root.tag_name().name() != "CompleteMultipartUploadResult"
        || field("Bucket") != Some(bucket) || field("Key") != Some(key)
        || field("ETag").is_none_or(|value| value.trim().is_empty())
    {
        return Err(ProtoError::Transport("S3 multipart completion was not confirmed for the requested object; destination may exist.".into()));
    }
    Ok(())
}


// An initiation response establishes authority to send subsequent parts to an
// upload ID. Never adopt an ID from a different object or an ambiguous wrapper.
fn confirm_multipart_initiation(xml: &str, bucket: &str, key: &str) -> Result<String, ProtoError> {
    reject_xxe_declarations(xml)?;
    let invalid = || ProtoError::Transport("S3 multipart initiation was not confirmed for the requested object; no upload ID was adopted.".into());
    let document = roxmltree::Document::parse(xml).map_err(|_| invalid())?;
    let root = document.root_element();
    let field = |name| {
        let mut nodes = root.children().filter(|n| n.is_element() && n.tag_name().name() == name);
        let first = nodes.next()?;
        if nodes.next().is_some() || first.children().any(|n| n.is_element()) { return None; }
        first.text()
    };
    if root.tag_name().name() != "InitiateMultipartUploadResult"
        || field("Bucket") != Some(bucket) || field("Key") != Some(key)
    {
        return Err(invalid());
    }
    let upload_id = field("UploadId").filter(|id| !id.trim().is_empty() && *id == id.trim())
        .ok_or_else(invalid)?;
    Ok(upload_id.to_owned())
}

impl MultipartCheckpoint {
    fn ensure_resumable(&self) -> Result<(), ProtoError> {
        if self.completion_started {
            return Err(ProtoError::Transport("S3 multipart completion is unresolved; inspect the destination before retrying. The checkpoint was retained.".into()));
        }
        Ok(())
    }

    // Only the exact contiguous part set verified by this attempt may be
    // completed. Persisted sidecars are not authority for extra remote parts.
    fn completion_xml(&self, verified_parts: u32) -> Result<String, ProtoError> {
        if !(1..=10_000).contains(&verified_parts)
            || self.completed_parts.len() != verified_parts as usize
        {
            return Err(ProtoError::Transport("S3 checkpoint part manifest does not match the verified source.".into()));
        }
        let mut xml = String::from("<CompleteMultipartUpload>");
        for number in 1..=verified_parts {
            let etag = self.completed_parts.get(&number).filter(|value| !value.trim().is_empty())
                .ok_or_else(|| ProtoError::Transport("S3 checkpoint has a missing or empty confirmed part.".into()))?;
            xml.push_str(&format!("<Part><PartNumber>{number}</PartNumber><ETag>{}</ETag></Part>", xml_escape(etag)));
        }
        xml.push_str("</CompleteMultipartUpload>");
        Ok(xml)
    }
}

/// Thread-safe store of active multipart checkpoints (in-memory and optionally
/// mirrored to a private JSON sidecar file so interrupted uploads resume cleanly).
#[derive(Default)]
pub struct MultipartResumeStore {
    entries: Mutex<HashMap<String, MultipartCheckpoint>>,
    sidecar_path: Option<PathBuf>,
    vault: Option<(PathBuf, Arc<dyn sshboss_platform::SecretVault>)>,
    // Serialize attempts sharing this store. This is process-local only;
    // separately constructed stores and other processes are not coordinated.
    upload_lock: Mutex<()>,
}

impl MultipartResumeStore {
    pub fn new_in_memory() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_sidecar_file(path: PathBuf) -> Arc<Self> {
        // A sidecar that is not there yet is the ordinary first run. One that is
        // there and cannot be read or parsed is a loss the user has to hear
        // about: every upload it recorded is now orphaned, and this client can
        // neither resume nor abort any of them.
        let initial = match std::fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str::<HashMap<String, MultipartCheckpoint>>(&text) {
                Ok(entries) => entries,
                Err(error) => {
                    sshboss_platform::terminal::note_lost_record(
                        &path,
                        "S3 multipart resume, reading it back",
                        &error.to_string(),
                    );
                    HashMap::new()
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(error) => {
                sshboss_platform::terminal::note_lost_record(
                    &path,
                    "S3 multipart resume, reading it back",
                    &error.to_string(),
                );
                HashMap::new()
            }
        };
        Arc::new(Self {
            entries: Mutex::new(initial),
            sidecar_path: Some(path),
            vault: None,
            upload_lock: Mutex::new(()),
        })
    }

    /// The vault backend stores each target independently; it never writes a
    /// JSON sidecar and all reads/writes fail closed while locked.
    pub fn with_vault(root: PathBuf, vault: Arc<dyn sshboss_platform::SecretVault>) -> Arc<Self> {
        Arc::new(Self { entries: Mutex::new(HashMap::new()), sidecar_path: None, vault: Some((root, vault)), upload_lock: Mutex::new(()) })
    }

    /// Writes the in-memory map to the sidecar, recording a refusal instead of
    /// returning one.
    ///
    /// The upload this checkpoint belongs to is not made wrong by a sidecar that
    /// could not be written - the object still lands - so returning the failure
    /// would fail a transfer that succeeded. The vault-backed branch above does
    /// return it, and that is not an inconsistency: a vault that refuses a write
    /// is locked or gone, so nothing else about that upload can be trusted
    /// either, while a sidecar that refuses one is a file this process could not
    /// write. What the loss costs is the resume - an upload interrupted after
    /// this point starts again from the beginning, and the upload id this one
    /// initiated can no longer be aborted from here - which is worth a line in
    /// the application log and not worth a failed transfer. The service drains
    /// the slot on the next call the page makes.
    fn mirror_sidecar(path: &Path, entries: &HashMap<String, MultipartCheckpoint>) {
        let mirrored = serde_json::to_vec_pretty(entries)
            .map_err(|error| error.to_string())
            .and_then(|json| {
                sshboss_platform::write_private_file_atomic(path, &json).map_err(|error| error.to_string())
            });
        if let Err(reason) = mirrored {
            sshboss_platform::terminal::note_lost_record(path, "S3 multipart resume", &reason);
        }
    }

    fn vault_path(root: &Path, target_id: &str) -> (PathBuf, String) {
        let hash = compute_digest_hex(DigestAlgorithm::Sha256, target_id.as_bytes());
        (root.join(format!("s3-resume-{hash}.record")), format!("s3-resume:{hash}"))
    }

    // Lock a stable sibling inode, never the atomically replaced JSON file.
    // All cooperating stores serialize the whole sidecar map, not one target.
    // Never unlink the lock: doing so would permit two locked inodes at once.
    async fn acquire_sidecar_attempt(&self) -> Result<Option<std::fs::File>, ProtoError> {
        let Some(path) = &self.sidecar_path else { return Ok(None); };
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let lock_path = PathBuf::from(lock_name);
        let file = match sshboss_platform::create_private_file(&lock_path) {
            Ok(file) => file,
            Err(sshboss_platform::PlatformError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                sshboss_platform::open_private_file_no_follow(&lock_path)
                    .map_err(|_| ProtoError::Transport("Cannot open S3 checkpoint ownership lock.".into()))?
            }
            Err(_) => return Err(ProtoError::Transport("Cannot create S3 checkpoint ownership lock.".into())),
        };
        file.try_lock_exclusive().map_err(|_| ProtoError::Transport("S3 checkpoint is in use by another upload attempt.".into()))?;
        // A separately constructed store may have cached a previous upload ID.
        // Refresh only under the ownership lock, before any remote mutation.
        let entries = match std::fs::symlink_metadata(path) {
            // The no-follow opener deliberately erases OS error kinds, so
            // inspect absence separately while holding the ownership lease.
            // A dangling link is present here and must still be refused.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(_) => return Err(ProtoError::Transport("Cannot inspect S3 checkpoint under ownership lock.".into())),
            Ok(_) => {
                let input = sshboss_platform::open_private_file_no_follow(path)
                    .map_err(|_| ProtoError::Transport("Cannot open S3 checkpoint under ownership lock.".into()))?;
                const LIMIT: u64 = 16 * 1024 * 1024;
                let mut bytes = Zeroizing::new(Vec::new());
                std::io::Read::take(input, LIMIT + 1).read_to_end(&mut bytes)
                    .map_err(|_| ProtoError::Transport("Cannot read S3 checkpoint under ownership lock.".into()))?;
                if bytes.len() as u64 > LIMIT {
                    return Err(ProtoError::Transport("S3 checkpoint exceeds the ownership read limit.".into()));
                }
                serde_json::from_slice(&bytes)
                    .map_err(|_| ProtoError::Transport("Invalid S3 checkpoint under ownership lock.".into()))?
            }
        };
        *self.entries.lock().await = entries;
        Ok(Some(file))
    }

    async fn get(&self, target_id: &str) -> Result<Option<MultipartCheckpoint>, ProtoError> {
        if let Some((root, vault)) = &self.vault {
            let (path, domain) = Self::vault_path(root, target_id);
            return match vault.read_protected_file(&path, &domain).map_err(|e| ProtoError::Transport(format!("Cannot read S3 checkpoint: {e}")))? {
                sshboss_platform::ProtectedFileRead::Missing => Ok(None),
                sshboss_platform::ProtectedFileRead::Plaintext(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| ProtoError::Transport(format!("Invalid S3 checkpoint: {e}"))),
                sshboss_platform::ProtectedFileRead::Unhandled => Err(ProtoError::Transport("S3 checkpoint vault is unavailable".into())),
            };
        }
        Ok(self.entries.lock().await.get(target_id).cloned())
    }

    async fn upsert(&self, target_id: String, cp: MultipartCheckpoint) -> Result<(), ProtoError> {
        if let Some((root, vault)) = &self.vault {
            let (path, domain) = Self::vault_path(root, &target_id);
            let bytes = Zeroizing::new(serde_json::to_vec(&cp).map_err(|e| ProtoError::Transport(format!("Cannot encode S3 checkpoint: {e}")))?);
            if !vault.write_protected_file(&path, &domain, &bytes).map_err(|e| ProtoError::Transport(format!("Cannot persist S3 checkpoint: {e}")))? {
                return Err(ProtoError::Transport("S3 checkpoint vault is unavailable".into()));
            }
            return Ok(());
        }
        let mut guard = self.entries.lock().await;
        guard.insert(target_id, cp);
        if let Some(path) = &self.sidecar_path {
            Self::mirror_sidecar(path, &*guard);
        }
        Ok(())
    }

    fn persist_sidecar_intent(
        path: &Path, bytes: &[u8], sync: impl FnOnce(&Path) -> Result<(), ProtoError>,
    ) -> Result<(), ProtoError> {
        sshboss_platform::write_private_file_atomic(path, bytes)
            .map_err(|_| ProtoError::Transport("Cannot persist S3 completion intent; completion was not sent.".into()))?;
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        // Atomic replacement alone does not confirm persistence of the new
        // directory entry. Do not send completion unless this barrier passes.
        sync(parent)
    }

    async fn persist_completion_intent(&self, target_id: &str, cp: &mut MultipartCheckpoint) -> Result<(), ProtoError> {
        cp.completion_started = true;
        if let Some(path) = &self.sidecar_path {
            let mut entries = self.entries.lock().await;
            entries.insert(target_id.to_string(), cp.clone());
            let bytes = Zeroizing::new(serde_json::to_vec(&*entries)
                .map_err(|_| ProtoError::Transport("Cannot encode S3 completion intent.".into()))?);
            Self::persist_sidecar_intent(path, &bytes, |parent| {
                sshboss_platform::sync_directory(parent)
                    .map_err(|_| ProtoError::Transport("Cannot sync S3 completion intent; completion was not sent.".into()))
            })?;
            return Ok(());
        }
        self.upsert(target_id.to_string(), cp.clone()).await
    }

    async fn remove(&self, target_id: &str) -> Result<(), ProtoError> {
        if let Some((root, vault)) = &self.vault {
            let (path, domain) = Self::vault_path(root, target_id);
            if !vault.remove_protected_file(&path, &domain).map_err(|e| ProtoError::Transport(format!("Cannot remove S3 checkpoint: {e}")))? {
                return Err(ProtoError::Transport("S3 checkpoint vault is unavailable".into()));
            }
            return Ok(());
        }
        let mut guard = self.entries.lock().await;
        guard.remove(target_id);
        if let Some(path) = &self.sidecar_path {
            Self::mirror_sidecar(path, &*guard);
        }
        Ok(())
    }
}

// One private file per owned multipart upload. The exclusive OS lock stays
// held for the full transfer, so another running app instance cannot abort it.
#[derive(Serialize, Deserialize)]
struct ConditionalUploadRecord {
    endpoint: String,
    bucket: String,
    key: String,
    upload_id: String,
}

struct ConditionalUploadJournal {
    file: std::fs::File,
    vault_record: Option<(Arc<dyn sshboss_platform::SecretVault>, PathBuf, String)>,
}

// Open only ordinary, singly-linked journal files, never symlinks or other
// special files. The lock is acquired before examining or updating contents.
// The handle inspection is OS-specific and therefore lives in `sshboss-platform`
// (`open_regular_file_no_follow`); this function only adds the lock.
fn try_open_journal(path: &Path) -> Option<std::fs::File> {
    let file = sshboss_platform::open_private_file_no_follow(path).ok()?;
    file.try_lock_exclusive().ok()?;
    Some(file)
}

// Uniform reservoir sampling gives every eligible record a chance on each
// reconnect, without retaining more than the bounded number of file locks.
fn sample_cleanup_record<T>(sample: &mut Vec<T>, item: T, seen: usize, rng: &mut impl Rng) {
    const LIMIT: usize = 4;
    if sample.len() < LIMIT { sample.push(item); }
    else {
        let slot = rng.gen_range(0..seen);
        if slot < LIMIT { sample[slot] = item; }
    }
}

impl ConditionalUploadJournal {
    fn create(directory: &Path, record: &ConditionalUploadRecord, vault: Option<&Arc<dyn sshboss_platform::SecretVault>>) -> Result<Self, ProtoError> {
        sshboss_platform::create_private_dir(directory).map_err(|e| ProtoError::Transport(format!("Cannot create S3 cleanup journal: {e}")))?;
        if let Some(vault) = vault {
            // Reuse an empty ownership lock only after acquiring it and
            // confirming that no encrypted record still refers to it.
            if let Ok(entries) = std::fs::read_dir(directory) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let Some(id) = name.strip_prefix("upload-").and_then(|s| s.strip_suffix(".lock")) else { continue; };
                    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { continue; }
                    let path = entry.path();
                    let Some(file) = try_open_journal(&path) else { continue; };
                    let domain = format!("s3-cleanup:{id}");
                    match vault.read_protected_file(&path, &domain).map_err(|e| ProtoError::Transport(format!("Cannot inspect S3 cleanup record: {e}")))? {
                        sshboss_platform::ProtectedFileRead::Missing => {
                            let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(|e| ProtoError::Transport(format!("Cannot encode S3 cleanup record: {e}")))?);
                            if !vault.write_protected_file(&path, &domain, &bytes).map_err(|e| ProtoError::Transport(format!("Cannot persist S3 cleanup record: {e}")))? {
                                return Err(ProtoError::Transport("S3 cleanup vault is unavailable".into()));
                            }
                            return Ok(Self { file, vault_record: Some((vault.clone(), path, domain)) });
                        }
                        sshboss_platform::ProtectedFileRead::Plaintext(_) => continue,
                        sshboss_platform::ProtectedFileRead::Unhandled => return Err(ProtoError::Transport("S3 cleanup vault is unavailable".into())),
                    }
                }
            }
            let mut random = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut random);
            let id = random.iter().map(|b| format!("{b:02x}")).collect::<String>();
            let path = directory.join(format!("upload-{id}.lock"));
            let file = sshboss_platform::create_private_file(&path).map_err(|e| ProtoError::Transport(format!("Cannot create S3 cleanup lock: {e}")))?;
            file.lock_exclusive().map_err(|e| ProtoError::Transport(format!("Cannot lock S3 cleanup record: {e}")))?;
            let domain = format!("s3-cleanup:{id}");
            let bytes = Zeroizing::new(serde_json::to_vec(record).map_err(|e| ProtoError::Transport(format!("Cannot encode S3 cleanup record: {e}")))?);
            if !vault.write_protected_file(&path, &domain, &bytes).map_err(|e| ProtoError::Transport(format!("Cannot persist S3 cleanup record: {e}")))? {
                return Err(ProtoError::Transport("S3 cleanup vault is unavailable".into()));
            }
            return Ok(Self { file, vault_record: Some((vault.clone(), path, domain)) });
        }
        // Reuse a resolved tombstone if available; never unlink an arbitrary
        // pathname, and keep the lock while writing the next upload record.
        let reusable = std::fs::read_dir(directory).ok().and_then(|entries| entries.flatten().find_map(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("upload-") || !name.ends_with(".json") { return None; }
            let file = try_open_journal(&entry.path())?;
            if file.metadata().ok()?.len() == 0 { Some(file) } else { None }
        }));
        let mut file = if let Some(file) = reusable { file } else {
            let mut random = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut random);
            let path = directory.join(format!("upload-{}.json", random.iter().map(|b| format!("{b:02x}")).collect::<String>()));
            // Owner-only, brand new, and never through a link; the platform
            // crate owns the OS flags for each target.
            let file = sshboss_platform::create_private_file(&path)
                .map_err(|e| ProtoError::Transport(format!("Cannot create S3 cleanup journal: {e}")))?;
            file.lock_exclusive().map_err(|e| ProtoError::Transport(format!("Cannot lock S3 cleanup journal: {e}")))?;
            file
        };
        let json = serde_json::to_vec(record).map_err(|e| ProtoError::Transport(format!("Cannot encode S3 cleanup journal: {e}")))?;
        file.write_all(&json).and_then(|_| file.sync_all()).map_err(|e| ProtoError::Transport(format!("Cannot persist S3 cleanup journal: {e}")))?;
        Ok(Self { file, vault_record: None })
    }

    fn mark_resolved(&mut self) -> Result<(), ProtoError> {
        if let Some((vault, path, domain)) = &self.vault_record {
            if !vault.remove_protected_file(path, domain).map_err(|e| ProtoError::Transport(format!("Cannot remove S3 cleanup record: {e}")))? {
                return Err(ProtoError::Transport("S3 cleanup vault is unavailable".into()));
            }
        } else {
            // Never unlink a lock pathname another process might have opened.
            self.file.set_len(0).and_then(|_| self.file.sync_all()).map_err(|e| ProtoError::Transport(format!("Cannot clear S3 cleanup journal: {e}")))?;
        }
        Ok(())
    }
}

fn valid_strong_s3_etag(tag: &str) -> bool {
    tag.len() >= 2 && tag.starts_with('"') && tag.ends_with('"')
        && !tag[1..tag.len()-1].contains('"') && !tag.chars().any(char::is_control)
}

#[derive(Clone)]
pub struct S3ConnectConfig {
    pub use_https: bool,
    pub host: String,
    pub port: u16,
    pub region: Option<String>,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    /// Default bucket if `remote_path` does not begin with `/<bucket>/`.
    pub default_bucket: Option<String>,
    /// Use path-style `https://host:port/bucket/key` URLs (default `true` for
    /// custom endpoints/IPs, `false` for `*.amazonaws.com` virtual-hosted when desired).
    pub path_style: bool,
    pub multipart_threshold: u64,
    pub min_part_size: u64,
    /// When `false`, leaves unfinished multipart checkpoints intact on error so
    /// the caller can retry and resume from the last completed part.
    pub abort_multipart_on_error: bool,
    pub resume_store: Arc<MultipartResumeStore>,
    /// Private directory for conditional upload IDs that need crash recovery.
    pub conditional_cleanup_dir: Option<PathBuf>,
    /// When set, upload records are in the vault; the directory contains only empty ownership locks.
    pub conditional_cleanup_vault: Option<Arc<dyn sshboss_platform::SecretVault>>,
    pub extra_signed_headers: BTreeMap<String, String>,
    /// Headers signed and sent exclusively on object write operations (`PUT`, `CreateMultipartUpload`, `CopyObject`).
    pub object_write_headers: BTreeMap<String, String>,
    pub tls: TlsSettings,
    pub proxy: Option<ProxyConfig>,
    pub timeout: Duration,
}

impl Default for S3ConnectConfig {
    fn default() -> Self {
        Self {
            use_https: true,
            host: "s3.us-east-1.amazonaws.com".to_string(),
            port: 443,
            region: None,
            access_key_id: String::new(),
            secret_access_key: Zeroizing::new(String::new()),
            session_token: None,
            default_bucket: None,
            path_style: true,
            multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
            min_part_size: DEFAULT_MIN_PART_SIZE,
            abort_multipart_on_error: true,
            resume_store: MultipartResumeStore::new_in_memory(),
            conditional_cleanup_dir: None,
            conditional_cleanup_vault: None,
            extra_signed_headers: BTreeMap::new(),
            object_write_headers: BTreeMap::new(),
            tls: TlsSettings::default(),
            proxy: None,
            timeout: Duration::from_secs(30),
        }
    }
}

fn s3_uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 8);
    out.push('/');
    for (i, seg) in path.trim_start_matches('/').split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        for &b in seg.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn s3_query_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_s3_error_xml(status: reqwest::StatusCode, body: &str) -> ProtoError {
    if reject_xxe_declarations(body).is_ok() {
        if let Ok(doc) = roxmltree::Document::parse(body) {
            let mut code = None;
            let mut msg = None;
            for node in doc.descendants().filter(|n| n.is_element()) {
                match node.tag_name().name() {
                    "Code" if code.is_none() => code = node.text().map(str::trim),
                    "Message" if msg.is_none() => msg = node.text().map(str::trim),
                    _ => {}
                }
            }
            if code.is_some() || msg.is_some() {
                return ProtoError::Transport(format!(
                    "S3 HTTP {status} ({}): {}",
                    code.unwrap_or("Error"),
                    msg.unwrap_or("request failed")
                ));
            }
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        ProtoError::Transport(format!("S3 request failed with HTTP {status}."))
    } else {
        ProtoError::Transport(format!("S3 HTTP {status}: {trimmed}"))
    }
}

pub struct S3Session {
    cfg: S3ConnectConfig,
    region: String,
    client: Client,
    jump_tunnel: Option<Arc<SshJumpTunnel>>,
    socks_relay: Mutex<Option<Socks5JumpRelay>>,
}

impl S3Session {
    pub async fn connect(
        mut cfg: S3ConnectConfig,
        tunnel_cfg: Option<&SshConnectConfig>,
        tunnel_local_port: u16,
    ) -> Result<Self, ProtoError> {
        let mut jump_tunnel = None;
        let mut socks_relay = None;
        if let Some(tcfg) = tunnel_cfg {
            let jump = Arc::new(SshJumpTunnel::connect(tcfg.clone()).await?);
            let relay = jump.start_socks5_relay(tunnel_local_port).await?;
            cfg.proxy = Some(relay.proxy_config());
            jump_tunnel = Some(jump);
            socks_relay = Some(relay);
        }

        if cfg.access_key_id.trim().is_empty() || cfg.secret_access_key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 access key id and secret access key are required.".to_string(),
            ));
        }

        let region = cfg
            .region
            .clone()
            .filter(|r| !r.trim().is_empty())
            .or_else(|| region_from_s3_host(&cfg.host))
            .unwrap_or_else(|| "us-east-1".to_string());

        let tls_cfg = build_rustls_client_config(&cfg.tls)?;
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .use_preconfigured_tls(tls_cfg)
            .connect_timeout(cfg.timeout);

        if let Some(proxy_cfg) = cfg.proxy.as_ref() {
            if let Some(proxy) = build_reqwest_proxy(proxy_cfg)? {
                builder = builder.proxy(proxy);
            } else {
                builder = builder.no_proxy();
            }
        } else {
            builder = builder.no_proxy();
        }

        let client = builder
            .build()
            .map_err(|e| ProtoError::Transport(format!("Failed to build S3 HTTP client: {e}")))?;

        let session = Self {
            cfg,
            region,
            client,
            jump_tunnel,
            socks_relay: Mutex::new(socks_relay),
        };
        session.retry_abandoned_conditional_uploads().await?;
        Ok(session)
    }

    fn cleanup_endpoint_id(&self) -> String {
        // Hash, rather than persist, the access key identifier. Secrets and
        // session tokens are never recorded in the journal.
        endpoint_account_scope(&self.cfg, &self.region)
    }

    async fn retry_abandoned_conditional_uploads(&self) -> Result<(), ProtoError> {
        let Some(directory) = self.cfg.conditional_cleanup_dir.as_ref() else { return Ok(()); };
        let endpoint = self.cleanup_endpoint_id();
        let candidates = {
            let mut selected = Vec::new();
            let mut seen = 0usize;
            let mut rng = rand::thread_rng();
            if let Some(vault) = self.cfg.conditional_cleanup_vault.as_ref() {
                let root = directory.parent().ok_or_else(|| ProtoError::Transport("Invalid S3 cleanup root".into()))?;
                let domains = vault.list_protected_domains(root, "s3-cleanup:").map_err(|e| ProtoError::Transport(format!("Cannot list S3 cleanup records: {e}")))?
                    .ok_or_else(|| ProtoError::Transport("S3 cleanup vault is unavailable".into()))?;
                for domain in domains {
                    let id = domain.strip_prefix("s3-cleanup:").filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
                        .ok_or_else(|| ProtoError::Transport("Invalid S3 cleanup record ID".into()))?;
                    let path = directory.join(format!("upload-{id}.lock"));
                    // A missing lock cannot safely be interpreted as abandonment.
                    if !path.try_exists().map_err(|e| ProtoError::Transport(format!("Cannot inspect S3 cleanup lock: {e}")))? {
                        return Err(ProtoError::Transport("S3 cleanup ownership lock is missing; recovery requires review".into()));
                    }
                    let Some(file) = try_open_journal(&path) else { continue; };
                    let bytes = match vault.read_protected_file(&path, &domain).map_err(|e| ProtoError::Transport(format!("Cannot read S3 cleanup record: {e}")))? {
                        sshboss_platform::ProtectedFileRead::Missing => continue,
                        sshboss_platform::ProtectedFileRead::Plaintext(bytes) => bytes,
                        sshboss_platform::ProtectedFileRead::Unhandled => return Err(ProtoError::Transport("S3 cleanup vault is unavailable".into())),
                    };
                    let record: ConditionalUploadRecord = serde_json::from_slice(&bytes).map_err(|e| ProtoError::Transport(format!("Invalid S3 cleanup record: {e}")))?;
                    if record.bucket.is_empty() || record.key.is_empty() || record.upload_id.is_empty() { return Err(ProtoError::Transport("Invalid S3 cleanup record fields".into())); }
                    if record.endpoint != endpoint { continue; }
                    seen += 1;
                    sample_cleanup_record(&mut selected, (ConditionalUploadJournal { file, vault_record: Some((vault.clone(), path, domain)) }, record), seen, &mut rng);
                }
            } else if let Ok(entries) = std::fs::read_dir(directory) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if !name.starts_with("upload-") || !name.ends_with(".json") { continue; }
                let Ok(meta) = entry.file_type() else { continue; };
                if !meta.is_file() || meta.is_symlink() { continue; }
                let Some(mut file) = try_open_journal(&entry.path()) else { continue; };
                let mut bytes = Vec::new();
                if (&mut file).take(64 * 1024).read_to_end(&mut bytes).is_err() || bytes.is_empty() { continue; }
                let Ok(record) = serde_json::from_slice::<ConditionalUploadRecord>(&bytes) else { continue; };
                if record.endpoint != endpoint || record.bucket.is_empty() || record.key.is_empty() || record.upload_id.is_empty() { continue; }
                seen += 1;
                sample_cleanup_record(&mut selected, (ConditionalUploadJournal { file, vault_record: None }, record), seen, &mut rng);
            }
            }
            selected
        };
        for (mut journal, record) in candidates {
            let query = vec![("uploadId".to_string(), record.upload_id)];
            // Bound both request and body consumption; a stalled or oversized
            // error response must not hang reconnect or exhaust memory.
            let resolved = tokio::time::timeout(Duration::from_secs(3), async {
                let Ok(mut response) = self.send_signed(Method::DELETE, Some(&record.bucket), &record.key, &query, &[], Vec::new()).await else { return false; };
                if response.status().as_u16() == 204 { return true; }
                if response.status().as_u16() != 404 || response.content_length().is_some_and(|len| len > 64 * 1024) { return false; }
                let mut body = Vec::new();
                loop {
                    match response.chunk().await {
                        Ok(Some(chunk)) if body.len() + chunk.len() <= 64 * 1024 => body.extend_from_slice(&chunk),
                        Ok(None) => break,
                        _ => return false,
                    }
                }
                let Ok(body) = std::str::from_utf8(&body) else { return false; };
                reject_xxe_declarations(body).is_ok() && roxmltree::Document::parse(body).ok().is_some_and(|doc| {
                    doc.root_element().tag_name().name() == "Error" && doc.root_element().children().any(|node| node.is_element() && node.tag_name().name() == "Code" && node.text() == Some("NoSuchUpload"))
                })
            }).await.unwrap_or(false);
            if resolved { journal.mark_resolved()?; }
            // Ambiguous errors leave the record for later inspection rather
            // than claiming cleanup succeeded.
        }
        Ok(())
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// Splits a remote path into `(Option<bucket>, key)`.
    /// `/` maps to `(None, "")` (or `(Some(default_bucket), "")` when `default_bucket` is set).
    fn split_bucket_and_key(&self, remote_path: &str) -> Result<(Option<String>, String), ProtoError> {
        let trimmed = remote_path.trim();
        let rel = trimmed.trim_start_matches('/');
        if rel.is_empty() || trimmed == "." {
            return Ok((self.cfg.default_bucket.clone(), String::new()));
        }
        if let Some(def_bkt) = self.cfg.default_bucket.as_ref() {
            if let Some(after) = rel.strip_prefix(&format!("{def_bkt}/")) {
                return Ok((Some(def_bkt.clone()), after.to_string()));
            }
            if rel == def_bkt {
                return Ok((Some(def_bkt.clone()), String::new()));
            }
            return Ok((Some(def_bkt.clone()), rel.to_string()));
        }
        match rel.split_once('/') {
            Some((bkt, rest)) => Ok((Some(bkt.to_string()), rest.to_string())),
            None => Ok((Some(rel.to_string()), String::new())),
        }
    }

    fn endpoint_for(&self, bucket: Option<&str>, key: &str) -> (String, String, String) {
        let scheme = if self.cfg.use_https { "https" } else { "http" };
        let default_port = if self.cfg.use_https { 443 } else { 80 };
        let raw_host = match (bucket, self.cfg.path_style) {
            (Some(bkt), false) => format!("{bkt}.{}", self.cfg.host),
            _ => self.cfg.host.clone(),
        };
        let authority_host = if raw_host.contains(':') && !raw_host.starts_with('[') {
            format!("[{raw_host}]")
        } else {
            raw_host
        };
        let host_header = if self.cfg.port == default_port {
            authority_host.clone()
        } else {
            format!("{authority_host}:{}", self.cfg.port)
        };

        let raw_path = match (bucket, self.cfg.path_style) {
            (None, _) => "/".to_string(),
            (Some(bkt), true) => {
                if key.is_empty() {
                    format!("/{bkt}")
                } else {
                    format!("/{bkt}/{key}")
                }
            }
            (Some(_), false) => {
                if key.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{key}")
                }
            }
        };
        let canonical_uri = s3_uri_encode_path(&raw_path);
        let base_url = format!("{scheme}://{}:{}{canonical_uri}", authority_host, self.cfg.port);
        (host_header, canonical_uri, base_url)
    }

    async fn send_signed(
        &self,
        method: Method,
        bucket: Option<&str>,
        key: &str,
        query_params: &[(String, String)],
        extra_headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<reqwest::Response, ProtoError> {
        let (host_header, canonical_uri, base_url) = self.endpoint_for(bucket, key);
        let qs = query_params
            .iter()
            .map(|(k, v)| {
                if v.is_empty() {
                    s3_query_encode(k)
                } else {
                    format!("{}={}", s3_query_encode(k), s3_query_encode(v))
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        let url = if qs.is_empty() {
            base_url
        } else {
            format!("{base_url}?{qs}")
        };

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let payload_sha256 = compute_digest_hex(DigestAlgorithm::Sha256, &body);

        let mut custom_headers: Vec<(String, String)> = Vec::new();
        if let Some(tok) = self.cfg.session_token.as_deref().filter(|t| !t.is_empty()) {
            custom_headers.push(("x-amz-security-token".to_string(), tok.as_str().to_string()));
        }
        for (hk, hv) in &self.cfg.extra_signed_headers {
            custom_headers.push((hk.clone(), hv.clone()));
        }
        for (hk, hv) in extra_headers {
            custom_headers.push((hk.clone(), hv.clone()));
        }

        let sig = sign_s3_request(&S3SignParams {
            method: method.as_str(),
            uri: &canonical_uri,
            query: &qs,
            host: &host_header,
            extra_headers: &custom_headers,
            payload_hash: &payload_sha256,
            epoch_seconds: now_secs,
            region: &self.region,
            access_key: &self.cfg.access_key_id,
            secret_access_key: self.cfg.secret_access_key.as_str(),
        });

        let mut req = self.client.request(method, url);
        for (hk, hv) in &sig.headers {
            req = req.header(hk, hv);
        }
        req = req.header("Authorization", sig.authorization);
        if !body.is_empty() {
            req = req.body(body);
        }

        req.send()
            .await
            .map_err(|e| ProtoError::Transport(format!("S3 HTTP request failed: {e}")))
    }

    async fn list_buckets(&self) -> Result<Vec<FileEntry>, ProtoError> {
        let resp = self
            .send_signed(Method::GET, None, "", &[], &[], Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp
            .text()
            .await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 bucket list failed: {e}")))?;
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        reject_xxe_declarations(&xml)?;
        let doc = roxmltree::Document::parse(&xml)
            .map_err(|e| ProtoError::Transport(format!("Malformed S3 bucket XML: {e}")))?;

        let mut entries = Vec::new();
        for bnode in doc
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Bucket")
        {
            let mut name = None;
            let mut mtime = 0i64;
            for child in bnode.children().filter(|c| c.is_element()) {
                match child.tag_name().name() {
                    "Name" => name = child.text().map(str::trim),
                    "CreationDate" => {
                        if let Some(ts) = child.text().and_then(parse_http_date) {
                            mtime = ts;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(bname) = name.filter(|s| !s.is_empty()) {
                entries.push(FileEntry {
                    name: bname.to_string(),
                    size: 0,
                    is_dir: true,
                    is_symlink: false,
                    broken_link: false,
                    date: format_utc_timestamp(mtime),
                    mtime,
                    permissions: "drwxr-xr-x".to_string(),
                    owner: None,
                    group: None,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Lists object versions and delete markers under `remote_path` via
    /// `GET /bucket?versions&prefix=...`.
    pub async fn list_versions(&self, remote_path: &str) -> Result<Vec<S3ObjectVersion>, ProtoError> {
        let (Some(bucket), prefix_raw) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 version listing requires a bucket name.".to_string(),
            ));
        };
        let exact_match = !remote_path.ends_with('/') && !prefix_raw.is_empty();
        let mut versions = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut ver_marker: Option<String> = None;
        let mut seen_markers: std::collections::HashSet<(String, String)> =
            std::collections::HashSet::new();

        loop {
            let mut qp = vec![
                ("versions".to_string(), String::new()),
                ("prefix".to_string(), prefix_raw.clone()),
            ];
            if let Some(km) = &key_marker {
                qp.push(("key-marker".to_string(), km.clone()));
            }
            if let Some(vm) = &ver_marker {
                qp.push(("version-id-marker".to_string(), vm.clone()));
            }
            let resp = self
                .send_signed(Method::GET, Some(&bucket), "", &qp, &[], Vec::new())
                .await?;
            let status = resp.status();
            let xml = resp.text().await.map_err(|e| {
                ProtoError::Transport(format!("Reading S3 ListObjectVersions XML failed: {e}"))
            })?;
            if !status.is_success() {
                return Err(parse_s3_error_xml(status, &xml));
            }
            reject_xxe_declarations(&xml)?;
            let doc = roxmltree::Document::parse(&xml)
                .map_err(|e| ProtoError::Transport(format!("Malformed S3 versions XML: {e}")))?;

            for node in doc.descendants().filter(|n| n.is_element()) {
                let tag = node.tag_name().name();
                if tag != "Version" && tag != "DeleteMarker" {
                    continue;
                }
                let mut key = String::new();
                let mut version_id = String::new();
                let mut is_latest = false;
                let mut size = 0u64;
                let mut mtime = 0i64;
                for c in node.children().filter(|c| c.is_element()) {
                    match c.tag_name().name() {
                        "Key" => key = c.text().unwrap_or("").to_string(),
                        "VersionId" => version_id = c.text().unwrap_or("").to_string(),
                        "IsLatest" => {
                            is_latest = c
                                .text()
                                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                                .unwrap_or(false)
                        }
                        "Size" => {
                            size = c
                                .text()
                                .and_then(|t| t.trim().parse().ok())
                                .unwrap_or(0)
                        }
                        "LastModified" => {
                            mtime = c.text().and_then(parse_http_date).unwrap_or(0);
                        }
                        _ => {}
                    }
                }
                if exact_match && key != prefix_raw {
                    continue;
                }
                versions.push(S3ObjectVersion {
                    key,
                    version_id,
                    is_latest,
                    is_delete_marker: tag == "DeleteMarker",
                    size,
                    mtime,
                });
            }

            let is_truncated = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "IsTruncated")
                .and_then(|n| n.text())
                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !is_truncated {
                break;
            }
            let next_km = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextKeyMarker")
                .and_then(|n| n.text())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectVersions response has no next key marker."
                            .to_string(),
                    )
                })?;
            let next_vm = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextVersionIdMarker")
                .and_then(|n| n.text())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectVersions response has no next version ID marker."
                            .to_string(),
                    )
                })?;
            if !seen_markers.insert((next_km.clone(), next_vm.clone())) {
                return Err(ProtoError::Transport(
                    "Truncated S3 ListObjectVersions response repeated its pagination marker."
                        .to_string(),
                ));
            }
            key_marker = Some(next_km);
            ver_marker = Some(next_vm);
        }
        Ok(versions)
    }

    async fn conditional_put(
        &self, remote_path: &str, opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send), total_size: Option<u64>,
        progress: Option<&ProgressCallback>, header_name: &str, header_value: &str,
    ) -> Result<u64, ProtoError> {
        const MAX_CONDITIONAL_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_S3_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024 * 1024; // 5 TiB S3 protocol maximum
        let Some(expected) = total_size else { return Err(ProtoError::UnsupportedCapability("conditional upload without known size", self.scheme())); };
        if opts.append || opts.resume_offset != 0 {
            return Err(ProtoError::UnsupportedCapability("conditional resume or append", self.scheme()));
        }
        if expected > MAX_S3_OBJECT_BYTES {
            return Err(ProtoError::UnsupportedCapability("conditional uploads over 5 TiB", self.scheme()));
        }
        if expected > MAX_CONDITIONAL_BYTES {
            return self.conditional_multipart(remote_path, opts, source, expected, progress, header_name, header_value).await;
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 upload requires a bucket and object key.".to_string()));
        };
        if key.is_empty() { return Err(ProtoError::Transport("S3 object key must not be empty.".to_string())); }
        let mut payload = Vec::with_capacity(expected as usize);
        source.take(expected + 1).read_to_end(&mut payload).await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 upload source failed: {e}")))?;
        if payload.len() as u64 != expected {
            return Err(ProtoError::Transport("S3 upload source size changed during transfer.".to_string()));
        }
        let mut headers = self.write_headers_vec();
        headers.push((header_name.to_string(), header_value.to_string()));
        let response = self.send_signed(Method::PUT, Some(&bucket), &key, &[], &headers, payload).await?;
        let status = response.status();
        if status.as_u16() != 200 {
            let body = response.text().await.unwrap_or_default();
            return Err(ProtoError::Transport(format!("Conditional S3 PUT was not confirmed (HTTP {status}); destination may exist: {}", body.trim())));
        }
        if let Some(callback) = progress { callback(expected, expected); }
        Ok(expected)
    }

    // Each attempt owns a fresh upload ID; no path-based cleanup or resume of
    // another attempt is allowed. Completion carries the original precondition.
    async fn conditional_multipart(
        &self, remote_path: &str, opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send), expected: u64,
        progress: Option<&ProgressCallback>, header_name: &str, header_value: &str,
    ) -> Result<u64, ProtoError> {
        let part_size = ((expected + 9_999) / 10_000).max(8 * 1024 * 1024) as usize;
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 upload requires a bucket and object key.".to_string()));
        };
        if key.is_empty() { return Err(ProtoError::Transport("S3 object key must not be empty.".to_string())); }
        let checkpoint = self.initiate_multipart(&bucket, &key, expected, part_size as u64).await
            .map_err(|e| ProtoError::Transport(format!("S3 multipart initiation was not confirmed; an unfinished upload may remain: {e}")))?;
        let upload_id = checkpoint.upload_id;
        let mut journal = if let Some(directory) = self.cfg.conditional_cleanup_dir.as_ref() {
            let record = ConditionalUploadRecord { endpoint: self.cleanup_endpoint_id(), bucket: bucket.clone(), key: key.clone(), upload_id: upload_id.clone() };
            match ConditionalUploadJournal::create(directory, &record, self.cfg.conditional_cleanup_vault.as_ref()) {
                Ok(journal) => Some(journal),
                Err(error) => {
                    let query = vec![("uploadId".to_string(), upload_id.clone())];
                    let aborted = tokio::time::timeout(Duration::from_secs(3), self.send_signed(Method::DELETE, Some(&bucket), &key, &query, &[], Vec::new())).await;
                    let confirmed = matches!(aborted, Ok(Ok(ref response)) if response.status().as_u16() == 204);
                    return Err(ProtoError::Transport(format!("{error}; multipart abort {} (upload ID '{upload_id}').", if confirmed { "confirmed" } else { "was not confirmed" })));
                }
            }
        } else { None };
        let result: Result<u64, ProtoError> = async {
            let mut parts: Vec<(u32, String)> = Vec::new();
            let mut transferred = 0u64;
            let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
            while transferred < expected {
                let size = ((expected - transferred) as usize).min(part_size);
                let mut data = vec![0u8; size];
                source.read_exact(&mut data).await.map_err(|e| ProtoError::Transport(format!("Reading S3 multipart source failed: {e}")))?;
                let number = parts.len() as u32 + 1;
                let query = vec![("partNumber".to_string(), number.to_string()), ("uploadId".to_string(), upload_id.clone())];
                let response = self.send_signed(Method::PUT, Some(&bucket), &key, &query, &[], data).await?;
                let status = response.status();
                let etag = response.headers().get("etag").and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
                if status.as_u16() != 200 || etag.is_empty() {
                    return Err(ProtoError::Transport(format!("S3 multipart part {number} was not confirmed (HTTP {status}).")));
                }
                parts.push((number, etag));
                transferred += size as u64;
                if let Some(callback) = progress { callback(transferred, expected); }
                limiter.consume(size).await;
            }
            // Detect growth and give an interruptible reader a final chance to
            // notice cancellation before the irreversible completion request.
            let mut extra = [0u8; 1];
            if source.read(&mut extra).await.map_err(|e| ProtoError::Transport(format!("Checking S3 multipart source failed: {e}")))? != 0 {
                return Err(ProtoError::Transport("S3 upload source size changed during transfer.".to_string()));
            }
            let mut xml = String::from("<CompleteMultipartUpload>");
            for (number, etag) in &parts {
                xml.push_str(&format!("<Part><PartNumber>{number}</PartNumber><ETag>{}</ETag></Part>", xml_escape(etag)));
            }
            xml.push_str("</CompleteMultipartUpload>");
            let query = vec![("uploadId".to_string(), upload_id.clone())];
            let headers = vec![("content-type".to_string(), "application/xml".to_string()), (header_name.to_string(), header_value.to_string())];
            let response = self.send_signed(Method::POST, Some(&bucket), &key, &query, &headers, xml.into_bytes()).await?;
            let status = response.status();
            let body = response.text().await.map_err(|e| ProtoError::Transport(format!("S3 multipart completion response was not confirmed: {e}")))?;
            if status.as_u16() != 200 { return Err(parse_s3_error_xml(status, &body)); }
            confirm_multipart_response(&body, &bucket, &key)?;
            Ok(transferred)
        }.await;
        match result {
            Ok(bytes) => {
                if let Some(journal) = journal.as_mut() { journal.mark_resolved().map_err(|e| ProtoError::Transport(format!("S3 object was uploaded, but its cleanup record could not be removed: {e}")))?; }
                Ok(bytes)
            }
            Err(error) => {
                // Abort only our upload ID; never delete the object pathname.
                // A lost completion response can still mean the object exists.
                let query = vec![("uploadId".to_string(), upload_id.clone())];
                let aborted = tokio::time::timeout(Duration::from_secs(3), self.send_signed(Method::DELETE, Some(&bucket), &key, &query, &[], Vec::new())).await;
                let cleanup = match aborted {
                    Ok(Ok(response)) if response.status().as_u16() == 204 => {
                        let cleanup_result = journal.as_mut().map(|journal| journal.mark_resolved()).transpose();
                        match cleanup_result { Ok(_) => "Multipart upload was aborted; in-flight parts may still require lifecycle cleanup.".to_string(), Err(e) => format!("Multipart upload was aborted, but its cleanup record could not be removed: {e}") }
                    },
                    Ok(Ok(response)) => format!("Multipart abort was not confirmed (HTTP {}); upload ID '{}' may remain.", response.status(), upload_id),
                    Ok(Err(e)) => format!("Multipart abort was not confirmed; upload ID '{}' may remain: {e}", upload_id),
                    Err(_) => format!("Multipart abort timed out and was not confirmed; upload ID '{}' may remain.", upload_id),
                };
                Err(ProtoError::Transport(format!("{error}; {cleanup} The destination may already exist if completion was unconfirmed.")))
            }
        }
    }

    pub async fn stat_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<Option<FileEntry>, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Ok(None);
        };
        let qp = if version_id.is_empty() {
            Vec::new()
        } else {
            vec![("versionId".to_string(), version_id.to_string())]
        };
        let resp = self
            .send_signed(Method::HEAD, Some(&bucket), &key, &qp, &[], Vec::new())
            .await?;
        let is_delete_marker = resp
            .headers()
            .get("x-amz-delete-marker")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        if resp.status().as_u16() == 404 && (version_id.is_empty() || !is_delete_marker) {
            return Ok(None);
        }
        if !version_id.is_empty() && (is_delete_marker || resp.status().as_u16() == 405) {
            return Err(ProtoError::Transport(format!(
                "S3 version '{version_id}' of '{remote_path}' is a delete marker and cannot be downloaded."
            )));
        }
        if !resp.status().is_success() {
            return Err(ProtoError::Transport(format!(
                "S3 HEAD '{remote_path}' failed with HTTP {}.",
                resp.status()
            )));
        }
        let size = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let mtime = resp
            .headers()
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_http_date)
            .unwrap_or(0);
        let is_dir = key.ends_with('/');
        let leaf = key
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&bucket)
            .to_string();
        Ok(Some(FileEntry {
            name: leaf,
            size: if is_dir { 0 } else { size },
            is_dir,
            is_symlink: false,
            broken_link: false,
            date: format_utc_timestamp(mtime),
            mtime,
            permissions: if is_dir {
                "drwxr-xr-x".to_string()
            } else {
                "-rw-r--r--".to_string()
            },
            owner: None,
            group: None,
        }))
    }

    pub async fn remove_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 object deletion requires a bucket and key.".to_string(),
            ));
        };
        let qp = if version_id.is_empty() {
            Vec::new()
        } else {
            vec![("versionId".to_string(), version_id.to_string())]
        };
        let resp = self
            .send_signed(Method::DELETE, Some(&bucket), &key, &qp, &[], Vec::new())
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }
        Ok(())
    }

    pub async fn restore_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        let trimmed_vid = version_id.trim();
        if trimmed_vid.is_empty() || trimmed_vid.chars().any(char::is_control) {
            return Err(ProtoError::Transport(
                "A valid S3 object version ID is required.".to_string(),
            ));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 version restore requires a bucket and object key.".to_string(),
            ));
        };
        if key.is_empty() || key.ends_with('/') {
            return Err(ProtoError::Transport(
                "S3 version restore requires a regular object key.".to_string(),
            ));
        }
        let Some(src_info) = self.stat_version(remote_path, trimmed_vid).await? else {
            return Err(ProtoError::Transport(format!(
                "S3 object version '{trimmed_vid}' for '{remote_path}' does not exist or is a delete marker."
            )));
        };
        if src_info.is_dir || src_info.is_symlink {
            return Err(ProtoError::Transport(
                "S3 version restore requires a regular object version.".to_string(),
            ));
        }
        let copy_source = format!(
            "{}?versionId={}",
            s3_uri_encode_path(&format!("/{bucket}/{key}")),
            s3_query_encode(trimmed_vid)
        );
        if src_info.size > self.cfg.multipart_threshold {
            let min_part = self.cfg.min_part_size.max(5 * 1024);
            let part_size = if src_info.size > min_part * 9_999 {
                src_info.size.div_ceil(9_999)
            } else {
                min_part
            };
            let cp = self
                .initiate_multipart(&bucket, &key, src_info.size, part_size)
                .await?;
            let mut parts_etags: Vec<(u32, String)> = Vec::new();
            let mut offset = 0u64;
            let mut part_num = 1u32;
            let copy_res: Result<(), ProtoError> = async {
                while offset < src_info.size {
                    let end = (offset + part_size).min(src_info.size) - 1;
                    let qp = vec![
                        ("partNumber".to_string(), part_num.to_string()),
                        ("uploadId".to_string(), cp.upload_id.clone()),
                    ];
                    let hdrs = vec![
                        ("x-amz-copy-source".to_string(), copy_source.clone()),
                        (
                            "x-amz-copy-source-range".to_string(),
                            format!("bytes={offset}-{end}"),
                        ),
                    ];
                    let resp = self
                        .send_signed(
                            Method::PUT,
                            Some(&bucket),
                            &key,
                            &qp,
                            &hdrs,
                            Vec::new(),
                        )
                        .await?;
                    let st = resp.status();
                    let xml = resp.text().await.unwrap_or_default();
                    if !st.is_success() || xml.contains("<Error>") {
                        return Err(parse_s3_error_xml(st, &xml));
                    }
                    reject_xxe_declarations(&xml)?;
                    let doc = roxmltree::Document::parse(&xml).map_err(|e| {
                        ProtoError::Transport(format!("Malformed UploadPartCopy XML: {e}"))
                    })?;
                    let etag = doc
                        .descendants()
                        .find(|n| n.is_element() && n.tag_name().name() == "ETag")
                        .and_then(|n| n.text())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ProtoError::Transport(
                                "UploadPartCopy XML missing ETag.".to_string(),
                            )
                        })?
                        .to_string();
                    parts_etags.push((part_num, etag));
                    offset = end + 1;
                    part_num += 1;
                }
                Ok(())
            }
            .await;
            if let Err(err) = copy_res {
                self.abort_multipart(&bucket, &key, &cp.upload_id).await;
                return Err(err);
            }
            let mut complete_xml = String::from("<CompleteMultipartUpload>");
            for (pn, etag) in &parts_etags {
                complete_xml.push_str(&format!(
                    "<Part><PartNumber>{pn}</PartNumber><ETag>{}</ETag></Part>",
                    xml_escape(etag)
                ));
            }
            complete_xml.push_str("</CompleteMultipartUpload>");
            let qp = vec![("uploadId".to_string(), cp.upload_id.clone())];
            let hdrs = vec![("content-type".to_string(), "application/xml".to_string())];
            let resp = self
                .send_signed(
                    Method::POST,
                    Some(&bucket),
                    &key,
                    &qp,
                    &hdrs,
                    complete_xml.into_bytes(),
                )
                .await?;
            let st = resp.status();
            let xml = resp.text().await.unwrap_or_default();
            if !st.is_success() || xml.contains("<Error>") {
                self.abort_multipart(&bucket, &key, &cp.upload_id).await;
                return Err(parse_s3_error_xml(st, &xml));
            }
            return Ok(());
        }

        let mut headers = self.write_headers_vec();
        headers.push(("x-amz-copy-source".to_string(), copy_source));
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &key, &[], &headers, Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() || xml.contains("<Error>") {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    async fn abort_multipart(&self, bucket: &str, key: &str, upload_id: &str) {
        let qp = vec![("uploadId".to_string(), upload_id.to_string())];
        let _ = self
            .send_signed(Method::DELETE, Some(bucket), key, &qp, &[], Vec::new())
            .await;
    }

    async fn abort_multipart_confirmed(&self, bucket: &str, key: &str, upload_id: &str) -> Result<(), ProtoError> {
        let qp = vec![("uploadId".to_string(), upload_id.to_string())];
        let response = tokio::time::timeout(Duration::from_secs(3), self.send_signed(Method::DELETE, Some(bucket), key, &qp, &[], Vec::new())).await
            .map_err(|_| ProtoError::Transport(format!("S3 multipart abort timed out; upload ID '{upload_id}' remains recorded")))??;
        if response.status().as_u16() != 204 {
            return Err(ProtoError::Transport(format!("S3 multipart abort was not confirmed (HTTP {}); upload ID '{upload_id}' remains recorded", response.status())));
        }
        Ok(())
    }

    async fn upload_multipart(
        &self,
        bucket: &str,
        key: &str,
        opts: &TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        let min_part = self.cfg.min_part_size.max(5 * 1024);
        let part_size = match total_size {
            Some(sz) if sz > min_part * 9_999 => sz.div_ceil(9_999),
            _ => min_part,
        };

        let store_id = format!("{}:{bucket}/{key}", self.cleanup_endpoint_id());
        let stored = self.cfg.resume_store.get(&store_id).await?;
        if let Some(existing) = &stored { existing.ensure_resumable()?; }
        let mut checkpoint = match stored {
            Some(existing)
                if existing.bucket == bucket && existing.key == key
                    && total_size.is_some_and(|sz| existing.total_size == sz)
                    && existing.part_size == part_size =>
            {
                existing
            }
            Some(stale) => {
                if self.cfg.resume_store.vault.is_some() {
                    self.abort_multipart_confirmed(bucket, key, &stale.upload_id).await?;
                } else {
                    self.abort_multipart(bucket, key, &stale.upload_id).await;
                }
                self.cfg.resume_store.remove(&store_id).await?;
                self.initiate_multipart(bucket, key, total_size.unwrap_or(0), part_size)
                    .await?
            }
            None => {
                self.initiate_multipart(bucket, key, total_size.unwrap_or(0), part_size)
                    .await?
            }
        };
        if let Err(error) = self.cfg.resume_store.upsert(store_id.clone(), checkpoint.clone()).await {
            self.abort_multipart(bucket, key, &checkpoint.upload_id).await;
            return Err(ProtoError::Transport(format!("{error}; multipart abort was requested for upload ID '{}' but may not have been confirmed.", checkpoint.upload_id)));
        }

        let mut part_number = 1u32;
        let mut verified_parts = 0u32;
        let mut transferred = 0u64;
        let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
        let reported_total = total_size.unwrap_or(0);

        let upload_res: Result<(), ProtoError> = async {
            loop {
                let mut part_buf = Vec::with_capacity(part_size as usize);
                while (part_buf.len() as u64) < part_size {
                    let remain = (part_size as usize) - part_buf.len();
                    let mut tmp = vec![0u8; remain.min(64 * 1024)];
                    let n = source.read(&mut tmp).await.map_err(|e| {
                        ProtoError::Transport(format!("Reading S3 upload source failed: {e}"))
                    })?;
                    if n == 0 {
                        break;
                    }
                    part_buf.extend_from_slice(&tmp[..n]);
                }
                if part_buf.is_empty() && part_number > 1 {
                    break;
                }

                if part_number > 10_000 {
                    return Err(ProtoError::Transport("S3 multipart upload exceeds the part limit.".into()));
                }
                let chunk_len = part_buf.len();
                let digest = compute_digest_hex(DigestAlgorithm::Sha256, &part_buf);
                if checkpoint.completed_parts.contains_key(&part_number)
                    && checkpoint.completed_part_sha256.get(&part_number) == Some(&digest)
                {
                    // Only reuse a confirmed part when this retry supplies
                    // the same bytes; completion still relies on S3 ETags.
                    transferred += chunk_len as u64;
                    if let Some(cb) = progress {
                        cb(transferred, reported_total);
                    }
                } else {
                    let qp = vec![
                        ("partNumber".to_string(), part_number.to_string()),
                        ("uploadId".to_string(), checkpoint.upload_id.clone()),
                    ];
                    let resp = self
                        .send_signed(Method::PUT, Some(bucket), key, &qp, &[], part_buf)
                        .await?;
                    let status = resp.status();
                    let etag = resp
                        .headers()
                        .get("etag")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .unwrap_or("")
                        .to_string();
                    let body_txt = resp.text().await.unwrap_or_default();
                    if !status.is_success() || body_txt.contains("<Error>") {
                        return Err(parse_s3_error_xml(status, &body_txt));
                    }
                    if etag.is_empty() {
                        return Err(ProtoError::Transport(format!(
                            "S3 UploadPart {part_number} returned no ETag header."
                        )));
                    }
                    checkpoint.completed_parts.insert(part_number, etag);
                    checkpoint.completed_part_sha256.insert(part_number, digest);
                    self.cfg
                        .resume_store
                        .upsert(store_id.clone(), checkpoint.clone())
                        .await?;

                    transferred += chunk_len as u64;
                    if let Some(cb) = progress {
                        cb(transferred, reported_total);
                    }
                    limiter.consume(chunk_len).await;
                }

                verified_parts = part_number;
                if (chunk_len as u64) < part_size {
                    break;
                }
                part_number += 1;
            }
            if let Some(expected) = total_size {
                if transferred != expected {
                    return Err(ProtoError::Transport("S3 upload source size changed during multipart transfer.".to_string()));
                }
                // Also detect a growing source and let an interruptible reader
                // report cancellation before the irreversible completion.
                let mut extra = [0u8; 1];
                if source.read(&mut extra).await.map_err(|e| ProtoError::Transport(format!("Checking S3 multipart source failed: {e}")))? != 0 {
                    return Err(ProtoError::Transport("S3 upload source size changed during multipart transfer.".to_string()));
                }
            }
            checkpoint.completion_xml(verified_parts)?;
            Ok(())
        }
        .await;

        if let Err(err) = upload_res {
            if self.cfg.abort_multipart_on_error {
                if self.cfg.resume_store.vault.is_some() {
                    if let Err(abort_error) = self.abort_multipart_confirmed(bucket, key, &checkpoint.upload_id).await {
                        return Err(ProtoError::Transport(format!("{err}; {abort_error}")));
                    }
                } else {
                    self.abort_multipart(bucket, key, &checkpoint.upload_id).await;
                }
                self.cfg.resume_store.remove(&store_id).await?;
            }
            return Err(err);
        }

        let complete_xml = checkpoint.completion_xml(verified_parts)?;
        self.cfg.resume_store.persist_completion_intent(&store_id, &mut checkpoint).await?;

        let qp = vec![("uploadId".to_string(), checkpoint.upload_id.clone())];
        let headers = vec![("content-type".to_string(), "application/xml".to_string())];
        let resp = self
            .send_signed(
                Method::POST,
                Some(bucket),
                key,
                &qp,
                &headers,
                complete_xml.into_bytes(),
            )
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() || xml.contains("<Error>") {
            return Err(ProtoError::Transport(format!("S3 multipart completion was not confirmed (HTTP {status}); destination may exist and checkpoint was retained.")));
        }
        // Preserve the checkpoint on an ambiguous success response. Do not
        // infer publication or automatically delete/abort a completed object.
        confirm_multipart_response(&xml, bucket, key)?;
        self.cfg.resume_store.remove(&store_id).await.map_err(|e| ProtoError::Transport(format!("S3 object was uploaded, but its checkpoint could not be removed: {e}")))?;
        Ok(transferred)
    }

    fn write_headers_vec(&self) -> Vec<(String, String)> {
        self.cfg
            .object_write_headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub async fn check_endpoint(&self) -> Result<(), ProtoError> {
        let resp = self
            .send_signed(Method::GET, None, "", &[], &[], Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if status.as_u16() == 403 {
            if reject_xxe_declarations(&xml).is_ok() {
                if let Ok(doc) = roxmltree::Document::parse(&xml) {
                    if let Some(code) = doc
                        .descendants()
                        .find(|n| n.is_element() && n.tag_name().name() == "Code")
                        .and_then(|n| n.text())
                        .map(str::trim)
                    {
                        if matches!(
                            code,
                            "SignatureDoesNotMatch"
                                | "InvalidAccessKeyId"
                                | "ExpiredToken"
                                | "InvalidToken"
                        ) {
                            return Err(parse_s3_error_xml(status, &xml));
                        }
                    }
                }
            }
            return Ok(());
        }
        if status.is_server_error() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    async fn initiate_multipart(
        &self,
        bucket: &str,
        key: &str,
        total_size: u64,
        part_size: u64,
    ) -> Result<MultipartCheckpoint, ProtoError> {
        let qp = vec![("uploads".to_string(), String::new())];
        let write_hdrs = self.write_headers_vec();
        let resp = self
            .send_signed(Method::POST, Some(bucket), key, &qp, &write_hdrs, Vec::new())
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        let upload_id = confirm_multipart_initiation(&xml, bucket, key)?;

        Ok(MultipartCheckpoint {
            bucket: bucket.to_string(),
            key: key.to_string(),
            upload_id,
            total_size,
            part_size,
            completed_parts: BTreeMap::new(),
            completed_part_sha256: BTreeMap::new(),
            completion_started: false,
        })
    }

    async fn list_all_keys_with_prefix(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<String>, ProtoError> {
        let mut keys = Vec::new();
        let mut continuation_token: Option<String> = None;
        loop {
            let mut qp = vec![
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix.to_string()),
            ];
            if let Some(tok) = &continuation_token {
                qp.push(("continuation-token".to_string(), tok.clone()));
            }
            let resp = self
                .send_signed(Method::GET, Some(bucket), "", &qp, &[], Vec::new())
                .await?;
            let status = resp.status();
            let xml = resp.text().await.map_err(|e| {
                ProtoError::Transport(format!("Reading S3 ListObjectsV2 XML failed: {e}"))
            })?;
            if !status.is_success() {
                return Err(parse_s3_error_xml(status, &xml));
            }
            reject_xxe_declarations(&xml)?;
            let doc = roxmltree::Document::parse(&xml).map_err(|e| {
                ProtoError::Transport(format!("Malformed S3 ListObjectsV2 XML: {e}"))
            })?;
            for item in doc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "Contents")
            {
                if let Some(key) = item
                    .children()
                    .find(|c| c.is_element() && c.tag_name().name() == "Key")
                    .and_then(|c| c.text())
                {
                    if key.starts_with(prefix) {
                        keys.push(key.to_string());
                    }
                }
            }
            let is_truncated = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "IsTruncated")
                .and_then(|n| n.text())
                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !is_truncated {
                break;
            }
            let next_tok = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextContinuationToken")
                .and_then(|n| n.text())
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectsV2 response has no continuation token."
                            .to_string(),
                    )
                })?;
            if continuation_token.as_deref() == Some(next_tok.as_str()) {
                return Err(ProtoError::Transport(
                    "Truncated S3 ListObjectsV2 response repeated a continuation token."
                        .to_string(),
                ));
            }
            continuation_token = Some(next_tok);
        }
        Ok(keys)
    }
}

#[async_trait]
impl RemoteSession for S3Session {
    fn scheme(&self) -> ProtocolScheme {
        ProtocolScheme::S3
    }

    fn captured_upload_scope(&self) -> Option<String> {
        Some(self.cleanup_endpoint_id())
    }

    async fn pwd(&self) -> Result<String, ProtoError> {
        match &self.cfg.default_bucket {
            Some(b) => Ok(format!("/{b}")),
            None => Ok("/".to_string()),
        }
    }

    async fn stat(&self, remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Ok(Some(FileEntry {
                name: "/".to_string(),
                size: 0,
                is_dir: true,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: "drwxr-xr-x".to_string(),
                owner: None,
                group: None,
            }));
        };
        if key.is_empty() {
            return Ok(Some(FileEntry {
                name: bucket,
                size: 0,
                is_dir: true,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: "drwxr-xr-x".to_string(),
                owner: None,
                group: None,
            }));
        }
        if let Some(found) = self.stat_version(remote_path, "").await? {
            return Ok(Some(found));
        }
        // Check virtual folder prefix (`key/`)
        let prefix = format!("{}/", key.trim_end_matches('/'));
        let qp = vec![
            ("list-type".to_string(), "2".to_string()),
            ("max-keys".to_string(), "1".to_string()),
            ("prefix".to_string(), prefix),
        ];
        let resp = self
            .send_signed(Method::GET, Some(&bucket), "", &qp, &[], Vec::new())
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }
        let xml = resp.text().await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 prefix lookup failed: {e}")))?;
        reject_xxe_declarations(&xml)?;
        let doc = roxmltree::Document::parse(&xml)
            .map_err(|e| ProtoError::Transport(format!("Invalid S3 prefix lookup XML: {e}")))?;
        if doc.root_element().tag_name().name() != "ListBucketResult" {
            return Err(ProtoError::Transport("Invalid S3 prefix lookup response: expected ListBucketResult.".into()));
        }
        let has_item = doc.descendants().any(|n| {
            n.is_element() && matches!(n.tag_name().name(), "Contents" | "CommonPrefixes")
        });
        if has_item {
            let leaf = key.trim_end_matches('/').rsplit('/').next().unwrap_or(&key);
            return Ok(Some(FileEntry {
                name: leaf.to_string(),
                size: 0,
                is_dir: true,
                is_symlink: false,
                broken_link: false,
                date: String::new(),
                mtime: 0,
                permissions: "drwxr-xr-x".to_string(),
                owner: None,
                group: None,
            }));
        }
        Ok(None)
    }

    async fn list_dir(&self, remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
        let (Some(bucket), raw_key) = self.split_bucket_and_key(remote_path)? else {
            return self.list_buckets().await;
        };
        let prefix = if raw_key.is_empty() {
            String::new()
        } else {
            format!("{}/", raw_key.trim_end_matches('/'))
        };

        let mut by_name: BTreeMap<String, FileEntry> = BTreeMap::new();
        let mut continuation_token: Option<String> = None;

        loop {
            let mut qp = vec![
                ("delimiter".to_string(), "/".to_string()),
                ("list-type".to_string(), "2".to_string()),
                ("prefix".to_string(), prefix.clone()),
            ];
            if let Some(tok) = &continuation_token {
                qp.push(("continuation-token".to_string(), tok.clone()));
            }
            let resp = self
                .send_signed(Method::GET, Some(&bucket), "", &qp, &[], Vec::new())
                .await?;
            let status = resp.status();
            let xml = resp.text().await.map_err(|e| {
                ProtoError::Transport(format!("Reading S3 ListObjectsV2 XML failed: {e}"))
            })?;
            if !status.is_success() {
                return Err(parse_s3_error_xml(status, &xml));
            }
            reject_xxe_declarations(&xml)?;
            let doc = roxmltree::Document::parse(&xml)
                .map_err(|e| ProtoError::Transport(format!("Malformed S3 ListObjectsV2 XML: {e}")))?;

            for cp in doc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "CommonPrefixes")
            {
                if let Some(pstr) = cp
                    .children()
                    .find(|c| c.is_element() && c.tag_name().name() == "Prefix")
                    .and_then(|c| c.text())
                {
                    let rel = pstr.strip_prefix(&prefix).unwrap_or(pstr);
                    let dname = rel.trim_end_matches('/');
                    if !dname.is_empty() && !dname.contains('/') {
                        by_name.insert(
                            dname.to_string(),
                            FileEntry {
                                name: dname.to_string(),
                                size: 0,
                                is_dir: true,
                                is_symlink: false,
                                broken_link: false,
                                date: String::new(),
                                mtime: 0,
                                permissions: "drwxr-xr-x".to_string(),
                                owner: None,
                                group: None,
                            },
                        );
                    }
                }
            }

            for item in doc
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "Contents")
            {
                let mut key = "";
                let mut size = 0u64;
                let mut mtime = 0i64;
                for c in item.children().filter(|c| c.is_element()) {
                    match c.tag_name().name() {
                        "Key" => key = c.text().unwrap_or(""),
                        "Size" => {
                            size = c
                                .text()
                                .and_then(|t| t.trim().parse().ok())
                                .unwrap_or(0)
                        }
                        "LastModified" => {
                            mtime = c.text().and_then(parse_http_date).unwrap_or(0);
                        }
                        _ => {}
                    }
                }
                if key == prefix {
                    continue;
                }
                let rel = key.strip_prefix(&prefix).unwrap_or(key);
                let is_marker = rel.ends_with('/');
                let clean = rel.trim_end_matches('/');
                if clean.is_empty() || clean.contains('/') {
                    continue;
                }
                by_name.entry(clean.to_string()).or_insert(FileEntry {
                    name: clean.to_string(),
                    size: if is_marker { 0 } else { size },
                    is_dir: is_marker,
                    is_symlink: false,
                    broken_link: false,
                    date: format_utc_timestamp(mtime),
                    mtime,
                    permissions: if is_marker {
                        "drwxr-xr-x".to_string()
                    } else {
                        "-rw-r--r--".to_string()
                    },
                    owner: None,
                    group: None,
                });
            }

            let is_truncated = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "IsTruncated")
                .and_then(|n| n.text())
                .map(|t| t.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !is_truncated {
                break;
            }
            let next_tok = doc
                .descendants()
                .find(|n| n.is_element() && n.tag_name().name() == "NextContinuationToken")
                .and_then(|n| n.text())
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProtoError::Transport(
                        "Truncated S3 ListObjectsV2 response has no continuation token."
                            .to_string(),
                    )
                })?;
            if continuation_token.as_deref() == Some(next_tok.as_str()) {
                return Err(ProtoError::Transport(
                    "Truncated S3 ListObjectsV2 response repeated a continuation token."
                        .to_string(),
                ));
            }
            continuation_token = Some(next_tok);
        }
        Ok(by_name.into_values().collect())
    }

    async fn mkdir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let (Some(bucket), raw_key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 mkdir requires a bucket name.".to_string(),
            ));
        };
        if raw_key.is_empty() {
            // Check whether bucket already exists via HEAD /bucket
            let head = self
                .send_signed(Method::HEAD, Some(&bucket), "", &[], &[], Vec::new())
                .await?;
            if head.status().is_success() {
                return Err(ProtoError::Transport(format!(
                    "Cannot create the directory '/{bucket}': that name already exists."
                )));
            }
            if head.status().as_u16() != 404 {
                let status = head.status();
                let body = head.text().await.unwrap_or_default();
                return Err(parse_s3_error_xml(status, &body));
            }
            // CreateBucket (`PUT /bucket`), sending LocationConstraint outside us-east-1.
            let (hdrs, req_body) = if self.region.is_empty()
                || self.region.eq_ignore_ascii_case("us-east-1")
            {
                (Vec::new(), Vec::new())
            } else {
                let cfg_xml = format!(
                    "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><LocationConstraint>{}</LocationConstraint></CreateBucketConfiguration>",
                    xml_escape(&self.region)
                );
                (
                    vec![("content-type".to_string(), "application/xml".to_string())],
                    cfg_xml.into_bytes(),
                )
            };
            let resp = self
                .send_signed(Method::PUT, Some(&bucket), "", &[], &hdrs, req_body)
                .await?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(parse_s3_error_xml(status, &body));
            }
            return Ok(());
        }
        if self.stat(remote_path).await?.is_some() {
            return Err(ProtoError::Transport(format!(
                "Cannot create the directory '{remote_path}': that name already exists."
            )));
        }
        let marker = format!("{}/", raw_key.trim_end_matches('/'));
        // The preflight is advisory: another client can publish the marker
        // after stat. Protect the exact trailing-slash key at publication.
        // This cannot reserve the distinct slashless key or the whole prefix.
        let headers = vec![("if-none-match".to_string(), "*".to_string())];
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &marker, &[], &headers, Vec::new())
            .await?;
        let status = resp.status();
        if matches!(status.as_u16(), 409 | 412) {
            return Err(ProtoError::Transport(format!(
                "Cannot create the directory '{remote_path}': the marker already exists or changed concurrently (HTTP {status})."
            )));
        }
        if status.as_u16() != 200 {
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }
        Ok(())
    }

    async fn remove_file(&self, remote_path: &str) -> Result<(), ProtoError> {
        self.remove_version(remote_path, "").await
    }

    async fn remove_dir(&self, remote_path: &str) -> Result<(), ProtoError> {
        let (Some(bucket), raw_key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "Cannot remove S3 root.".to_string(),
            ));
        };
        if raw_key.is_empty() {
            return Err(ProtoError::Transport(
                "The bucket itself cannot be removed with rmdir; use 'rm -r' on its contents (or the S3 console).".to_string(),
            ));
        }
        let children = self.list_dir(remote_path).await?;
        if !children.is_empty() {
            return Err(ProtoError::Transport(format!(
                "S3 directory '{remote_path}' is not empty."
            )));
        }
        let key = format!("{}/", raw_key.trim_end_matches('/'));
        let resp = self
            .send_signed(Method::DELETE, Some(&bucket), &key, &[], &[], Vec::new())
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }
        Ok(())
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let (Some(src_bucket), src_raw_key) = self.split_bucket_and_key(from)? else {
            return Err(ProtoError::Transport(
                "S3 rename source requires bucket and key.".to_string(),
            ));
        };
        let (Some(dst_bucket), dst_raw_key) = self.split_bucket_and_key(to)? else {
            return Err(ProtoError::Transport(
                "S3 rename destination requires bucket and key.".to_string(),
            ));
        };
        let src_trimmed = src_raw_key.trim_matches('/');
        let dst_trimmed = dst_raw_key.trim_matches('/');
        if src_trimmed.is_empty() || dst_trimmed.is_empty() {
            return Err(ProtoError::Transport(
                "S3 bucket roots cannot be renamed.".to_string(),
            ));
        }
        if src_bucket == dst_bucket && (src_raw_key == dst_raw_key || src_trimmed == dst_trimmed) {
            return Ok(());
        }
        // Scalar object rename when an exact key exists at `from`.
        if !src_raw_key.ends_with('/') {
            if self.stat_version(from, "").await?.is_some() {
                self.copy_file(from, to).await?;
                return self.remove_file(from).await;
            }
        }
        // Virtual folder / prefix rename (`src_trimmed/...` -> `dst_trimmed/...`):
        // copy every matching object first before removing any source key.
        let src_prefix = format!("{src_trimmed}/");
        let dst_prefix = format!("{dst_trimmed}/");
        if src_bucket == dst_bucket && dst_prefix.starts_with(&src_prefix) {
            return Err(ProtoError::Transport(format!(
                "Cannot move S3 directory '{from}' into its own subdirectory '{to}'."
            )));
        }
        let keys = self
            .list_all_keys_with_prefix(&src_bucket, &src_prefix)
            .await?;
        if keys.is_empty() {
            return Err(ProtoError::Transport(format!(
                "S3 object or directory '{from}' does not exist."
            )));
        }
        for full_src_key in &keys {
            let suffix = full_src_key.strip_prefix(&src_prefix).unwrap_or("");
            let src_obj_path = format!("/{src_bucket}/{full_src_key}");
            let dst_obj_path = format!("/{dst_bucket}/{dst_prefix}{suffix}");
            self.copy_file(&src_obj_path, &dst_obj_path).await?;
        }
        for full_src_key in &keys {
            let src_obj_path = format!("/{src_bucket}/{full_src_key}");
            self.remove_file(&src_obj_path).await?;
        }
        Ok(())
    }

    async fn copy_file(&self, from: &str, to: &str) -> Result<(), ProtoError> {
        let (Some(src_bucket), src_key) = self.split_bucket_and_key(from)? else {
            return Err(ProtoError::Transport(
                "S3 copy source requires bucket and key.".to_string(),
            ));
        };
        let (Some(dst_bucket), dst_key) = self.split_bucket_and_key(to)? else {
            return Err(ProtoError::Transport(
                "S3 copy destination requires bucket and key.".to_string(),
            ));
        };
        if src_key.is_empty() || dst_key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 copy source and destination object keys must not be empty.".to_string(),
            ));
        }
        if src_bucket == dst_bucket && src_key == dst_key {
            return Err(ProtoError::Transport(format!(
                "Cannot copy S3 object '{from}' onto itself."
            )));
        }
        let copy_source = s3_uri_encode_path(&format!("/{src_bucket}/{src_key}"));

        // Objects exceeding `multipart_threshold` (except `.filepart` stage renames)
        // copy via Multipart `UploadPartCopy` (`x-amz-copy-source-range`).
        if !from.ends_with(".filepart") {
            if let Ok(Some(src_info)) = self.stat_version(from, "").await {
                if src_info.size > self.cfg.multipart_threshold {
                    let min_part = self.cfg.min_part_size.max(5 * 1024);
                    let part_size = if src_info.size > min_part * 9_999 {
                        src_info.size.div_ceil(9_999)
                    } else {
                        min_part
                    };
                    let cp = self
                        .initiate_multipart(&dst_bucket, &dst_key, src_info.size, part_size)
                        .await?;
                    let mut parts_etags: Vec<(u32, String)> = Vec::new();
                    let mut offset = 0u64;
                    let mut part_num = 1u32;
                    let copy_res: Result<(), ProtoError> = async {
                        while offset < src_info.size {
                            let end = (offset + part_size).min(src_info.size) - 1;
                            let qp = vec![
                                ("partNumber".to_string(), part_num.to_string()),
                                ("uploadId".to_string(), cp.upload_id.clone()),
                            ];
                            let hdrs = vec![
                                ("x-amz-copy-source".to_string(), copy_source.clone()),
                                (
                                    "x-amz-copy-source-range".to_string(),
                                    format!("bytes={offset}-{end}"),
                                ),
                            ];
                            let resp = self
                                .send_signed(
                                    Method::PUT,
                                    Some(&dst_bucket),
                                    &dst_key,
                                    &qp,
                                    &hdrs,
                                    Vec::new(),
                                )
                                .await?;
                            let st = resp.status();
                            let xml = resp.text().await.unwrap_or_default();
                            if !st.is_success() || xml.contains("<Error>") {
                                return Err(parse_s3_error_xml(st, &xml));
                            }
                            reject_xxe_declarations(&xml)?;
                            let doc = roxmltree::Document::parse(&xml).map_err(|e| {
                                ProtoError::Transport(format!("Malformed UploadPartCopy XML: {e}"))
                            })?;
                            let etag = doc
                                .descendants()
                                .find(|n| n.is_element() && n.tag_name().name() == "ETag")
                                .and_then(|n| n.text())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    ProtoError::Transport(
                                        "UploadPartCopy XML missing ETag.".to_string(),
                                    )
                                })?
                                .to_string();
                            parts_etags.push((part_num, etag));
                            offset = end + 1;
                            part_num += 1;
                        }
                        Ok(())
                    }
                    .await;
                    if let Err(err) = copy_res {
                        self.abort_multipart(&dst_bucket, &dst_key, &cp.upload_id)
                            .await;
                        return Err(err);
                    }
                    let mut complete_xml = String::from("<CompleteMultipartUpload>");
                    for (pn, etag) in &parts_etags {
                        complete_xml.push_str(&format!(
                            "<Part><PartNumber>{pn}</PartNumber><ETag>{}</ETag></Part>",
                            xml_escape(etag)
                        ));
                    }
                    complete_xml.push_str("</CompleteMultipartUpload>");
                    let qp = vec![("uploadId".to_string(), cp.upload_id.clone())];
                    let hdrs = vec![("content-type".to_string(), "application/xml".to_string())];
                    let resp = self
                        .send_signed(
                            Method::POST,
                            Some(&dst_bucket),
                            &dst_key,
                            &qp,
                            &hdrs,
                            complete_xml.into_bytes(),
                        )
                        .await?;
                    let st = resp.status();
                    let xml = resp.text().await.unwrap_or_default();
                    if !st.is_success() || xml.contains("<Error>") {
                        self.abort_multipart(&dst_bucket, &dst_key, &cp.upload_id)
                            .await;
                        return Err(parse_s3_error_xml(st, &xml));
                    }
                    return Ok(());
                }
            }
        }

        let mut headers = self.write_headers_vec();
        headers.push(("x-amz-copy-source".to_string(), copy_source));
        let resp = self
            .send_signed(
                Method::PUT,
                Some(&dst_bucket),
                &dst_key,
                &[],
                &headers,
                Vec::new(),
            )
            .await?;
        let status = resp.status();
        let xml = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(parse_s3_error_xml(status, &xml));
        }
        if xml.contains("<Error>") {
            return Err(parse_s3_error_xml(status, &xml));
        }
        Ok(())
    }

    async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("symlink", ProtocolScheme::S3))
    }

    async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("chmod", ProtocolScheme::S3))
    }

    async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), ProtoError> {
        Err(ProtoError::UnsupportedCapability("set_mtime", ProtocolScheme::S3))
    }

    async fn checksum(&self, algorithm: &str, remote_path: &str) -> Result<String, ProtoError> {
        let alg = DigestAlgorithm::parse(algorithm).ok_or_else(|| {
            ProtoError::Transport(format!("Unsupported checksum algorithm '{algorithm}'."))
        })?;
        let mut hasher = DigestHasher::new(alg);
        let mut sink = HasherAsyncSink {
            hasher: &mut hasher,
        };
        self.download(remote_path, TransferRequest::default(), &mut sink, None)
            .await?;
        Ok(hasher.finalize_hex())
    }

    async fn download(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        sink: &mut (dyn AsyncWrite + Unpin + Send),
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 download requires a bucket and object key.".to_string(),
            ));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 download object key must not be empty.".to_string(),
            ));
        }
        let mut qp = Vec::new();
        if let Some(vid) = opts.version_id.as_deref().filter(|v| !v.is_empty()) {
            qp.push(("versionId".to_string(), vid.to_string()));
        }
        let mut headers = Vec::new();
        if opts.resume_offset > 0 {
            headers.push(("range".to_string(), format!("bytes={}-", opts.resume_offset)));
        }

        let mut resp = self
            .send_signed(Method::GET, Some(&bucket), &key, &qp, &headers, Vec::new())
            .await?;
        let status = resp.status();
        let is_delete_marker = resp
            .headers()
            .get("x-amz-delete-marker")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("true"));
        if is_delete_marker || status.as_u16() == 405 {
            return Err(ProtoError::Transport(format!(
                "S3 object '{remote_path}' is a delete marker and cannot be downloaded."
            )));
        }
        if opts.resume_offset > 0 && status.as_u16() != 206 {
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }

        let content_len = resp.content_length().unwrap_or(0);
        let total = opts.resume_offset + content_len;
        let mut transferred = 0u64;
        let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);

        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ProtoError::Transport(format!("S3 download stream error: {e}")))?
        {
            sink.write_all(&chunk)
                .await
                .map_err(|e| ProtoError::Transport(format!("S3 sink write failed: {e}")))?;
            transferred += chunk.len() as u64;
            if let Some(cb) = progress {
                cb(opts.resume_offset + transferred, total);
            }
            if opts.speed_kbytes_per_sec > 0 {
                sink.flush()
                    .await
                    .map_err(|e| ProtoError::Transport(format!("S3 sink flush failed: {e}")))?;
            }
            limiter.consume(chunk.len()).await;
        }
        sink.flush()
            .await
            .map_err(|e| ProtoError::Transport(format!("S3 sink flush failed: {e}")))?;
        Ok(transferred)
    }

    async fn download_if_match(
        &self, remote_path: &str, etag: &str, opts: TransferRequest,
        sink: &mut (dyn AsyncWrite + Unpin + Send), progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if !valid_strong_s3_etag(etag) || opts.version_id.as_deref().is_some_and(str::is_empty) {
            return Err(ProtoError::Transport("S3 conditional download requires a strong ETag and a valid version ID.".to_string()));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 download requires a bucket and object key.".to_string()));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport("S3 download object key must not be empty.".to_string()));
        }
        let mut headers = vec![("if-match".to_string(), etag.to_string())];
        if opts.resume_offset > 0 { headers.push(("range".to_string(), format!("bytes={}-", opts.resume_offset))); }
        let qp = opts.version_id.as_ref().map(|v| vec![("versionId".to_string(), v.clone())]).unwrap_or_default();
        let mut response = self.send_signed(Method::GET, Some(&bucket), &key, &qp, &headers, Vec::new()).await?;
        if let Some(version) = opts.version_id.as_deref() {
            if response.headers().get("x-amz-version-id").and_then(|v| v.to_str().ok()) != Some(version) {
                return Err(ProtoError::Transport("S3 conditional download returned a missing or different version ID.".to_string()));
            }
        }
        let expected_status = if opts.resume_offset > 0 { 206 } else { 200 };
        if response.status().as_u16() != expected_status {
            return Err(ProtoError::Transport(format!("Conditional S3 download was not confirmed (HTTP {}).", response.status())));
        }
        if response.headers().get("etag").and_then(|value| value.to_str().ok()) != Some(etag) {
            return Err(ProtoError::Transport("S3 conditional download returned a missing or different ETag.".to_string()));
        }
        if opts.resume_offset > 0 {
            let range = response.headers().get("content-range").and_then(|v| v.to_str().ok()).unwrap_or("");
            let (bounds, total) = range.strip_prefix("bytes ").and_then(|v| v.split_once('/')).ok_or_else(|| ProtoError::Transport("S3 returned an invalid Content-Range.".to_string()))?;
            let (start, end) = bounds.split_once('-').and_then(|(a, b)| Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?))).ok_or_else(|| ProtoError::Transport("S3 returned an invalid Content-Range.".to_string()))?;
            let total = total.parse::<u64>().map_err(|_| ProtoError::Transport("S3 returned an invalid Content-Range total.".to_string()))?;
            if start != opts.resume_offset || end.checked_add(1) != Some(total) || start > end {
                return Err(ProtoError::Transport("S3 returned an inconsistent resume range.".to_string()));
            }
        }
        let total = opts.resume_offset.saturating_add(response.content_length().unwrap_or(0));
        let mut transferred = 0u64;
        let mut limiter = RateLimiter::new(opts.speed_kbytes_per_sec);
        while let Some(chunk) = response.chunk().await.map_err(|e| ProtoError::Transport(format!("S3 download stream failed: {e}")))? {
            sink.write_all(&chunk).await.map_err(|e| ProtoError::Transport(format!("S3 sink write failed: {e}")))?;
            transferred = transferred.checked_add(chunk.len() as u64).ok_or_else(|| ProtoError::Transport("S3 download length overflow.".to_string()))?;
            if let Some(cb) = progress { cb(opts.resume_offset.saturating_add(transferred), total); }
            if opts.speed_kbytes_per_sec > 0 {
                sink.flush().await.map_err(|e| ProtoError::Transport(format!("S3 sink flush failed: {e}")))?;
            }
            limiter.consume(chunk.len()).await;
        }
        sink.flush().await.map_err(|e| ProtoError::Transport(format!("S3 sink flush failed: {e}")))?;
        Ok(transferred)
    }

    async fn verify_prefix_if_match(
        &self, remote_path: &str, etag: &str, prefix_len: u64, total_len: u64,
        prefix: &mut (dyn AsyncRead + Unpin + Send), version_id: Option<&str>, speed_kbytes_per_sec: u32,
    ) -> Result<(), ProtoError> {
        if version_id.is_some_and(str::is_empty) { return Err(ProtoError::Transport("Invalid S3 version ID.".to_string())); }
        if !valid_strong_s3_etag(etag) || prefix_len == 0 || prefix_len > total_len {
            return Err(ProtoError::Transport("Invalid S3 resume prefix or ETag.".to_string()));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 download requires a bucket and object key.".to_string()));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport("S3 download object key must not be empty.".to_string()));
        }
        let headers = vec![("if-match".to_string(), etag.to_string()), ("range".to_string(), format!("bytes=0-{}", prefix_len - 1))];
        let qp = version_id.map(|v| vec![("versionId".to_string(), v.to_string())]).unwrap_or_default();
        let mut response = self.send_signed(Method::GET, Some(&bucket), &key, &qp, &headers, Vec::new()).await?;
        if let Some(version) = version_id {
            if response.headers().get("x-amz-version-id").and_then(|v| v.to_str().ok()) != Some(version) {
                return Err(ProtoError::Transport("S3 prefix verification returned a missing or different version ID.".to_string()));
            }
        }
        let expected = format!("bytes 0-{}/{}", prefix_len - 1, total_len);
        let received = response.headers().get("content-range").and_then(|v| v.to_str().ok()).unwrap_or("");
        if response.status().as_u16() != 206 || received != expected {
            return Err(ProtoError::Transport("S3 did not return the expected conditional prefix range.".to_string()));
        }
        if response.headers().get("etag").and_then(|value| value.to_str().ok()) != Some(etag) {
            return Err(ProtoError::Transport("S3 prefix verification returned a missing or different ETag.".to_string()));
        }
        let mut compared = 0u64;
        let mut limiter = RateLimiter::new(speed_kbytes_per_sec);
        while let Some(chunk) = response.chunk().await.map_err(|e| ProtoError::Transport(format!("S3 prefix stream failed: {e}")))? {
            limiter.consume(chunk.len()).await;
            compared = compared.checked_add(chunk.len() as u64).ok_or_else(|| ProtoError::Transport("S3 prefix length overflow.".to_string()))?;
            if compared > prefix_len { return Err(ProtoError::Transport("S3 returned too much prefix data.".to_string())); }
            let mut local = vec![0u8; chunk.len()];
            prefix.read_exact(&mut local).await.map_err(|e| ProtoError::Transport(format!("Reading local resume prefix failed: {e}")))?;
            if local.as_slice() != chunk.as_ref() { return Err(ProtoError::Transport("Local partial file does not match the remote source.".to_string())); }
        }
        if compared != prefix_len { return Err(ProtoError::Transport("S3 returned an incomplete prefix.".to_string())); }
        Ok(())
    }

    async fn upload(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if opts.append {
            return Err(ProtoError::Transport(
                "S3 objects are immutable and do not support append.".to_string(),
            ));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport(
                "S3 upload requires a bucket and object key.".to_string(),
            ));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport(
                "S3 upload object key must not be empty.".to_string(),
            ));
        }

        // The old bucket/key-only namespace could mix checkpoints from
        // different endpoints or accounts. Never adopt those legacy records.
        // All container-backed stores in this process serialize attempts, not
        // just attempts from one connection. The container file lock excludes
        // another application process from opening the same vault.
        static VAULT_UPLOAD_LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
        let _vault_attempt = if self.cfg.resume_store.vault.is_some() { Some(VAULT_UPLOAD_LOCK.get_or_init(|| Mutex::new(())).lock().await) } else { None };
        let _attempt = self.cfg.resume_store.upload_lock.lock().await;
        let _sidecar_attempt = self.cfg.resume_store.acquire_sidecar_attempt().await?;
        // A changed source may now fall below the multipart threshold. Do
        // not let dispatch to ordinary PUT bypass unresolved completion intent.
        let store_id = format!("{}:{bucket}/{key}", self.cleanup_endpoint_id());
        if let Some(existing) = self.cfg.resume_store.get(&store_id).await? {
            existing.ensure_resumable()?;
        }
        let use_multipart = match total_size {
            Some(sz) => sz > self.cfg.multipart_threshold,
            None => true,
        };
        if use_multipart {
            return self
                .upload_multipart(&bucket, &key, &opts, source, total_size, progress)
                .await;
        }

        let mut payload = Vec::with_capacity(total_size.unwrap_or(0) as usize);
        source
            .read_to_end(&mut payload)
            .await
            .map_err(|e| ProtoError::Transport(format!("Reading S3 upload source failed: {e}")))?;
        let total = payload.len() as u64;
        let write_hdrs = self.write_headers_vec();
        let resp = self
            .send_signed(Method::PUT, Some(&bucket), &key, &[], &write_hdrs, payload)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(parse_s3_error_xml(status, &body));
        }
        if let Some(cb) = progress {
            cb(total, total);
        }
        Ok(total)
    }

    async fn upload_exclusive(
        &self,
        remote_path: &str,
        opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send),
        total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        self.conditional_put(remote_path, opts, source, total_size, progress, "if-none-match", "*").await
    }

    async fn upload_if_match(
        &self, remote_path: &str, etag: &str, opts: TransferRequest,
        source: &mut (dyn AsyncRead + Unpin + Send), total_size: Option<u64>,
        progress: Option<&ProgressCallback>,
    ) -> Result<u64, ProtoError> {
        if !etag.starts_with('"') || !etag.ends_with('"') || etag.len() < 2 || etag[1..etag.len()-1].contains('"') || etag.chars().any(char::is_control) {
            return Err(ProtoError::Transport("Conditional overwrite requires a single strong ETag.".to_string()));
        }
        self.conditional_put(remote_path, opts, source, total_size, progress, "if-match", etag).await
    }

    async fn s3_get_version_etag(&self, remote_path: &str, version_id: &str) -> Result<Option<String>, ProtoError> {
        if version_id.is_empty() { return Err(ProtoError::Transport("Invalid S3 version ID.".to_string())); }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else { return Ok(None); };
        if key.is_empty() { return Ok(None); }
        let qp = vec![("versionId".to_string(), version_id.to_string())];
        let resp = self.send_signed(Method::HEAD, Some(&bucket), &key, &qp, &[], Vec::new()).await?;
        if resp.status().as_u16() == 404 { return Ok(None); }
        if !resp.status().is_success() { return Err(ProtoError::Transport(format!("S3 version HEAD failed with HTTP {}.", resp.status()))); }
        if resp.headers().get("x-amz-version-id").and_then(|v| v.to_str().ok()) != Some(version_id) {
            return Err(ProtoError::Transport("S3 version HEAD returned a missing or different version ID.".to_string()));
        }
        Ok(resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string))
    }

    async fn s3_get_etag(&self, remote_path: &str) -> Result<Option<String>, ProtoError> {
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else { return Ok(None); };
        if key.is_empty() { return Ok(None); }
        let resp = self.send_signed(Method::HEAD, Some(&bucket), &key, &[], &[], Vec::new()).await?;
        if resp.status().as_u16() == 404 { return Ok(None); }
        if !resp.status().is_success() {
            return Err(ProtoError::Transport(format!("S3 HEAD '{remote_path}' failed with HTTP {}.", resp.status())));
        }
        Ok(resp.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_string))
    }

    async fn remove_if_match(&self, remote_path: &str, etag: &str) -> Result<(), ProtoError> {
        if !etag.starts_with('"') || !etag.ends_with('"') || etag.len() < 2 || etag[1..etag.len() - 1].contains('"') || etag.chars().any(char::is_control) {
            return Err(ProtoError::Transport("Conditional S3 DELETE requires a single strong ETag.".to_string()));
        }
        let (Some(bucket), key) = self.split_bucket_and_key(remote_path)? else {
            return Err(ProtoError::Transport("S3 DELETE requires a bucket and object key.".to_string()));
        };
        if key.is_empty() {
            return Err(ProtoError::Transport("S3 object key must not be empty.".to_string()));
        }
        let headers = vec![("if-match".to_string(), etag.to_string())];
        let resp = self.send_signed(Method::DELETE, Some(&bucket), &key, &[], &headers, Vec::new()).await?;
        let status = resp.status();
        if !matches!(status.as_u16(), 200 | 204) {
            let body = resp.text().await.unwrap_or_default();
            return Err(ProtoError::Transport(format!(
                "Conditional S3 DELETE '{remote_path}' was not confirmed (HTTP {status}): {}",
                body.trim()
            )));
        }
        Ok(())
    }

    async fn probe_endpoint(&self, _initial_dir: &str) -> Result<(), ProtoError> {
        self.check_endpoint().await
    }

    async fn s3_list_versions(&self, remote_path: &str) -> Result<Vec<S3ObjectVersion>, ProtoError> {
        self.list_versions(remote_path).await
    }

    async fn s3_stat_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<Option<FileEntry>, ProtoError> {
        self.stat_version(remote_path, version_id).await
    }

    async fn s3_remove_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        self.remove_version(remote_path, version_id).await
    }

    async fn s3_restore_version(
        &self,
        remote_path: &str,
        version_id: &str,
    ) -> Result<(), ProtoError> {
        self.restore_version(remote_path, version_id).await
    }

    async fn close(&self) -> Result<(), ProtoError> {
        if let Some(relay) = self.socks_relay.lock().await.take() {
            relay.stop().await;
        }
        if let Some(jump) = &self.jump_tunnel {
            let _ = jump.close().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod cleanup_sampling_tests {
    #[derive(Default)]
    struct TestVault {
        records: std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>,
        locked: std::sync::atomic::AtomicBool,
    }
    impl sshboss_platform::SecretVault for TestVault {
        fn load_master_key(&self, _: &std::path::Path) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, sshboss_platform::PlatformError> { Ok(None) }
        fn load_or_create_master_key(&self, _: &std::path::Path) -> Result<zeroize::Zeroizing<[u8; 32]>, sshboss_platform::PlatformError> { Ok(zeroize::Zeroizing::new([0; 32])) }
        fn supports_session_material_transactions(&self) -> bool { true }
        fn read_protected_file(&self, _: &std::path::Path, domain: &str) -> Result<sshboss_platform::ProtectedFileRead, sshboss_platform::PlatformError> {
            if self.locked.load(std::sync::atomic::Ordering::SeqCst) { return Err(sshboss_platform::PlatformError::SecretVault("locked".into())); }
            Ok(match self.records.lock().unwrap().get(domain) { Some(v) => sshboss_platform::ProtectedFileRead::Plaintext(zeroize::Zeroizing::new(v.clone())), None => sshboss_platform::ProtectedFileRead::Missing })
        }
        fn write_protected_file(&self, _: &std::path::Path, domain: &str, bytes: &[u8]) -> Result<bool, sshboss_platform::PlatformError> {
            if self.locked.load(std::sync::atomic::Ordering::SeqCst) { return Err(sshboss_platform::PlatformError::SecretVault("locked".into())); }
            self.records.lock().unwrap().insert(domain.to_string(), bytes.to_vec()); Ok(true)
        }
        fn remove_protected_file(&self, _: &std::path::Path, domain: &str) -> Result<bool, sshboss_platform::PlatformError> {
            if self.locked.load(std::sync::atomic::Ordering::SeqCst) { return Err(sshboss_platform::PlatformError::SecretVault("locked".into())); }
            self.records.lock().unwrap().remove(domain); Ok(true)
        }
        fn list_protected_domains(&self, _: &std::path::Path, prefix: &str) -> Result<Option<Vec<String>>, sshboss_platform::PlatformError> {
            if self.locked.load(std::sync::atomic::Ordering::SeqCst) { return Err(sshboss_platform::PlatformError::SecretVault("locked".into())); }
            Ok(Some(self.records.lock().unwrap().keys().filter(|key| key.starts_with(prefix)).cloned().collect()))
        }
    }

    #[test]
    fn captured_upload_scope_binds_endpoint_account_and_addressing_configuration() {
        let original = super::S3ConnectConfig {
            use_https: true, host: "S3.example.invalid".into(), port: 443,
            access_key_id: "fixture-access-id".into(), ..Default::default()
        };
        let expected = super::endpoint_account_scope(&original, "region-a");
        assert_eq!(expected.len(), 64);
        assert!(expected.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut changed = original.clone();
        changed.host = original.host.to_lowercase();
        assert_eq!(super::endpoint_account_scope(&changed, "region-a"), expected);
        for field in 0..5 {
            let mut changed = original.clone();
            match field {
                0 => changed.use_https = false,
                1 => changed.host = "other.example.invalid".into(),
                2 => changed.port = 8443,
                3 => changed.path_style = !changed.path_style,
                _ => changed.access_key_id = "different-account-id".into(),
            }
            assert_ne!(super::endpoint_account_scope(&changed, "region-a"), expected);
        }
        assert_ne!(super::endpoint_account_scope(&original, "region-b"), expected);
    }

    #[tokio::test]
    async fn vault_checkpoint_roundtrip_and_lock_failure() {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(path) = std::env::var_os("SSHBOSS_S3_LEASE_CHILD") {
            use std::io::Write as _;
            let store = super::MultipartResumeStore::with_sidecar_file(path.into());
            let _lease = store.acquire_sidecar_attempt().await.unwrap();
            println!("SSHBOSS_S3_LEASE_READY");
            std::io::stdout().flush().unwrap();
            loop { std::thread::park(); }
        }
        let root = tempfile::tempdir().unwrap();
        let vault = std::sync::Arc::new(TestVault::default());
        let first = super::MultipartResumeStore::with_vault(root.path().into(), vault.clone());
        let checkpoint = super::MultipartCheckpoint { bucket: "private-bucket".into(), key: "private-key".into(), upload_id: "upload-secret".into(), total_size: 42, part_size: 8, completed_parts: Default::default(), completed_part_sha256: Default::default(), completion_started: false };
        let initiation = "<InitiateMultipartUploadResult><Bucket>b</Bucket><Key>k&amp;x</Key><UploadId>owned-id</UploadId></InitiateMultipartUploadResult>";
        assert_eq!(super::confirm_multipart_initiation(initiation, "b", "k&x").unwrap(), "owned-id");
        assert!(super::confirm_multipart_initiation(initiation, "other", "k&x").is_err());
        assert!(super::confirm_multipart_initiation(initiation, "b", "other").is_err());
        for field in ["Bucket", "Key", "UploadId"] {
            let duplicate = initiation.replace("</InitiateMultipartUploadResult>",
                &format!("<{field}>other</{field}></InitiateMultipartUploadResult>"));
            assert!(super::confirm_multipart_initiation(&duplicate, "b", "k&x").is_err());
        }
        for replacement in ["", " ", " owned-id ", "<nested>owned-id</nested>"] {
            let invalid = initiation.replace("owned-id", replacement);
            assert!(super::confirm_multipart_initiation(&invalid, "b", "k&x").is_err());
        }
        let wrapped = format!("<Wrapper>{initiation}</Wrapper>");
        assert!(super::confirm_multipart_initiation(&wrapped, "b", "k&x").is_err());
        assert!(super::confirm_multipart_initiation("not XML", "b", "k&x").is_err());
        let confirmed = "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k&amp;x</Key><ETag>etag</ETag></CompleteMultipartUploadResult>";
        assert!(super::confirm_multipart_response(confirmed, "b", "k&x").is_ok());
        assert!(super::confirm_multipart_response(confirmed, "other", "k&x").is_err());
        assert!(super::confirm_multipart_response(confirmed, "b", "other").is_err());
        for replacement in ["<Bucket>b</Bucket><Bucket>other</Bucket>",
            "<Bucket>b</Bucket><Bucket>b</Bucket>", "<Bucket><Nested>b</Nested></Bucket>"] {
            let ambiguous = confirmed.replace("<Bucket>b</Bucket>", replacement);
            assert!(super::confirm_multipart_response(&ambiguous, "b", "k&x").is_err());
        }

        for body in ["", "<unrelated/>", "<Error><Code>InternalError</Code></Error>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key></CompleteMultipartUploadResult>",
            "<CompleteMultipartUploadResult><Bucket>b</Bucket><Key>k</Key><ETag> </ETag></CompleteMultipartUploadResult>"] {
            assert!(super::confirm_multipart_response(body, "b", "k").is_err());
        }
        assert!(checkpoint.ensure_resumable().is_ok());
        let mut pending = checkpoint.clone();
        first.persist_completion_intent("pending", &mut pending).await.unwrap();
        let persisted = first.get("pending").await.unwrap().unwrap();
        assert!(persisted.ensure_resumable().is_err());
        let mut legacy = serde_json::to_value(&checkpoint).unwrap();
        legacy.as_object_mut().unwrap().remove("completion_started");
        let legacy: super::MultipartCheckpoint = serde_json::from_value(legacy).unwrap();
        assert!(!legacy.completion_started);
        let barrier_path = root.path().join("barrier.json");
        let intent_bytes = serde_json::to_vec(&persisted).unwrap();
        let result = super::MultipartResumeStore::persist_sidecar_intent(&barrier_path, &intent_bytes, |parent| {
            assert_eq!(parent, root.path());
            Err(crate::ProtoError::Transport("injected directory sync failure".into()))
        });
        assert!(result.is_err(), "failed directory barrier must forbid completion");
        let retained: super::MultipartCheckpoint = serde_json::from_slice(&std::fs::read(&barrier_path).unwrap()).unwrap();
        assert!(retained.ensure_resumable().is_err());
        let intent_path = root.path().join("completion.json");
        let intent_store = super::MultipartResumeStore::with_sidecar_file(intent_path.clone());
        let intent_lease = intent_store.acquire_sidecar_attempt().await.unwrap();
        let mut intent = checkpoint.clone();
        intent_store.persist_completion_intent("target", &mut intent).await.unwrap();
        drop(intent_lease);
        let reopened = super::MultipartResumeStore::with_sidecar_file(intent_path.clone());
        let intent_lease = reopened.acquire_sidecar_attempt().await.unwrap();
        assert!(reopened.get("target").await.unwrap().unwrap().ensure_resumable().is_err());
        drop(intent_lease);
        // Failure to persist must be an error, unlike best-effort ordinary
        // progress mirroring. No completion request may follow this failure.
        let blocker = root.path().join("not-a-directory");
        std::fs::write(&blocker, b"blocker").unwrap();
        let unavailable = super::MultipartResumeStore {
            sidecar_path: Some(blocker.join("resume.json")), ..Default::default()
        };
        let mut intent = checkpoint.clone();
        assert!(unavailable.persist_completion_intent("target", &mut intent).await.is_err());
        let mut manifest = checkpoint.clone();
        assert!(manifest.completion_xml(0).is_err());
        assert!(manifest.completion_xml(10_001).is_err());
        manifest.completed_parts.insert(1, "\"part&one\"".into());
        let xml = manifest.completion_xml(1).unwrap();
        assert!(xml.contains("&amp;"));
        assert!(manifest.completion_xml(2).is_err());
        manifest.completed_parts.insert(3, "extra".into());
        assert!(manifest.completion_xml(1).is_err());
        assert!(manifest.completion_xml(2).is_err());
        manifest.completed_parts.remove(&3);
        manifest.completed_parts.insert(1, " ".into());
        assert!(manifest.completion_xml(1).is_err());
        // Matching map length is not enough: zero-based or shifted part sets
        // must not be sent to CompleteMultipartUpload either.
        manifest.completed_parts.clear();
        manifest.completed_parts.insert(0, "zero".into());
        assert!(manifest.completion_xml(1).is_err());
        manifest.completed_parts.clear();
        manifest.completed_parts.insert(2, "shifted".into());
        assert!(manifest.completion_xml(1).is_err());
        manifest.completed_parts.clear();
        for number in 1..=10_000 {
            manifest.completed_parts.insert(number, "confirmed".into());
        }
        assert!(manifest.completion_xml(10_000).is_ok());
        manifest.completed_parts.insert(10_001, "overflow".into());
        assert!(manifest.completion_xml(10_000).is_err());

        let sidecar_path = root.path().join("resume.json");
        let writer = super::MultipartResumeStore::with_sidecar_file(sidecar_path.clone());
        let stale_reader = super::MultipartResumeStore::with_sidecar_file(sidecar_path.clone());
        let lease = writer.acquire_sidecar_attempt().await.unwrap();
        writer.upsert("target".into(), checkpoint.clone()).await.unwrap();
        assert!(stale_reader.acquire_sidecar_attempt().await.is_err());
        drop(lease);
        let lease = stale_reader.acquire_sidecar_attempt().await.unwrap();
        assert_eq!(stale_reader.get("target").await.unwrap(), Some(checkpoint.clone()));
        stale_reader.remove("target").await.unwrap();
        drop(lease);
        let lease = writer.acquire_sidecar_attempt().await.unwrap();
        assert!(writer.get("target").await.unwrap().is_none());
        drop(lease);
        #[cfg(any(target_os = "linux", windows))]
        {
            use std::io::BufRead as _;
            // Kill a real process that holds the sidecar lease, then require
            // reacquisition of that same stable lock inode and persisted ID.
            let lease = writer.acquire_sidecar_attempt().await.unwrap();
            writer.upsert("target".into(), checkpoint.clone()).await.unwrap();
            drop(lease);
            let before = std::fs::read(&sidecar_path).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "s3::cleanup_sampling_tests::vault_checkpoint_roundtrip_and_lock_failure", "--nocapture"])
                .env("SSHBOSS_S3_LEASE_CHILD", &sidecar_path)
                .stdout(std::process::Stdio::piped()).spawn().unwrap();
            let stdout = child.stdout.take().unwrap();
            let (send, receive) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                for line in std::io::BufReader::new(stdout).lines() {
                    match line {
                        Ok(line) if line.contains("SSHBOSS_S3_LEASE_READY") => { let _ = send.send(true); return; },
                        Ok(_) => {},
                        Err(_) => break,
                    }
                }
                let _ = send.send(false);
            });
            let ready = receive.recv_timeout(std::time::Duration::from_secs(60)).unwrap_or(false);
            let refused = if ready { writer.acquire_sidecar_attempt().await.is_err() } else { false };
            // Reap even on timeout or assertion failure; never leave a holder.
            let _ = child.kill();
            let status = child.wait().unwrap();
            reader.join().unwrap();
            assert!(ready, "S3 lease child did not become ready: {status}");
            assert!(refused, "a competing process must not acquire the lease");
            assert_eq!(std::fs::read(&sidecar_path).unwrap(), before);
            let lease = stale_reader.acquire_sidecar_attempt().await.unwrap();
            assert_eq!(stale_reader.get("target").await.unwrap(), Some(checkpoint.clone()));
            drop(lease);
        }
        // Invalid persistence is refused before adoption, never silently
        // replaced with an empty map and a new remote upload.
        std::fs::write(&sidecar_path, b"invalid checkpoint").unwrap();
        assert!(writer.acquire_sidecar_attempt().await.is_err());
        assert_eq!(std::fs::read(&sidecar_path).unwrap(), b"invalid checkpoint");
        std::fs::remove_file(&sidecar_path).unwrap();
        let lease = writer.acquire_sidecar_attempt().await.unwrap();
        assert!(writer.get("target").await.unwrap().is_none());
        assert!(!sidecar_path.exists(), "lease acquisition must not create checkpoint data");
        drop(lease);
        #[cfg(unix)]
        {
            let absent = root.path().join("absent-target.json");
            std::os::unix::fs::symlink(&absent, &sidecar_path).unwrap();
            assert!(writer.acquire_sidecar_attempt().await.is_err(), "dangling sidecar is not missing");
            assert!(std::fs::symlink_metadata(&sidecar_path).unwrap().file_type().is_symlink());
            assert!(!absent.exists());
            std::fs::remove_file(&sidecar_path).unwrap();
        }
        std::fs::create_dir(&sidecar_path).unwrap();
        assert!(writer.acquire_sidecar_attempt().await.is_err(), "directory sidecar must be refused");
        std::fs::remove_dir(&sidecar_path).unwrap();

        first.upsert("target".into(), checkpoint.clone()).await.unwrap();
        let second = super::MultipartResumeStore::with_vault(root.path().into(), vault.clone());
        assert_eq!(second.get("target").await.unwrap(), Some(checkpoint.clone()));
        assert!(!root.path().join("s3_multipart_resume.json").exists());
        vault.locked.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(second.get("target").await.is_err());
        assert!(second.remove("target").await.is_err());
        vault.locked.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(second.get("target").await.unwrap(), Some(checkpoint));
        second.remove("target").await.unwrap();
        assert_eq!(first.get("target").await.unwrap(), None);
    }

    /// A resume sidecar this process cannot keep is recorded for the host to say,
    /// and never returned: the upload it belongs to is not made wrong by it, and
    /// failing the transfer would cost the user an object that arrived.
    ///
    /// One case covers both directions and the benign one, because the slot is
    /// process-wide and two cases recording into it would drain each other.
    #[tokio::test]
    async fn a_resume_sidecar_that_cannot_be_kept_is_recorded_and_never_fails_the_upload() {
        let root = tempfile::tempdir().unwrap();
        // A sidecar that is not there yet is the ordinary first run, not a loss.
        let missing = root.path().join("config").join("s3_multipart_resume.json");
        let _ = sshboss_platform::terminal::take_lost_records();
        let _ = super::MultipartResumeStore::with_sidecar_file(missing.clone());
        assert!(
            !sshboss_platform::terminal::take_lost_records().0.iter().any(|item| item.path == missing),
            "a first run with no sidecar yet was reported as a loss"
        );

        // A sidecar that cannot be written. The path is under a regular file
        // because a runner cannot make a directory read-only, and `ENOTDIR` is
        // not `NotFound`.
        let blocker = root.path().join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let unwritable = blocker.join("s3_multipart_resume.json");
        let store = super::MultipartResumeStore::with_sidecar_file(unwritable.clone());
        let checkpoint = super::MultipartCheckpoint {
            bucket: "private-bucket".into(),
            key: "private-key".into(),
            upload_id: "upload-secret".into(),
            total_size: 42,
            part_size: 8,
            completed_parts: Default::default(),
            completed_part_sha256: Default::default(),
            completion_started: false,
        };
        store
            .upsert("target".into(), checkpoint.clone())
            .await
            .expect("an unwritable sidecar failed the upload it was checkpointing");
        // The in-memory map is still the authority for this attempt, so the
        // upload in front of it can still resume within this process.
        assert_eq!(store.get("target").await.unwrap(), Some(checkpoint.clone()));
        let (examples, total) = sshboss_platform::terminal::take_lost_records();
        assert!(total >= 1, "{examples:?}");
        assert!(
            examples.iter().any(|item| item.path == unwritable
                && item.kind == "S3 multipart resume"
                && !item.reason.is_empty()),
            "{examples:?}"
        );
        // Clearing the record after a completed upload loses it the same way.
        store.remove("target").await.expect("an unwritable sidecar failed the cleanup");
        let (examples, total) = sshboss_platform::terminal::take_lost_records();
        assert!(total >= 1, "{examples:?}");
        assert!(examples.iter().any(|item| item.path == unwritable), "{examples:?}");

        // A sidecar that is there and cannot be read back orphans every upload it
        // recorded, which is the same loss from the other direction. A directory
        // is the one thing `read_to_string` refuses on every host without needing
        // another user's permissions, and it is not `NotFound`.
        let stuck = root.path().join("stuck.json");
        std::fs::create_dir(&stuck).unwrap();
        let _ = super::MultipartResumeStore::with_sidecar_file(stuck.clone());
        let (examples, _) = sshboss_platform::terminal::take_lost_records();
        assert!(
            examples.iter().any(|item| item.path == stuck
                && item.kind.contains("reading it back")
                && !item.reason.is_empty()),
            "{examples:?}"
        );
    }

    #[test]
    fn vault_cleanup_record_keeps_ownership_lock_and_reuses_tombstone() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("s3-conditional-cleanup");
        let vault = std::sync::Arc::new(TestVault::default());
        let object: std::sync::Arc<dyn sshboss_platform::SecretVault> = vault.clone();
        let record = super::ConditionalUploadRecord { endpoint: "endpoint".into(), bucket: "private-bucket".into(), key: "private-key".into(), upload_id: "private-id".into() };
        let mut journal = super::ConditionalUploadJournal::create(&dir, &record, Some(&object)).unwrap();
        let path = journal.vault_record.as_ref().unwrap().1.clone();
        assert_eq!(journal.file.metadata().unwrap().len(), 0);
        assert!(super::try_open_journal(&path).is_none());
        assert_eq!(vault.records.lock().unwrap().len(), 1);
        journal.mark_resolved().unwrap();
        drop(journal);
        assert!(vault.records.lock().unwrap().is_empty());
        let other = super::ConditionalUploadJournal::create(&dir, &record, Some(&object)).unwrap();
        assert_eq!(other.vault_record.as_ref().unwrap().1, path);
        drop(other);
        assert!(super::try_open_journal(&path).is_some());
        assert_eq!(vault.records.lock().unwrap().len(), 1);
    }

    use super::sample_cleanup_record;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn journal_lock_released_after_process_termination() {
        const CHILD_PATH: &str = "SSHBOSS_TEST_JOURNAL_LOCK_CHILD";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let path = std::path::PathBuf::from(path);
            let _locked = super::try_open_journal(&path).expect("child could not lock journal");
            std::fs::write(path.with_extension("ready"), b"ready").unwrap();
            loop { std::thread::sleep(std::time::Duration::from_secs(1)); }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload-test.json");
        std::fs::write(&path, b"record").unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact").arg("s3::cleanup_sampling_tests::journal_lock_released_after_process_termination")
            .env(CHILD_PATH, &path).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .spawn().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while !path.with_extension("ready").exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let ready = path.with_extension("ready").exists();
        let locked = ready && super::try_open_journal(&path).is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(ready, "child did not acquire the journal lock");
        assert!(locked, "another process could open the active journal");
        assert!(super::try_open_journal(&path).is_some(), "OS did not release the lock after process termination");
    }

    #[test]
    fn journal_rejects_hardlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let path = dir.path().join("upload-hardlink.json");
        std::fs::write(&target, b"unrelated").unwrap();
        // FAT, exFAT and some network shares cannot hard-link; the journal is
        // then still refused for not being a regular file elsewhere, so the
        // case has nothing to assert on such a volume.
        if std::fs::hard_link(&target, &path).is_err() {
            return;
        }
        assert!(super::try_open_journal(&path).is_none());
        assert_eq!(std::fs::read(&target).unwrap(), b"unrelated");
    }

    #[test]
    fn journal_rejects_fifo_without_blocking() {
        // A FIFO is a special file; creating one is a platform operation
        // (Windows has no equivalent), so the fixture comes from the platform
        // crate. If the platform cannot make one, the behaviour it guards
        // cannot exist there and the test has nothing to assert.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("upload-fifo.json");
        match sshboss_platform::create_fifo_fixture(&path) {
            Ok(()) => assert!(super::try_open_journal(&path).is_none()),
            Err(sshboss_platform::PlatformError::Unsupported(_)) => {}
            Err(error) => panic!("cannot create FIFO fixture: {error}"),
        }
    }

    #[test]
    fn bounded_sampling_can_reach_later_records() {
        let mut rng = StdRng::seed_from_u64(9);
        let mut reached = [false; 20];
        for _ in 0..256 {
            let mut sample = Vec::new();
            for item in 0..reached.len() {
                sample_cleanup_record(&mut sample, item, item + 1, &mut rng);
            }
            assert_eq!(sample.len(), 4);
            for item in sample { reached[item] = true; }
        }
        assert!(reached.into_iter().all(|item| item));
    }
}
