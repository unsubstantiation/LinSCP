#![allow(unused_variables, unused_imports, clippy::all)]
//! Priority transfer queue (`QueueManager`) with background Tokio worker,
//! pause/resume/cancel/retry/prioritize/clear, remote upload/download/move,
//! local-to-local copy/move (`ask`/`overwrite`/`skip`/`rename`), remote-to-remote
//! copy/move, staging file cleanup (`cleanup_path`), and `sync/run` + `keepuptodate`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sshboss_engine::filemask::{join_remote_path, mode_from_permissions_str};
use sshboss_engine::keepuptodate::{run_keep_up_to_date, KeepUpToDateOptions};
use sshboss_engine::presets::PresetPermissions;
use sshboss_engine::sync_planner::{
    apply_sync_plan, plan_synchronization, SyncAction, SyncItem, SyncOptions, SyncState,
};
use sshboss_engine::text_mode::{convert_eol_bytes, wants_ascii_conversion, EolStyle};
use sshboss_engine::transfer::{
    download_directory_recursive, download_single_file, publish_staged_file_to_saf,
    publish_staged_tree_to_saf, safe_tree_name, stage_saf_upload_source,
    upload_directory_recursive, upload_single_file, TransferFlags,
};
use sshboss_engine::xml_log::SessionLogger;
use sshboss_engine::upload_operation::{UploadOperation, UploadTarget, PublicationState};
use sshboss_platform::gui_os::create_local_symlink;
use sshboss_platform::{saf_document_too_large, LocalFs, MAX_SAF_DOCUMENT_BYTES};
use sshboss_platform::terminal::{
    apply_local_file_times, apply_local_permissions, clear_interrupted, is_interrupted,
};
use sshboss_proto::{ProgressCallback, RemoteSession};
use sshboss_types::{ProtocolScheme, TransferMode};
use rand::RngCore;
use serde_json::{json, Value};
use tokio::sync::{broadcast, Notify};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictPolicy {
    Ask,
    Overwrite,
    Skip,
    Rename,
}

impl ConflictPolicy {
    pub fn parse(raw: Option<&str>) -> Result<Self, String> {
        match raw.unwrap_or("ask").trim().to_ascii_lowercase().as_str() {
            "" | "ask" => Ok(Self::Ask),
            "overwrite" | "replace" => Ok(Self::Overwrite),
            "skip" => Ok(Self::Skip),
            "rename" => Ok(Self::Rename),
            other => Err(format!("Unsupported overwrite policy '{other}'.")),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LocalConflictError {
    pub message: String,
    pub conflicts: Vec<String>,
}

#[derive(Clone)]
pub enum QueueJob {
    // Internal adapter only: execution validates live session scope against
    // target before persisting intent or sending requests. No public resume route.
    CapturedUpload {
        session: Arc<dyn RemoteSession>,
        target: UploadTarget,
        operation: Arc<tokio::sync::Mutex<UploadOperation>>,
    },
    // Only a cleanup diagnostic remains; no remote session or credentials.
    CleanupOnly { path: PathBuf },
    RemoteDownload {
        session: Arc<dyn RemoteSession>,
        remote_path: String,
        local_dest: PathBuf,
        allow_overwrite: bool,
        delete_source: bool,
        flags: TransferFlags,
    },
    RemoteUpload {
        session: Arc<dyn RemoteSession>,
        local_src: PathBuf,
        remote_dest: String,
        allow_overwrite: bool,
        delete_source: bool,
        cleanup_path: Option<PathBuf>,
        flags: TransferFlags,
    },
    LocalCopyOrMove {
        source: PathBuf,
        target: PathBuf,
        move_item: bool,
        policy: ConflictPolicy,
        flags: TransferFlags,
    },
    DavMove {
        session: Arc<dyn RemoteSession>,
        source: String,
        target: String,
        etag: String,
        is_dir: bool,
    },
    StagedRemoteTransfer {
        source_session: Arc<dyn RemoteSession>,
        target_session: Arc<dyn RemoteSession>,
        source: String,
        target: String,
        etag: Option<String>,
        source_entry: sshboss_types::FileEntry,
        move_item: bool,
        target_ftp_risky_publish: bool,
    },
    RemoteToRemote {
        src_session: Arc<dyn RemoteSession>,
        dst_session: Arc<dyn RemoteSession>,
        same_endpoint: bool,
        src_path: String,
        dst_path: String,
        move_item: bool,
        staging_root: PathBuf,
    },
    // A recursive delete that runs on the queue instead of inside the request
    // that asked for it: a dropped connection leaves a retryable row rather
    // than a request that died, and a retry continues from the entries that are
    // still there. `removed` is the count the current pass has deleted.
    RemoteTreeDelete {
        session: Arc<dyn RemoteSession>,
        path: String,
        removed: Arc<AtomicU64>,
    },
    SyncRun {
        session: Arc<dyn RemoteSession>,
        vault: Arc<dyn sshboss_platform::ServiceSecretVault>,
        config_dir: PathBuf,
        host_key: String,
        local_root: PathBuf,
        remote_root: String,
        opts: SyncOptions,
        excluded_paths: BTreeSet<String>,
    },
    KeepUpToDate {
        session: Arc<dyn RemoteSession>,
        local_root: PathBuf,
        remote_root: String,
        opts: KeepUpToDateOptions,
    },
}

// This is a best-effort change detector, not an atomic compare-and-unlink.
// Destination directories and local writers must still be trusted.
fn ensure_move_source_unchanged(path: &Path, before: &std::fs::Metadata) -> Result<(), String> {
    let after = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Move incomplete: destination was uploaded, but local source could not be verified before deletion: {e}"))?;
    let same = sshboss_platform::gui_os::same_file_snapshot(before, &after)
        .map_err(|e| format!("Move incomplete: cannot verify local source metadata: {e}"))?;
    if !same {
        return Err("Move incomplete: destination was uploaded, but the local source changed or was replaced and was not deleted. Inspect both copies before retrying.".to_string());
    }
    Ok(())
}

// Preserve both the operation error and any baseline-save error. A partial
// sync changes files before failing; an unsaved baseline can affect later plans.
fn sync_apply_failure(error: &str, save_result: Result<(), String>) -> String {
    match save_result {
        Ok(()) => format!("Synchronization incomplete; some file operations may have already completed. Inspect both sides before retrying: {error}"),
        Err(save_error) => format!("Synchronization baseline save failed after an incomplete run; some file operations may have already completed. Inspect both sides and the baseline before retrying. Operation error: {error}. Baseline error: {save_error}"),
    }
}

// A cancellation must not hide a potentially committed move or an unsaved
// synchronization baseline: both require explicit recovery before retrying.
fn failure_requires_attention(error: &str) -> bool {
    error.starts_with("Captured upload incomplete:") || error.starts_with("Move incomplete:") || error.starts_with("Synchronization baseline save failed")
}

// Cancellation can race with an operation or a cleanup failure. Do not discard
// the underlying diagnostic just because the cancellation flag is also set.
fn cancellation_message(job: &QueueJob, error: &str) -> String {
    let warning = match job {
        QueueJob::RemoteDownload { session, .. } | QueueJob::RemoteUpload { session, .. }
            if matches!(session.scheme(), ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes) =>
                " Reconnect the FTP session before further transfers. A partial or completed destination or temporary file may remain; inspect it before retrying.",
        QueueJob::SyncRun { .. } | QueueJob::KeepUpToDate { .. } =>
                " Some synchronization operations may already have completed; inspect both sides before retrying.",
        QueueJob::RemoteDownload { flags, .. } if flags.merge_directories =>
                " A merge that had begun publication may have left files in the destination.",
        QueueJob::CapturedUpload { .. } | QueueJob::RemoteUpload { .. } | QueueJob::StagedRemoteTransfer { .. } =>
                " A partial or completed remote destination or temporary file may remain; inspect it before retrying.",
        QueueJob::LocalCopyOrMove { .. } =>
                " A directory operation may have left changes at the destination; inspect it before retrying.",
        _ => "",
    };
    if error == "Cancelled by user." || error.is_empty() {
        format!("Cancelled by user.{warning}")
    } else {
        format!("Cancelled by user.{warning} Details: {error}")
    }
}

/// Removes user-excluded items from a synchronization plan without marking
/// un-synchronized files as `SyncAction::None` (which would falsely record
/// them in the two-way `SyncState` baseline). Also skips deleting any
/// directory whose descendant was excluded so `remove_dir` never fails on
/// kept children.
pub fn filter_excluded_sync_items(
    items: Vec<SyncItem>,
    excluded_paths: &BTreeSet<String>,
) -> Vec<SyncItem> {
    if excluded_paths.is_empty() {
        return items;
    }
    let path_or_ancestor_excluded = |rel: &str| -> bool {
        if excluded_paths.contains(rel) {
            return true;
        }
        let mut cur = rel;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if excluded_paths.contains(parent) {
                return true;
            }
            cur = parent;
        }
        false
    };
    items
        .into_iter()
        .filter(|item| {
            if matches!(item.action, SyncAction::None | SyncAction::Conflict) {
                return true;
            }
            if path_or_ancestor_excluded(&item.rel_path) {
                return false;
            }
            if item.is_directory
                && matches!(item.action, SyncAction::DeleteLocal | SyncAction::DeleteRemote)
            {
                let prefix = format!("{}/", item.rel_path);
                if excluded_paths.iter().any(|ex| ex.starts_with(&prefix)) {
                    return false;
                }
            }
            true
        })
        .collect()
}

// Directory copies reject symlinks and use no-replace publication for files.
// Approved merges do not replace files and may leave already-copied entries on
// error. New downloaded trees are staged privately before atomic publication.
// The staged tree is on the destination filesystem. Publication uses atomic
// create-if-absent hard links; never delete entries already merged on failure,
// since another actor may have replaced them in the meantime.
fn merge_staged_local_tree(
    stage: &Path,
    target: &Path,
    preserve_time_dirs: bool,
    cancel: &AtomicBool,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled during merge publication.".to_string()); }
    let target_meta = std::fs::symlink_metadata(target).map_err(|e| format!("Cannot inspect merge directory '{}': {e}", target.display()))?;
    if !target_meta.is_dir() || target_meta.file_type().is_symlink() { return Err(format!("Merge destination '{}' is not a directory.", target.display())); }
    for entry in std::fs::read_dir(stage).map_err(|e| format!("Cannot read staged tree: {e}"))? {
        if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled during merge publication.".to_string()); }
        let entry = entry.map_err(|e| format!("Cannot read staged entry: {e}"))?;
        let name = entry.file_name();
        let name_text = name.to_str().ok_or("Invalid staged entry name")?;
        safe_tree_name(name_text)?;
        let src = entry.path(); let dst = target.join(&name);
        let meta = std::fs::symlink_metadata(&src).map_err(|e| format!("Cannot inspect staged entry: {e}"))?;
        if meta.file_type().is_symlink() { return Err("Refusing a staged symlink.".to_string()); }
        if meta.is_dir() {
            match std::fs::create_dir(&dst) {
                Ok(()) => {},
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {},
                Err(error) => return Err(format!("Cannot create merge directory '{}': {error}", dst.display())),
            }
            merge_staged_local_tree(&src, &dst, preserve_time_dirs, cancel, depth + 1)?;
        } else if meta.is_file() {
            // Publication is atomic and never replaces an existing file, on
            // every platform: the platform crate picks the primitive.
            sshboss_platform::publish_no_replace(&src, &dst)
                .map_err(|e| format!("Cannot publish merge file '{}': {e}", dst.display()))?;
        } else { return Err("Refusing a staged non-file.".to_string()); }
    }
    if preserve_time_dirs {
        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(stage) {
            if ext.mtime_secs > 0 {
                apply_local_file_times(target, ext.mtime_secs, ext.mtime_secs);
            }
        }
    }
    Ok(())
}

async fn download_staged_remote_tree(
    session: &dyn RemoteSession, remote: &str, local: &Path,
    flags: &TransferFlags, logger: &mut SessionLogger, progress: Option<&ProgressCallback>, depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) { return Err("Transfer cancelled.".to_string()); }
    let entry = session.stat(remote).await.map_err(|e| e.to_string())?.ok_or("Remote directory disappeared.")?;
    if !entry.is_dir || entry.is_symlink { return Err("Remote directory changed or is a symlink.".to_string()); }
    match std::fs::symlink_metadata(local) {
        Ok(meta) if flags.merge_directories && meta.is_dir() && !meta.file_type().is_symlink() => {},
        Ok(_) => return Err(format!("Directory destination '{}' already exists or is not a directory.", local.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(local).map_err(|e| format!("Cannot create new directory '{}': {e}", local.display()))?,
        Err(error) => return Err(format!("Cannot inspect directory '{}': {error}", local.display())),
    }
    let entries = session.list_dir(remote).await.map_err(|e| e.to_string())?;
    if entries.len() > 100_000 { return Err("Directory entry limit exceeded.".to_string()); }
    for item in entries {
        if item.name == "." || item.name == ".." { continue; }
        safe_tree_name(&item.name)?;
        if item.is_symlink { return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string()); }
        let from = join_remote_path(remote, &item.name);
        let to = local.join(&item.name);
        let is_dav = matches!(session.scheme(), ProtocolScheme::Dav | ProtocolScheme::Davs | ProtocolScheme::Webdav | ProtocolScheme::Webdavs);
        let is_s3 = session.scheme() == ProtocolScheme::S3;
        let (current, child_etag) = if is_dav {
            let (entry, etag) = session.dav_stat_with_etag(&from).await.map_err(|e| e.to_string())?;
            (entry.ok_or("Remote entry disappeared.")?, etag)
        } else if is_s3 && !item.is_dir {
            let entry = session.stat(&from).await.map_err(|e| e.to_string())?.ok_or("Remote entry disappeared.")?;
            let etag = session.s3_get_etag(&from).await.map_err(|e| e.to_string())?;
            (entry, etag)
        } else {
            (session.stat(&from).await.map_err(|e| e.to_string())?.ok_or("Remote entry disappeared.")?, None)
        };
        if current.is_symlink { return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string()); }
        if !flags.file_mask.is_empty()
            && !flags.file_mask.accepts(
                &item.name,
                current.is_dir,
                current.size,
                current.mtime.max(0) as u64,
                &item.name,
            )
        {
            continue;
        }
        if current.is_dir {
            Box::pin(download_staged_remote_tree(session, &from, &to, flags, logger, progress, depth + 1)).await?;
        } else {
            if flags.merge_directories {
                match std::fs::symlink_metadata(&to) {
                    Ok(_) => return Err(format!("Cannot merge: destination '{}' already exists.", to.display())),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                    Err(error) => return Err(format!("Cannot inspect '{}': {error}", to.display())),
                }
            }
            let ascii_conv = wants_ascii_conversion(flags.transfer_mode, &item.name);
            let mut child_flags = flags.clone();
            child_flags.transfer_mode = TransferMode::Binary;
            child_flags.source_etag = if is_dav {
                Some(child_etag.ok_or("WebDAV tree files require a strong ETag.")?)
            } else if is_s3 {
                child_etag
            } else {
                None
            };
            let transferred = download_single_file(session, &from, Some(&current), &to, &child_flags, logger, progress).await?;
            if transferred {
                let received = std::fs::metadata(&to).map_err(|e| format!("Cannot inspect staged file '{}': {e}", to.display()))?.len();
                if received != current.size {
                    return Err(format!("Remote file '{from}' changed length or was incompletely downloaded; refusing to publish the tree."));
                }
                if ascii_conv {
                    let raw = std::fs::read(&to).map_err(|e| format!("Cannot read staged file '{}': {e}", to.display()))?;
                    let converted = convert_eol_bytes(&raw, child_flags.eol_override.unwrap_or_else(EolStyle::local_native));
                    std::fs::write(&to, &converted).map_err(|e| format!("Cannot write converted file '{}': {e}", to.display()))?;
                    apply_local_flags_attrs(&to, &current, flags);
                }
            }
        }
    }
    if flags.preserve_time && flags.preserve_time_dirs && entry.mtime > 0 {
        apply_local_file_times(local, entry.mtime, entry.mtime);
    }
    Ok(())
}

/// The queue's own copy of the engine's attribute step, for the files it stages
/// and converts itself. A refusal is recorded rather than returned for the same
/// reason: the file is there, and a mode or a timestamp that did not stick is a
/// warning the host reports, not a failed task.
fn apply_local_flags_attrs(local_dest: &Path, info: &sshboss_types::FileEntry, flags: &TransferFlags) {
    match flags.permissions {
        PresetPermissions::Off => {}
        PresetPermissions::FromFile => {
            let mode = mode_from_permissions_str(&info.permissions);
            if mode != 0 {
                apply_local_permissions(local_dest, mode);
            }
        }
        PresetPermissions::Mode(m) => {
            apply_local_permissions(local_dest, m);
        }
    }
    if flags.preserve_time && info.mtime > 0 {
        apply_local_file_times(local_dest, info.mtime, info.mtime);
    }
}

async fn upload_staged_or_binary_file(
    session: &dyn RemoteSession,
    local_src: &Path,
    remote_dest: &str,
    flags: &TransferFlags,
    logger: &mut SessionLogger,
    progress: Option<&ProgressCallback>,
) -> Result<bool, String> {
    let leaf = local_src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !flags.file_mask.is_empty() {
        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(local_src) {
            if !flags.file_mask.accepts(&leaf, ext.is_dir, ext.size, ext.mtime_secs.max(0) as u64, &leaf) {
                return Ok(false);
            }
        }
    }
    if !flags.append && wants_ascii_conversion(flags.transfer_mode, &leaf) {
        if flags.newer_only {
            let local_stat = sshboss_platform::gui_os::stat_extended(local_src);
            let remote_stat = session.stat(remote_dest).await;
            match newer_only_decision(
                newer_only_source(&local_stat),
                newer_only_remote_destination(&remote_stat),
            ) {
                NewerCheck::Transfer => {}
                NewerCheck::Skip => return Ok(false),
                NewerCheck::Refuse(reason) => return Err(unchecked_newer_only(&leaf, &reason)),
            }
        }
        let raw = std::fs::read(local_src)
            .map_err(|e| format!("Cannot read local file '{}': {e}", local_src.display()))?;
        let target_eol = flags.eol_override.unwrap_or(EolStyle::Crlf);
        let converted = convert_eol_bytes(&raw, target_eol);
        let stage_dir = tempfile::Builder::new()
            .prefix("sshboss-ascii-up-")
            .rand_bytes(16)
            .tempdir()
            .map_err(|e| format!("Cannot create temporary ASCII staging directory: {e}"))?;
        let stage_file = stage_dir.path().join(if leaf.is_empty() { "payload" } else { &leaf });
        std::fs::write(&stage_file, &converted)
            .map_err(|e| format!("Cannot stage converted file: {e}"))?;
        match sshboss_platform::gui_os::stat_extended(local_src) {
            Ok(ext) => {
                apply_local_permissions(&stage_file, ext.mode);
                apply_local_file_times(&stage_file, ext.mtime_secs, ext.mtime_secs);
            }
            // The upload reads the mode and the time to carry from this staged
            // file, so a source that could not be read means the converted copy
            // goes up with the staging directory's own attributes and nobody says
            // so. Noted rather than refused: the bytes are still the ones the user
            // asked for, and failing the transfer over an unreadable mode would
            // cost more than the mode is worth.
            Err(error) => {
                let source = local_src.to_string_lossy().into_owned();
                sshboss_platform::terminal::note_unapplied_attribute_error(
                    &source,
                    "permissions and modification time",
                    &error,
                );
            }
        }
        let mut bin_flags = flags.clone();
        bin_flags.transfer_mode = TransferMode::Binary;
        bin_flags.delete_source = false;
        return upload_single_file(session, &stage_file, remote_dest, &bin_flags, logger, progress).await;
    }
    upload_single_file(session, local_src, remote_dest, flags, logger, progress).await
}

async fn upload_new_remote_tree(
    session: &dyn RemoteSession, local: &Path, remote: &str,
    flags: &TransferFlags, logger: &mut SessionLogger, progress: Option<&ProgressCallback>, depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) { return Err("Transfer cancelled.".to_string()); }
    let meta = std::fs::symlink_metadata(local).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.file_type().is_symlink() { return Err("Local directory changed or is a symlink.".to_string()); }
    match session.stat(remote).await.map_err(|e| e.to_string())? {
        Some(entry) if flags.merge_directories && entry.is_dir && !entry.is_symlink => {},
        Some(_) => return Err(format!("Directory destination '{remote}' already exists or is not a directory.")),
        None => session.mkdir(remote).await.map_err(|e| e.to_string())?,
    }
    let entries = std::fs::read_dir(local).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    for entry in entries {
        count += 1;
        if count > 100_000 { return Err("Directory entry limit exceeded.".to_string()); }
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().into_string().map_err(|_| "Non-UTF-8 file name is not supported.".to_string())?;
        safe_tree_name(&name)?;
        let from = entry.path();
        let to = join_remote_path(remote, &name);
        let meta = std::fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() { return Err("Refusing to transfer a local symlink.".to_string()); }
        let mtime_u64 = sshboss_platform::gui_os::stat_extended(&from)
            .map(|s| s.mtime_secs.max(0) as u64)
            .unwrap_or(0);
        if !flags.file_mask.is_empty()
            && !flags.file_mask.accepts(&name, meta.is_dir(), meta.len(), mtime_u64, &name)
        {
            continue;
        }
        if meta.is_dir() {
            Box::pin(upload_new_remote_tree(session, &from, &to, flags, logger, progress, depth + 1)).await?;
        } else if meta.is_file() {
            if flags.merge_directories {
                match session.stat(&to).await.map_err(|e| e.to_string())? {
                    Some(_) => return Err(format!("Cannot merge: destination '{to}' already exists.")),
                    None => {},
                }
            }
            upload_staged_or_binary_file(session, &from, &to, flags, logger, progress).await?;
        } else { return Err("Refusing to transfer a non-file.".to_string()); }
    }
    if flags.preserve_time && flags.preserve_time_dirs {
        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(local) {
            if ext.mtime_secs > 0 {
                let _ = session.set_mtime(remote, ext.mtime_secs).await;
            }
        }
    }
    Ok(())
}

fn task_supports_cancellation(job: &QueueJob) -> bool {
    match job {
        QueueJob::CapturedUpload { .. }
        | QueueJob::LocalCopyOrMove { .. }
        | QueueJob::StagedRemoteTransfer { .. }
        | QueueJob::KeepUpToDate { .. }
        | QueueJob::SyncRun { .. } => true,
        QueueJob::RemoteDownload { session, .. } => {
            matches!(session.scheme(), ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh | ProtocolScheme::Dav | ProtocolScheme::Davs | ProtocolScheme::Webdav | ProtocolScheme::Webdavs | ProtocolScheme::S3 | ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes)
        }
        QueueJob::RemoteUpload { session, .. } => {
            matches!(session.scheme(), ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh | ProtocolScheme::Dav | ProtocolScheme::Davs | ProtocolScheme::Webdav | ProtocolScheme::Webdavs | ProtocolScheme::S3 | ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes)
        }
        _ => false,
    }
}

#[derive(Clone)]
pub struct QueuedTransferTask {
    pub id: u64,
    pub tab_id: Option<u64>,
    pub direction: String,
    pub label: String,
    pub source: String,
    pub destination: String,
    pub status: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub error: Option<String>,
    // Once cleanup has started, even a surviving path may be partially removed.
    // Never retry the transfer from it; cleanup can be retried separately.
    pub cleanup_started: bool,
    pub cleanup_stage_removed: bool,
    pub cleanup_done: bool,
    pub cleanup_error: Option<String>,
    pub cancel_flag: Arc<AtomicBool>,
    pub job: QueueJob,
}

// Eligibility is a current-state hint, not permission to skip execution-time
// source/destination checks. Missing or unreadable owned staging is not reusable.
fn transfer_retry_blocked_reason(status: &str, cleanup_started: bool, staging: Option<&Path>) -> Option<&'static str> {
    if !matches!(status, "failed" | "cancelled") {
        Some("task_not_failed_or_cancelled")
    } else if cleanup_started {
        Some("cleanup_started")
    } else if staging.is_some_and(|path| !path.exists()) {
        Some("staging_unavailable")
    } else {
        None
    }
}

#[cfg(test)]
fn transfer_retryable(status: &str, cleanup_started: bool, staging: Option<&Path>) -> bool {
    transfer_retry_blocked_reason(status, cleanup_started, staging).is_none()
}

impl QueuedTransferTask {
    fn is_retryable(&self) -> bool {
        self.retry_blocked_reason().is_none()
    }

    fn retry_blocked_reason(&self) -> Option<&'static str> {
        let staging = match &self.job {
            QueueJob::RemoteUpload { cleanup_path: Some(path), .. } => Some(path.as_path()),
            _ => None,
        };
        let lifecycle = transfer_retry_blocked_reason(&self.status, self.cleanup_started, staging);
        if lifecycle.is_some() { return lifecycle; }
        if let QueueJob::CapturedUpload { operation, .. } = &self.job {
            // Busy/unknown state is never permission to repeat publication.
            return match operation.try_lock() {
                Ok(operation) if operation.state() == PublicationState::Prepared => None,
                _ => Some("captured_upload_requires_review"),
            };
        }
        None
    }

    pub fn as_json(&self) -> Value {
        // Compute once: do not probe owned staging twice per snapshot.
        let retry_blocked_reason = self.retry_blocked_reason();
        let progress = if self.status == "completed" {
            100.0
        } else if self.bytes_total > 0 {
            ((self.bytes_done as f64 / self.bytes_total as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let (local_path, remote_path) = if self.direction.starts_with("upload")
            || self.direction == "keepuptodate"
        {
            (&self.source, &self.destination)
        } else {
            (&self.destination, &self.source)
        };
        let detail = if !self.label.is_empty() {
            self.label.clone()
        } else if !self.source.is_empty() || !self.destination.is_empty() {
            format!("{} \u{2192} {}", self.source, self.destination)
        } else {
            self.direction.clone()
        };
        let publication_state = match &self.job {
            QueueJob::CapturedUpload { operation, .. } => Some(match operation.try_lock() {
                Ok(operation) => match operation.state() {
                    PublicationState::Prepared => "prepared",
                    PublicationState::Publishing => "publishing",
                    PublicationState::Published => "published",
                    PublicationState::Unknown => "unknown",
                    PublicationState::DestinationVerified => "destination_verified",
                },
                Err(_) => "busy",
            }),
            _ => None,
        };
        let delete_removed = match &self.job {
            QueueJob::RemoteTreeDelete { removed, .. } => Some(removed.load(Ordering::Relaxed)),
            _ => None,
        };
        json!({
            "upload_publication_state": publication_state,
            "delete_removed": delete_removed,
            "id": self.id,
            "tab_id": self.tab_id,
            "direction": self.direction,
            "label": self.label,
            "detail": detail,
            "source": self.source,
            "destination": self.destination,
            "local_path": local_path,
            "remote_path": remote_path,
            "status": match self.status.as_str() { "queued" => "Queued", "running" => "Running", "completed" => "Completed", "failed" => "Failed", "cancelled" => "Cancelled", other => other },
            "type": self.direction,
            "percent": progress,
            "bytes_done": self.bytes_done,
            "bytes_transferred": self.bytes_done,
            "bytes_total": self.bytes_total,
            "progress": progress,
            "speed_bps": self.speed_bps,
            "error": self.error,
            "cleanup_error": self.cleanup_error,
            "retryable": retry_blocked_reason.is_none(),
            "retry_blocked_reason": retry_blocked_reason,
        })
    }

    fn cleanup_staging(&mut self) {
        let path = match &self.job {
            QueueJob::RemoteUpload { cleanup_path: Some(path), .. } | QueueJob::CleanupOnly { path } => path.clone(),
            _ => return,
        };
        if self.cleanup_done { return; }
        self.cleanup_started = true;
        // Release the remote session when a failed/completed operation becomes
        // cleanup-only, especially before vault lock or configuration restore.
        self.job = QueueJob::CleanupOnly { path: path.clone() };
        self.cleanup_error = cleanup_staging_path(&path, &mut self.cleanup_stage_removed).err();
        self.cleanup_done = self.cleanup_error.is_none();
    }
}

fn cleanup_staging_path(path: &Path, stage_removed: &mut bool) -> Result<(), String> {
    cleanup_staging_path_with(path, stage_removed, remove_path_any, |parent| std::fs::remove_dir(parent))
}

// A drop directory can be shared by queued tasks. Only remove it if empty;
// never recursively remove a sibling task's staging data.
fn cleanup_staging_path_with(
    path: &Path,
    stage_removed: &mut bool,
    remove_stage: impl FnOnce(&Path) -> Result<(), String>,
    remove_dir: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<(), String> {
    if !*stage_removed {
        remove_stage(path).map_err(|e| format!("Cannot remove temporary upload staging '{}': {e}. Inspect the file before removing it manually.", path.display()))?;
        *stage_removed = true;
    }
    if let Some(parent) = path.parent().filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("drop-"))) {
        match remove_dir(parent) {
            Ok(()) => {},
            Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty) => {},
            Err(e) => return Err(format!("Cannot remove temporary upload staging directory '{}': {e}. Inspect it before removing it manually.", parent.display())),
        }
    }
    Ok(())

}

struct QueueState {
    next_id: u64,
    paused: bool,
    worker_started: bool,
    // True through post-task staging cleanup, even after status changes.
    worker_active: bool,
    tasks: Vec<QueuedTransferTask>,
    // Destination identity approved by an interactive conflict decision,
    // keyed by task id. The worker revalidates it at execution time: an
    // overwrite approval covers only the destination that was shown to the
    // user, never whatever happens to be there when the task runs.
    //
    // The binding lives as long as the task does, so a retry (which reuses the
    // task and its id) cannot outrun the approval it inherited. It is dropped
    // when the finished task is cleared.
    expected_destinations: std::collections::HashMap<u64, String>,
}

/// Canonical identity of a destination at the moment a conflict was shown:
/// size, modification time and kind. Compared again at decision time and at
/// execution time; any change invalidates the approval.
pub fn destination_identity(size: u64, mtime: i64, is_dir: bool) -> String {
    format!("{size}:{mtime}:{}", if is_dir { "dir" } else { "file" })
}

#[derive(Clone)]
pub struct QueueManager {
    inner: Arc<Mutex<QueueState>>,
    notify: Arc<Notify>,
    event_tx: broadcast::Sender<Value>,
    local_fs: Arc<dyn LocalFs>,
    xml_log_path: Arc<Mutex<Option<PathBuf>>>,
    xml_log_lock: Arc<Mutex<()>>,
    // Why the task logger's records were dropped, and the path they were meant
    // for. The queue has no user log of its own, so the service drains this when
    // it lists transfers and reports it the way it reports a direct GUI record.
    xml_log_failure: Arc<Mutex<Option<(PathBuf, String)>>>,
}

impl QueueManager {
    pub fn new(event_tx: broadcast::Sender<Value>, local_fs: Arc<dyn LocalFs>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(QueueState {
                next_id: 1,
                paused: false,
                worker_started: false,
                worker_active: false,
                tasks: Vec::new(),
                expected_destinations: std::collections::HashMap::new(),
            })),
            notify: Arc::new(Notify::new()),
            event_tx,
            local_fs,
            xml_log_path: Arc::new(Mutex::new(None)),
            xml_log_lock: Arc::new(Mutex::new(())),
            xml_log_failure: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_xml_log_path(&self, path: Option<PathBuf>) {
        if let Ok(mut guard) = self.xml_log_path.lock() {
            *guard = path;
        }
    }

    pub(crate) fn xml_log_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.xml_log_lock)
    }

    /// Keeps the reason a task's XML records could not be written.
    ///
    /// Only the first reason is kept, because the later ones are its
    /// consequences: once the header cannot be written nothing after it parses.
    /// A task logger is XML-only (`open_shared_xml` sets no text log), so the
    /// reason always names the action log.
    pub(crate) fn note_xml_log_failure(&self, reason: &str) {
        let Some(path) = self.xml_log_path.lock().ok().and_then(|g| g.clone()) else {
            return;
        };
        if let Ok(mut failure) = self.xml_log_failure.lock() {
            if failure.is_none() {
                *failure = Some((path, reason.to_string()));
            }
        }
    }

    /// Takes the pending reason, so it is reported once and not on every list.
    pub(crate) fn take_xml_log_failure(&self) -> Option<(PathBuf, String)> {
        self.xml_log_failure.lock().ok().and_then(|mut g| g.take())
    }

    pub(crate) fn open_task_logger(&self) -> SessionLogger {
        if let Ok(guard) = self.xml_log_path.lock() {
            if let Some(ref path) = *guard {
                return SessionLogger::open_shared_xml(path.clone(), self.xml_log_lock());
            }
        }
        SessionLogger::default()
    }

    fn ensure_worker_running(&self) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let should_spawn = {
            let mut g = self.inner.lock().expect("queue mutex");
            if g.worker_started {
                false
            } else {
                g.worker_started = true;
                true
            }
        };
        if should_spawn {
            let q = self.clone();
            handle.spawn(async move {
                q.worker_loop().await;
            });
        }
    }

    pub fn snapshot(&self) -> (Vec<Value>, bool) {
        let g = self.inner.lock().expect("queue mutex");
        let list = g.tasks.iter().map(QueuedTransferTask::as_json).collect();
        (list, g.paused)
    }

    /// Bind a queued overwrite to the destination identity the user approved.
    /// The worker refuses to overwrite anything else, even if the task is
    /// retried or the destination is replaced after the decision.
    pub fn expect_destination(&self, id: u64, identity: String) {
        if let Ok(mut g) = self.inner.lock() {
            g.expected_destinations.insert(id, identity);
        }
    }

    fn expected_destination(&self, id: u64) -> Option<String> {
        self.inner.lock().ok().and_then(|g| g.expected_destinations.get(&id).cloned())
    }

    /// Identity of a local destination (native path or granted folder), or
    /// `None` when it cannot be read as present.
    fn local_destination_identity(&self, path: &str) -> Option<String> {
        if crate::is_saf_path(path) {
            self.local_fs.stat(path).ok().map(|info| destination_identity(info.size, info.mtime, info.is_dir))
        } else {
            std::fs::symlink_metadata(path).ok().map(|meta| {
                let mtime = meta.modified().ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64).unwrap_or(0);
                destination_identity(meta.len(), mtime, meta.is_dir())
            })
        }
    }

    /// Execution-time revalidation of an approved overwrite. Returns the
    /// refusal when the destination is not the one that was approved.
    fn check_expected_local_destination(&self, task_id: u64, path: &str) -> Result<(), String> {
        let Some(expected) = self.expected_destination(task_id) else { return Ok(()) };
        match self.local_destination_identity(path) {
            Some(current) if current == expected => Ok(()),
            Some(_) => Err("Destination changed since overwrite was approved; refusing to overwrite.".to_string()),
            None => Err("Destination changed since overwrite was approved: it no longer exists.".to_string()),
        }
    }

    /// Fail closed if anything is queued, executing, or still cleaning up.
    /// A caller excluding enqueue/retry concurrently may use this to refuse
    /// configuration restore while background transfers can touch files.
    pub fn has_unfinished_work(&self) -> bool {
        self.inner.lock().map(|g| g.worker_active || g.tasks.iter().any(|task| matches!(task.status.as_str(), "queued" | "running"))).unwrap_or(true)
    }

    pub fn enqueue(
        &self,
        tab_id: Option<u64>,
        direction: &str,
        label: String,
        source: String,
        destination: String,
        bytes_total: u64,
        high_priority: bool,
        job: QueueJob,
    ) -> u64 {
        let id = {
            let mut g = self.inner.lock().expect("queue mutex");
            let id = g.next_id;
            g.next_id += 1;
            let task = QueuedTransferTask {
                id,
                tab_id,
                direction: direction.to_string(),
                label,
                source,
                destination,
                status: "queued".to_string(),
                bytes_done: 0,
                bytes_total,
                speed_bps: 0,
                error: None,
                cleanup_started: false,
                cleanup_stage_removed: false,
                cleanup_done: false,
                cleanup_error: None,
                cancel_flag: Arc::new(AtomicBool::new(false)),
                job,
            };
            if high_priority {
                let pos = g
                    .tasks
                    .iter()
                    .position(|t| t.status == "queued")
                    .unwrap_or(g.tasks.len());
                g.tasks.insert(pos, task);
            } else {
                g.tasks.push(task);
            }
            id
        };
        self.broadcast_snapshot();
        self.ensure_worker_running();
        self.notify.notify_waiters();
        id
    }

    pub fn pause(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.paused = true;
        }
        self.broadcast_snapshot();
    }

    pub fn resume(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.paused = false;
        }
        self.broadcast_snapshot();
        self.ensure_worker_running();
        self.notify.notify_waiters();
    }

    pub fn cancel(&self, id: u64) -> bool {
        let mut changed = false;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            if let Some(t) = g.tasks.iter_mut().find(|t| t.id == id) {
                if t.status == "queued" {
                    t.cancel_flag.store(true, Ordering::SeqCst);
                    t.status = "cancelled".to_string();
                    t.error = Some("Cancelled by user.".to_string());
                    // Serialize cleanup with retry, clear, and quiescence checks.
                    t.cleanup_staging();
                    changed = true;
                } else if t.status == "running" && task_supports_cancellation(&t.job) {
                    t.cancel_flag.store(true, Ordering::SeqCst);
                    changed = true;
                }
            }
        }
        if changed { self.broadcast_snapshot(); self.notify.notify_waiters(); }
        changed
    }

    pub fn cancel_for_tab(&self, tab_id: u64) {
        {
            let mut g = self.inner.lock().expect("queue mutex");
            for t in &mut g.tasks {
                if t.tab_id == Some(tab_id) && (t.status == "queued" || (t.status == "running" && task_supports_cancellation(&t.job))) {
                    t.cancel_flag.store(true, Ordering::SeqCst);
                    if t.status == "queued" {
                        t.status = "cancelled".to_string();
                        t.error = Some("Tab closed.".to_string());
                        t.cleanup_staging();
                    }
                }
            }
        }
        self.broadcast_snapshot();
        self.notify.notify_waiters();
    }

    pub fn retry(&self, id: u64) -> bool {
        let mut ok = false;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            if let Some(t) = g.tasks.iter_mut().find(|t| t.id == id) {
                if t.is_retryable() {
                    t.status = "queued".to_string();
                    t.bytes_done = 0;
                    t.speed_bps = 0;
                    t.error = None;
                    t.cancel_flag = Arc::new(AtomicBool::new(false));
                    if let QueueJob::RemoteTreeDelete { removed, .. } = &t.job {
                        removed.store(0, Ordering::SeqCst);
                    }
                    ok = true;
                }
            }
        }
        if ok {
            self.broadcast_snapshot();
            self.ensure_worker_running();
            self.notify.notify_waiters();
        }
        ok
    }

    pub fn retry_all_failed(&self) -> usize {
        let mut count = 0usize;
        {
            let mut g = self.inner.lock().expect("queue mutex");
            for t in &mut g.tasks {
                if t.is_retryable() {
                    t.status = "queued".to_string();
                    t.bytes_done = 0;
                    t.speed_bps = 0;
                    t.error = None;
                    t.cancel_flag = Arc::new(AtomicBool::new(false));
                    count += 1;
                }
            }
        }
        if count > 0 {
            self.broadcast_snapshot();
            self.ensure_worker_running();
            self.notify.notify_waiters();
        }
        count
    }

    pub fn prioritize(&self, id: u64, action: &str) -> bool {
        let mut g = self.inner.lock().expect("queue mutex");
        let Some(idx) = g
            .tasks
            .iter()
            .position(|t| t.id == id && t.status == "queued")
        else {
            return false;
        };
        let queued_indices: Vec<usize> = g
            .tasks
            .iter()
            .enumerate()
            .filter_map(|(i, t)| (t.status == "queued").then_some(i))
            .collect();
        let Some(qpos) = queued_indices.iter().position(|&i| i == idx) else {
            return false;
        };
        match action {
            "top" => {
                let first = queued_indices[0];
                if idx != first {
                    let item = g.tasks.remove(idx);
                    g.tasks.insert(first, item);
                }
            }
            "bottom" => {
                let last = *queued_indices.last().unwrap_or(&idx);
                if idx != last {
                    let item = g.tasks.remove(idx);
                    g.tasks.insert(last, item);
                }
            }
            "up" => {
                if qpos > 0 {
                    let prev_idx = queued_indices[qpos - 1];
                    g.tasks.swap(idx, prev_idx);
                }
            }
            "down" => {
                if qpos + 1 < queued_indices.len() {
                    let next_idx = queued_indices[qpos + 1];
                    g.tasks.swap(idx, next_idx);
                }
            }
            _ => return false,
        }
        drop(g);
        self.broadcast_snapshot();
        true
    }

    /// Retry staging cleanup, keeping failed rows and their diagnostics visible.
    /// Do not race a retry or worker cleanup while inspecting/removing staging.
    pub fn clear_finished(&self) -> Vec<String> {
        let mut failures = Vec::new();
        {
            let mut g = self.inner.lock().expect("queue mutex");
            let finished: Vec<u64> = g.tasks.iter()
                .filter(|t| matches!(t.status.as_str(), "completed" | "failed" | "cancelled"))
                .map(|t| t.id).collect();
            g.tasks.retain_mut(|t| {
                if !matches!(t.status.as_str(), "completed" | "failed" | "cancelled") { return true; }
                t.cleanup_staging();
                if let Some(error) = &t.cleanup_error {
                    failures.push(format!("Task {}: {error}", t.id));
                    true
                } else { false }
            });
            for id in finished { g.expected_destinations.remove(&id); }
        }
        self.broadcast_snapshot();
        failures
    }

    /// Builds and sends a transfer-progress event, if anybody is listening.
    ///
    /// In this distribution nobody is: the sender this queue was constructed with
    /// had its receiver dropped in the same expression, so the guard is always
    /// false and the snapshot is never built. The page polls `/api/transfers`
    /// instead. The guard stays because it is what keeps a real listener cheap
    /// rather than making every task tick serialize the whole queue for nobody.
    fn broadcast_snapshot(&self) {
        if self.event_tx.receiver_count() > 0 {
            let (transfers, paused) = self.snapshot();
            let _ = self.event_tx.send(json!({
                "type": "transfers",
                "transfers": transfers,
                "paused": paused,
            }));
        }
    }

    async fn worker_loop(&self) {
        loop {
            let next_task = {
                let mut g = self.inner.lock().expect("queue mutex");
                let task = if g.paused {
                    None
                } else if let Some(t) = g.tasks.iter_mut().find(|t| t.status == "queued") {
                    t.status = "running".to_string();
                    t.error = None;
                    Some(t.clone())
                } else {
                    None
                };
                if task.is_some() { g.worker_active = true; }
                task
            };

            let Some(task) = next_task else {
                self.notify.notified().await;
                continue;
            };
            self.broadcast_snapshot();

            let result = self.execute_task(&task).await;
            let cancelled = task.cancel_flag.load(Ordering::SeqCst);

            {
                let mut g = self.inner.lock().expect("queue mutex");
                let mut clean = false;
                if let Some(t) = g.tasks.iter_mut().find(|t| t.id == task.id) {
                    let must_report_failure = result.as_ref().is_err_and(|e| failure_requires_attention(e));
                    if cancelled && result.is_err() && !must_report_failure {
                        t.status = "cancelled".to_string();
                        t.error = Some(cancellation_message(&task.job, result.as_ref().err().map(String::as_str).unwrap_or("")));
                        clean = true;
                    } else {
                        match result {
                            Ok(()) => {
                                t.status = "completed".to_string();
                                if t.bytes_total > 0 {
                                    t.bytes_done = t.bytes_total;
                                }
                                clean = true;
                            }
                            Err(err) => {
                                t.status = "failed".to_string();
                                t.error = Some(if matches!(task.job, QueueJob::RemoteUpload { .. }) {
                                    format!("{err} The remote upload may have partly or fully succeeded; inspect the destination and any temporary files before retrying.")
                                } else { err });
                            }
                        }
                    }
                    t.speed_bps = 0;
                    if clean { t.cleanup_staging(); }
                }
                g.worker_active = false;
            }
            self.broadcast_snapshot();
        }
    }

    fn make_progress_cb(&self, task_id: u64, cancel_flag: Arc<AtomicBool>) -> Arc<dyn Fn(u64, u64) + Send + Sync> {
        let inner = Arc::clone(&self.inner);
        let event_tx = self.event_tx.clone();
        let started = Instant::now();
        let last_emit = Mutex::new(Instant::now() - Duration::from_secs(1));
        Arc::new(move |done: u64, total: u64| {
            if cancel_flag.load(Ordering::SeqCst) {
                return;
            }
            loop {
                let paused = inner.lock().map(|g| g.paused).unwrap_or(false);
                if !paused {
                    break;
                }
                if cancel_flag.load(Ordering::SeqCst) {
                    return;
                }
                match tokio::runtime::Handle::try_current() {
                    Ok(handle)
                        if handle.runtime_flavor()
                            == tokio::runtime::RuntimeFlavor::MultiThread =>
                    {
                        tokio::task::block_in_place(|| {
                            std::thread::sleep(Duration::from_millis(40))
                        });
                    }
                    _ => std::thread::sleep(Duration::from_millis(40)),
                }
            }
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let speed = (done as f64 / elapsed) as u64;
            if let Ok(mut g) = inner.lock() {
                if let Some(t) = g.tasks.iter_mut().find(|t| t.id == task_id) {
                    t.bytes_done = done;
                    if total > 0 {
                        t.bytes_total = total;
                    }
                    t.speed_bps = speed;
                }
            }
            if let Ok(mut le) = last_emit.lock() {
                if le.elapsed() >= Duration::from_millis(120) {
                    *le = Instant::now();
                    if event_tx.receiver_count() > 0 {
                        if let Ok(g) = inner.lock() {
                            let list: Vec<Value> =
                                g.tasks.iter().map(QueuedTransferTask::as_json).collect();
                            let _ = event_tx.send(json!({
                                "type": "transfers",
                                "transfers": list,
                                "paused": g.paused,
                            }));
                        }
                    }
                }
            }
        })
    }

    async fn execute_task(&self, task: &QueuedTransferTask) -> Result<(), String> {
        if task.cancel_flag.load(Ordering::SeqCst) {
            return Err("Cancelled by user.".to_string());
        }
        // A pause holds the next item, but a single transfer cannot be frozen
        // midway; saying so is better than a row that reports running while
        // nothing moves. The watcher is a queue item like any other, so this
        // guard is what lets the page pause it without a special case here.
        if matches!(task.job, QueueJob::KeepUpToDate { .. }) {
            while !task.cancel_flag.load(Ordering::SeqCst) {
                let paused = self.inner.lock().map(|g| g.paused).unwrap_or(false);
                if !paused {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            if task.cancel_flag.load(Ordering::SeqCst) {
                return Err("Cancelled by user.".to_string());
            }
        }
        let progress = self.make_progress_cb(task.id, Arc::clone(&task.cancel_flag));
        let mut logger = self.open_task_logger();

        let result = match &task.job {
            QueueJob::CleanupOnly { .. } => Err("Cleanup-only queue entries cannot be executed.".into()),
            QueueJob::RemoteTreeDelete { session, path, removed } => {
                removed.store(0, Ordering::SeqCst);
                delete_remote_tree(session.as_ref(), path, 0, removed.as_ref())
                    .await
                    .map_err(|error| {
                        // The walk is depth-first and stops at the first failure,
                        // so what is left is exactly what a retry deletes.
                        format!(
                            "Deleting '{path}' stopped with {} entries already deleted; the \
                             tree may be partially deleted. {error} Entries after the failed \
                             one were not attempted; retrying continues where this pass \
                             stopped.",
                            removed.load(Ordering::SeqCst))
                    })
            }
            QueueJob::CapturedUpload { session, target, operation } => {
                let mut operation = operation.lock().await;
                if task.cancel_flag.load(Ordering::SeqCst) {
                    return Err("Cancelled by user.".into());
                }
                // Dropping an in-flight publication future does not roll back a
                // request. Persist Unknown after cancellation, retaining bytes.
                let outcome = {
                    let publication = operation.publish_create_only(target, session.as_ref());
                    tokio::pin!(publication);
                    loop {
                        tokio::select! {
                            result = &mut publication => break Some(result),
                            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                                if task.cancel_flag.load(Ordering::SeqCst) { break None; }
                            }
                        }
                    }
                };
                match outcome {
                    Some(Ok(_)) => Ok(()),
                    Some(Err(error)) => Err(format!("Captured upload incomplete: {error}")),
                    None => {
                        let saved = if operation.state() == PublicationState::Publishing {
                            operation.finish_publication(false)
                        } else { Ok(()) };
                        Err(format!("Captured upload incomplete: cancelled; destination may exist. Capture retained for inspection.{}",
                            saved.err().map(|e| format!(" State persistence failed: {e}")).unwrap_or_default()))
                    }
                }
            },
            QueueJob::RemoteDownload {
                session,
                remote_path,
                local_dest,
                allow_overwrite,
                delete_source,
                flags,
            } => {
                if *delete_source && crate::is_saf_path(&local_dest.to_string_lossy()) {
                    return Err(crate::GRANTED_FOLDER_MOVE_UNSUPPORTED.to_string());
                }
                let entry = if let Some(ref vid) = flags.version_id {
                    session
                        .s3_stat_version(remote_path, vid)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("Remote item '{remote_path}' (version '{vid}') does not exist."))?
                } else {
                    session
                        .stat(remote_path)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("Remote item '{remote_path}' does not exist."))?
                };
                self.check_expected_local_destination(task.id, &local_dest.to_string_lossy())?;
                let saf_dest = crate::is_saf_path(&local_dest.to_string_lossy());
                if saf_dest {
                    // Permissive on a refused stat, and it has to stay that way:
                    // the granted-folder bridge reports a document that is not
                    // there and one it cannot read as the same error - every
                    // `MobileBridge::call` failure arrives as
                    // `PlatformError::Unsupported` - so refusing here would fail
                    // the first download into every folder that has nothing in it
                    // yet. The no-replace half of this decision is made again at
                    // publication, where `publish_staged_file_to_saf` refuses an
                    // existing destination; that check has the same blind spot and
                    // says so.
                    if let Ok(info) = self.local_fs.stat(&local_dest.to_string_lossy()) {
                        let allowed_dir = entry.is_dir && flags.merge_directories && info.is_dir && !info.is_symlink;
                        let allowed_file = !entry.is_dir && (*allow_overwrite || flags.append) && !info.is_dir && !info.is_symlink;
                        if !allowed_dir && !allowed_file { return Err("Destination changed or merge/overwrite was not approved.".to_string()); }
                    }
                } else {
                    // An OS path does tell "not there" apart from "could not
                    // look", so this side refuses. What the check decides is
                    // whether the write may replace what is already there, and
                    // whether it may write through a symlink somebody put there
                    // after the task was queued.
                    match std::fs::symlink_metadata(local_dest) {
                        Ok(meta) => {
                            let allowed_dir = entry.is_dir && flags.merge_directories && meta.is_dir() && !meta.file_type().is_symlink();
                            let allowed_file = !entry.is_dir && (*allow_overwrite || flags.append) && meta.is_file() && !meta.file_type().is_symlink();
                            if !allowed_dir && !allowed_file { return Err("Destination changed or merge/overwrite was not approved.".to_string()); }
                        }
                        // No destination yet, which is the ordinary case: this
                        // download is what creates it.
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => {
                            return Err(format!(
                                "Cannot check whether the destination '{}' changed: {error}",
                                local_dest.display()));
                        }
                    }
                }
                let mut f = flags.clone();
                // Moves delete separately with source verification, only after
                // local publication has succeeded.
                f.delete_source = false;
                f.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                f.no_clobber = !*allow_overwrite && !f.append;
                f.cleanup_download_stage = !f.append && !f.resume;
                if entry.is_dir {
                    if *delete_source { return Err("Directory downloads cannot delete the remote source.".to_string()); }
                    f.no_clobber = true;
                    f.cleanup_download_stage = true;
                    let mut stage_flags = f.clone(); stage_flags.merge_directories = false;
                    if saf_dest {
                        let stage = tempfile::Builder::new().prefix("sshboss-saf-download-").rand_bytes(16).tempdir()
                            .map_err(|e| format!("Cannot create download staging directory: {e}"))?;
                        let staged_tree = stage.path().join("contents");
                        download_staged_remote_tree(session.as_ref(), remote_path, &staged_tree, &stage_flags, &mut logger, Some(&*progress), 0).await?;
                        if task.cancel_flag.load(Ordering::SeqCst) { return Err("Transfer cancelled before publication.".to_string()); }
                        let fs = self.local_fs.clone();
                        let dest = local_dest.to_string_lossy().into_owned();
                        let merge = f.merge_directories;
                        let cancel = Arc::clone(&task.cancel_flag);
                        let published = tokio::task::spawn_blocking(move || {
                            publish_staged_tree_to_saf(fs.as_ref(), &staged_tree, &dest, merge, &cancel)
                        })
                        .await
                        .map_err(|e| format!("Local worker panicked: {e}"))?;
                        published?;
                    } else {
                        let parent = local_dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
                        let stage = tempfile::Builder::new().prefix(".sshboss-tree-").rand_bytes(16).tempdir_in(parent)
                            .map_err(|e| format!("Cannot create temporary directory in '{}': {e}", parent.display()))?;
                        let staged_tree = stage.path().join("contents");
                        download_staged_remote_tree(session.as_ref(), remote_path, &staged_tree, &stage_flags, &mut logger, Some(&*progress), 0).await?;
                        if task.cancel_flag.load(Ordering::SeqCst) { return Err("Transfer cancelled before publication.".to_string()); }
                        if f.merge_directories {
                            merge_staged_local_tree(
                                &staged_tree,
                                local_dest,
                                f.preserve_time && f.preserve_time_dirs,
                                &task.cancel_flag,
                                0,
                            )?;
                        } else {
                            sshboss_platform::gui_os::rename_no_replace(&staged_tree, local_dest)
                                .map_err(|e| format!("Cannot publish downloaded directory '{}': {e}", local_dest.display()))?;
                        }
                    }
                } else {
                    if entry.is_symlink { return Err(crate::REMOTE_SYMLINK_TRANSFER_REFUSED.to_string()); }
                    let leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
                    let ascii_conv = wants_ascii_conversion(f.transfer_mode, leaf);
                    let transferred = if saf_dest {
                        if f.resume || f.append { return Err(crate::VERIFIED_RESUME_OR_APPEND_UNSUPPORTED_FOR_GRANTED_FOLDERS.to_string()); }
                        if f.newer_only {
                            // Permissive on a refused read, and it stays that way
                            // for the reason `destination_state`'s granted-folder
                            // arm gives: the bridge answers a document that is not
                            // there and one it cannot read identically, so refusing
                            // here would fail the first download into every folder
                            // that has nothing in it yet. The three OS-path sites
                            // beside this one do refuse, through
                            // `newer_only_decision`.
                            if let Ok(existing) = self.local_fs.stat(&local_dest.to_string_lossy()) {
                                if !existing.is_dir && entry.mtime > 0 && existing.mtime >= entry.mtime {
                                    return Ok(());
                                }
                            }
                        }
                        let stage = tempfile::Builder::new().prefix("sshboss-saf-download-").rand_bytes(16).tempdir()
                            .map_err(|e| format!("Cannot create download staging directory: {e}"))?;
                        let staged_file = stage.path().join("contents");
                        let mut sf = f.clone();
                        sf.transfer_mode = TransferMode::Binary;
                        let transferred = download_single_file(session.as_ref(), remote_path, Some(&entry), &staged_file, &sf, &mut logger, Some(&*progress)).await?;
                        if transferred {
                            if ascii_conv {
                                let raw = std::fs::read(&staged_file).map_err(|e| e.to_string())?;
                                let converted = convert_eol_bytes(&raw, f.eol_override.unwrap_or_else(EolStyle::local_native));
                                std::fs::write(&staged_file, &converted).map_err(|e| e.to_string())?;
                            }
                            let fs = self.local_fs.clone();
                            let dest = local_dest.to_string_lossy().into_owned();
                            let no_replace = !*allow_overwrite;
                            let cancel = Arc::clone(&task.cancel_flag);
                            let published = tokio::task::spawn_blocking(move || {
                                publish_staged_file_to_saf(fs.as_ref(), &staged_file, &dest, no_replace, &cancel)
                            })
                            .await
                            .map_err(|e| format!("Local worker panicked: {e}"))?;
                            published?;
                        }
                        transferred
                    } else if f.resume {
                        if !f.file_mask.is_empty()
                            && !f.file_mask.accepts(leaf, false, entry.size, entry.mtime.max(0) as u64, leaf)
                        {
                            false
                        } else {
                            sshboss_engine::transfer::download_verified_resume(session.as_ref(), remote_path, &entry, local_dest, &f, &mut logger, Some(&*progress)).await?;
                            true
                        }
                    } else if ascii_conv && !f.append {
                        let parent = local_dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
                        std::fs::create_dir_all(parent).map_err(|e| format!("Cannot create local directory '{}': {e}", parent.display()))?;
                        let stage_dir = tempfile::Builder::new().prefix(".sshboss-ascii-dl-").rand_bytes(16).tempdir_in(parent)
                            .map_err(|e| format!("Cannot create temporary download directory: {e}"))?;
                        let staged_raw = stage_dir.path().join("raw");
                        let mut sf = f.clone();
                        sf.transfer_mode = TransferMode::Binary;
                        sf.no_clobber = true;
                        sf.cleanup_download_stage = true;
                        if sf.newer_only {
                            let local_stat = sshboss_platform::gui_os::stat_extended(local_dest);
                            match newer_only_decision(
                                newer_only_entry_side(&entry),
                                newer_only_local_destination(&local_stat),
                            ) {
                                NewerCheck::Transfer => {}
                                NewerCheck::Skip => return Ok(()),
                                NewerCheck::Refuse(reason) => {
                                    return Err(unchecked_newer_only(leaf, &reason));
                                }
                            }
                        }
                        let staged_ok = download_single_file(session.as_ref(), remote_path, Some(&entry), &staged_raw, &sf, &mut logger, Some(&*progress)).await?;
                        if staged_ok {
                            let raw = std::fs::read(&staged_raw).map_err(|e| format!("Cannot read staged download: {e}"))?;
                            let converted = convert_eol_bytes(&raw, f.eol_override.unwrap_or_else(EolStyle::local_native));
                            let staged_conv = stage_dir.path().join("converted");
                            std::fs::write(&staged_conv, &converted).map_err(|e| format!("Cannot write converted download: {e}"))?;
                            apply_local_flags_attrs(&staged_conv, &entry, &f);
                            if task.cancel_flag.load(Ordering::SeqCst) {
                                return Err("Transfer cancelled before publication.".to_string());
                            }
                            if f.no_clobber {
                                sshboss_platform::publish_no_replace(&staged_conv, local_dest).map_err(|e| format!("Cannot publish downloaded file '{}': {e}", local_dest.display()))?;
                            } else {
                                std::fs::rename(&staged_conv, local_dest).map_err(|e| format!("Cannot replace local file '{}': {e}", local_dest.display()))?;
                            }
                        }
                        staged_ok
                    } else {
                        download_single_file(session.as_ref(), remote_path, Some(&entry), local_dest, &f, &mut logger, Some(&*progress)).await?
                    };
                    if *delete_source && transferred {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: local file was published, but cancellation left the remote source intact.".to_string());
                        }
                        let supports_if_match = matches!(
                            session.scheme(),
                            ProtocolScheme::S3
                                | ProtocolScheme::Dav
                                | ProtocolScheme::Davs
                                | ProtocolScheme::Webdav
                                | ProtocolScheme::Webdavs
                        );
                        if let Some(etag) = f.source_etag.as_deref().filter(|_| supports_if_match) {
                            session.remove_if_match(remote_path, etag).await.map_err(|e| format!("Move incomplete: local file was published, but remote source deletion could not be confirmed; the source may or may not exist: {e}"))?;
                        } else {
                            let after = session.stat(remote_path).await.map_err(|e| format!("Move incomplete: local file was published, but remote source could not be verified before deletion: {e}"))?
                                .ok_or_else(|| "Move incomplete: local file was published, and remote source disappeared before deletion.".to_string())?;
                            if after.is_dir || after.is_symlink || after.size != entry.size || after.mtime != entry.mtime {
                                return Err("Move incomplete: local file was published, but remote source changed during transfer and was kept intact.".to_string());
                            }
                            session.remove_file(remote_path).await.map_err(|e| format!("Move incomplete: local file was published, but remote source deletion failed: {e}"))?;
                        }
                    }
                }
                Ok(())
            }
            QueueJob::RemoteUpload {
                session,
                local_src,
                remote_dest,
                allow_overwrite,
                delete_source,
                flags,
                ..
            } => {
                let orig_local_src = local_src.clone();
                let saf_source = crate::is_saf_path(&orig_local_src.to_string_lossy());
                // A provider URI has no stable conditional-delete primitive.
                // Refuse before staging or publishing rather than delete a
                // document that may have changed during upload.
                if saf_source && *delete_source {
                    return Err(crate::GRANTED_FOLDER_TO_REMOTE_MOVE_UNSUPPORTED.to_string());
                }
                if let Some(expected) = self.expected_destination(task.id) {
                    let current = match session.stat(remote_dest).await.map_err(|e| e.to_string())? {
                        Some(entry) => destination_identity(entry.size, entry.mtime, entry.is_dir),
                        None => return Err("Destination changed since overwrite was approved: it no longer exists.".to_string()),
                    };
                    if current != expected {
                        return Err("Destination changed since overwrite was approved; refusing to overwrite.".to_string());
                    }
                }
                let upload_stage = if saf_source {
                    let fs = self.local_fs.clone();
                    let uri = orig_local_src.to_string_lossy().into_owned();
                    let cancel = Arc::clone(&task.cancel_flag);
                    let staged = tokio::task::spawn_blocking(move || {
                        stage_saf_upload_source(fs.as_ref(), &uri, &cancel)
                    })
                    .await
                    .map_err(|e| format!("Local worker panicked: {e}"))?;
                    Some(staged?)
                } else {
                    None
                };
                let local_src: &Path = upload_stage.as_ref().map(|stage| stage.root.as_path()).unwrap_or(local_src);
                let source_meta = std::fs::symlink_metadata(local_src).map_err(|e| format!("Cannot inspect local source '{}': {e}", local_src.display()))?;
                if let Some(entry) = session.stat(remote_dest).await.map_err(|e| e.to_string())? {
                    let allowed_dir = source_meta.is_dir() && !source_meta.file_type().is_symlink() && flags.merge_directories && entry.is_dir && !entry.is_symlink;
                    let allowed_file = source_meta.is_file() && (*allow_overwrite || flags.append) && !entry.is_dir && !entry.is_symlink;
                    if !allowed_dir && !allowed_file { return Err("Destination changed or merge/overwrite was not approved.".to_string()); }
                }
                if !flags.ftp_risky_publish && !flags.append {
                    if let Some(stage) = sshboss_engine::transfer::remote_stage_path(remote_dest, None) {
                        if session.stat(&stage).await.map_err(|e| e.to_string())?.is_some() {
                            return Err(format!("A partial file already exists at '{stage}'; remove it before retrying."));
                        }
                    }
                }
                let meta = source_meta;
                let mut f = flags.clone();
                f.delete_source = false;
                f.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                f.no_clobber = !*allow_overwrite && !f.append && !f.ftp_risky_publish;
                if *allow_overwrite && !f.append && matches!(session.scheme(), ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh) {
                    f.sftp_risky_publish = true;
                    f.no_clobber = false;
                }
                if meta.is_dir() {
                    if *delete_source { return Err("Directory uploads cannot delete the local source.".to_string()); }
                    f.no_clobber = !f.ftp_risky_publish;
                    f.sftp_risky_publish = false;
                    upload_new_remote_tree(session.as_ref(), local_src, remote_dest, &f, &mut logger, Some(&*progress), 0).await
                        .map_err(|e| format!("Upload failed; a partial remote tree may remain: {e}"))?;
                } else {
                    if meta.file_type().is_symlink() || !meta.is_file() { return Err("Refusing to transfer a symlink or non-file.".to_string()); }
                    let transferred = upload_staged_or_binary_file(
                        session.as_ref(),
                        local_src,
                        remote_dest,
                        &f,
                        &mut logger,
                        Some(&*progress),
                    )
                    .await.map_err(|e| format!("Upload failed; a partial or completed remote destination or temporary file may remain: {e}"))?;
                    if *delete_source && transferred {
                        if task.cancel_flag.load(Ordering::SeqCst) {
                            return Err("Move incomplete: destination was uploaded, but cancellation left the local source intact.".to_string());
                        }
                        ensure_move_source_unchanged(&orig_local_src, &meta)?;
                        std::fs::remove_file(&orig_local_src)
                            .map_err(|e| format!("Move incomplete: destination was uploaded, but local source could not be removed: {e}"))?;
                    }
                }
                Ok(())
            }
            QueueJob::LocalCopyOrMove {
                source,
                target,
                move_item,
                policy,
                flags,
            } => {
                self.check_expected_local_destination(task.id, &target.to_string_lossy())?;
                let mv = *move_item;
                let pol = *policy;
                let local_flags = flags.clone();
                let cancel = Arc::clone(&task.cancel_flag);
                let prog = progress.clone();
                if crate::is_saf_path(&source.to_string_lossy()) || crate::is_saf_path(&target.to_string_lossy()) {
                    let fs = self.local_fs.clone();
                    let src = source.to_string_lossy().into_owned();
                    let dst = target.to_string_lossy().into_owned();
                    tokio::task::spawn_blocking(move || {
                        execute_local_item_fs(fs.as_ref(), &src, &dst, mv, pol, &cancel, &*prog)
                    })
                    .await
                    .map_err(|e| format!("Local worker panicked: {e}"))?
                } else {
                    let src = source.clone();
                    let dst = target.clone();
                    tokio::task::spawn_blocking(move || {
                        execute_local_item_with_flags(&src, &dst, mv, pol, &local_flags, &cancel, &*prog)
                    })
                    .await
                    .map_err(|e| format!("Local worker panicked: {e}"))?
                }
            }
            QueueJob::StagedRemoteTransfer { source_session, target_session, source, target, etag, source_entry, move_item, target_ftp_risky_publish } => {
                let stage = tempfile::Builder::new().prefix("sshboss-cross-move-").rand_bytes(16).tempdir()
                    .map_err(|e| format!("Cannot create local move staging directory: {e}"))?;
                let payload = stage.path().join("payload");
                let mut download_flags = TransferFlags::default();
                download_flags.no_clobber = true;
                download_flags.cleanup_download_stage = true;
                download_flags.resume_support = sshboss_engine::presets::ResumeSupportMode::On;
                download_flags.source_etag = etag.clone();
                download_flags.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                if source_entry.is_dir {
                    if *move_item {
                        return Err("Cross-server directory moves are unsupported.".to_string());
                    }
                    download_staged_remote_tree(source_session.as_ref(), source, &payload, &download_flags, &mut logger, Some(&*progress), 0).await?;
                    if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled before upload; source remains.".to_string()); }
                    let mut flags = TransferFlags::default();
                    flags.ftp_risky_publish = *target_ftp_risky_publish;
                    flags.no_clobber = !*target_ftp_risky_publish;
                    flags.preserve_time = false;
                    flags.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                    upload_new_remote_tree(target_session.as_ref(), &payload, target, &flags, &mut logger, Some(&*progress), 0).await
                        .map_err(|e| format!("Copy failed; source remains and a partial remote tree may remain: {e}"))?;
                    return Ok(());
                }
                download_single_file(source_session.as_ref(), source, Some(source_entry), &payload, &download_flags, &mut logger, Some(&*progress)).await?;
                let staged_len = std::fs::metadata(&payload).map_err(|e| format!("Cannot inspect staged move: {e}"))?.len();
                if staged_len != source_entry.size { return Err("Source length changed during conditional download; source remains.".to_string()); }
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled before upload; source remains.".to_string()); }
                let mut upload_flags = TransferFlags::default();
                upload_flags.ftp_risky_publish = *target_ftp_risky_publish;
                upload_flags.no_clobber = !*target_ftp_risky_publish;
                upload_flags.preserve_time = false;
                upload_flags.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                upload_single_file(target_session.as_ref(), &payload, target, &upload_flags, &mut logger, Some(&*progress)).await
                    .map_err(|e| if *move_item { format!("Move incomplete: source remains; destination may contain a partial or completed file: {e}") } else { format!("Copy failed; source remains and destination may contain a partial or completed file: {e}") })?;
                if !*move_item { return Ok(()); }
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Move incomplete: destination was uploaded; cancellation left the source in place.".to_string()); }
                if let Some(etag) = etag.as_deref() {
                    source_session.remove_if_match(source, etag).await
                        .map_err(|e| format!("Move incomplete: destination was uploaded; source deletion was not confirmed and the source may or may not remain: {e}"))?;
                } else {
                    let after = source_session.stat(source).await
                        .map_err(|e| format!("Move incomplete: destination was uploaded; source could not be verified before deletion: {e}"))?
                        .ok_or_else(|| "Move incomplete: destination was uploaded; source disappeared before deletion.".to_string())?;
                    if after.is_dir || after.is_symlink || after.size != source_entry.size || after.mtime != source_entry.mtime {
                        return Err("Move incomplete: destination was uploaded, but source changed during transfer and was kept intact.".to_string());
                    }
                    source_session.remove_file(source).await
                        .map_err(|e| format!("Move incomplete: destination was uploaded; source deletion failed: {e}"))?;
                }
                Ok(())
            }
            QueueJob::DavMove { session, source, target, etag, is_dir } => {
                if task.cancel_flag.load(Ordering::SeqCst) { return Err("Cancelled by user.".to_string()); }
                session.dav_move_if_match(source, target, etag, *is_dir).await
                    .map_err(|e| format!("Move incomplete: {e}"))?;
                Ok(())
            }
            QueueJob::RemoteToRemote {
                src_session,
                dst_session,
                same_endpoint,
                src_path,
                dst_path,
                move_item,
                staging_root,
            } => {
                execute_remote_to_remote(
                    src_session.as_ref(),
                    dst_session.as_ref(),
                    *same_endpoint,
                    src_path,
                    dst_path,
                    *move_item,
                    staging_root,
                    &*progress,
                )
                .await
            }
            QueueJob::SyncRun {
                session,
                vault,
                config_dir,
                host_key,
                local_root,
                remote_root,
                opts,
                excluded_paths,
            } => {
                let state_key = SyncState::make_key(
                    host_key,
                    &local_root.to_string_lossy(),
                    remote_root,
                );
                let state_file = SyncState::state_path(config_dir, &state_key);
                let mut state = SyncState::load_with_vault(&state_file, vault.as_ref())?;
                // A granted root plans and applies through `LocalFs`; a
                // plain root keeps the direct path, byte for byte as before.
                let saf_fs = if crate::is_saf_path(&local_root.to_string_lossy()) {
                    Some(self.local_fs.as_ref())
                } else {
                    None
                };
                let mut run_opts = opts.clone();
                run_opts.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                let planned_items = plan_synchronization(
                    session.as_ref(),
                    local_root,
                    remote_root,
                    &run_opts,
                    &state,
                    saf_fs,
                )
                .await?;
                let items = filter_excluded_sync_items(planned_items, excluded_paths);
                if let Err(err) = apply_sync_plan(
                    session.as_ref(),
                    local_root,
                    remote_root,
                    &items,
                    &run_opts,
                    &mut state,
                    &mut logger,
                    saf_fs,
                )
                .await
                {
                    return Err(sync_apply_failure(&err, state.save_with_vault(&state_file, vault.as_ref())));
                }
                state.save_with_vault(&state_file, vault.as_ref()).map_err(|error| format!("Synchronization file operations completed, but the baseline could not be saved: {error}"))?;
                Ok(())
            }
            QueueJob::KeepUpToDate {
                session,
                local_root,
                remote_root,
                opts,
            } => {
                let saf_fs = if crate::is_saf_path(&local_root.to_string_lossy()) {
                    Some(self.local_fs.as_ref())
                } else {
                    None
                };
                let mut run_opts = opts.clone();
                run_opts.cancel_flag = Some(Arc::clone(&task.cancel_flag));
                run_opts.install_signal_handlers = false;
                let result = run_keep_up_to_date(
                    session.as_ref(),
                    local_root,
                    remote_root,
                    saf_fs,
                    &run_opts,
                    &mut logger,
                    |_| {},
                )
                .await;
                if is_interrupted() {
                    clear_interrupted();
                    return Err("Watching the directory stopped.".to_string());
                }
                result.map(|_| ())
            }
        };
        // The row reports the transfer, and a record that could not be written
        // must not change that: the transfer is what the user asked for and the
        // log is best-effort. It still has to be handed on, or a queue task's
        // missing records stay invisible while a GUI operation's are reported.
        if let Some(reason) = logger.write_failure() {
            self.note_xml_log_failure(&reason);
        }
        result
    }
}

/// The hazard a per-destination existence check cannot see: a directory that
/// would be copied or moved into itself or into one of its own subdirectories,
/// which the copy would follow into its own output until cancelled.
/// `canon_dest` is the canonicalized path the operation writes into, so the
/// comparison is by identity and not by spelling.
fn local_directory_into_itself(source: &Path, canon_dest: &Path) -> bool {
    match std::fs::canonicalize(source) {
        Ok(canon_src) => canon_src.is_dir() && canon_dest.starts_with(&canon_src),
        // A source this process cannot resolve is the copy's own problem to
        // report; inventing an overlap from an unresolved path would refuse
        // copies that are fine.
        Err(_) => false,
    }
}

/// Where an operation writing `path` will really write, canonicalized: `path`
/// itself when it exists, otherwise the nearest ancestor that does. A
/// destination that is not there yet still has to be compared against the
/// source, and the only part of it that can be resolved is the directory it
/// would be created in.
fn canonical_write_root(path: &Path) -> PathBuf {
    let mut probe: &Path = path;
    loop {
        if let Ok(canon) = std::fs::canonicalize(probe) {
            return canon;
        }
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            _ => return path.to_path_buf(),
        }
    }
}

pub fn check_local_conflicts_and_overlap(
    sources: &[PathBuf],
    dest_dir: &Path,
    policy: ConflictPolicy,
) -> Result<(), LocalConflictError> {
    let canon_dest = std::fs::canonicalize(dest_dir).unwrap_or_else(|_| dest_dir.to_path_buf());
    let mut conflicts = Vec::new();

    for src in sources {
        let Some(name_os) = src.file_name() else {
            return Err(LocalConflictError {
                message: format!("Invalid source path '{}'.", src.display()),
                conflicts: Vec::new(),
            });
        };
        let name = name_os.to_string_lossy().into_owned();
        let target = dest_dir.join(name_os);

        if src == &target {
            return Err(LocalConflictError {
                message: format!("Source and destination are identical ('{name}')."),
                conflicts: Vec::new(),
            });
        }
        if local_directory_into_itself(src, &canon_dest) {
            return Err(LocalConflictError {
                message: format!(
                    "Cannot copy or move directory '{name}' into itself or one of its subdirectories."
                ),
                conflicts: Vec::new(),
            });
        }

        if policy == ConflictPolicy::Ask {
            match local_destination_state(&target) {
                LocalDestinationState::Present(_) => conflicts.push(name),
                LocalDestinationState::Missing => {}
                // Listing this name as a conflict would tell the user something
                // already exists at a destination nobody could read, and leaving
                // it out lets the ask pass with no question asked at all. Neither
                // is an answer, so the preflight says it could not make one.
                LocalDestinationState::Unknown(reason) => {
                    return Err(LocalConflictError {
                        message: unchecked_destination(target.display(), &reason),
                        conflicts: Vec::new(),
                    });
                }
            }
        }
    }

    if !conflicts.is_empty() {
        return Err(LocalConflictError {
            message: format!(
                "{} destination item(s) already exist: {}",
                conflicts.len(),
                conflicts.join(", ")
            ),
            conflicts,
        });
    }
    Ok(())
}

/// The OS-path twin of `destination_state`: what
/// `std::fs::symlink_metadata` of a local destination means when a conflict
/// policy is about to be applied to it.
///
/// These are the checks the desktop copy and move paths run, and every one of
/// them decides whether a write may replace what is already there, whether `Ask`
/// asks, whether `Skip` skips, and whether `Rename` renames. `NotFound` is the
/// ordinary answer - this copy is what creates the destination - and is the only
/// one a caller may proceed on. Anything else is a check that was not made.
enum LocalDestinationState {
    Missing,
    Present(std::fs::Metadata),
    Unknown(String),
}

fn local_destination_state(target: &Path) -> LocalDestinationState {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => LocalDestinationState::Present(meta),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => LocalDestinationState::Missing,
        Err(error) => LocalDestinationState::Unknown(error.to_string()),
    }
}

fn unique_local_target(target: &Path) -> PathBuf {
    // Only a name whose absence was proven is offered; see `unique_fs_target`.
    if matches!(local_destination_state(target), LocalDestinationState::Missing) {
        return target.to_path_buf();
    }
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "item".to_string());
    let (stem, ext) = match file_name.rfind('.') {
        Some(idx) if idx > 0 => (&file_name[..idx], &file_name[idx..]),
        _ => (file_name.as_str(), ""),
    };
    for n in 1..10_000 {
        let candidate = parent.join(format!("{stem} ({n}){ext}"));
        if matches!(local_destination_state(&candidate), LocalDestinationState::Missing) {
            return candidate;
        }
    }
    let mut rnd = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rnd);
    parent.join(format!(
        "{stem}-{}{ext}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

pub fn remove_path_any(path: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Windows reports ERROR_PATH_NOT_FOUND both for an absent path and
            // for a non-directory ancestor. Only the former is safe to treat
            // as already removed. Walk up until an existing directory is found.
            let mut ancestor = path.parent();
            while let Some(parent) = ancestor.filter(|p| !p.as_os_str().is_empty()) {
                match std::fs::metadata(parent) {
                    Ok(meta) if meta.is_dir() => return Ok(()),
                    Ok(_) => return Err(format!("Cannot remove '{}': an ancestor is not a directory", path.display())),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => ancestor = parent.parent(),
                    Err(error) => return Err(error.to_string()),
                }
            }
            return Ok(());
        },
        Err(e) => return Err(e.to_string()),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    } else {
        std::fs::remove_dir_all(path).map_err(|e| e.to_string())
    }
}

fn execute_local_item_with_flags(
    source: &Path,
    target: &Path,
    move_item: bool,
    policy: ConflictPolicy,
    flags: &TransferFlags,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let src_meta = std::fs::symlink_metadata(source)
        .map_err(|e| format!("Cannot inspect '{}': {e}", source.display()))?;
    if move_item {
        if policy != ConflictPolicy::Ask || src_meta.file_type().is_symlink() {
            return Err("Local moves require a new destination and a non-symlink source.".to_string());
        }
        return sshboss_platform::gui_os::rename_no_replace(source, target)
            .map_err(|e| format!("Cannot atomically move '{}' to '{}': {e}", source.display(), target.display()));
    }

    let mut effective_target = target.to_path_buf();
    match local_destination_state(&effective_target) {
        LocalDestinationState::Present(dst_meta) => {
            match policy {
                ConflictPolicy::Skip => {
                    if !src_meta.is_dir() || src_meta.file_type().is_symlink() {
                        return Ok(());
                    }
                }
                ConflictPolicy::Rename => {
                    effective_target = unique_local_target(&effective_target);
                }
                ConflictPolicy::Overwrite => {
                    if src_meta.file_type().is_symlink() {
                        remove_path_any(&effective_target)?;
                    }
                }
                ConflictPolicy::Ask => {
                    if !(src_meta.is_dir()
                        && !src_meta.file_type().is_symlink()
                        && flags.merge_directories
                        && dst_meta.is_dir()
                        && !dst_meta.file_type().is_symlink())
                    {
                        return Err(format!(
                            "Destination '{}' already exists.",
                            effective_target.display()
                        ));
                    }
                }
            }
        }
        LocalDestinationState::Missing => {}
        LocalDestinationState::Unknown(reason) => {
            return Err(unchecked_destination(effective_target.display(), &reason));
        }
    }

    // The per-item guard above answers whether this one destination may be
    // written. Two decisions it cannot make are made here, before the first
    // byte moves, and until now nothing outside a test module could reach
    // either (D5): a source that would land on itself, which an `Overwrite`
    // copy would truncate in place, and a directory copied or moved into itself
    // or one of its own subdirectories, which
    // `local_copy_recursive_with_flags` has no guard against and would follow
    // into its own output until cancelled.
    //
    // Both are `check_local_conflicts_and_overlap`'s decisions, shared with it
    // rather than duplicated. That function's third decision - the list of
    // destination items that already exist - is not called here, and cannot be:
    // it is written for many sources landing in one destination *directory*,
    // while `QueueJob::LocalCopyOrMove` carries one source and that source's
    // full destination path. Handing it that path would make it join the
    // source's name onto a file and ask about a location nothing writes to,
    // which under `Ask` refuses a legitimate `merge_directories` copy whose
    // destination tree already holds an entry named like the source. Existence
    // is the guard's answer above, in all five policy arms.
    let item_name = source
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| source.display().to_string());
    if source == effective_target.as_path() {
        return Err(format!("Source and destination are identical ('{item_name}')."));
    }
    if local_directory_into_itself(source, &canonical_write_root(&effective_target)) {
        return Err(format!(
            "Cannot copy or move directory '{item_name}' into itself or one of its subdirectories."
        ));
    }

    let mut copied = 0u64;
    let total = compute_local_size(source);
    local_copy_recursive_with_flags(
        source,
        &effective_target,
        policy,
        flags,
        cancel,
        &mut copied,
        total,
        progress,
    )
}

fn execute_local_item(
    source: &Path,
    target: &Path,
    move_item: bool,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    execute_local_item_with_flags(
        source,
        target,
        move_item,
        policy,
        &TransferFlags::default(),
        cancel,
        progress,
    )
}

fn local_copy_recursive_with_flags(
    source: &Path,
    target: &Path,
    policy: ConflictPolicy,
    flags: &TransferFlags,
    cancel: &AtomicBool,
    copied: &mut u64,
    total: u64,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let meta = std::fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    let ft = meta.file_type();
    if ft.is_dir() {
        match local_destination_state(target) {
            LocalDestinationState::Present(existing) => {
                if existing.file_type().is_symlink() || !existing.is_dir() {
                    match policy {
                        ConflictPolicy::Skip => return Ok(()),
                        ConflictPolicy::Overwrite => remove_path_any(target)?,
                        ConflictPolicy::Rename => {
                            let alt = unique_local_target(target);
                            return local_copy_recursive_with_flags(source, &alt, policy, flags, cancel, copied, total, progress);
                        }
                        ConflictPolicy::Ask => return Err("Destination is not a directory.".to_string()),
                    }
                }
            }
            LocalDestinationState::Missing => {}
            LocalDestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target.display(), &reason));
            }
        }
        std::fs::create_dir_all(target).map_err(|e| e.to_string())?;
        let mut children: Vec<_> = std::fs::read_dir(source)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let child_src = child.path();
            let child_name = child.file_name().to_string_lossy().into_owned();
            if let Ok(cmeta) = std::fs::symlink_metadata(&child_src) {
                let cmtime = sshboss_platform::gui_os::stat_extended(&child_src)
                    .map(|s| s.mtime_secs.max(0) as u64)
                    .unwrap_or(0);
                if !flags.file_mask.is_empty()
                    && !flags.file_mask.accepts(&child_name, cmeta.is_dir(), cmeta.len(), cmtime, &child_name)
                {
                    continue;
                }
            }
            let child_dst = target.join(child.file_name());
            local_copy_recursive_with_flags(&child_src, &child_dst, policy, flags, cancel, copied, total, progress)?;
        }
        if flags.preserve_time && flags.preserve_time_dirs {
            if let Ok(src_ext) = sshboss_platform::gui_os::stat_extended(source) {
                if src_ext.mtime_secs > 0 {
                    apply_local_file_times(target, src_ext.mtime_secs, src_ext.mtime_secs);
                }
            }
        }
        return Ok(());
    }
    if flags.newer_only {
        let source_stat = sshboss_platform::gui_os::stat_extended(source);
        let target_stat = sshboss_platform::gui_os::stat_extended(target);
        match newer_only_decision(
            newer_only_source(&source_stat),
            newer_only_local_destination(&target_stat),
        ) {
            NewerCheck::Transfer => {}
            NewerCheck::Skip => return Ok(()),
            NewerCheck::Refuse(reason) => {
                let name = source.file_name().map(|s| s.to_string_lossy().into_owned());
                return Err(unchecked_newer_only(
                    name.unwrap_or_else(|| source.to_string_lossy().into_owned()),
                    &reason,
                ));
            }
        }
    }
    let bytes_before = *copied;
    local_copy_recursive(source, target, policy, cancel, copied, total, progress)?;
    if let PresetPermissions::Mode(mode) = flags.permissions {
        apply_local_permissions(target, mode);
    }
    if !flags.preserve_time {
        if let Ok(now_secs) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            let now = now_secs.as_secs() as i64;
            apply_local_file_times(target, now, now);
        }
    }
    if let Some(kb) = flags.speed_kbytes_per_sec.filter(|&s| s > 0) {
        let delta = copied.saturating_sub(bytes_before);
        let millis = delta.saturating_mul(1000) / kb.saturating_mul(1024).max(1);
        if millis > 0 {
            std::thread::sleep(Duration::from_millis(millis.min(5_000)));
        }
    }
    Ok(())
}

fn _keep_legacy_local_anchor() {}

fn compute_local_size(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if !meta.is_dir() {
        return meta.len();
    }
    let mut sum = 0u64;
    if let Ok(rd) = std::fs::read_dir(path) {
        for entry in rd.flatten() {
            sum = sum.saturating_add(compute_local_size(&entry.path()));
        }
    }
    sum
}

fn local_copy_recursive(
    source: &Path,
    target: &Path,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    copied: &mut u64,
    total: u64,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let meta = std::fs::symlink_metadata(source).map_err(|e| e.to_string())?;
    let ft = meta.file_type();

    if ft.is_symlink() {
        match local_destination_state(target) {
            LocalDestinationState::Present(_) => {
                match policy {
                    ConflictPolicy::Skip => return Ok(()),
                    ConflictPolicy::Overwrite => remove_path_any(target)?,
                    ConflictPolicy::Rename => {
                        let alt = unique_local_target(target);
                        return local_copy_recursive(source, &alt, policy, cancel, copied, total, progress);
                    }
                    ConflictPolicy::Ask => {
                        return Err(format!("Destination '{}' already exists.", target.display()));
                    }
                }
            }
            LocalDestinationState::Missing => {}
            // Without this check the symlink is created at a destination nobody
            // could read, which is how a link ends up pointing where the user
            // did not choose.
            LocalDestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target.display(), &reason));
            }
        }
        let link_dest = std::fs::read_link(source).map_err(|e| e.to_string())?;
        create_local_symlink(&link_dest.to_string_lossy(), target).map_err(|e| e.to_string())?;
        return Ok(());
    }

    if ft.is_dir() {
        match local_destination_state(target) {
            LocalDestinationState::Present(existing) => {
                if existing.file_type().is_symlink() || !existing.is_dir() {
                    match policy {
                        ConflictPolicy::Skip => return Ok(()),
                        ConflictPolicy::Overwrite => remove_path_any(target)?,
                        ConflictPolicy::Rename => {
                            let alt = unique_local_target(target);
                            return local_copy_recursive(source, &alt, policy, cancel, copied, total, progress);
                        }
                        ConflictPolicy::Ask => {
                            return Err("Destination is not a directory.".to_string());
                        }
                    }
                }
            }
            LocalDestinationState::Missing => {}
            LocalDestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target.display(), &reason));
            }
        }
        std::fs::create_dir_all(target).map_err(|e| e.to_string())?;
        let mut children: Vec<_> = std::fs::read_dir(source)
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        children.sort_by_key(|e| e.file_name());
        for child in children {
            let child_src = child.path();
            let child_dst = target.join(child.file_name());
            local_copy_recursive(&child_src, &child_dst, policy, cancel, copied, total, progress)?;
        }
        return Ok(());
    }

    match local_destination_state(target) {
        LocalDestinationState::Present(existing) => {
            match policy {
                ConflictPolicy::Skip => return Ok(()),
                ConflictPolicy::Overwrite if existing.is_file() && !existing.file_type().is_symlink() => {},
                ConflictPolicy::Overwrite => return Err(crate::SYMLINK_OR_NON_FILE_OVERWRITE_REFUSED.to_string()),
                ConflictPolicy::Rename => {
                    let alt = unique_local_target(target);
                    return local_copy_recursive(source, &alt, policy, cancel, copied, total, progress);
                }
                ConflictPolicy::Ask => {
                    return Err(format!("Destination '{}' already exists.", target.display()));
                }
            }
        }
        LocalDestinationState::Missing => {}
        LocalDestinationState::Unknown(reason) => {
            return Err(unchecked_destination(target.display(), &reason));
        }
    }

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut rnd = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rnd);
    let tmp_name = format!(
        ".sshboss-part-{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let tmp_path = parent.join(tmp_name);

    let mut created_tmp = false;
    let copy_res = (|| -> Result<(), String> {
        let mut reader = std::fs::File::open(source).map_err(|e| e.to_string())?;
        let mut writer = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path).map_err(|e| e.to_string())?;
        created_tmp = true;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("Cancelled by user.".to_string());
            }
            let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            *copied = copied.saturating_add(n as u64);
            progress(*copied, total);
            if cancel.load(Ordering::SeqCst) {
                return Err("Cancelled by user.".to_string());
            }
        }
        writer.sync_all().map_err(|e| e.to_string())?;
        drop(writer);

        if let Ok(ext) = sshboss_platform::gui_os::stat_extended(source) {
            apply_local_permissions(&tmp_path, ext.mode);
            apply_local_file_times(&tmp_path, ext.mtime_secs, ext.mtime_secs);
        }
        if policy == ConflictPolicy::Ask || policy == ConflictPolicy::Skip || policy == ConflictPolicy::Rename {
            // Publish without replacing a destination created after preflight.
            sshboss_platform::publish_no_replace(&tmp_path, target).map_err(|e| e.to_string())?;
            // Android's publication moves the staged name; elsewhere it is a
            // second link, and the staged copy has to go.
            let _ = std::fs::remove_file(&tmp_path);
        } else {
            std::fs::rename(&tmp_path, target).map_err(|e| e.to_string())?;
        }
        Ok(())
    })();

    if copy_res.is_err() && created_tmp {
        let _ = std::fs::remove_file(&tmp_path);
    }
    copy_res
}

/// Splits a granted document URI into its parent URI and leaf name. Only
/// URIs the service itself built are ever split here — `resolve_contained`
/// leaves and `join_fs_child` joins — so every `/document/` segment is one
/// leaf and `rsplit_once` inverts the join exactly.
fn saf_split_uri(uri: &str) -> Option<(String, String)> {
    let parsed = sshboss_platform::parse_saf_document_uri(uri).ok()?;
    if parsed.documents.is_empty() {
        return None;
    }
    Some((parsed.parent_uri(), parsed.leaf_name()))
}

/// Joins one listed name onto a directory that is either a granted document
/// URI or a plain path, mirroring `Path::join` for the URI side.
fn join_fs_child(dir: &str, name: &str) -> String {
    if crate::is_saf_path(dir) {
        format!(
            "{}/document/{}",
            dir.trim_end_matches('/'),
            sshboss_platform::encode_saf_segment(name)
        )
    } else {
        Path::new(dir).join(name).to_string_lossy().into_owned()
    }
}

/// Splits a copy target into the parent and leaf a unique-name search
/// needs, for either side of a mixed copy.
fn split_fs_parent(target: &str) -> (String, String) {
    if crate::is_saf_path(target) {
        if let Some((parent, leaf)) = saf_split_uri(target) {
            return (parent, leaf);
        }
        return (target.to_string(), "item".to_string());
    }
    let path = Path::new(target);
    let parent = path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| ".".to_string());
    let leaf = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "item".to_string());
    (parent, leaf)
}

/// The `{stem} ({n}){ext}` search of `unique_local_target` over `LocalFs`,
/// so a renamed copy lands on the same name whatever side it lands on.
fn unique_fs_target(fs: &dyn LocalFs, target: &str) -> String {
    // Only a name whose absence was proven is offered here. A stat that could not
    // be made does not mean "free": on an OS path it keeps the search going, and
    // the random name below stays the last resort it already was. A granted
    // folder cannot prove absence at all - see `destination_state` - so it reads
    // as free there, exactly as it did before this checked.
    if matches!(destination_state(fs, target), DestinationState::Missing) {
        return target.to_string();
    }
    let (parent, file_name) = split_fs_parent(target);
    let (stem, ext) = match file_name.rfind('.') {
        Some(idx) if idx > 0 => (file_name[..idx].to_string(), file_name[idx..].to_string()),
        _ => (file_name.clone(), String::new()),
    };
    for n in 1..10_000 {
        let candidate = join_fs_child(&parent, &format!("{stem} ({n}){ext}"));
        if matches!(destination_state(fs, &candidate), DestinationState::Missing) {
            return candidate;
        }
    }
    let mut rnd = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut rnd);
    join_fs_child(&parent, &format!("{stem}-{}{ext}", rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// The `compute_local_size` walk over `LocalFs`: stats only, so the bridge
/// cap does not apply until bytes actually move.
fn compute_fs_size(fs: &dyn LocalFs, path: &str) -> u64 {
    let Ok(info) = fs.stat(path) else {
        return 0;
    };
    if info.is_symlink {
        return 0;
    }
    if !info.is_dir {
        return info.size;
    }
    let mut sum = 0u64;
    if let Ok(entries) = fs.list_dir(path) {
        for entry in entries {
            sum = sum.saturating_add(compute_fs_size(fs, &join_fs_child(path, &entry.name)));
        }
    }
    sum
}

fn execute_local_item_fs(
    fs: &dyn LocalFs,
    source: &str,
    target: &str,
    move_item: bool,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    if move_item && (crate::is_saf_path(source) || crate::is_saf_path(target)) {
        return Err(crate::GRANTED_FOLDER_MOVE_UNSUPPORTED.to_string());
    }
    let src = fs.stat(source).map_err(|e| format!("Cannot inspect '{source}': {e}"))?;
    if src.is_symlink {
        let verb = if move_item { "move" } else { "copy" };
        return Err(format!("Cannot {verb} a symbolic link into or out of a granted folder."));
    }
    if move_item {
        if policy != ConflictPolicy::Ask {
            return Err("Local moves require a new destination and a non-symlink source.".to_string());
        }
        // SAF endpoints were rejected above. This legacy native-only helper
        // path is not provider move authority; production native jobs use
        // execute_local_item's same-filesystem move instead.
        match destination_state(fs, target) {
            DestinationState::Present(_) => {
                return Err(format!("Destination '{target}' already exists."));
            }
            DestinationState::Missing => {}
            DestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target, &reason));
            }
        }
        let mut copied = 0u64;
        let total = compute_fs_size(fs, source);
        local_copy_recursive_fs(fs, source, target, policy, cancel, &mut copied, total, progress)?;
        if src.is_dir {
            fs.remove_dir_all(source).map_err(|e| e.to_string())?;
        } else {
            fs.remove_file(source).map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let mut effective_target = target.to_string();
    match destination_state(fs, &effective_target) {
        DestinationState::Present(_) => {
            match policy {
                ConflictPolicy::Skip => {
                    if !src.is_dir {
                        return Ok(());
                    }
                }
                ConflictPolicy::Rename => {
                    effective_target = unique_fs_target(fs, &effective_target);
                }
                ConflictPolicy::Overwrite => {}
                ConflictPolicy::Ask => {
                    return Err(format!("Destination '{effective_target}' already exists."));
                }
            }
        }
        DestinationState::Missing => {}
        DestinationState::Unknown(reason) => {
            return Err(unchecked_destination(&effective_target, &reason));
        }
    }

    let mut copied = 0u64;
    let total = compute_fs_size(fs, source);
    local_copy_recursive_fs(fs, source, &effective_target, policy, cancel, &mut copied, total, progress)?;
    Ok(())
}

/// What a `LocalFs::stat` of a destination means when a conflict policy is
/// about to be applied to it.
///
/// `Missing` is the only answer a caller may proceed on. `Unknown` is not a
/// destination state at all - it is a check that could not be made - and
/// proceeding on it applies a policy nobody was able to evaluate: `Ask` does not
/// ask, `Skip` does not skip, `Rename` does not rename, the refusal to overwrite
/// a symlink is never reached, and a move deletes its source afterwards anyway.
///
/// A granted folder is the one destination that keeps the permissive reading,
/// and that is the bridge's contract rather than a judgement call: every
/// `MobileBridge::call` failure arrives as `PlatformError::Unsupported`, so a
/// document that is simply not there is indistinguishable from one that could
/// not be read. Refusing there would fail the first copy into every folder that
/// has nothing in it yet, which on a granted folder is the ordinary case. An OS
/// path tells the two apart through `io::ErrorKind::NotFound`, exactly as
/// `LocalSyncSession::stat` does. `publish_staged_file_to_saf`'s own no-replace
/// check has the same blind spot for the same reason.
enum DestinationState {
    Missing,
    Present(sshboss_types::FileEntry),
    Unknown(String),
}

fn destination_state(fs: &dyn LocalFs, target: &str) -> DestinationState {
    match fs.stat(target) {
        Ok(entry) => DestinationState::Present(entry),
        Err(sshboss_platform::PlatformError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            DestinationState::Missing
        }
        Err(_) if crate::is_saf_path(target) => DestinationState::Missing,
        Err(error) => DestinationState::Unknown(error.to_string()),
    }
}

/// The refusal for a destination that could not be checked.
fn unchecked_destination(target: impl std::fmt::Display, reason: &str) -> String {
    format!("Cannot check whether '{target}' already exists: {reason}")
}

/// One side of an "only if newer" comparison, read.
///
/// The filter compares the source's modification time with the destination's and
/// leaves the file alone when the destination is at least as new. Three of the
/// four places it is applied wrapped both reads in
/// `if let (Ok(source), Ok(destination))`, so a timestamp that could not be read
/// made the comparison vanish and the file transferred: "only if newer" became
/// "every file", silently, on a tree of any size. This is the doctrine
/// [`destination_state`] already applies to an overwrite check - a check that
/// could not be made is not an answer, and proceeding on it applies a policy
/// nobody was able to evaluate - with two deliberate exceptions. A file that is
/// not there is the copy's own error to report rather than the filter's, so
/// `NotFound` on either side transfers and fails later on its own terms; and a
/// timestamp of zero carries nothing to compare with, which is what an FTP
/// server without `MDTM` and an S3 prefix answer, so it transfers too instead of
/// refusing a working configuration.
#[derive(Debug)]
enum NewerSide {
    /// Seconds since the epoch, comparable against the other side.
    Mtime(i64),
    /// Read, but not a value the comparison may use: a destination that is a
    /// directory has nothing to be newer than a file, a timestamp of zero says
    /// nothing, and a path that is not there is the copy's error to report.
    NotComparable,
    /// The read failed for a reason that is not "not there", with the reason.
    Unreadable(String),
}

/// What the filter decided once both sides are known.
#[derive(Debug)]
enum NewerCheck {
    /// Copy the bytes.
    Transfer,
    /// The destination is at least as new as the source; leave it alone.
    Skip,
    /// A timestamp could not be read, so the filter cannot be honoured.
    Refuse(String),
}

/// Reads the local source of the comparison.
fn newer_only_source(
    local: &Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError>,
) -> NewerSide {
    match local {
        Ok(ext) if ext.mtime_secs > 0 => NewerSide::Mtime(ext.mtime_secs),
        Ok(_) => NewerSide::NotComparable,
        Err(sshboss_platform::PlatformError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            NewerSide::NotComparable
        }
        Err(error) => NewerSide::Unreadable(format!("the source timestamp could not be read: {error}")),
    }
}

/// Reads a local destination of the comparison.
fn newer_only_local_destination(
    local: &Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError>,
) -> NewerSide {
    match local {
        Ok(ext) if ext.is_dir || ext.mtime_secs <= 0 => NewerSide::NotComparable,
        Ok(ext) => NewerSide::Mtime(ext.mtime_secs),
        Err(sshboss_platform::PlatformError::Io(error))
            if error.kind() == std::io::ErrorKind::NotFound =>
        {
            NewerSide::NotComparable
        }
        Err(error) => {
            NewerSide::Unreadable(format!("the destination timestamp could not be read: {error}"))
        }
    }
}

/// Reads a remote destination of the comparison. Every protocol answers a path
/// that is not there with `Ok(None)` - SFTP and WebDAV from their own stat, FTP
/// from a 550, SCP from the server's own wording, S3 from the key - so an `Err`
/// here is a read that failed, not an absent file.
fn newer_only_remote_destination<E: std::fmt::Display>(
    remote: &Result<Option<sshboss_types::FileEntry>, E>,
) -> NewerSide {
    match remote {
        Ok(Some(entry)) => newer_only_entry_side(entry),
        Ok(None) => NewerSide::NotComparable,
        Err(error) => {
            NewerSide::Unreadable(format!("the destination timestamp could not be read: {error}"))
        }
    }
}

/// Reads the side of the comparison that a listing already answered. A directory
/// has nothing to be newer than a file, and a timestamp of zero says nothing -
/// which is what an FTP server without `MDTM` and an S3 prefix report.
fn newer_only_entry_side(entry: &sshboss_types::FileEntry) -> NewerSide {
    if entry.is_dir || entry.mtime <= 0 {
        NewerSide::NotComparable
    } else {
        NewerSide::Mtime(entry.mtime)
    }
}

/// Decides the filter from both sides.
fn newer_only_decision(source: NewerSide, destination: NewerSide) -> NewerCheck {
    let source = match source {
        NewerSide::Mtime(secs) => secs,
        NewerSide::NotComparable => return NewerCheck::Transfer,
        NewerSide::Unreadable(reason) => return NewerCheck::Refuse(reason),
    };
    match destination {
        NewerSide::Mtime(secs) if secs >= source => NewerCheck::Skip,
        NewerSide::Mtime(_) | NewerSide::NotComparable => NewerCheck::Transfer,
        NewerSide::Unreadable(reason) => NewerCheck::Refuse(reason),
    }
}

/// The refusal for a filter that could not be applied.
fn unchecked_newer_only(name: impl std::fmt::Display, reason: &str) -> String {
    format!("Cannot check whether '{name}' is newer than its destination: {reason}")
}

fn local_copy_recursive_fs(
    fs: &dyn LocalFs,
    source: &str,
    target: &str,
    policy: ConflictPolicy,
    cancel: &AtomicBool,
    copied: &mut u64,
    total: u64,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let meta = fs.stat(source).map_err(|e| e.to_string())?;
    if meta.is_symlink {
        // Reached for links nested inside a moved directory; top-level links
        // are refused at enqueue time, for copies and moves alike.
        return Err("Cannot carry a symbolic link into or out of a granted folder.".to_string());
    }

    if meta.is_dir {
        match destination_state(fs, target) {
            DestinationState::Present(existing) => {
                if existing.is_symlink || !existing.is_dir {
                    match policy {
                        ConflictPolicy::Skip => return Ok(()),
                        ConflictPolicy::Overwrite => {
                            if existing.is_dir {
                                fs.remove_dir_all(target).map_err(|e| e.to_string())?;
                            } else {
                                fs.remove_file(target).map_err(|e| e.to_string())?;
                            }
                        }
                        ConflictPolicy::Rename => {
                            let alt = unique_fs_target(fs, target);
                            return local_copy_recursive_fs(fs, source, &alt, policy, cancel, copied, total, progress);
                        }
                        ConflictPolicy::Ask => {
                            return Err("Destination is not a directory.".to_string());
                        }
                    }
                }
            }
            DestinationState::Missing => {}
            DestinationState::Unknown(reason) => {
                return Err(unchecked_destination(target, &reason));
            }
        }
        fs.mkdir_all(target).map_err(|e| e.to_string())?;
        let mut children = fs.list_dir(source).map_err(|e| e.to_string())?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        for child in children {
            let child_src = join_fs_child(source, &child.name);
            let child_dst = join_fs_child(target, &child.name);
            local_copy_recursive_fs(fs, &child_src, &child_dst, policy, cancel, copied, total, progress)?;
        }
        return Ok(());
    }

    match destination_state(fs, target) {
        DestinationState::Present(existing) => {
            match policy {
                ConflictPolicy::Skip => return Ok(()),
                ConflictPolicy::Overwrite if !existing.is_dir && !existing.is_symlink => {}
                ConflictPolicy::Overwrite => return Err(crate::SYMLINK_OR_NON_FILE_OVERWRITE_REFUSED.to_string()),
                ConflictPolicy::Rename => {
                    let alt = unique_fs_target(fs, target);
                    return local_copy_recursive_fs(fs, source, &alt, policy, cancel, copied, total, progress);
                }
                ConflictPolicy::Ask => {
                    return Err(format!("Destination '{target}' already exists."));
                }
            }
        }
        DestinationState::Missing => {}
        DestinationState::Unknown(reason) => {
            return Err(unchecked_destination(target, &reason));
        }
    }

    // One side of this copy is always a granted folder, so these bytes
    // always cross the bridge whole: the cap is checked on the stat, before
    // the read spends the memory.
    if meta.size > MAX_SAF_DOCUMENT_BYTES {
        // The refusal names the document, not the URI's last segment: on a
        // provider with opaque ids that segment is a token the user cannot find
        // in the folder they are looking at.
        let name = sshboss_platform::saf_display_name(&meta.name, source);
        return Err(saf_document_too_large(&name, meta.size));
    }
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    let written = fs.copy_streamed(source, target).map_err(|e| e.to_string())?;
    // A granted target has no timestamps to set; a plain target keeps the
    // source's seconds, modes aside (a granted source has none to give). A
    // refusal on the plain side is the same lost attribute the rest of the
    // client reports, so it reaches the log instead of ending here.
    if !crate::is_saf_path(target) {
        if let Err(error) = fs.set_mtime(target, meta.mtime) {
            sshboss_platform::terminal::note_unapplied_attribute_error(target, "modification time", &error);
        }
    }
    *copied = copied.saturating_add(written);
    progress(*copied, total);
    if cancel.load(Ordering::SeqCst) {
        return Err("Cancelled by user.".to_string());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn execute_remote_to_remote(
    src_session: &dyn RemoteSession,
    dst_session: &dyn RemoteSession,
    same_endpoint: bool,
    src_path: &str,
    dst_path: &str,
    move_item: bool,
    staging_root: &Path,
    progress: &ProgressCallback,
) -> Result<(), String> {
    if same_endpoint && move_item {
        src_session
            .rename(src_path, dst_path)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(());
    }
    let entry = src_session
        .stat(src_path)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Remote item '{src_path}' does not exist."))?;

    if same_endpoint && !entry.is_dir {
        if src_session.copy_file(src_path, dst_path).await.is_ok() {
            if move_item {
                src_session.remove_file(src_path).await.map_err(|e| {
                    format!(
                        "Move incomplete: destination '{dst_path}' was copied, but remote source '{src_path}' could not be removed: {e}"
                    )
                })?;
            }
            return Ok(());
        }
    }

    let mut rnd = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rnd);
    let stage_dir = staging_root.join(format!(
        "r2r-{}",
        rnd.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ));
    std::fs::create_dir_all(&stage_dir).map_err(|e| e.to_string())?;

    let mut logger = SessionLogger::open(None, 0, false, None, None, false, "").unwrap();
    let mut flags = TransferFlags::default();
    let res = if entry.is_dir {
        flags.recursive = true;
        let local_tree = stage_dir.join("tree");
        let r1 = download_directory_recursive(
            src_session,
            src_path,
            &local_tree,
            "",
            &flags,
            &mut logger,
            Some(progress),
        )
        .await;
        match r1 {
            Ok(_) => upload_directory_recursive(
                dst_session,
                &local_tree,
                dst_path,
                "",
                &flags,
                &mut logger,
                Some(progress),
            )
            .await
            .map(|_| ()),
            Err(e) => Err(e),
        }
    } else {
        let local_file = stage_dir.join("payload.bin");
        let r1 = download_single_file(
            src_session,
            src_path,
            Some(&entry),
            &local_file,
            &flags,
            &mut logger,
            Some(progress),
        )
        .await;
        match r1 {
            Ok(_) => upload_single_file(
                dst_session,
                &local_file,
                dst_path,
                &flags,
                &mut logger,
                Some(progress),
            )
            .await
            .map(|_| ()),
            Err(e) => Err(e),
        }
    };

    let _ = std::fs::remove_dir_all(&stage_dir);
    res?;

    if move_item {
        if entry.is_dir {
            delete_remote_recursive_quiet(src_session, src_path).await?;
        } else {
            src_session
                .remove_file(src_path)
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub async fn delete_remote_recursive_quiet(
    session: &dyn RemoteSession,
    remote_path: &str,
) -> Result<(), String> {
    let counter = AtomicU64::new(0);
    delete_remote_tree(session, remote_path, 0, &counter).await.map_err(|error| {
        // Depth-first, one entry at a time: the first failure leaves the rest of
        // that directory (and everything after it) untouched. Say so, and say
        // what a retry does, instead of reporting only that something failed.
        format!(
            "Deletion of '{remote_path}' failed; the tree may be partially deleted. \
             {error}. Entries after the failed one in the same directory were not \
             attempted; running the deletion again continues where it stopped."
        )
    })
}

async fn delete_remote_tree(
    session: &dyn RemoteSession,
    remote_path: &str,
    depth: usize,
    removed: &AtomicU64,
) -> Result<(), String> {
    if depth > 64 {
        return Err(format!("Directory nesting limit exceeded at '{remote_path}'."));
    }
    let Some(entry) = session
        .stat(remote_path)
        .await
        .map_err(|e| format!("Cannot inspect '{remote_path}' before deleting it: {e}"))?
    else {
        return Ok(());
    };
    if entry.is_symlink || !entry.is_dir {
        session
            .remove_file(remote_path)
            .await
            .map_err(|e| format!("Cannot delete '{remote_path}': {e}"))?;
        removed.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let children = session
        .list_dir(remote_path)
        .await
        .map_err(|e| format!("Cannot list '{remote_path}'; nothing inside it was deleted: {e}"))?;
    if children.len() > 100_000 {
        return Err(format!("Directory entry limit exceeded at '{remote_path}'."));
    }
    // A server controls listing names. Reject the entire listing before
    // deleting any child if a name could escape this directory.
    for child in &children {
        let name = &child.name;
        if name == "." || name == ".." { continue; }
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.chars().any(char::is_control) {
            return Err(format!("Invalid entry name in directory '{remote_path}'."));
        }
    }
    for child in children {
        if child.name == "." || child.name == ".." {
            continue;
        }
        let child_path = join_remote_path(remote_path, &child.name);
        if child.is_dir && !child.is_symlink {
            Box::pin(delete_remote_tree(session, &child_path, depth + 1, removed)).await?;
        } else {
            session
                .remove_file(&child_path)
                .await
                .map_err(|e| format!("Cannot delete '{child_path}': {e}"))?;
            removed.fetch_add(1, Ordering::Relaxed);
        }
    }
    session
        .remove_dir(remote_path)
        .await
        .map_err(|e| format!("Cannot remove the emptied directory '{remote_path}': {e}"))?;
    removed.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod xml_log_reporting {
    use super::*;

    /// A queue task writes through the same shared logger a GUI operation does,
    /// so a record it cannot write has to be as visible as one a GUI operation
    /// cannot write: the queue keeps the reason and hands it over exactly once.
    #[test]
    fn a_queue_record_that_cannot_be_written_is_kept_for_the_service_to_report() {
        let tmp = tempfile::tempdir().unwrap();
        // A parent that is a regular file: the log directory cannot be created,
        // so every record the task writes is dropped.
        std::fs::write(tmp.path().join("blocker"), b"not a directory").unwrap();
        let queue = QueueManager::new(
            tokio::sync::broadcast::channel(4).0,
            Arc::new(sshboss_platform::NativeLocalFs::new()),
        );
        let broken = tmp.path().join("blocker").join("actions.xml");
        queue.set_xml_log_path(Some(broken.clone()));
        assert!(queue.take_xml_log_failure().is_none());
        let mut logger = queue.open_task_logger();
        logger.record_mkdir("/somewhere", Ok(()));
        let reason = logger.write_failure().expect("the logger keeps the reason");
        queue.note_xml_log_failure(&reason);
        let (path, reported) = queue
            .take_xml_log_failure()
            .expect("the queue hands the reason to the service");
        assert_eq!(path, broken);
        assert!(reported.contains("Cannot create XML log directory"), "{reported}");
        assert!(queue.take_xml_log_failure().is_none(), "a reason is handed over once");
    }
}

#[cfg(test)]
mod retry_eligibility_tests {
    use super::*;

    #[test]
    fn retry_requires_failed_or_cancelled_status_and_untouched_cleanup() {
        for status in ["queued", "running", "completed", "failed", "cancelled", "unknown"] {
            for cleanup in [false, true] {
                assert_eq!(transfer_retryable(status, cleanup, None),
                    matches!(status, "failed" | "cancelled") && !cleanup, "{status}/{cleanup}");
                let expected = if !matches!(status, "failed" | "cancelled") {
                    Some("task_not_failed_or_cancelled")
                } else if cleanup { Some("cleanup_started") } else { None };
                assert_eq!(transfer_retry_blocked_reason(status, cleanup, None), expected);
            }
        }
    }

    #[test]
    fn owned_staging_must_still_exist_and_cleanup_cannot_be_reversed() {
        let temp = tempfile::tempdir().unwrap();
        let stage = temp.path().join("stage");
        assert!(!transfer_retryable("failed", false, Some(&stage)));
        assert_eq!(transfer_retry_blocked_reason("failed", false, Some(&stage)), Some("staging_unavailable"));
        assert_eq!(transfer_retry_blocked_reason("failed", true, Some(&stage)), Some("cleanup_started"));
        std::fs::write(&stage, b"staged bytes").unwrap();
        assert!(transfer_retryable("failed", false, Some(&stage)));
        assert!(transfer_retryable("cancelled", false, Some(&stage)));
        assert!(!transfer_retryable("failed", true, Some(&stage)));
        std::fs::remove_file(&stage).unwrap();
        assert!(!transfer_retryable("failed", false, Some(&stage)));
    }

    #[test]
    fn queue_snapshot_reports_the_same_lifecycle_eligibility() {
        let mut task = QueuedTransferTask {
            id: 1, tab_id: None, direction: "local".into(), label: "fixture".into(),
            source: "source".into(), destination: "target".into(), status: "queued".into(),
            bytes_done: 0, bytes_total: 0, speed_bps: 0, error: None,
            cleanup_started: false, cleanup_stage_removed: false, cleanup_done: false,
            cleanup_error: None, cancel_flag: Arc::new(AtomicBool::new(false)),
            job: QueueJob::LocalCopyOrMove { source: "source".into(), target: "target".into(),
                move_item: false, policy: ConflictPolicy::Ask, flags: TransferFlags::default() },
        };
        for status in ["queued", "running", "completed", "failed", "cancelled"] {
            task.status = status.into();
            assert_eq!(task.as_json()["retryable"], matches!(status, "failed" | "cancelled"));
            let row = task.as_json();
            if matches!(status, "failed" | "cancelled") {
                assert!(row["retry_blocked_reason"].is_null());
            } else {
                assert_eq!(row["retry_blocked_reason"], "task_not_failed_or_cancelled");
            }
        }
        task.cleanup_started = true;
        assert_eq!(task.as_json()["retryable"], false);
        assert_eq!(task.as_json()["retry_blocked_reason"], "cleanup_started");
    }
}

#[cfg(test)]
mod transfer_safety_tests {
    use super::*;

    #[test]
    fn staging_cleanup_reports_both_file_and_directory_failures() {
        let path = Path::new("drop-fixture/item");
        let mut removed = false;
        let error = cleanup_staging_path_with(path, &mut removed,
            |_| Err("simulated file failure".into()),
            |_| panic!("must not remove parent after stage failure")).unwrap_err();
        assert!(error.contains("drop-fixture/item") && error.contains("simulated file failure"), "{error}");
        assert!(!removed);
        let error = cleanup_staging_path_with(path, &mut removed,
            |_| Ok(()), |_| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "simulated parent failure"))).unwrap_err();
        assert!(removed);
        assert!(error.contains("drop-fixture") && error.contains("simulated parent failure"), "{error}");
        // A directory cleanup retry must not delete a different file that
        // appeared at the former staging pathname after the first attempt.
        cleanup_staging_path_with(path, &mut removed,
            |_| panic!("stage was already removed"), |_| Ok(())).unwrap();
        let mut removed = false;
        cleanup_staging_path_with(path, &mut removed, |_| Ok(()),
            |_| Err(std::io::Error::from(std::io::ErrorKind::DirectoryNotEmpty))).unwrap();
        assert!(removed);
    }

    #[test]
    fn staging_cleanup_distinguishes_missing_from_inaccessible_path() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-directory");
        std::fs::write(&blocker, b"keep").unwrap();
        assert!(remove_path_any(&blocker.join("stage")).is_err());
        assert!(remove_path_any(&dir.path().join("absent")).is_ok());
        assert_eq!(std::fs::read(blocker).unwrap(), b"keep");
    }

    #[test]
    fn staging_cleanup_keeps_shared_batches_and_does_not_redelete_stage() {
        let dir = tempfile::tempdir().unwrap();
        let batch = dir.path().join("drop-shared");
        std::fs::create_dir(&batch).unwrap();
        let first = batch.join("first");
        let second = batch.join("second");
        std::fs::write(&first, b"one").unwrap();
        std::fs::write(&second, b"two").unwrap();
        let mut removed = false;
        cleanup_staging_path(&first, &mut removed).unwrap();
        assert!(!first.exists());
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
        std::fs::write(&first, b"new owner").unwrap();
        cleanup_staging_path(&first, &mut removed).unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), b"new owner");
        assert_eq!(std::fs::read(&second).unwrap(), b"two");
    }

    #[test]
    fn move_source_change_detection_rejects_modified_and_replaced_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source");
        std::fs::write(&path, b"original").unwrap();
        let before = std::fs::symlink_metadata(&path).unwrap();
        assert!(ensure_move_source_unchanged(&path, &before).is_ok());
        std::fs::write(&path, b"changed contents").unwrap();
        assert!(ensure_move_source_unchanged(&path, &before).is_err());
        let before = std::fs::symlink_metadata(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(ensure_move_source_unchanged(&path, &before).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("other", &path).unwrap();
            assert!(ensure_move_source_unchanged(&path, &before).is_err());
        }
    }

    #[test]
    fn sync_failure_reports_partial_work_and_baseline_save_errors() {
        let dir = tempfile::tempdir().unwrap();
        let state = SyncState::default();
        let saved = sync_apply_failure("transfer interrupted", state.save(&dir.path().join("state")));
        assert!(saved.contains("transfer interrupted"));
        assert!(saved.contains("some file operations may have already completed"));
        assert!(!saved.contains("baseline save failed"));
        // A directory at the state path makes atomic replacement fail even
        // under a privileged test runner, without relying on chmod.
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        let failed = sync_apply_failure("Synchronization cancelled.", state.save(&blocked));
        assert!(failed.starts_with("Synchronization baseline save failed"), "{failed}");
        assert!(failed.contains("Synchronization cancelled."));
        assert!(failed.contains("Baseline error:"));
        assert!(failure_requires_attention(&failed));
        assert!(failure_requires_attention("Move incomplete: source remains"));
        assert!(!failure_requires_attention(&saved));
    }

    #[test]
    fn cancellation_preserves_error_and_warns_about_partial_local_work() {
        let job = QueueJob::LocalCopyOrMove {
            source: PathBuf::from("source"), target: PathBuf::from("target"),
            move_item: false, policy: ConflictPolicy::Ask, flags: TransferFlags::default(),
        };
        let message = cancellation_message(&job, "provider failed during publication");
        assert!(message.contains("provider failed during publication"));
        assert!(message.contains("may have left changes"));
        assert!(!cancellation_message(&job, "Cancelled by user.").contains("Details:"));
    }

    #[test]
    fn unfinished_work_includes_queued_tasks_and_worker_cleanup() {
        let queue = QueueManager::new(tokio::sync::broadcast::channel(4).0, Arc::new(sshboss_platform::NativeLocalFs::new()));
        assert!(!queue.has_unfinished_work());
        // This synchronous test has no Tokio runtime, so the task stays queued.
        let id = queue.enqueue(None, "local", "fixture".into(), "source".into(), "target".into(), 0, false,
            QueueJob::LocalCopyOrMove { source: PathBuf::from("source"), target: PathBuf::from("target"), move_item: false, policy: ConflictPolicy::Ask, flags: TransferFlags::default() });
        assert!(queue.has_unfinished_work());
        assert!(queue.cancel(id));
        assert!(!queue.has_unfinished_work());
        queue.inner.lock().unwrap().worker_active = true;
        assert!(queue.has_unfinished_work());
        queue.inner.lock().unwrap().worker_active = false;
        assert!(!queue.has_unfinished_work());
    }

    #[test]
    fn tree_names_cannot_escape_destination() {
        for name in ["", ".", "..", "a/b", "a\\b", "c:d", "bad\nname"] {
            assert!(safe_tree_name(name).is_err(), "accepted {name:?}");
        }
        assert!(safe_tree_name("safe.txt").is_ok());
    }

    #[test]
    fn local_copy_does_not_replace_destination_created_during_copy() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source");
        let target = dir.join("target");
        std::fs::write(&source, vec![42u8; 1024 * 1024]).unwrap();
        let target_for_callback = target.clone();
        let progress = move |_: u64, _: u64| {
            if !target_for_callback.exists() {
                std::fs::write(&target_for_callback, b"concurrent data").unwrap();
            }
        };
        assert!(execute_local_item(&source, &target, false, ConflictPolicy::Ask, &AtomicBool::new(false), &progress).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"concurrent data");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn local_copy_cancellation_does_not_publish_partial_file() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source");
        let target = dir.join("target");
        std::fs::write(&source, vec![42u8; 1024 * 1024]).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let progress = move |_: u64, _: u64| flag.store(true, Ordering::SeqCst);
        assert!(execute_local_item(&source, &target, false, ConflictPolicy::Ask, &cancel, &progress).is_err());
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::write(&target, b"original").unwrap();
        cancel.store(false, Ordering::SeqCst);
        assert!(execute_local_item(&source, &target, false, ConflictPolicy::Overwrite, &cancel, &progress).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A destination whose existence could not be checked is refused rather than
    /// read as an empty one. The conflict policy, the refusal to write through a
    /// symlink and - for a move - the deletion of the source all sit behind that
    /// stat, so guessing "nothing there" is what turns a read error into lost
    /// data. `ENOTDIR` stands in for the failure because a runner cannot be made
    /// to refuse a permission: a regular file where a directory has to be answers
    /// the same way, and it is not `NotFound`.
    ///
    /// That holds on every platform but Windows, which answers the same shape
    /// with `ERROR_PATH_NOT_FOUND` - a `NotFound` - so the shape cannot reach the
    /// guard there and the Windows arm below provokes it with a name the platform
    /// refuses instead. The Windows arm also records what the shape does on that
    /// platform, because the difference is a blind spot rather than a detail.
    ///
    /// Both copies here run over OS paths, including the `LocalFs` one, which
    /// production only reaches when a side is a `content://` path. That is the
    /// point rather than a shortcut: a granted folder's bridge answers a missing
    /// document and an unreadable one the same way, so no SAF target can be made
    /// to fail this check, and the refusal the `LocalFs` arms now carry is
    /// reachable only from the OS side of them.
    #[test]
    #[cfg(not(windows))]
    fn local_copy_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-unchecked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let target = blocker.join("target.txt");
        let fs = sshboss_platform::NativeLocalFs::new();
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let from = source.to_string_lossy().into_owned();
        let to = target.to_string_lossy().into_owned();
        for policy in [ConflictPolicy::Ask, ConflictPolicy::Overwrite, ConflictPolicy::Skip, ConflictPolicy::Rename] {
            let error = execute_local_item_fs(&fs, &from, &to, false, policy, &cancel, &progress)
                .expect_err("an unchecked destination was read as an empty one");
            assert!(error.contains("Cannot check whether"), "{policy:?}: {error}");
        }
        // The move is the version that costs data on both sides: it refuses
        // before the copy starts, so the source is still there afterwards.
        let move_error = execute_local_item_fs(&fs, &from, &to, true, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("a move replaced a destination it could not check");
        assert!(move_error.contains("Cannot check whether"), "{move_error}");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        // The OS-path copy runs its own checks - `execute_local_item`'s policy
        // gate and then `local_copy_recursive`'s file branch - and both used to
        // read this as an empty destination.
        let plain_error = execute_local_item(&source, &target, false, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("an unchecked destination was read as an empty one");
        assert!(plain_error.contains("Cannot check whether"), "{plain_error}");
        // The preflight the `Ask` policy is supposed to raise a question from
        // cannot invent one either.
        let preflight = check_local_conflicts_and_overlap(&[source.clone()], &blocker, ConflictPolicy::Ask);
        match preflight {
            Err(error) => assert!(error.message.contains("Cannot check whether"), "{}", error.message),
            Ok(()) => panic!("the ask passed with a destination it could not check"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The same guarantee on Windows, provoked with a shape Windows can answer.
    ///
    /// A regular file where a directory has to be is `ERROR_PATH_NOT_FOUND`
    /// here, which is `NotFound`, so the arm the other platforms run reads that
    /// destination as an empty one and never reaches the guard. A name the
    /// platform will not accept at all is answered with `ERROR_INVALID_NAME`,
    /// which is not `NotFound`, and that is the failure the guard exists for: a
    /// destination whose existence could not be checked.
    ///
    /// The preflight the other arm ends on cannot be provoked here at all: it
    /// takes a destination directory and derives every name it checks from a
    /// real source file, so on Windows each of its stats answers `NotFound` and
    /// it reports no conflict. That is the same blind spot, and no caller would
    /// notice it either way - `check_local_conflicts_and_overlap` has none
    /// outside this module.
    #[test]
    #[cfg(windows)]
    fn local_copy_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-unchecked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let target = dir.join("target<invalid>.txt");
        let fs = sshboss_platform::NativeLocalFs::new();
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let from = source.to_string_lossy().into_owned();
        let to = target.to_string_lossy().into_owned();
        for policy in [ConflictPolicy::Ask, ConflictPolicy::Overwrite, ConflictPolicy::Skip, ConflictPolicy::Rename] {
            let error = execute_local_item_fs(&fs, &from, &to, false, policy, &cancel, &progress)
                .expect_err("an unchecked destination was read as an empty one");
            assert!(error.contains("Cannot check whether"), "{policy:?}: {error} - a name Windows refuses stopped answering as anything but NotFound, so this arm has to assert that the copy fails instead, and the guard's unreachability belongs in the ledger's queue-destination rows");
        }
        // The move is the version that costs data on both sides: it refuses
        // before the copy starts, so the source is still there afterwards.
        let move_error = execute_local_item_fs(&fs, &from, &to, true, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("a move replaced a destination it could not check");
        assert!(move_error.contains("Cannot check whether"), "{move_error}");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        // The OS-path copy runs its own checks - `execute_local_item`'s policy
        // gate and then `local_copy_recursive`'s file branch - and both used to
        // read this as an empty destination.
        let plain_error = execute_local_item(&source, &target, false, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("an unchecked destination was read as an empty one");
        assert!(plain_error.contains("Cannot check whether"), "{plain_error}");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");

        // The shape the other platforms use, kept here as the blind spot it is
        // on this one. The destination reads as missing, the guard does not
        // fire, and the copy fails on its own instead - today with a raw
        // `Filesystem error: Cannot create a file when that file already exists.
        // (os error 183)` rather than an explanation. What that costs is the
        // reason the user is given, not the data: a copy that fails never
        // reaches the deletion of a move's source. Only that much is asserted,
        // so this arm does not fail if Windows ever starts answering the shape
        // the way the others do.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let under_a_file = blocker.join("target.txt").to_string_lossy().into_owned();
        let blind = execute_local_item_fs(&fs, &from, &under_a_file, false, ConflictPolicy::Ask, &cancel, &progress)
            .expect_err("a copy whose destination sits under a regular file succeeded");
        assert!(!blind.is_empty(), "the copy failed without saying why");
        assert!(!blocker.join("target.txt").exists(), "the copy published a file under a regular file");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The refusal above is only honest if a destination that really is missing
    /// still copies. `NotFound` is the answer every one of these checks proceeds
    /// on, and reading it as a failure instead would fail the first copy into
    /// every folder that has nothing in it yet - which on a granted folder is
    /// every copy there ever is, because the bridge cannot tell the two apart.
    /// These run over OS paths for the same reason the refusal above does.
    #[test]
    fn local_copy_still_publishes_to_a_destination_that_is_missing() {
        let dir = std::env::temp_dir().join(format!("sshboss-copy-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let target = dir.join("target.txt");
        let fs = sshboss_platform::NativeLocalFs::new();
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        for policy in [ConflictPolicy::Ask, ConflictPolicy::Overwrite, ConflictPolicy::Skip, ConflictPolicy::Rename] {
            let _ = std::fs::remove_file(&target);
            execute_local_item_fs(&fs, &source.to_string_lossy(), &target.to_string_lossy(),
                false, policy, &cancel, &progress)
                .unwrap_or_else(|error| panic!("{policy:?} refused a destination nothing was in: {error}"));
            assert_eq!(std::fs::read(&target).unwrap(), b"payload", "{policy:?}");
        }
        // The directory branch has a check of its own, and a missing destination
        // there means `mkdir_all` rather than a refusal.
        let tree = dir.join("tree");
        std::fs::create_dir_all(tree.join("nested")).unwrap();
        std::fs::write(tree.join("nested").join("leaf.txt"), b"leaf").unwrap();
        let copied_tree = dir.join("tree-copy");
        execute_local_item_fs(&fs, &tree.to_string_lossy(), &copied_tree.to_string_lossy(),
            false, ConflictPolicy::Ask, &cancel, &progress)
            .unwrap_or_else(|error| panic!("a directory copy refused a destination nothing was in: {error}"));
        assert_eq!(std::fs::read(copied_tree.join("nested").join("leaf.txt")).unwrap(), b"leaf");
        // Same on the OS-path copy, whose checks are a separate set of arms.
        let plain_target = dir.join("plain-target.txt");
        execute_local_item(&source, &plain_target, false, ConflictPolicy::Ask, &cancel, &progress)
            .unwrap_or_else(|error| panic!("an OS-path copy refused a destination nothing was in: {error}"));
        assert_eq!(std::fs::read(&plain_target).unwrap(), b"payload");
        // And its preflight reports no conflict for a destination that is free.
        // The destination is a folder of its own: pointed at the source's own
        // parent it would trip the identical-path refusal before the check ran.
        let dest = dir.join("destination");
        std::fs::create_dir_all(&dest).unwrap();
        check_local_conflicts_and_overlap(&[source.clone()], &dest, ConflictPolicy::Ask)
            .unwrap_or_else(|error| panic!("a free destination was reported as a conflict: {}", error.message));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn filter_excluded_sync_items_preserves_baseline_and_kept_parent_dirs() {
        let mk = |action: SyncAction, rel: &str, is_dir: bool| SyncItem {
            action,
            rel_path: rel.to_string(),
            is_directory: is_dir,
            local_size: 10,
            remote_size: 10,
            local_mtime: 100,
            remote_mtime: 100,
            local_mode: 0o644,
            remote_mode: 0o644,
            reason: String::new(),
        };
        let plan = vec![
            mk(SyncAction::None, "same.txt", false),
            mk(SyncAction::Conflict, "clash.txt", false),
            mk(SyncAction::Upload, "docs", true),
            mk(SyncAction::Upload, "docs/ready.txt", false),
            mk(SyncAction::Upload, "docs/draft.txt", false),
            mk(SyncAction::DeleteRemote, "old/keep.txt", false),
            mk(SyncAction::DeleteRemote, "old/remove.txt", false),
            mk(SyncAction::DeleteRemote, "old", true),
        ];
        let excluded: BTreeSet<String> = ["docs/draft.txt", "old/keep.txt"]
            .into_iter()
            .map(String::from)
            .collect();
        let filtered = filter_excluded_sync_items(plan, &excluded);
        let rels: Vec<&str> = filtered.iter().map(|i| i.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec!["same.txt", "clash.txt", "docs", "docs/ready.txt", "old/remove.txt"]
        );

        let dir_excluded: BTreeSet<String> = ["docs"].into_iter().map(String::from).collect();
        let dir_filtered = filter_excluded_sync_items(filtered, &dir_excluded);
        let dir_rels: Vec<&str> = dir_filtered.iter().map(|i| i.rel_path.as_str()).collect();
        assert_eq!(dir_rels, vec!["same.txt", "clash.txt", "old/remove.txt"]);
    }

    fn extended_stat(mtime_secs: i64, is_dir: bool) -> sshboss_platform::gui_os::ExtendedLocalStat {
        sshboss_platform::gui_os::ExtendedLocalStat {
            size: 12,
            mtime_secs,
            mtime_ns: mtime_secs as i128 * 1_000_000_000,
            is_dir,
            is_symlink: false,
            broken_link: false,
            permissions: "-rw-r--r--".to_string(),
            mode: 0o644,
            owner: "1000".to_string(),
            group: "1000".to_string(),
            link_target: None,
            date: String::new(),
        }
    }

    fn remote_entry(mtime: i64, is_dir: bool) -> sshboss_types::FileEntry {
        sshboss_types::FileEntry {
            name: "notes.txt".to_string(),
            size: 12,
            is_dir,
            is_symlink: false,
            broken_link: false,
            date: String::new(),
            mtime,
            permissions: "-rw-r--r--".to_string(),
            owner: None,
            group: None,
        }
    }

    fn unreadable_local() -> Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError> {
        Err(sshboss_platform::PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "simulated refusal",
        )))
    }

    fn missing_local() -> Result<sshboss_platform::gui_os::ExtendedLocalStat, sshboss_platform::PlatformError> {
        Err(sshboss_platform::PlatformError::Io(std::io::Error::from(
            std::io::ErrorKind::NotFound,
        )))
    }

    /// "Only if newer" wrapped both of its timestamps in `if let (Ok(..), Ok(..))`
    /// at three of the four sites that apply it, so a read the operating system
    /// refused made the comparison vanish and the file transferred: the filter
    /// became "every file" exactly when it could not be evaluated. These drive the
    /// decision those three sites now share. The two remote sites need a session
    /// double to reach and this module has none - the doubles live in the service
    /// crate's own - so what is covered here is the classification, and the wiring
    /// at each site is a reading of the source.
    #[test]
    fn newer_only_refuses_a_timestamp_it_could_not_read() {
        let readable = Ok(extended_stat(1_000, false));
        let source_reason = match newer_only_decision(
            newer_only_source(&unreadable_local()),
            newer_only_local_destination(&readable),
        ) {
            NewerCheck::Refuse(reason) => reason,
            other => panic!("an unreadable source did not refuse the filter: {other:?}"),
        };
        assert!(source_reason.contains("source timestamp"), "{source_reason}");
        assert!(source_reason.contains("simulated refusal"), "{source_reason}");
        match newer_only_decision(
            newer_only_source(&readable),
            newer_only_local_destination(&unreadable_local()),
        ) {
            NewerCheck::Refuse(reason) => {
                assert!(reason.contains("destination timestamp"), "{reason}");
                assert!(reason.contains("simulated refusal"), "{reason}");
            }
            other => panic!("an unreadable destination did not refuse the filter: {other:?}"),
        }
        // The remote side refuses the same way, whatever the protocol called the
        // failure: a poisoned control connection is the shape FTP reports.
        let poisoned: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Err(
            sshboss_proto::ProtoError::Transport(
                "FTP control connection is unusable after an interrupted transfer; reconnect."
                    .to_string(),
            ),
        );
        match newer_only_decision(
            newer_only_source(&readable),
            newer_only_remote_destination(&poisoned),
        ) {
            NewerCheck::Refuse(reason) => {
                assert!(reason.contains("destination timestamp"), "{reason}");
                assert!(reason.contains("reconnect"), "{reason}");
            }
            other => panic!("a poisoned control connection did not refuse the filter: {other:?}"),
        }
        // The sentence a user gets names the file and the operating system's
        // reason, and nothing else.
        let message = unchecked_newer_only("notes.txt", &source_reason);
        assert!(
            message.contains("Cannot check whether 'notes.txt' is newer than its destination"),
            "{message}"
        );
        assert!(message.contains(source_reason.as_str()), "{message}");
    }

    /// The refusal above is only honest if the filter still filters: a destination
    /// that is at least as new as the source is left alone, which is what a second
    /// run over an unchanged tree is for, and one that is older still copies.
    #[test]
    fn newer_only_still_skips_a_destination_that_is_up_to_date() {
        let source = Ok(extended_stat(1_000, false));
        for at in [1_000i64, 2_000] {
            let local = Ok(extended_stat(at, false));
            assert!(
                matches!(
                    newer_only_decision(
                        newer_only_source(&source),
                        newer_only_local_destination(&local)
                    ),
                    NewerCheck::Skip
                ),
                "a local destination at {at} was not left alone"
            );
            // The error type has to be named. An `Ok` says nothing about it and
            // `newer_only_remote_destination` is generic over anything displayable,
            // so there is nothing for inference to hold on to - two of these
            // bindings failed to compile for exactly that reason (E0282) once a
            // toolchain looked at them. `ProtoError` is what the ASCII upload path
            // passes in production, so this is the instantiation that matters.
            let remote: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(at, false)));
            assert!(
                matches!(
                    newer_only_decision(
                        newer_only_source(&source),
                        newer_only_remote_destination(&remote)
                    ),
                    NewerCheck::Skip
                ),
                "a remote destination at {at} was not left alone"
            );
        }
        // A download's pairing: the listing answers the source side and the local
        // filesystem the destination.
        let entry = remote_entry(1_000, false);
        let local = Ok(extended_stat(1_000, false));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_entry_side(&entry),
                    newer_only_local_destination(&local)
                ),
                NewerCheck::Skip
            ),
            "a download did not leave a local file of the same age alone"
        );
        let older = Ok(extended_stat(500, false));
        assert!(
            matches!(
                newer_only_decision(newer_only_source(&source), newer_only_local_destination(&older)),
                NewerCheck::Transfer
            ),
            "an older local destination was skipped"
        );
        let older_remote: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(500, false)));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&older_remote)
                ),
                NewerCheck::Transfer
            ),
            "an older remote destination was skipped"
        );
    }

    /// And the shapes that are not a refusal: a destination that is not there, a
    /// directory, and a timestamp of zero all still transfer. Zero is what an FTP
    /// server without `MDTM` and an S3 prefix answer for a file they do have, and
    /// what `stat_extended` answers when a filesystem will not date a file, so
    /// reading it as "older" would skip files that have to be copied and reading
    /// it as a failure would refuse a working configuration.
    #[test]
    fn newer_only_transfers_when_there_is_nothing_to_compare() {
        let source = Ok(extended_stat(1_000, false));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_local_destination(&missing_local())
                ),
                NewerCheck::Transfer
            ),
            "a destination that is not there was refused"
        );
        let absent: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(None);
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&absent)
                ),
                NewerCheck::Transfer
            ),
            "a remote destination that is not there was refused"
        );
        // A source that is not there transfers too, so the copy fails on its own
        // terms rather than blaming a filter it never reached.
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&missing_local()),
                    newer_only_local_destination(&source)
                ),
                NewerCheck::Transfer
            ),
            "a missing source was reported as a filter failure"
        );
        let directory = Ok(extended_stat(9_000, true));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_local_destination(&directory)
                ),
                NewerCheck::Transfer
            ),
            "a directory destination was compared against a file"
        );
        let remote_directory: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(9_000, true)));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&remote_directory)
                ),
                NewerCheck::Transfer
            ),
            "a remote directory destination was compared against a file"
        );
        let undated = Ok(extended_stat(0, false));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&undated),
                    newer_only_local_destination(&directory)
                ),
                NewerCheck::Transfer
            ),
            "a source with no usable timestamp was refused"
        );
        let zero_remote: Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> = Ok(Some(remote_entry(0, false)));
        assert!(
            matches!(
                newer_only_decision(
                    newer_only_source(&source),
                    newer_only_remote_destination(&zero_remote)
                ),
                NewerCheck::Transfer
            ),
            "a remote timestamp of zero was refused"
        );
    }

    /// The classifier above is the policy; this is a site that applies it. A
    /// local-to-local copy with the filter set asks for both timestamps, and a
    /// destination under a regular file answers `ENOTDIR` on this platform, which
    /// is not "not there": the copy used to transfer anyway.
    #[test]
    #[cfg(not(windows))]
    fn local_copy_with_newer_only_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-newer-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, b"not a directory").unwrap();
        let target = blocker.join("target.txt");
        let mut flags = TransferFlags::default();
        flags.newer_only = true;
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let mut copied = 0u64;
        let error = local_copy_recursive_with_flags(
            &source, &target, ConflictPolicy::Ask, &flags, &cancel, &mut copied, 1, &progress,
        )
        .expect_err("a copy applied a filter it could not evaluate");
        assert!(
            error.contains("Cannot check whether 'source.txt' is newer than its destination"),
            "{error}"
        );
        assert_eq!(copied, 0, "the copy moved bytes after refusing the filter");
        assert!(!target.exists(), "the copy published a file under a regular file");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        assert_eq!(std::fs::read(&blocker).unwrap(), b"not a directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Windows shape of the same site. A destination under a regular file
    /// answers `ERROR_PATH_NOT_FOUND` here, so that shape stays the blind spot it
    /// is for every other check on this platform; an invalid name is the one
    /// destination Windows answers with something else, which is the same bet the
    /// destination-guard case above makes and shares its risk.
    #[test]
    #[cfg(windows)]
    fn local_copy_with_newer_only_refuses_a_destination_it_cannot_check() {
        let dir = std::env::temp_dir().join(format!("sshboss-newer-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        std::fs::write(&source, b"payload").unwrap();
        let target = dir.join("target<invalid>.txt");
        let mut flags = TransferFlags::default();
        flags.newer_only = true;
        let cancel = AtomicBool::new(false);
        let progress = |_: u64, _: u64| {};
        let mut copied = 0u64;
        let error = local_copy_recursive_with_flags(
            &source, &target, ConflictPolicy::Ask, &flags, &cancel, &mut copied, 1, &progress,
        )
        .expect_err("a copy applied a filter it could not evaluate");
        assert!(
            error.contains("Cannot check whether 'source.txt' is newer than its destination"),
            "{error}"
        );
        assert_eq!(copied, 0, "the copy moved bytes after refusing the filter");
        assert_eq!(std::fs::read(&source).unwrap(), b"payload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Chunk 1 left the wiring at the two remote sites as a reading of the
    /// source, because reaching them needs a session double and this module
    /// had none. The upload site decides its newer check from `stat` alone, so
    /// the smallest honest double does reach it: `stat` answers from a preset
    /// and every other method panics, which turns "the case touched something
    /// it should not" into a test failure rather than a transfer.
    struct StatOnlySession {
        stat: Mutex<Result<Option<sshboss_types::FileEntry>, String>>,
    }

    #[async_trait::async_trait]
    impl RemoteSession for StatOnlySession {
        fn scheme(&self) -> ProtocolScheme {
            ProtocolScheme::Ftp
        }
        async fn pwd(&self) -> Result<String, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not ask a session for its directory")
        }
        async fn stat(&self, _remote_path: &str) -> Result<Option<sshboss_types::FileEntry>, sshboss_proto::ProtoError> {
            self.stat.lock().expect("m").clone().map_err(sshboss_proto::ProtoError::Transport)
        }
        async fn list_dir(&self, _remote_path: &str) -> Result<Vec<sshboss_types::FileEntry>, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not list a directory")
        }
        async fn mkdir(&self, _remote_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not create a directory")
        }
        async fn remove_file(&self, _remote_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not remove a file")
        }
        async fn remove_dir(&self, _remote_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not remove a directory")
        }
        async fn rename(&self, _from: &str, _to: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not rename")
        }
        async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not copy")
        }
        async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not symlink")
        }
        async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not chmod")
        }
        async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not set a timestamp")
        }
        async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not checksum")
        }
        async fn download(
            &self,
            _remote_path: &str,
            _opts: sshboss_proto::TransferRequest,
            _sink: &mut (dyn tokio::io::AsyncWrite + Unpin + Send),
            _progress: Option<&ProgressCallback>,
        ) -> Result<u64, sshboss_proto::ProtoError> {
            panic!("the newer-only cases must not download")
        }
        async fn upload(
            &self,
            _remote_path: &str,
            _opts: sshboss_proto::TransferRequest,
            _source: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
            _total_size: Option<u64>,
            _progress: Option<&ProgressCallback>,
        ) -> Result<u64, sshboss_proto::ProtoError> {
            panic!("a skipped or refused upload still uploaded")
        }
    }

    /// The upload site's newer check, end to end: a control connection the
    /// protocol cannot read a remote timestamp through is not an answer, so
    /// the site refuses and names the leaf and the protocol's reason; and the
    /// same wiring still filters, skipping a destination at least as new as
    /// the source without asking the session for a single byte — the double's
    /// `upload` panics if that skip ever leaks into a transfer.
    #[test]
    fn ascii_upload_with_newer_only_reaches_the_remote_site() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("notes.txt");
        std::fs::write(&source, b"payload\n").unwrap();
        let flags = TransferFlags {
            newer_only: true,
            transfer_mode: TransferMode::Ascii,
            ..Default::default()
        };
        let mut logger = SessionLogger::open(None, 0, false, None, None, false, "newer-only").unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let session = StatOnlySession {
            stat: Mutex::new(Err(
                "FTP control connection is unusable after an interrupted transfer; reconnect."
                    .to_string(),
            )),
        };
        let error = runtime
            .block_on(upload_staged_or_binary_file(
                &session,
                &source,
                "/remote/notes.txt",
                &flags,
                &mut logger,
                None,
            ))
            .expect_err("an unreadable remote timestamp transferred instead of refusing");
        assert!(
            error.contains("Cannot check whether 'notes.txt' is newer than its destination"),
            "{error}"
        );
        assert!(error.contains("reconnect"), "{error}");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let session = StatOnlySession {
            stat: Mutex::new(Ok(Some(remote_entry(now + 60, false)))),
        };
        let skipped = runtime
            .block_on(upload_staged_or_binary_file(
                &session,
                &source,
                "/remote/notes.txt",
                &flags,
                &mut logger,
                None,
            ))
            .expect("a destination newer than the source did not answer at all");
        assert!(!skipped, "an up-to-date destination transferred anyway");
    }
}
