//! Resumable `.filepart` transfer engine, ASCII/automatic EOL conversion,
//! speed throttling, permissions & timestamp preservation, S3 `-versionid=`,
//! and stdin/stdout (`-`) streaming.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, atomic::{AtomicBool, Ordering}};

use sshboss_crypto::digests::sha256_hex;
use sshboss_platform::terminal::{
    apply_local_file_times, apply_local_permissions, is_interrupted, stat_local_path,
};
use sshboss_platform::{saf_document_too_large, LocalFs, MAX_SAF_DOCUMENT_BYTES};
use sshboss_proto::{ProgressCallback, RemoteSession, TransferRequest};
use sshboss_types::{FileEntry, ProtocolScheme, TransferMode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt, AsyncSeekExt};
use crate::filemask::{FileMask, join_remote_path, mode_from_permissions_str};
use crate::presets::{PresetPermissions, ResumeSupportMode, TransferPreset};
use crate::text_mode::{EolStyle, convert_eol_bytes, wants_ascii_conversion};
use crate::xml_log::SessionLogger;

const MAX_STAGE_NAME_BYTES: usize = 255;

#[derive(Debug, Clone)]
pub struct TransferFlags {
    pub transfer_mode: TransferMode,
    pub preserve_time: bool,
    pub preserve_time_dirs: bool,
    pub newer_only: bool,
    pub latest_only: bool,
    pub delete_source: bool,
    pub resume: bool,
    /// Explicit acknowledgement that FTP/SFTP cannot pin a remote snapshot.
    pub allow_best_effort_resume: bool,
    pub append: bool,
    pub recursive: bool,
    /// Do not replace an existing destination; fail if the protocol cannot enforce this.
    pub no_clobber: bool,
    /// User acknowledged FTP's non-atomic rename and overwrite race.
    pub ftp_risky_publish: bool,
    /// User acknowledged SFTP's non-atomic publish and overwrite race.
    /// Publishes through an exclusively-created stage renamed onto the
    /// destination on the server (atomic where the server has
    /// posix-rename); the destination is never unlinked first.
    pub sftp_risky_publish: bool,
    /// Server-side compare-and-replace using a previously approved strong ETag.
    pub overwrite_etag: Option<String>,
    /// Read only the remote representation matching this strong ETag.
    pub source_etag: Option<String>,
    /// Cooperative cancellation checked between I/O operations.
    pub cancel_flag: Option<Arc<AtomicBool>>,
    /// Use an owned temporary stage and remove it after a fresh download.
    pub cleanup_download_stage: bool,
    /// Merge an explicitly approved existing SFTP directory without replacing files.
    pub merge_directories: bool,
    pub resume_support: ResumeSupportMode,
    pub explicit_resume_support: bool,
    pub permissions: PresetPermissions,
    pub speed_kbytes_per_sec: Option<u64>,
    pub version_id: Option<String>,
    pub file_mask: FileMask,
    pub eol_override: Option<EolStyle>,
}

impl Default for TransferFlags {
    fn default() -> Self {
        Self {
            transfer_mode: TransferMode::Binary,
            preserve_time: true,
            preserve_time_dirs: false,
            newer_only: false,
            latest_only: false,
            delete_source: false,
            resume: false,
            allow_best_effort_resume: false,
            append: false,
            recursive: false,
            no_clobber: false,
            ftp_risky_publish: false,
            sftp_risky_publish: false,
            overwrite_etag: None,
            source_etag: None,
            cancel_flag: None,
            cleanup_download_stage: false,
            merge_directories: false,
            resume_support: ResumeSupportMode::Smart(100 * 1024),
            explicit_resume_support: false,
            permissions: PresetPermissions::Off,
            speed_kbytes_per_sec: None,
            version_id: None,
            file_mask: FileMask::default(),
            eol_override: None,
        }
    }
}

impl TransferFlags {
    pub fn apply_preset(&mut self, preset: &TransferPreset) {
        if let Some(m) = preset.transfer_mode {
            self.transfer_mode = m;
        }
        if let Some(pt) = preset.preserve_time {
            self.preserve_time = pt;
        }
        if let Some(ptd) = preset.preserve_time_dirs {
            self.preserve_time_dirs = ptd;
        }
        if let Some(no) = preset.newer_only {
            self.newer_only = no;
        }
        if let Some(perms) = preset.permissions {
            self.permissions = perms;
        }
        if let Some(rs) = preset.resume_support {
            self.resume_support = rs;
        }
        if let Some(sp) = preset.speed_kbytes_per_sec {
            self.speed_kbytes_per_sec = if sp == 0 { None } else { Some(sp) };
        }
        if let Some(eol) = preset.eol {
            self.eol_override = Some(eol);
        }
        if !preset.mask.is_empty() && self.file_mask.is_empty() {
            if let Ok(m) = FileMask::parse(&preset.mask) {
                self.file_mask = m;
            }
        }
    }
}

/// Computes the `.filepart` (or S3 version-scoped `.filepart.v<sha256>`) stage filename.
pub fn stage_suffix(version_id: Option<&str>) -> String {
    match version_id.filter(|s| !s.is_empty()) {
        Some(vid) => format!(".filepart.v{}", sha256_hex(vid.as_bytes())),
        None => ".filepart".to_string(),
    }
}

pub fn remote_stage_path(remote_target: &str, version_id: Option<&str>) -> Option<String> {
    let suffix = stage_suffix(version_id);
    let leaf = remote_target.rsplit('/').next().unwrap_or(remote_target);
    if leaf.len() + suffix.len() > MAX_STAGE_NAME_BYTES {
        return None;
    }
    Some(format!("{remote_target}{suffix}"))
}

pub fn local_stage_path(local_target: &Path, version_id: Option<&str>) -> Option<PathBuf> {
    let suffix = stage_suffix(version_id);
    let leaf = local_target.file_name()?.to_string_lossy();
    if leaf.len() + suffix.len() > MAX_STAGE_NAME_BYTES {
        return None;
    }
    let mut os = local_target.as_os_str().to_os_string();
    os.push(&suffix);
    Some(PathBuf::from(os))
}

/// Determines whether a file transfer should use `.filepart` temporary staging.
pub fn should_use_filepart(
    flags: &TransferFlags,
    scheme: ProtocolScheme,
    is_upload: bool,
    effective_ascii: bool,
    source_size: u64,
) -> bool {
    if effective_ascii || flags.append {
        return false;
    }
    // S3 uploads have native multipart checkpoints (`s3_multipart_resume.json`),
    // while S3 `CopyObject` for `.filepart` rename would double object writes unless requested.
    if is_upload && scheme == ProtocolScheme::S3 {
        return matches!(flags.resume_support, ResumeSupportMode::On);
    }
    if flags.resume {
        return !matches!(flags.resume_support, ResumeSupportMode::Off);
    }
    match flags.resume_support {
        ResumeSupportMode::On => true,
        ResumeSupportMode::Off => false,
        ResumeSupportMode::Smart(threshold) => source_size >= threshold,
    }
}

/// AsyncRead adapter that checks `sshboss_platform::terminal::is_interrupted()` on every read,
/// returning `ErrorKind::Interrupted` immediately on Ctrl+C / SIGTERM so `.filepart` stays intact.
struct InterruptibleReader<R> {
    inner: R,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl<R: AsyncRead + Unpin> AsyncRead for InterruptibleReader<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.cancel_flag.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, "Transfer cancelled.")));
        }
        if is_interrupted() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "Transfer interrupted by signal.",
            )));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

/// AsyncWrite adapter that checks `sshboss_platform::terminal::is_interrupted()` on every write.
struct InterruptibleWriter<W> {
    inner: W,
    cancel_flag: Option<Arc<AtomicBool>>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for InterruptibleWriter<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.cancel_flag.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            return std::task::Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, "Transfer cancelled.")));
        }
        if is_interrupted() {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "Transfer interrupted by signal.",
            )));
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn speed_u32(speed: Option<u64>) -> u32 {
    speed
        .map(|s| s.min(u64::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

fn is_webdav_scheme(scheme: ProtocolScheme) -> bool {
    matches!(
        scheme,
        ProtocolScheme::Dav
            | ProtocolScheme::Davs
            | ProtocolScheme::Webdav
            | ProtocolScheme::Webdavs
    )
}

fn is_ftp_scheme(scheme: ProtocolScheme) -> bool {
    matches!(
        scheme,
        ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes
    )
}

fn validate_protocol_transfer_flags(
    flags: &TransferFlags,
    scheme: ProtocolScheme,
    is_upload: bool,
) -> Result<(), String> {
    if flags.resume && flags.append {
        return Err("Cannot combine '-resume' and '-append'.".to_string());
    }
    if flags.version_id.is_some() {
        if scheme != ProtocolScheme::S3 {
            return Err("'-versionid' is available only for S3 sessions.".to_string());
        }
        if is_upload {
            return Err("'-versionid' cannot be used with 'put'.".to_string());
        }
        if flags.delete_source {
            return Err("Cannot delete a versioned download source without a conditional version delete.".to_string());
        }
    }
    if flags.append {
        if !is_upload {
            return Err(
                "'-append' on 'get' is supported only when appending to a local file.".to_string(),
            );
        }
        if scheme != ProtocolScheme::Sftp && !is_ftp_scheme(scheme) {
            return Err(format!(
                "'-append' is not supported for {} protocol.",
                scheme.as_str().to_uppercase()
            ));
        }
    }
    if matches!(scheme, ProtocolScheme::Scp | ProtocolScheme::Ssh)
        && (flags.resume
            || matches!(flags.resume_support, ResumeSupportMode::On)
            || (flags.explicit_resume_support
                && matches!(flags.resume_support, ResumeSupportMode::Smart(_))))
    {
        return Err("The SCP protocol cannot resume transfers.".to_string());
    }
    Ok(())
}

/// Resume a supported conditional download only after comparing every existing partial byte
/// against the same ETag-pinned remote representation. The existing partial is
/// read-only and is never deleted or modified by this routine.
pub async fn download_verified_resume(
    session: &dyn RemoteSession, remote_path: &str, info: &FileEntry, local_dest: &Path,
    flags: &TransferFlags, logger: &mut SessionLogger, progress: Option<&ProgressCallback>,
) -> Result<(), String> {
    let etag = flags.source_etag.as_deref().ok_or("Verified resume requires a strong source ETag.")?;
    if !flags.no_clobber || flags.append || flags.delete_source || flags.transfer_mode != TransferMode::Binary {
        return Err("Verified resume requires a fresh binary, no-overwrite download.".to_string());
    }
    if flags.version_id.is_some() && session.scheme() != ProtocolScheme::S3 {
        return Err("Version-specific resume is available only for S3.".to_string());
    }
    let checkpoint = local_stage_path(local_dest, flags.version_id.as_deref()).ok_or("Cannot construct a safe partial-file name.")?;
    let existing = match std::fs::symlink_metadata(&checkpoint) {
        Ok(meta) if meta.is_file() && !meta.file_type().is_symlink() => true,
        Ok(_) => return Err("Resume partial must be a regular file, not a symlink or directory.".to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(format!("Cannot inspect resume partial: {error}")),
    };
    let parent = local_dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let stage_dir = tempfile::Builder::new().prefix(".sshboss-resume-").rand_bytes(16).tempdir_in(parent)
        .map_err(|e| format!("Cannot create private resume directory: {e}"))?;
    sshboss_platform::create_private_dir(stage_dir.path()).map_err(|e| format!("Cannot secure resume directory: {e}"))?;
    let temp = tempfile::Builder::new().prefix("download-").rand_bytes(16).tempfile_in(stage_dir.path())
        .map_err(|e| format!("Cannot create temporary download: {e}"))?;
    let (std_file, mut stage) = temp.into_parts();
    let mut file = tokio::fs::File::from_std(std_file);
    let mut offset = 0u64;
    if existing {
        let input = sshboss_platform::open_private_file_no_follow(&checkpoint).map_err(|e| format!("Cannot safely open resume partial: {e}"))?;
        let input = tokio::fs::File::from_std(input);
        let reader = InterruptibleReader { inner: input, cancel_flag: flags.cancel_flag.clone() };
        let mut reader = reader.take(info.size.saturating_add(1));
        offset = tokio::io::copy(&mut reader, &mut file).await.map_err(|e| format!("Cannot copy resume partial: {e}"))?;
        drop(reader);
        if offset > info.size { return Err("Resume partial is larger than the remote file.".to_string()); }
        file.flush().await.map_err(|e| format!("Cannot flush resume staging file: {e}"))?;
        if offset > 0 {
            if (session.scheme() == ProtocolScheme::Sftp || is_ftp_scheme(session.scheme())) && !flags.allow_best_effort_resume {
                return Err("FTP/SFTP resume cannot pin the source; explicit best-effort resume approval is required.".to_string());
            }
            file.seek(std::io::SeekFrom::Start(0)).await.map_err(|e| e.to_string())?;
            let mut reader = InterruptibleReader { inner: &mut file, cancel_flag: flags.cancel_flag.clone() };
            session.verify_prefix_if_match(remote_path, etag, offset, info.size, &mut reader, flags.version_id.as_deref(), speed_u32(flags.speed_kbytes_per_sec)).await.map_err(|e| e.to_string())?;
        }
        file.seek(std::io::SeekFrom::End(0)).await.map_err(|e| e.to_string())?;
    }
    let result = if offset < info.size || info.size == 0 {
        let request = TransferRequest { resume_offset: offset, append: false, preserve_time: false, mtime: None, permissions: None, speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec), version_id: flags.version_id.clone() };
        let mut writer = InterruptibleWriter { inner: &mut file, cancel_flag: flags.cancel_flag.clone() };
        session.download_if_match(remote_path, etag, request, &mut writer, progress).await.map_err(|e| e.to_string())
    } else { Ok(0) };
    let flush = file.flush().await;
    drop(file);
    let received = match result {
        Ok(n) => n,
        Err(error) => {
            let cancelled = flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst));
            if !existing && !cancelled && flush.is_ok() && std::fs::metadata(&stage).is_ok_and(|m| m.len() > 0) {
                if publish_owned_stage_no_replace(&mut stage, &checkpoint).is_ok() {
                    return Err(format!("{error}; a partial file was saved at '{}'.", checkpoint.display()));
                }
            }
            return Err(error);
        }
    };
    flush.map_err(|e| format!("Cannot flush resume staging file: {e}"))?;
    if offset.checked_add(received) != Some(info.size) { return Err("Remote file length changed during verified resume.".to_string()); }
    if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) { return Err("Transfer cancelled before publication.".to_string()); }
    apply_downloaded_attrs(stage.as_ref(), info, flags);
    publish_owned_stage_no_replace(&mut stage, local_dest).map_err(|e| format!("Cannot publish resumed file '{}': {e}", local_dest.display()))?;
    logger.record_transfer(false, remote_path, &local_dest.display().to_string(), Some(info.size), Ok(()));
    Ok(())
}

// Android SELinux denies app hard links, even within private storage, so the
// platform crate publishes with whichever atomic no-replace primitive the OS
// offers (hard link elsewhere, no-replace rename on Android). The engine stays
// free of target_os branches: one call, one contract. Cleanup is disarmed after
// publication so Drop cannot unlink a new file created at the staging pathname.
fn publish_owned_stage_no_replace(stage: &mut tempfile::TempPath, destination: &Path) -> std::io::Result<()> {
    sshboss_platform::publish_no_replace(stage.as_ref(), destination)
        .map_err(platform_error_to_io)?;
    stage.disable_cleanup(true);
    Ok(())
}

/// Keeps the caller's `io::Result` contract while the reason travels as text.
fn platform_error_to_io(error: sshboss_platform::PlatformError) -> std::io::Error {
    match error {
        sshboss_platform::PlatformError::Io(io) => io,
        other => std::io::Error::new(std::io::ErrorKind::Other, other.to_string()),
    }
}

// Consume a private TempPath when publishing it. Otherwise its Drop would
// unlink the old pathname a second time after publication, potentially
// removing an unrelated file created there in the meantime.
fn publish_download_stage(
    stage: &Path, destination: &Path, no_clobber: bool,
    cleanup: &mut Option<tempfile::TempPath>,
) -> std::io::Result<()> {
    if no_clobber {
        sshboss_platform::publish_no_replace(stage, destination)
            .map_err(platform_error_to_io)?;
        if let Some(mut path) = cleanup.take() {
            // The staged name is now a hard link (or a moved file) and must not
            // be unlinked again; a later file could have taken the pathname.
            path.disable_cleanup(true);
        } else {
            let _ = std::fs::remove_file(stage);
        }
        Ok(())
    } else if let Some(path) = cleanup.take() {
        path.persist(destination).map_err(|error| error.error)
    } else {
        std::fs::rename(stage, destination)
    }
}

/// Copy an ordinary checkpoint into an isolated stage before verifying it.
/// The checkpoint is never appended to, renamed, or deleted by this routine.
async fn download_ordinary_resume(
    session: &dyn RemoteSession, remote_path: &str, info: &FileEntry, local_dest: &Path,
    flags: &TransferFlags, use_stage: bool, logger: &mut SessionLogger, progress: Option<&ProgressCallback>,
) -> Result<bool, String> {
    if flags.no_clobber {
        return Err("Safe no-overwrite downloads require verified resume.".to_string());
    }
    let checkpoint = if use_stage { local_stage_path(local_dest, flags.version_id.as_deref()) } else { None };
    if use_stage && checkpoint.is_none() {
        return Err("Cannot construct a safe partial-file name.".to_string());
    }
    let stage_info = checkpoint.as_ref().map(|p| stat_local_path(p));
    let dest_info = stat_local_path(local_dest);
    let partial = if let (Some(path), Some(meta)) = (checkpoint.as_ref(), stage_info.as_ref()) {
        if meta.exists {
            if meta.is_symlink || !meta.is_regular || meta.size >= info.size {
                return Err(format!("Cannot safely resume from existing staging file '{}'.", path.display()));
            }
            Some((path.as_path(), meta.size))
        } else if dest_info.exists && !dest_info.is_symlink && dest_info.is_regular && dest_info.size < info.size {
            Some((local_dest, dest_info.size))
        } else { None }
    } else if dest_info.exists {
        if dest_info.is_symlink || !dest_info.is_regular || dest_info.size >= info.size {
            return Err(format!("Cannot safely resume from existing local file '{}'.", local_dest.display()));
        }
        Some((local_dest, dest_info.size))
    } else { None };

    let parent = local_dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let dir = tempfile::Builder::new().prefix(".sshboss-resume-").rand_bytes(16).tempdir_in(parent)
        .map_err(|e| format!("Cannot create private resume directory: {e}"))?;
    sshboss_platform::create_private_dir(dir.path()).map_err(|e| format!("Cannot secure resume directory: {e}"))?;
    let stage = dir.path().join("download");
    let std_file = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&stage)
        .map_err(|e| format!("Cannot create resume stage: {e}"))?;
    let mut file = tokio::fs::File::from_std(std_file);
    let mut offset = 0u64;
    let mut resume_identity = None;
    if let Some((partial_path, expected_size)) = partial {
        let input = sshboss_platform::open_private_file_no_follow(partial_path)
            .map_err(|e| format!("Cannot safely open resume partial '{}': {e}", partial_path.display()))?;
        if input.metadata().map_err(|e| format!("Cannot inspect resume partial: {e}"))?.len() != expected_size {
            return Err("Resume partial changed before copying; retry the transfer.".to_string());
        }
        let input = tokio::fs::File::from_std(input);
        let reader = InterruptibleReader { inner: input, cancel_flag: flags.cancel_flag.clone() };
        let mut limited = reader.take(expected_size.saturating_add(1));
        offset = tokio::io::copy(&mut limited, &mut file).await.map_err(|e| format!("Cannot copy resume partial: {e}"))?;
        drop(limited);
        if offset != expected_size {
            return Err("Resume partial changed while copying; retry the transfer.".to_string());
        }
        if offset > 0 {
            if (session.scheme() == ProtocolScheme::Sftp || is_ftp_scheme(session.scheme())) && !flags.allow_best_effort_resume {
                return Err("FTP/SFTP resume cannot pin the source; explicit best-effort resume approval is required.".to_string());
            }
            let token = if is_webdav_scheme(session.scheme()) {
                let (current, etag) = session.dav_stat_with_etag(remote_path).await.map_err(|e| e.to_string())?;
                if current.as_ref().map_or(true, |entry| entry.is_dir || entry.size != info.size) {
                    return Err("Cannot resume: remote source metadata changed.".to_string());
                }
                etag.ok_or("Cannot resume without a strong source ETag.")?
            } else if session.scheme() == ProtocolScheme::S3 {
                let etag = if let Some(version) = flags.version_id.as_deref() {
                    session.s3_get_version_etag(remote_path, version).await
                } else { session.s3_get_etag(remote_path).await };
                etag.map_err(|e| e.to_string())?.ok_or("Cannot resume without a strong source ETag.")?
            } else {
                let protocol = if session.scheme() == ProtocolScheme::Sftp { "sftp" } else { "ftp" };
                format!("\"{protocol}:{}:{}\"", info.size, info.mtime)
            };
            file.flush().await.map_err(|e| format!("Cannot flush resume stage: {e}"))?;
            file.seek(std::io::SeekFrom::Start(0)).await.map_err(|e| format!("Cannot seek resume stage: {e}"))?;
            let mut reader = InterruptibleReader { inner: &mut file, cancel_flag: flags.cancel_flag.clone() };
            session.verify_prefix_if_match(remote_path, &token, offset, info.size, &mut reader, flags.version_id.as_deref(), speed_u32(flags.speed_kbytes_per_sec)).await
                .map_err(|e| format!("Cannot resume '{}': {e}", partial_path.display()))?;
            file.seek(std::io::SeekFrom::Start(offset)).await.map_err(|e| format!("Cannot seek resume stage: {e}"))?;
            resume_identity = Some(token);
        }
    }
    let request = TransferRequest { resume_offset: offset, append: false, preserve_time: false, mtime: None, permissions: None,
        speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec), version_id: flags.version_id.clone() };
    let result = {
        let mut writer = InterruptibleWriter { inner: &mut file, cancel_flag: flags.cancel_flag.clone() };
        if let Some(token) = resume_identity.as_deref() {
            session.download_if_match(remote_path, token, request, &mut writer, progress).await
        } else { session.download(remote_path, request, &mut writer, progress).await }
    };
    let flushed = file.flush().await;
    drop(file);
    let received = match result {
        Ok(received) => received,
        Err(error) => {
            let cancelled = flags.cancel_flag.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst));
            if partial.is_none() && !cancelled && flushed.is_ok()
                && std::fs::metadata(&stage).is_ok_and(|m| m.len() > 0 && m.len() < info.size)
            {
                if let Some(ref path) = checkpoint {
                    if sshboss_platform::publish_no_replace(&stage, path).is_ok() {
                        return Err(format!("{error}; a partial file was saved at '{}'.", path.display()));
                    }
                }
            }
            return Err(error.to_string());
        }
    };
    flushed.map_err(|e| format!("Cannot flush resume stage: {e}"))?;
    if offset.checked_add(received) != Some(info.size) {
        return Err("Resumed download length does not match the source metadata; the source was not deleted.".to_string());
    }
    if flags.cancel_flag.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Err("Transfer cancelled before publication.".to_string());
    }
    apply_downloaded_attrs(&stage, info, flags);
    std::fs::rename(&stage, local_dest)
        .map_err(|e| format!("Cannot publish resumed file '{}': {e}", local_dest.display()))?;
    logger.record_transfer(false, remote_path, &local_dest.display().to_string(), Some(info.size), Ok(()));
    if flags.delete_source {
        if let Some(token) = resume_identity.as_deref().filter(|_| is_webdav_scheme(session.scheme()) || session.scheme() == ProtocolScheme::S3) {
            session.remove_if_match(remote_path, token).await.map_err(|e| e.to_string())?;
        } else { session.remove_file(remote_path).await.map_err(|e| e.to_string())?; }
    }
    Ok(true)
}

/// Downloads a single remote file (or streams to stdout when `local_dest == Path::new("-")`).
pub async fn download_single_file(
    session: &dyn RemoteSession,
    remote_path: &str,
    remote_entry: Option<&FileEntry>,
    local_dest: &Path,
    flags: &TransferFlags,
    logger: &mut SessionLogger,
    progress: Option<&ProgressCallback>,
) -> Result<bool, String> {
    if flags.resume && local_dest == Path::new("-") {
        return Err("Resume requires a local file, not standard output.".to_string());
    }
    let source_leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
    if flags.resume && wants_ascii_conversion(flags.transfer_mode, source_leaf) {
        return Err("Resume requires binary transfer mode; ASCII conversion cannot safely resume.".to_string());
    }
    if flags.version_id.is_some() && flags.delete_source {
        return Err("Cannot delete a versioned download source without a conditional version delete.".to_string());
    }
    if flags.source_etag.is_some() && (flags.delete_source || flags.append || flags.resume || local_dest == Path::new("-")) {
        return Err("Conditional downloads require a fresh staged file and separate conditional deletion.".to_string());
    }
    if flags.append {
        // Local append on download
    } else {
        validate_protocol_transfer_flags(flags, session.scheme(), false)?;
    }
    if flags.version_id.is_some() && session.scheme() != ProtocolScheme::S3 {
        return Err("'-versionid' is available only for S3 sessions.".to_string());
    }

    let owned_stat;
    let info = match remote_entry {
        Some(e) => e,
        None => {
            let st = if let Some(ref vid) = flags.version_id {
                session
                    .s3_stat_version(remote_path, vid)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                session
                    .stat(remote_path)
                    .await
                    .map_err(|e| e.to_string())?
            };
            let Some(found) = st else {
                let msg = format!("No such file or directory: '{remote_path}'.");
                logger.record_transfer(
                    false,
                    remote_path,
                    &local_dest.display().to_string(),
                    None,
                    Err(&msg),
                );
                return Err(msg);
            };
            owned_stat = found;
            &owned_stat
        }
    };

    let src_leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
    if !flags.file_mask.is_empty()
        && !flags.file_mask.accepts(
            src_leaf,
            info.is_dir,
            info.size,
            info.mtime.max(0) as u64,
            src_leaf,
        )
    {
        return Ok(false);
    }

    if local_dest == Path::new("-") {
        let mut mem: Vec<u8> = Vec::with_capacity(info.size as usize);
        let req = TransferRequest {
            resume_offset: 0,
            append: false,
            preserve_time: false,
            mtime: None,
            permissions: None,
            speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
            version_id: flags.version_id.clone(),
        };
        let mut writer = InterruptibleWriter { inner: &mut mem, cancel_flag: flags.cancel_flag.clone() };
        if let Err(e) = session
            .download(remote_path, req, &mut writer, progress)
            .await
        {
            let msg = e.to_string();
            logger.record_transfer(false, remote_path, "-", None, Err(&msg));
            return Err(msg);
        }
        let leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
        let out_bytes = if wants_ascii_conversion(flags.transfer_mode, leaf) {
            let eol = flags.eol_override.unwrap_or_else(EolStyle::local_native);
            convert_eol_bytes(&mem, eol)
        } else {
            mem
        };
        std::io::stdout()
            .write_all(&out_bytes)
            .and_then(|_| std::io::stdout().flush())
            .map_err(|e| format!("Writing downloaded stream to stdout failed: {e}"))?;
        logger.record_transfer(false, remote_path, "-", Some(out_bytes.len() as u64), Ok(()));
        if flags.delete_source {
            session
                .remove_file(remote_path)
                .await
                .map_err(|e| e.to_string())?;
        }
        return Ok(true);
    }

    let local_stat = stat_local_path(local_dest);
    if flags.newer_only
        && local_stat.exists
        && !local_stat.is_dir
        && info.mtime > 0
        && local_stat.mtime >= info.mtime
    {
        return Ok(false);
    }

    if let Some(parent) = local_dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create local directory '{}': {e}", parent.display()))?;
    }

    let leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
    let effective_ascii = wants_ascii_conversion(flags.transfer_mode, leaf);
    let dest_label = local_dest.display().to_string();

    if (flags.no_clobber || flags.source_etag.is_some()) && effective_ascii {
        return Err("Guarded downloads require binary transfer mode.".to_string());
    }
    if effective_ascii {
        let mut raw_bytes = Vec::with_capacity(info.size as usize);
        let req = TransferRequest {
            resume_offset: 0,
            append: false,
            preserve_time: false,
            mtime: None,
            permissions: None,
            speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
            version_id: flags.version_id.clone(),
        };
        let mut writer = InterruptibleWriter {
            inner: &mut raw_bytes,
            cancel_flag: flags.cancel_flag.clone(),
        };
        if let Err(e) = session
            .download(remote_path, req, &mut writer, progress)
            .await
        {
            let msg = e.to_string();
            logger.record_transfer(false, remote_path, &dest_label, None, Err(&msg));
            return Err(msg);
        }
        let target_eol = flags.eol_override.unwrap_or_else(EolStyle::local_native);
        let converted = convert_eol_bytes(&raw_bytes, target_eol);
        if flags.append {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(local_dest)
                .map_err(|e| format!("Cannot open '{dest_label}': {e}"))?;
            f.write_all(&converted)
                .map_err(|e| format!("Cannot write '{dest_label}': {e}"))?;
        } else {
            std::fs::write(local_dest, &converted)
                .map_err(|e| format!("Cannot write '{dest_label}': {e}"))?;
        }
        apply_downloaded_attrs(local_dest, info, flags);
        logger.record_transfer(
            false,
            remote_path,
            &dest_label,
            Some(converted.len() as u64),
            Ok(()),
        );
        if flags.delete_source {
            session
                .remove_file(remote_path)
                .await
                .map_err(|e| e.to_string())?;
        }
        return Ok(true);
    }

    let use_stage = should_use_filepart(flags, session.scheme(), false, false, info.size);
    if flags.resume && !use_stage && local_stat.exists
        && (local_stat.is_symlink || !local_stat.is_regular || local_stat.size >= info.size)
    {
        return Err(format!("Cannot safely resume from existing local file '{}'.", local_dest.display()));
    }
    if flags.cleanup_download_stage && (flags.resume || flags.append) {
        return Err("Automatic cleanup requires a fresh staged download.".to_string());
    }
    if flags.resume {
        return download_ordinary_resume(session, remote_path, info, local_dest, flags, use_stage, logger, progress).await;
    }
    // The private temp file is created exclusively in the destination directory
    // so publication stays on the same filesystem. TempPath cleans up the
    // stage pathname on early return, cancellation, or publication failure;
    // cleanup is best-effort and assumes the directory is trusted.
    let mut private_file = None;
    let mut _cleanup_stage = None;
    let stage_opt = if flags.cleanup_download_stage {
        let parent = local_dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let temp = tempfile::Builder::new().prefix(".sshboss-download-").rand_bytes(16)
            .tempfile_in(parent).map_err(|e| format!("Cannot create temporary download in '{}': {e}", parent.display()))?;
        let (file, path) = temp.into_parts();
        let stage = path.to_path_buf();
        private_file = Some(tokio::fs::File::from_std(file));
        _cleanup_stage = Some(path);
        Some(stage)
    } else if use_stage {
        local_stage_path(local_dest, flags.version_id.as_deref())
    } else {
        None
    };

    if flags.no_clobber && (stage_opt.is_none() || flags.resume || flags.append) {
        return Err("Safe no-overwrite downloads require a fresh staging file.".to_string());
    }
    let write_path = stage_opt.clone().unwrap_or_else(|| local_dest.to_path_buf());
    let resume_offset = 0u64;
    let fresh_stage = stage_opt.is_some() && !flags.resume && !flags.append;
    let open_res = if let Some(file) = private_file.take() {
        Ok(file)
    } else if flags.no_clobber || fresh_stage || flags.resume {
        tokio::fs::OpenOptions::new().write(true).create_new(true).open(&write_path).await
    } else if resume_offset > 0 || flags.append {
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&write_path)
            .await
    } else {
        tokio::fs::File::create(&write_path).await
    };
    let mut file = open_res.map_err(|e| {
        let msg = format!("Cannot open local file '{}': {e}", write_path.display());
        logger.record_transfer(false, remote_path, &dest_label, None, Err(&msg));
        msg
    })?;

    let req = TransferRequest {
        resume_offset,
        append: false,
        preserve_time: false,
        mtime: None,
        permissions: None,
        speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
        version_id: flags.version_id.clone(),
    };
    let dl_res = {
        let mut writer = InterruptibleWriter { inner: &mut file, cancel_flag: flags.cancel_flag.clone() };
        if let Some(etag) = flags.source_etag.as_deref() {
            session.download_if_match(remote_path, etag, req, &mut writer, progress).await
        } else {
            session.download(remote_path, req, &mut writer, progress).await
        }
    };
    let flush_res = tokio::io::AsyncWriteExt::flush(&mut file).await;
    drop(file);

    let bytes = match dl_res {
        Ok(n) => resume_offset + n,
        Err(err) => {
            let msg = err.to_string();
            logger.record_transfer(false, remote_path, &dest_label, None, Err(&msg));
            return Err(msg);
        }
    };

    if let Err(err) = flush_res {
        let msg = format!("Cannot flush downloaded file '{}': {err}", write_path.display());
        logger.record_transfer(false, remote_path, &dest_label, None, Err(&msg));
        return Err(msg);
    }
    if flags.source_etag.is_some() && bytes != info.size {
        return Err("Conditional download length does not match the source metadata; the source was not deleted.".to_string());
    }
    if flags.cancel_flag.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Err("Transfer cancelled before publication.".to_string());
    }
    if let Some(ref sp) = stage_opt {
        // A hard link is atomic create-if-absent; overwrite publication uses
        // atomic replacement and never unlinks the old destination first.
        let publish = publish_download_stage(sp, local_dest, flags.no_clobber, &mut _cleanup_stage);
        publish.map_err(|e| {
            let msg = format!(
                "Cannot finalize downloaded file '{}' -> '{}': {e}",
                sp.display(),
                dest_label
            );
            logger.record_transfer(false, remote_path, &dest_label, None, Err(&msg));
            msg
        })?;
    }

    apply_downloaded_attrs(local_dest, info, flags);
    logger.record_transfer(false, remote_path, &dest_label, Some(bytes), Ok(()));
    if flags.delete_source {
        session.remove_file(remote_path).await.map_err(|e| e.to_string())?;
    }
    Ok(true)
}

/// Asks the filesystem for the attributes a download was supposed to have.
///
/// A refusal is recorded for the host to report rather than returned, because the
/// bytes are already on disk and the transfer did happen: failing it would tell
/// the user to fetch a file they have, and staying silent would leave a private
/// key at 0644 or a preserved timestamp unmoved with nothing anywhere to say so.
/// `sshboss_platform::terminal::take_unapplied_attributes` is what a host drains.
fn apply_downloaded_attrs(local_dest: &Path, info: &FileEntry, flags: &TransferFlags) {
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

// Staged publication needs the transmitted length, which can differ from the
// source length after EOL conversion. Convert before creating a remote stage.
async fn staged_upload_source(
    local_src: &Path,
    source_size: u64,
    ascii: bool,
    eol: Option<EolStyle>,
) -> Result<(Box<dyn AsyncRead + Unpin + Send>, u64), String> {
    if ascii {
        let raw = std::fs::read(local_src)
            .map_err(|e| format!("Cannot read local file '{}': {e}", local_src.display()))?;
        let converted = convert_eol_bytes(&raw, eol.unwrap_or(EolStyle::Crlf));
        let len = converted.len() as u64;
        Ok((Box::new(std::io::Cursor::new(converted)), len))
    } else {
        let file = tokio::fs::File::open(local_src).await
            .map_err(|e| format!("Cannot open local file '{}': {e}", local_src.display()))?;
        Ok((Box::new(file), source_size))
    }
}

/// Uploads a single local file (or stdin when `local_src == Path::new("-")`) to `remote_dest`.
pub async fn upload_single_file(
    session: &dyn RemoteSession,
    local_src: &Path,
    remote_dest: &str,
    flags: &TransferFlags,
    logger: &mut SessionLogger,
    progress: Option<&ProgressCallback>,
) -> Result<bool, String> {
    validate_protocol_transfer_flags(flags, session.scheme(), true)?;
    let source_leaf = if local_src == Path::new("-") {
        remote_dest.rsplit('/').next().unwrap_or(remote_dest).into()
    } else {
        local_src.file_name().map(|name| name.to_string_lossy()).unwrap_or_default()
    };
    if flags.resume && wants_ascii_conversion(flags.transfer_mode, &source_leaf) {
        return Err("Resume requires binary transfer mode; ASCII conversion cannot safely resume.".to_string());
    }

    // The legacy unguarded staging path can unlink or replace a pathname
    // another client has substituted. It is not an ownership proof and must
    // not be used for SFTP/FTP cleanup or publication.
    if matches!(session.scheme(), ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh | ProtocolScheme::Ftp | ProtocolScheme::Ftps | ProtocolScheme::Ftpes)
        && !flags.no_clobber && !flags.ftp_risky_publish && !flags.sftp_risky_publish {
        return Err("Unguarded SFTP/FTP uploads are disabled; use exclusive creation or an explicitly acknowledged staged publish (SFTP: 'option sftpriskypublish on'; FTP: accept the FTP rename risk).".to_string());
    }
    if local_src == Path::new("-") && (flags.no_clobber || flags.ftp_risky_publish || flags.sftp_risky_publish || flags.overwrite_etag.is_some()) {
        return Err("Guarded uploads require a local file with a known length.".to_string());
    }
    if local_src == Path::new("-") {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("Reading stdin for upload failed: {e}"))?;
        let leaf = remote_dest.rsplit('/').next().unwrap_or(remote_dest);
        let payload = if wants_ascii_conversion(flags.transfer_mode, leaf) {
            let eol = flags.eol_override.unwrap_or(EolStyle::Crlf);
            convert_eol_bytes(&buf, eol)
        } else {
            buf
        };
        let total = payload.len() as u64;
        let mut cursor = std::io::Cursor::new(payload);
        let mut reader = InterruptibleReader { inner: &mut cursor, cancel_flag: flags.cancel_flag.clone() };
        let req = TransferRequest {
            resume_offset: 0,
            append: flags.append,
            preserve_time: false,
            mtime: None,
            permissions: match flags.permissions {
                PresetPermissions::Mode(m) => Some(m),
                _ => None,
            },
            speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
            version_id: None,
        };
        if let Err(e) = session
            .upload(remote_dest, req, &mut reader, Some(total), progress)
            .await
        {
            let msg = e.to_string();
            logger.record_transfer(true, "-", remote_dest, None, Err(&msg));
            return Err(msg);
        }
        logger.record_transfer(true, "-", remote_dest, Some(total), Ok(()));
        return Ok(true);
    }

    let local_info = stat_local_path(local_src);
    let src_label = local_src.display().to_string();
    if !local_info.exists || local_info.is_dir {
        let msg = format!("Local file '{src_label}' does not exist.");
        logger.record_transfer(true, &src_label, remote_dest, None, Err(&msg));
        return Err(msg);
    }

    let src_leaf = local_src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !flags.file_mask.is_empty()
        && !flags.file_mask.accepts(
            &src_leaf,
            local_info.is_dir,
            local_info.size,
            local_info.mtime.max(0) as u64,
            &src_leaf,
        )
    {
        return Ok(false);
    }

    if flags.newer_only {
        if let Ok(Some(remote_stat)) = session.stat(remote_dest).await {
            if !remote_stat.is_dir && remote_stat.mtime >= local_info.mtime && local_info.mtime > 0
            {
                return Ok(false);
            }
        }
    }

    let desired_perms = match flags.permissions {
        PresetPermissions::Off => None,
        PresetPermissions::FromFile => {
            if local_info.mode != 0 {
                Some(local_info.mode & 0o7777)
            } else {
                None
            }
        }
        PresetPermissions::Mode(m) => Some(m),
    };
    let desired_mtime = if flags.preserve_time && local_info.mtime > 0 {
        Some(local_info.mtime)
    } else {
        None
    };

    let leaf = local_src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let effective_ascii = wants_ascii_conversion(flags.transfer_mode, &leaf);

    if effective_ascii && (flags.no_clobber || flags.overwrite_etag.is_some())
        && (flags.resume || flags.append || (flags.no_clobber && flags.overwrite_etag.is_some()))
    {
        return Err("Exclusive uploads require a fresh transfer and one destination precondition.".to_string());
    }
    if effective_ascii && !flags.ftp_risky_publish && !flags.sftp_risky_publish {
        let raw = std::fs::read(local_src)
            .map_err(|e| format!("Cannot read local file '{src_label}': {e}"))?;
        // Default server newline target on upload: CRLF unless overridden (`-eol=lf`)
        let target_eol = flags.eol_override.unwrap_or(EolStyle::Crlf);
        let converted = convert_eol_bytes(&raw, target_eol);
        let total = converted.len() as u64;
        let mut cursor = std::io::Cursor::new(converted);
        let mut reader = InterruptibleReader { inner: &mut cursor, cancel_flag: flags.cancel_flag.clone() };
        let req = TransferRequest {
            resume_offset: 0,
            append: flags.append,
            preserve_time: desired_mtime.is_some(),
            mtime: desired_mtime,
            permissions: desired_perms,
            speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
            version_id: None,
        };
        // Convert before applying the server-side precondition: the known
        // length and progress must describe the bytes actually sent, not the
        // source file. Never fall back to an unguarded upload if unsupported.
        let result = if let Some(etag) = flags.overwrite_etag.as_deref() {
            session.upload_if_match(remote_dest, etag, req, &mut reader, Some(total), progress).await
        } else if flags.no_clobber {
            session.upload_exclusive(remote_dest, req, &mut reader, Some(total), progress).await
        } else {
            session.upload(remote_dest, req, &mut reader, Some(total), progress).await
        };
        match result {
            Err(e) => {
                let msg = e.to_string();
                logger.record_transfer(true, &src_label, remote_dest, None, Err(&msg));
                return Err(msg);
            }
            Ok(bytes) if bytes != total => {
                let msg = format!("Upload did not transfer all converted bytes; remote destination '{remote_dest}' may be incomplete.");
                logger.record_transfer(true, &src_label, remote_dest, None, Err(&msg));
                return Err(msg);
            }
            Ok(_) => {}
        }
        logger.record_transfer(true, &src_label, remote_dest, Some(total), Ok(()));
        if let Some(mt) = desired_mtime.filter(|_| session.scheme() != ProtocolScheme::S3) {
            logger.record_touch(remote_dest, mt, Ok(()));
        }
        if flags.delete_source {
            std::fs::remove_file(local_src)
                .map_err(|e| format!("Cannot remove source '{src_label}': {e}"))?;
        }
        return Ok(true);
    }

    if flags.ftp_risky_publish {
        if flags.overwrite_etag.is_some() {
            return Err("ETag-conditional overwrite cannot be combined with FTP staged publication.".to_string());
        }
        if !is_ftp_scheme(session.scheme()) || flags.resume || flags.append || flags.delete_source {
            return Err("FTP staged upload requires a fresh copy without source deletion.".to_string());
        }
        let directory = remote_dest.rsplit_once('/').map(|(dir, _)| if dir.is_empty() { "/" } else { dir }).unwrap_or(".");
        let (input, upload_size) = staged_upload_source(local_src, local_info.size, effective_ascii, flags.eol_override).await?;
        let mut reader = InterruptibleReader { inner: input, cancel_flag: flags.cancel_flag.clone() };
        let req = TransferRequest { resume_offset: 0, append: false, preserve_time: false, mtime: None, permissions: None, speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec), version_id: None };
        let (bytes, stage) = session.upload_ftp_unique(directory, req, &mut reader, Some(upload_size), progress).await.map_err(|e| e.to_string())?;
        if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
            return Err(format!("Cancelled before publication; temporary FTP file '{stage}' remains."));
        }
        if bytes != upload_size { return Err(format!("Source size changed; temporary FTP file '{stage}' remains.")); }
        let current = session.stat(remote_dest).await.map_err(|e| format!("Cannot check FTP destination; temporary file '{stage}' remains: {e}"))?;
        if current.as_ref().is_some_and(|e| e.is_dir || e.is_symlink || flags.no_clobber) {
            return Err(format!("FTP destination changed; temporary file '{stage}' remains."));
        }
        if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) { return Err(format!("Cancelled before publication; temporary FTP file '{stage}' remains.")); }
        session.rename(&stage, remote_dest).await.map_err(|e| format!("FTP rename failed or could not be confirmed; '{stage}' may remain and destination may have changed: {e}"))?;
        if let Some(mt) = desired_mtime { let _ = session.set_mtime(remote_dest, mt).await; }
        logger.record_transfer(true, &src_label, remote_dest, Some(bytes), Ok(()));
        return Ok(true);
    }

    if flags.sftp_risky_publish {
        if !matches!(session.scheme(), ProtocolScheme::Sftp | ProtocolScheme::Scp | ProtocolScheme::Ssh) {
            return Err("The acknowledged staged publish is for SFTP/SCP sessions; FTP(S) uploads have their own staged mode, and WebDAV and S3 have their own approved overwrite preconditions.".to_string());
        }
        if flags.resume || flags.append || flags.delete_source {
            return Err("SFTP staged upload requires a fresh copy without source deletion.".to_string());
        }
        if flags.no_clobber || flags.overwrite_etag.is_some() {
            return Err("Exclusive or ETag-conditional creation and staged SFTP publication are separate modes; give only one of them.".to_string());
        }
        let directory = remote_dest
            .rsplit_once('/')
            .map(|(dir, _)| if dir.is_empty() { "/" } else { dir })
            .unwrap_or(".");
        let leaf = remote_dest.rsplit('/').next().unwrap_or("upload");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let stage = format!("{directory}/.{leaf}.sshboss-sftp-stage-{nanos}");
        let (input, upload_size) = staged_upload_source(local_src, local_info.size, effective_ascii, flags.eol_override).await?;
        let mut reader = InterruptibleReader { inner: input, cancel_flag: flags.cancel_flag.clone() };
        let req = TransferRequest {
            resume_offset: 0,
            append: false,
            preserve_time: desired_mtime.is_some(),
            mtime: desired_mtime,
            permissions: desired_perms,
            speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
            version_id: None,
        };
        // The stage is ours: exclusive creation proves we created it, so it
        // is ours to rename onto the destination. The destination itself is
        // never unlinked; the server replaces it atomically on publish.
        let bytes = session
            .upload_exclusive(&stage, req, &mut reader, Some(upload_size), progress)
            .await
            .map_err(|e| format!("Cannot stage the upload as '{stage}': {e}"))?;
        if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
            return Err(format!("Cancelled before publication; temporary SFTP file '{stage}' remains."));
        }
        if bytes != upload_size {
            return Err(format!("Source size changed; temporary SFTP file '{stage}' remains."));
        }
        let current = session
            .stat(remote_dest)
            .await
            .map_err(|e| format!("Cannot check the SFTP destination; temporary file '{stage}' remains: {e}"))?;
        if current.as_ref().is_some_and(|e| e.is_dir || e.is_symlink) {
            return Err(format!("The SFTP destination is a directory or a symbolic link; temporary file '{stage}' remains."));
        }
        if flags.cancel_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
            return Err(format!("Cancelled before publication; temporary SFTP file '{stage}' remains."));
        }
        session.rename(&stage, remote_dest).await.map_err(|e| {
            format!("SFTP publish of '{stage}' to '{remote_dest}' failed; '{stage}' may remain and the destination may have changed: {e}")
        })?;
        if let Some(m) = desired_perms {
            let _ = session.chmod(remote_dest, m).await;
        }
        if let Some(mt) = desired_mtime {
            let _ = session.set_mtime(remote_dest, mt).await;
        }
        logger.record_transfer(true, &src_label, remote_dest, Some(bytes), Ok(()));
        if let Some(mt) = desired_mtime.filter(|_| session.scheme() != ProtocolScheme::S3) {
            logger.record_touch(remote_dest, mt, Ok(()));
        }
        return Ok(true);
    }

    if flags.no_clobber || flags.overwrite_etag.is_some() {
        if flags.resume || flags.append || effective_ascii || (flags.no_clobber && flags.overwrite_etag.is_some()) {
            return Err("Exclusive uploads require a fresh binary transfer.".to_string());
        }
        let input = tokio::fs::File::open(local_src).await.map_err(|e| format!("Cannot open local file '{src_label}': {e}"))?;
        let mut reader = InterruptibleReader { inner: input, cancel_flag: flags.cancel_flag.clone() };
        let req = TransferRequest {
            resume_offset: 0, append: false, preserve_time: desired_mtime.is_some(),
            mtime: desired_mtime, permissions: desired_perms,
            speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec), version_id: None,
        };
        let bytes = if let Some(etag) = flags.overwrite_etag.as_deref() {
            session.upload_if_match(remote_dest, etag, req, &mut reader, Some(local_info.size), progress).await
        } else {
            session.upload_exclusive(remote_dest, req, &mut reader, Some(local_info.size), progress).await
        }.map_err(|e| e.to_string())?;
        if bytes != local_info.size {
            return Err(format!("Upload source length changed during transfer; remote destination '{remote_dest}' may be incomplete."));
        }
        logger.record_transfer(true, &src_label, remote_dest, Some(bytes), Ok(()));
        if flags.delete_source {
            std::fs::remove_file(local_src).map_err(|e| format!("Cannot remove source '{src_label}': {e}"))?;
        }
        return Ok(true);
    }

    // The acknowledged staged SFTP publish returns before this point; the
    // exclusion here keeps the invariant local if the early refusal above is
    // ever relaxed.
    let use_stage = !flags.sftp_risky_publish
        && should_use_filepart(flags, session.scheme(), true, false, local_info.size);
    let stage_opt = if use_stage {
        remote_stage_path(remote_dest, None)
    } else {
        None
    };

    let can_resume_proto = !matches!(session.scheme(), ProtocolScheme::Scp | ProtocolScheme::Ssh);
    let (upload_path, resume_offset) = if let Some(ref sp) = stage_opt {
        if let Ok(Some(st)) = session.stat(sp).await {
            if can_resume_proto && !st.is_dir && st.size < local_info.size {
                (sp.clone(), st.size)
            } else {
                let _ = session.remove_file(sp).await;
                (sp.clone(), 0u64)
            }
        } else if can_resume_proto && flags.resume {
            if let Ok(Some(dst_st)) = session.stat(remote_dest).await {
                if !dst_st.is_dir && dst_st.size < local_info.size {
                    if session.rename(remote_dest, sp).await.is_ok() {
                        (sp.clone(), dst_st.size)
                    } else {
                        (remote_dest.to_string(), dst_st.size)
                    }
                } else {
                    (sp.clone(), 0u64)
                }
            } else {
                (sp.clone(), 0u64)
            }
        } else {
            (sp.clone(), 0u64)
        }
    } else if can_resume_proto && flags.resume {
        if let Ok(Some(dst_st)) = session.stat(remote_dest).await {
            if !dst_st.is_dir && dst_st.size < local_info.size {
                (remote_dest.to_string(), dst_st.size)
            } else {
                (remote_dest.to_string(), 0u64)
            }
        } else {
            (remote_dest.to_string(), 0u64)
        }
    } else {
        (remote_dest.to_string(), 0u64)
    };

    let mut std_file = std::fs::File::open(local_src)
        .map_err(|e| format!("Cannot open local file '{src_label}': {e}"))?;
    if resume_offset > 0 {
        std_file
            .seek(SeekFrom::Start(resume_offset))
            .map_err(|e| format!("Cannot seek local file '{src_label}': {e}"))?;
    }
    let async_file = tokio::fs::File::from_std(std_file);
    let mut reader = InterruptibleReader { inner: async_file, cancel_flag: flags.cancel_flag.clone() };
    let remaining = local_info.size.saturating_sub(resume_offset);

    let req = TransferRequest {
        resume_offset,
        append: flags.append,
        preserve_time: desired_mtime.is_some(),
        mtime: desired_mtime,
        permissions: desired_perms,
        speed_kbytes_per_sec: speed_u32(flags.speed_kbytes_per_sec),
        version_id: None,
    };

    if let Err(err) = session
        .upload(&upload_path, req, &mut reader, Some(remaining), progress)
        .await
    {
        let msg = err.to_string();
        logger.record_transfer(true, &src_label, remote_dest, None, Err(&msg));
        return Err(msg);
    }

    if flags.cancel_flag.as_ref().is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return Err("Transfer cancelled before publication.".to_string());
    }
    if let Some(ref sp) = stage_opt {
        if upload_path == *sp {
            // S3 CopyObject and WebDAV MOVE(Overwrite: T) replace atomically; POSIX/FTP servers may refuse rename over existing file
            if session.scheme() != ProtocolScheme::S3
                && !is_webdav_scheme(session.scheme())
                && session.stat(remote_dest).await.ok().flatten().is_some()
                && !flags.sftp_risky_publish
            {
                let _ = session.remove_file(remote_dest).await;
            }
            if let Err(err) = session.rename(sp, remote_dest).await {
                let msg = err.to_string();
                logger.record_transfer(true, &src_label, remote_dest, None, Err(&msg));
                return Err(msg);
            }
            if let Some(m) = desired_perms {
                let _ = session.chmod(remote_dest, m).await;
            }
            if let Some(mt) = desired_mtime {
                let _ = session.set_mtime(remote_dest, mt).await;
            }
        }
    }

    logger.record_transfer(true, &src_label, remote_dest, Some(local_info.size), Ok(()));
    if let Some(mt) = desired_mtime.filter(|_| session.scheme() != ProtocolScheme::S3) {
        logger.record_touch(remote_dest, mt, Ok(()));
    }
    if flags.delete_source {
        std::fs::remove_file(local_src)
            .map_err(|e| format!("Cannot remove source '{src_label}': {e}"))?;
    }
    Ok(true)
}

/// Recursively downloads a remote directory into `local_dir`.
pub async fn download_directory_recursive(
    session: &dyn RemoteSession,
    remote_dir: &str,
    local_dir: &Path,
    rel_prefix: &str,
    flags: &TransferFlags,
    logger: &mut SessionLogger,
    progress: Option<&ProgressCallback>,
) -> Result<u64, String> {
    std::fs::create_dir_all(local_dir)
        .map_err(|e| format!("Cannot create local directory '{}': {e}", local_dir.display()))?;
    let mut entries = session
        .list_dir(remote_dir)
        .await
        .map_err(|e| e.to_string())?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let mut count = 0u64;
    for entry in &entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        // The listing is the peer's output, so a name is untrusted input that
        // decides where bytes land locally: `../escape`, an absolute path or a
        // name carrying a separator would write outside the directory the user
        // chose. Refuse the transfer instead of guessing a safe spelling.
        safe_tree_name(&entry.name).map_err(|_| {
            format!(
                "The server listed '{}' in '{}', which is not a single file name; refusing to write it locally.",
                entry.name, remote_dir
            )
        })?;
        let rel = if rel_prefix.is_empty() {
            entry.name.clone()
        } else {
            format!("{rel_prefix}/{}", entry.name)
        };
        if !flags.file_mask.accepts(
            &entry.name,
            entry.is_dir,
            entry.size,
            entry.mtime.max(0) as u64,
            &rel,
        ) {
            continue;
        }
        let child_remote = join_remote_path(remote_dir, &entry.name);
        let child_local = local_dir.join(&entry.name);
        if entry.is_dir {
            count += Box::pin(download_directory_recursive(
                session,
                &child_remote,
                &child_local,
                &rel,
                flags,
                logger,
                progress,
            ))
            .await?;
            if flags.preserve_time && flags.preserve_time_dirs && entry.mtime > 0 {
                apply_local_file_times(&child_local, entry.mtime, entry.mtime);
            }
        } else if download_single_file(
            session,
            &child_remote,
            Some(entry),
            &child_local,
            flags,
            logger,
            progress,
        )
        .await?
        {
            count += 1;
        }
    }
    if rel_prefix.is_empty() && flags.preserve_time && flags.preserve_time_dirs {
        if let Ok(Some(st)) = session.stat(remote_dir).await {
            if st.mtime > 0 {
                apply_local_file_times(local_dir, st.mtime, st.mtime);
            }
        }
    }
    if flags.delete_source {
        let _ = session.remove_dir(remote_dir).await;
    }
    Ok(count)
}

/// Recursively uploads a local directory into `remote_dir`.
pub async fn upload_directory_recursive(
    session: &dyn RemoteSession,
    local_dir: &Path,
    remote_dir: &str,
    rel_prefix: &str,
    flags: &TransferFlags,
    logger: &mut SessionLogger,
    progress: Option<&ProgressCallback>,
) -> Result<u64, String> {
    if session.stat(remote_dir).await.map_err(|e| e.to_string())?.is_none() {
        session
            .mkdir(remote_dir)
            .await
            .map_err(|e| e.to_string())?;
        logger.record_mkdir(remote_dir, Ok(()));
    }

    let rd = std::fs::read_dir(local_dir)
        .map_err(|e| format!("Cannot read local directory '{}': {e}", local_dir.display()))?;
    let mut children: Vec<(String, PathBuf)> = Vec::new();
    for item in rd {
        let de = item.map_err(|e| format!("Directory iteration failed: {e}"))?;
        let name = de.file_name().to_string_lossy().into_owned();
        if name == "." || name == ".." {
            continue;
        }
        children.push((name, de.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    let mut count = 0u64;
    for (name, path) in children {
        let info = stat_local_path(&path);
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if !flags.file_mask.accepts(
            &name,
            info.is_dir,
            info.size,
            info.mtime.max(0) as u64,
            &rel,
        ) {
            continue;
        }
        let child_remote = join_remote_path(remote_dir, &name);
        if info.is_dir {
            count += Box::pin(upload_directory_recursive(
                session,
                &path,
                &child_remote,
                &rel,
                flags,
                logger,
                progress,
            ))
            .await?;
            if flags.preserve_time && flags.preserve_time_dirs && info.mtime > 0 {
                let _ = session.set_mtime(&child_remote, info.mtime).await;
            }
        } else if upload_single_file(session, &path, &child_remote, flags, logger, progress).await?
        {
            count += 1;
        }
    }
    if rel_prefix.is_empty() && flags.preserve_time && flags.preserve_time_dirs {
        let info = stat_local_path(local_dir);
        if info.mtime > 0 {
            let _ = session.set_mtime(remote_dir, info.mtime).await;
        }
    }
    if flags.delete_source {
        let _ = std::fs::remove_dir(local_dir);
    }
    Ok(count)
}

// Granted-folder (`content://`) transfers stage through private temporary
// files: the bridge carries whole documents, while the guarded transfer
// paths above only speak plain paths. Uploads stage the granted source and
// run unchanged from the stage; downloads land in a stage and are published
// across the bridge. Synchronization reuses these same helpers.

/// Directory entries that are safe to join onto a staged tree, on either
/// side of it. Shared with the queue's tree transfers so both refuse the
/// same names with the same message.
pub fn safe_tree_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || (name.contains('/') || name.contains('\\') || name.contains(':')) || name.chars().any(char::is_control) || Path::new(name).components().count() != 1 {
        return Err("Invalid directory entry name.".to_string());
    }
    Ok(())
}

/// Joins one listed name onto a granted document URI, mirroring
/// `Path::join` for the URI side. Callers only ever pass URIs the service
/// built, so every `/document/` segment inverts exactly. Shared with the
/// sync planner, which walks granted trees the same way.
pub(crate) fn join_saf_child(dir_uri: &str, name: &str) -> String {
    format!(
        "{}/document/{}",
        dir_uri.trim_end_matches('/'),
        sshboss_platform::encode_saf_segment(name)
    )
}

/// The leaf of a granted URI, decoded, for messages that name a file.
///
/// A provider's own document id can be what ends up in that segment, so a
/// caller holding a name the provider reported - a `FileEntry` from `stat` or a
/// listing - passes it to `saf_display_name` instead and uses this only where
/// the application chose the name itself.
fn saf_leaf(uri: &str) -> String {
    sshboss_platform::saf_display_name("", uri)
}

/// A granted upload source staged onto a plain path. The guard deletes the
/// private directory when the transfer ends, whatever happens; `root` is
/// the staged file, or the staged tree's root for a directory source.
pub struct SafUploadStage {
    _guard: tempfile::TempDir,
    pub root: PathBuf,
}

/// Stages a granted file or tree for upload: every document crosses the
/// bridge whole into a private directory, keeping the source's seconds so
/// the remote keeps its stamps, and the guarded upload paths run unchanged
/// from the stage. Links refuse, as they do for plain sources.
pub fn stage_saf_upload_source(
    fs: &dyn LocalFs, uri: &str, cancel: &AtomicBool,
) -> Result<SafUploadStage, String> {
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled.".to_string()); }
    let info = fs.stat(uri).map_err(|e| format!("Cannot inspect '{uri}': {e}"))?;
    if info.is_symlink { return Err("Refusing to transfer a local symlink.".to_string()); }
    let guard = tempfile::Builder::new().prefix("sshboss-saf-upload-").rand_bytes(16).tempdir()
        .map_err(|e| format!("Cannot create upload staging directory: {e}"))?;
    let root = guard.path().join("contents");
    if info.is_dir {
        std::fs::create_dir(&root).map_err(|e| format!("Cannot create upload staging directory: {e}"))?;
        stage_saf_tree(fs, uri, &root, cancel, 0)?;
    } else {
        if info.size > MAX_SAF_DOCUMENT_BYTES {
            // The name the provider reported, so a refusal names a document the
            // user can find instead of an opaque id from the URI.
            let name = sshboss_platform::saf_display_name(&info.name, uri);
            return Err(saf_document_too_large(&name, info.size));
        }
        fs.stage_to_file(uri, &root).map_err(|e| format!("Cannot stage '{uri}' for upload: {e}"))?;
        apply_local_file_times(&root, info.mtime, info.mtime);
    }
    Ok(SafUploadStage { _guard: guard, root })
}

fn stage_saf_tree(
    fs: &dyn LocalFs, uri: &str, stage: &Path, cancel: &AtomicBool, depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled.".to_string()); }
    let mut children = fs.list_dir(uri).map_err(|e| e.to_string())?;
    if children.len() > 100_000 { return Err("Directory entry limit exceeded.".to_string()); }
    children.sort_by(|a, b| a.name.cmp(&b.name));
    for child in children {
        if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled.".to_string()); }
        safe_tree_name(&child.name)?;
        // The listing may have gone stale; the fresh stat below decides.
        let from = join_saf_child(uri, &child.name);
        let to = stage.join(&child.name);
        let info = fs.stat(&from).map_err(|e| format!("Cannot inspect '{from}': {e}"))?;
        if info.is_symlink { return Err("Refusing to transfer a local symlink.".to_string()); }
        if info.is_dir {
            std::fs::create_dir(&to).map_err(|e| format!("Cannot stage '{from}' for upload: {e}"))?;
            stage_saf_tree(fs, &from, &to, cancel, depth + 1)?;
        } else {
            if info.size > MAX_SAF_DOCUMENT_BYTES {
                return Err(saf_document_too_large(&child.name, info.size));
            }
            fs.stage_to_file(&from, &to).map_err(|e| format!("Cannot stage '{from}' for upload: {e}"))?;
            apply_local_file_times(&to, info.mtime, info.mtime);
        }
    }
    let mtime = fs.stat(uri).map_err(|e| format!("Cannot inspect '{uri}': {e}"))?.mtime;
    apply_local_file_times(stage, mtime, mtime);
    Ok(())
}

/// Publishes one staged download across the bridge: the staged length is
/// judged against the document cap before its bytes are read. No-replace
/// checks for an existing destination, but the provider bridge cannot make
/// that check and publication atomic; a concurrent writer can still race it.
pub fn publish_staged_file_to_saf(
    fs: &dyn LocalFs, staged: &Path, dest_uri: &str, no_replace: bool,
    cancel: &AtomicBool,
) -> Result<u64, String> {
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled before publication.".to_string()); }
    let meta = std::fs::symlink_metadata(staged).map_err(|e| format!("Cannot inspect staged download '{}': {e}", staged.display()))?;
    if meta.file_type().is_symlink() { return Err("Refusing a staged symlink.".to_string()); }
    if !meta.is_file() { return Err("Refusing a staged non-file.".to_string()); }
    if no_replace && fs.stat(dest_uri).is_ok() {
        return Err(format!("Destination '{dest_uri}' already exists."));
    }
    if meta.len() > MAX_SAF_DOCUMENT_BYTES {
        return Err(saf_document_too_large(&saf_leaf(dest_uri), meta.len()));
    }
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled before publication.".to_string()); }
    fs.publish_from_file(staged, dest_uri).map_err(|e| e.to_string())
}

/// Publishes a staged download tree across the bridge. A fresh publish
/// refuses a destination that appeared after preflight; a merge publishes
/// into the existing granted tree without replacing any file, and may leave
/// already-published entries behind on error, like the plain merge. A stat
/// outage surfaces at the next bridge call with its real error.
pub fn publish_staged_tree_to_saf(
    fs: &dyn LocalFs, staged_root: &Path, dest_uri: &str, merge: bool,
    cancel: &AtomicBool,
) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled before publication.".to_string()); }
    if merge {
        match fs.stat(dest_uri) {
            Ok(info) if info.is_dir && !info.is_symlink => {},
            _ => return Err(format!("Merge destination '{dest_uri}' is not a directory.")),
        }
    } else if fs.stat(dest_uri).is_ok() {
        return Err(format!("Destination '{dest_uri}' already exists."));
    } else {
        fs.mkdir_all(dest_uri).map_err(|e| e.to_string())?;
    }
    publish_saf_tree(fs, staged_root, dest_uri, cancel, 0)
}

fn publish_saf_tree(
    fs: &dyn LocalFs, staged: &Path, dest_uri: &str, cancel: &AtomicBool, depth: usize,
) -> Result<(), String> {
    if depth > 64 { return Err("Directory nesting limit exceeded.".to_string()); }
    if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled.".to_string()); }
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(staged).map_err(|e| format!("Cannot read staged tree: {e}"))?
        .collect::<Result<_, _>>().map_err(|e| format!("Cannot read staged entry: {e}"))?;
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for entry in entries {
        if cancel.load(Ordering::SeqCst) { return Err("Transfer cancelled.".to_string()); }
        let name = entry.file_name().into_string().map_err(|_| "Non-UTF-8 file name is not supported.".to_string())?;
        safe_tree_name(&name)?;
        let from = entry.path();
        let to = join_saf_child(dest_uri, &name);
        let meta = std::fs::symlink_metadata(&from).map_err(|e| format!("Cannot inspect staged entry: {e}"))?;
        if meta.file_type().is_symlink() { return Err("Refusing a staged symlink.".to_string()); }
        if meta.is_dir() {
            fs.mkdir_all(&to).map_err(|e| e.to_string())?;
            publish_saf_tree(fs, &from, &to, cancel, depth + 1)?;
        } else if meta.is_file() {
            publish_staged_file_to_saf(fs, &from, &to, true, cancel)?;
        } else {
            return Err("Refusing a staged non-file.".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod owned_stage_cleanup_tests {
    use super::publish_download_stage;

    #[test]
    fn publication_does_not_unlink_a_later_stage_replacement() {
        for no_clobber in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let file = tempfile::Builder::new().prefix(".sshboss-download-").tempfile_in(dir.path()).unwrap();
            std::fs::write(file.path(), b"download").unwrap();
            let (file, path) = file.into_parts();
            drop(file);
            let old = path.to_path_buf();
            let mut cleanup = Some(path);
            let dest = dir.path().join("destination");
            if !no_clobber { std::fs::write(&dest, b"old").unwrap(); }
            publish_download_stage(&old, &dest, no_clobber, &mut cleanup).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), b"download");
            // A no-replace publication moves the staged name on Android and
            // links it elsewhere; both leave the destination reachable and the
            // staging pathname free for a later file.
            std::fs::write(&old, b"replacement").unwrap();
            drop(cleanup);
            assert_eq!(std::fs::read(&old).unwrap(), b"replacement");
        }
    }

    #[test]
    fn failed_publication_keeps_the_destination() {
        let dir = tempfile::tempdir().unwrap();
        let file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        std::fs::write(file.path(), b"download").unwrap();
        let (file, path) = file.into_parts();
        drop(file);
        let old = path.to_path_buf();
        let mut cleanup = Some(path);
        let dest = dir.path().join("destination");
        std::fs::write(&dest, b"existing").unwrap();
        assert!(publish_download_stage(&old, &dest, true, &mut cleanup).is_err());
        // The staged file is consumed here, not by Drop later: an Android
        // no-replace rename has already moved it and a hard-link publication
        // leaves it as the same inode, so both are safe to close now.
        drop(cleanup);
        assert_eq!(std::fs::read(&dest).unwrap(), b"existing");
    }
}

/// A listing is the peer's own text. These cases drive `download_directory_recursive`
/// with names no local filesystem should honour and assert that nothing is written
/// anywhere, rather than only checking the validator in isolation.
#[cfg(test)]
mod hostile_listing_tests {
    use super::{download_directory_recursive, safe_tree_name, TransferFlags};
    use crate::xml_log::SessionLogger;
    use sshboss_proto::{ProgressCallback, ProtoError, RemoteSession, TransferRequest};
    use sshboss_types::{FileEntry, ProtocolScheme};
    use std::sync::Mutex;
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

    /// A peer that lists whatever names the case hands it and records every
    /// path it was actually asked to serve.
    struct HostileListingSession {
        names: Vec<String>,
        downloaded: Mutex<Vec<String>>,
    }

    fn entry(name: &str) -> FileEntry {
        FileEntry {
            name: name.to_string(),
            size: 7,
            is_dir: false,
            is_symlink: false,
            broken_link: false,
            date: String::new(),
            mtime: 0,
            permissions: "-rw-r--r--".to_string(),
            owner: None,
            group: None,
        }
    }

    #[async_trait::async_trait]
    impl RemoteSession for HostileListingSession {
        fn scheme(&self) -> ProtocolScheme {
            ProtocolScheme::Sftp
        }
        async fn pwd(&self) -> Result<String, ProtoError> {
            Ok("/remote".to_string())
        }
        async fn stat(&self, remote_path: &str) -> Result<Option<FileEntry>, ProtoError> {
            Ok(Some(entry(remote_path.rsplit('/').next().unwrap_or(remote_path))))
        }
        async fn list_dir(&self, _remote_path: &str) -> Result<Vec<FileEntry>, ProtoError> {
            Ok(self.names.iter().map(|name| entry(name)).collect())
        }
        async fn mkdir(&self, _remote_path: &str) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn remove_file(&self, _remote_path: &str) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn remove_dir(&self, _remote_path: &str) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn rename(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn copy_file(&self, _from: &str, _to: &str) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn symlink(&self, _target: &str, _link_path: &str) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn chmod(&self, _remote_path: &str, _mode: u32) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn set_mtime(&self, _remote_path: &str, _mtime: i64) -> Result<(), ProtoError> {
            Ok(())
        }
        async fn checksum(&self, _algorithm: &str, _remote_path: &str) -> Result<String, ProtoError> {
            Ok(String::new())
        }
        async fn download(
            &self,
            remote_path: &str,
            _opts: TransferRequest,
            sink: &mut (dyn AsyncWrite + Unpin + Send),
            _progress: Option<&ProgressCallback>,
        ) -> Result<u64, ProtoError> {
            self.downloaded.lock().expect("m").push(remote_path.to_string());
            sink.write_all(b"payload")
                .await
                .map_err(|e| ProtoError::Transport(e.to_string()))?;
            Ok(7)
        }
        async fn upload(
            &self,
            _remote_path: &str,
            _opts: TransferRequest,
            _source: &mut (dyn AsyncRead + Unpin + Send),
            _total_size: Option<u64>,
            _progress: Option<&ProgressCallback>,
        ) -> Result<u64, ProtoError> {
            Ok(0)
        }
    }

    fn logger() -> SessionLogger {
        SessionLogger::open(None, 0, false, None, None, false, "hostile-listing")
            .expect("an in-memory logger opens")
    }

    #[tokio::test]
    async fn a_hostile_listing_cannot_write_outside_the_destination() {
        for names in [
            vec!["../escape.txt"],
            vec!["../../escape.txt", "keep.txt"],
            vec!["/etc/sshboss-escape.txt"],
            vec!["nested/escape.txt"],
            vec!["with\\backslash.txt"],
            vec!["name\nwith-control.txt"],
            vec![""],
        ] {
            let workspace = tempfile::tempdir().unwrap();
            let destination = workspace.path().join("download");
            std::fs::create_dir_all(&destination).unwrap();
            let session = HostileListingSession {
                names: names.iter().map(|name| name.to_string()).collect(),
                downloaded: Mutex::new(Vec::new()),
            };
            let error = download_directory_recursive(
                &session,
                "/remote",
                &destination,
                "",
                &TransferFlags::default(),
                &mut logger(),
                None,
            )
            .await
            .expect_err("a hostile listing must not download");
            assert!(error.contains("not a single file name"), "{names:?}: {error}");
            assert!(
                session.downloaded.lock().expect("m").is_empty(),
                "{names:?}: the peer's bytes were served for {:?}",
                session.downloaded.lock().expect("m")
            );
            let survivors: Vec<_> = std::fs::read_dir(workspace.path())
                .unwrap()
                .map(|item| item.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(survivors, vec!["download".to_string()], "{names:?}: {survivors:?}");
            assert_eq!(
                std::fs::read_dir(&destination).unwrap().count(),
                0,
                "{names:?} wrote into the destination"
            );
        }
    }

    /// The refusal must not be a blanket one: an ordinary listing still downloads,
    /// and `safe_tree_name` is the rule both the queue and the script engine use.
    #[tokio::test]
    async fn an_ordinary_listing_still_downloads_into_the_destination() {
        let workspace = tempfile::tempdir().unwrap();
        let destination = workspace.path().join("download");
        let session = HostileListingSession {
            names: vec!["keep.txt".to_string(), "report final.txt".to_string()],
            downloaded: Mutex::new(Vec::new()),
        };
        let count = download_directory_recursive(
            &session,
            "/remote",
            &destination,
            "",
            &TransferFlags::default(),
            &mut logger(),
            None,
        )
        .await
        .expect("an ordinary listing downloads");
        assert_eq!(count, 2);
        assert_eq!(std::fs::read(destination.join("keep.txt")).unwrap(), b"payload");
        assert_eq!(
            std::fs::read(destination.join("report final.txt")).unwrap(),
            b"payload"
        );
        assert!(safe_tree_name("report final.txt").is_ok());
        assert!(safe_tree_name("../escape.txt").is_err());
    }
}
