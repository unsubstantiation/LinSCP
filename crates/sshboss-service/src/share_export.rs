//! Bounded sink for Android's private outgoing-share downloads.
//!
//! Server metadata is not a trustworthy size limit. Enforce the limit on the
//! bytes actually written as well, so a lying or changing server cannot fill
//! the device while preparing a share.
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::io::AsyncWrite;

pub const MAX_EXPORT_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_EXPORT_FILES: usize = 32;

#[derive(Debug, Clone, Default)]
pub struct ShareExportStatus {
    pub active: bool,
    pub cancelled: bool,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub current_file: String,
    pub error: Option<String>,
}

pub struct LimitedWriter<W> {
    inner: W,
    remaining: u64,
    cancel: Option<Arc<AtomicBool>>,
    progress_bytes: Option<Arc<AtomicU64>>,
}

impl<W> LimitedWriter<W> {
    pub fn new(inner: W, remaining: u64) -> Self {
        Self {
            inner,
            remaining,
            cancel: None,
            progress_bytes: None,
        }
    }

    pub fn with_tracking(
        inner: W,
        remaining: u64,
        cancel: Arc<AtomicBool>,
        progress_bytes: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            remaining,
            cancel: Some(cancel),
            progress_bytes: Some(progress_bytes),
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for LimitedWriter<W> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if let Some(ref c) = self.cancel {
            if c.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Share export cancelled by user.",
                )));
            }
        }
        if buf.is_empty() { return Poll::Ready(Ok(0)); }
        if self.remaining == 0 {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, "Shared files exceed the 512 MiB limit")));
        }
        let allowed = (self.remaining.min(buf.len() as u64)) as usize;
        match Pin::new(&mut self.inner).poll_write(cx, &buf[..allowed]) {
            Poll::Ready(Ok(written)) => {
                self.remaining -= written as u64;
                if let Some(ref counter) = self.progress_bytes {
                    counter.fetch_add(written as u64, Ordering::Release);
                }
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// One private outgoing-share batch, and the rule about when it may be removed.
///
/// The receiving app reads the batch's `content://` grants *after* the chooser
/// returns, so a share that succeeded has to keep the bytes it handed over:
/// removing them when the chooser closes would take them away from a receiver
/// that has not read them yet. A batch that never reached a chooser is the
/// opposite case - it is private cache holding up to 512 MiB that nobody was
/// offered, and the adapter only removes such batches opportunistically.
///
/// The caller fills the batch between preparing and opening it, and on Android
/// that fill awaits a remote download. Discarding on drop is what makes the
/// invariant independent of how many ways that fill can return early: a
/// cancelled download, a refused name or a provider that withdrew access all
/// drop the batch, and only `open` disarms the drop.
pub struct ExportBatch {
    bridge: std::sync::Arc<dyn sshboss_platform::android::ShareBridge>,
    path: std::path::PathBuf,
    retained: bool,
}

impl ExportBatch {
    /// Allocate one private batch. Its path comes from the bridge and never from
    /// a caller: the adapter refuses a batch that is not one of its own active
    /// batches inside the export root, so a path a WebView supplies is not
    /// thereby a path it can reach.
    pub fn prepare(
        bridge: std::sync::Arc<dyn sshboss_platform::android::ShareBridge>,
    ) -> Result<Self, String> {
        let path = bridge.prepare_export().map_err(|error| error.to_string())?;
        Ok(Self { bridge, path, retained: false })
    }

    /// Where the caller stages the files it is sharing.
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Hand the batch to the share sheet. This consumes the batch because a
    /// chooser that opened has to leave it in place for the receiver; one that
    /// refused drops it and discards it. What the answer means is that the
    /// chooser opened - not that anything was received, which no caller can
    /// know, because the receiver reads the grants afterwards in its own
    /// process.
    pub fn open(mut self, names: &[String]) -> Result<(), String> {
        let result = self
            .bridge
            .open_export(&self.path, names)
            .map_err(|error| error.to_string());
        self.retained = result.is_ok();
        result
    }
}

impl Drop for ExportBatch {
    fn drop(&mut self) {
        if self.retained {
            return;
        }
        // Best effort: a batch that cannot be discarded is still private, and
        // the adapter's own cleanup removes it once it is old and inactive.
        let _ = self.bridge.discard_export(&self.path);
    }
}

/// The bridge is a trait object, so a `Debug` derive is not available and a
/// panic message would not want it anyway: what identifies a batch is the
/// private path it was given and whether a chooser was allowed to keep it.
impl std::fmt::Debug for ExportBatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExportBatch")
            .field("path", &self.path)
            .field("retained", &self.retained)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{ExportBatch, LimitedWriter};
    use sshboss_platform::PlatformError;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    /// A share bridge that records what was asked of it. It models the contract
    /// `crates/sshboss-tauri/android/SSHBossAndroidPlugin.kt` documents - a batch
    /// the bridge allocated, a chooser that can refuse - and not a `FileProvider`
    /// or a receiving app.
    struct RecordingShare {
        prepared: AtomicUsize,
        opened: AtomicUsize,
        discarded: AtomicUsize,
        refuse_chooser: bool,
    }

    impl RecordingShare {
        fn new(refuse_chooser: bool) -> Arc<Self> {
            Arc::new(Self {
                prepared: AtomicUsize::new(0),
                opened: AtomicUsize::new(0),
                discarded: AtomicUsize::new(0),
                refuse_chooser,
            })
        }

        fn counts(&self) -> (usize, usize, usize) {
            (
                self.prepared.load(Ordering::Relaxed),
                self.opened.load(Ordering::Relaxed),
                self.discarded.load(Ordering::Relaxed),
            )
        }
    }

    impl sshboss_platform::android::ShareBridge for RecordingShare {
        fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError> {
            Ok(Vec::new())
        }
        fn acknowledge_share_paths(&self, _paths: &[PathBuf]) -> Result<(), PlatformError> {
            Ok(())
        }
        fn stage_uris(&self, _uris: &[String]) -> Result<Vec<PathBuf>, PlatformError> {
            Ok(Vec::new())
        }
        fn prepare_export(&self) -> Result<PathBuf, PlatformError> {
            self.prepared.fetch_add(1, Ordering::Relaxed);
            Ok(PathBuf::from("/private/cache/outgoing-shares/batch"))
        }
        fn stage_local_export(
            &self,
            _batch: &Path,
            _directory: &str,
            _names: &[String],
        ) -> Result<(), PlatformError> {
            Ok(())
        }
        fn open_export(&self, _batch: &Path, _names: &[String]) -> Result<(), PlatformError> {
            if self.refuse_chooser {
                return Err(PlatformError::Unsupported(
                    "Cannot open share chooser: no app accepts these files".to_string(),
                ));
            }
            self.opened.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn discard_export(&self, _batch: &Path) -> Result<(), PlatformError> {
            self.discarded.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn writer_rejects_excess_without_writing_it() {
        let mut bytes = Vec::new();
        let mut writer = LimitedWriter::new(&mut bytes, 3);
        assert!(writer.write_all(b"abcd").await.is_err());
        drop(writer);
        assert_eq!(bytes, b"abc");
    }

    #[tokio::test]
    async fn writer_allows_empty_and_exact_limit() {
        let mut bytes = Vec::new();
        let mut writer = LimitedWriter::new(&mut bytes, 3);
        writer.write_all(b"abc").await.unwrap();
        writer.write_all(b"").await.unwrap();
        writer.flush().await.unwrap();
        drop(writer);
        assert_eq!(bytes, b"abc");
    }

    /// A share that reached the chooser keeps its batch, because the receiver
    /// reads the granted URIs afterwards and nothing here can know when it
    /// finished. What the caller learns is that the chooser opened.
    #[test]
    fn an_opened_share_batch_is_left_for_the_receiver_to_read() {
        let bridge = RecordingShare::new(false);
        let batch = ExportBatch::prepare(bridge.clone()).unwrap();
        assert_eq!(batch.path().file_name().unwrap(), "batch");
        batch.open(&["report.pdf".to_string()]).unwrap();
        assert_eq!(bridge.counts(), (1, 1, 0), "prepared, opened, discarded");
    }

    /// A chooser that refused means nobody was ever offered the bytes, so the
    /// private batch is removed at once instead of waiting for the adapter's
    /// opportunistic cleanup - and the refusal reaches the caller unchanged.
    #[test]
    fn a_refused_chooser_discards_the_batch_nobody_was_offered() {
        let bridge = RecordingShare::new(true);
        let batch = ExportBatch::prepare(bridge.clone()).unwrap();
        let error = batch.open(&["report.pdf".to_string()]).unwrap_err();
        assert!(error.contains("Cannot open share chooser"), "{error}");
        assert_eq!(bridge.counts(), (1, 0, 1), "prepared, opened, discarded");
    }

    /// The fill between preparing and opening is where a share usually fails: a
    /// remote download is cancelled, a name is refused, a provider withdraws
    /// access. Each of those returns early, and an early return must not leave
    /// up to 512 MiB of private cache behind that no receiver was offered.
    #[test]
    fn a_share_that_fails_while_it_is_staged_leaves_no_batch_behind() {
        fn stage_and_fail(bridge: Arc<RecordingShare>) -> Result<(), String> {
            let batch = ExportBatch::prepare(bridge.clone())?;
            let _staged = batch.path().join("report.pdf");
            // Stand-in for `stage_remote_share(...).await?` answering no.
            Err("The download was cancelled".to_string())
        }

        let bridge = RecordingShare::new(false);
        let error = stage_and_fail(bridge.clone()).unwrap_err();
        assert!(error.contains("cancelled"), "{error}");
        assert_eq!(bridge.counts(), (1, 0, 1), "prepared, opened, discarded");
    }

    /// A bridge that will not even allocate a batch has to be reported before
    /// anything is staged, and there is then nothing to discard.
    #[test]
    fn a_batch_that_cannot_be_allocated_is_refused_before_anything_is_staged() {
        struct NoBatch(AtomicUsize);
        impl sshboss_platform::android::ShareBridge for NoBatch {
            fn staged_share_paths(&self) -> Result<Vec<PathBuf>, PlatformError> {
                Ok(Vec::new())
            }
            fn acknowledge_share_paths(&self, _paths: &[PathBuf]) -> Result<(), PlatformError> {
                Ok(())
            }
            fn stage_uris(&self, _uris: &[String]) -> Result<Vec<PathBuf>, PlatformError> {
                Ok(Vec::new())
            }
            fn prepare_export(&self) -> Result<PathBuf, PlatformError> {
                Err(PlatformError::Unsupported(
                    "cannot create private share batch".to_string(),
                ))
            }
            fn stage_local_export(
                &self,
                _batch: &Path,
                _directory: &str,
                _names: &[String],
            ) -> Result<(), PlatformError> {
                Ok(())
            }
            fn open_export(&self, _batch: &Path, _names: &[String]) -> Result<(), PlatformError> {
                Ok(())
            }
            fn discard_export(&self, _batch: &Path) -> Result<(), PlatformError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        }

        let bridge = Arc::new(NoBatch(AtomicUsize::new(0)));
        let error = ExportBatch::prepare(bridge.clone()).unwrap_err();
        assert!(error.contains("cannot create private share batch"), "{error}");
        assert_eq!(bridge.0.load(Ordering::Relaxed), 0, "nothing to discard");
    }
}
