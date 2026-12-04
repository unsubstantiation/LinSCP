//! Bounded immutable upload capture, not a filesystem point-in-time snapshot.
//!
//! A capture's identity describes exactly the bytes read. Concurrent edits while
//! reading may produce a mixed sequence; this API does not establish identity of
//! the original pathname or authorize source deletion. No path or writable byte
//! handle is exposed. GUI resume must not be enabled merely because this exists.
use std::io::{self, Read};
use linscp_crypto::digests::sha256_hex;
use zeroize::Zeroizing;

/// Deliberate initial memory bound; callers cannot opt into unbounded capture.
pub const MAX_UPLOAD_CAPTURE_BYTES: u64 = 16 * 1024 * 1024;

pub struct UploadSnapshot {
    bytes: Zeroizing<Vec<u8>>,
    sha256: String,
}

impl UploadSnapshot {
    /// Capture through EOF, enforcing the caller's bound during reading.
    /// Cancellation is checked before each read and once more before success.
    /// A blocked synchronous read itself cannot be interrupted by this callback.
    /// On any failure, captured bytes and the scratch buffer are zeroized.
    pub fn capture(
        source: &mut impl Read,
        max_bytes: u64,
        cancelled: impl Fn() -> bool,
    ) -> io::Result<Self> {
        if max_bytes > MAX_UPLOAD_CAPTURE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Upload capture exceeds the supported memory bound."));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        let mut buffer = Zeroizing::new([0u8; 64 * 1024]);
        loop {
            if cancelled() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Upload capture cancelled."));
            }
            // Read at most one byte beyond the limit, without overflowing u64
            // or retaining that byte in the completed snapshot.
            let capacity = ((max_bytes - bytes.len() as u64) + 1).min(buffer.len() as u64) as usize;
            let count = match source.read(&mut buffer[..capacity]) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if count == 0 { break; }
            if bytes.len() as u64 + count as u64 > max_bytes {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Upload source exceeds the capture limit."));
            }
            bytes.extend_from_slice(&buffer[..count]);
        }
        if cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Upload capture cancelled."));
        }
        let sha256 = sha256_hex(&bytes);
        Ok(Self { bytes, sha256 })
    }

    pub fn len(&self) -> u64 { self.bytes.len() as u64 }
    pub fn is_empty(&self) -> bool { self.bytes.is_empty() }
    pub fn sha256(&self) -> &str { &self.sha256 }
    /// Each retry starts at byte zero of the identical captured sequence.
    pub fn reader(&self) -> io::Cursor<&[u8]> { io::Cursor::new(self.bytes.as_slice()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn capture_is_independent_of_later_source_edits_and_retry_positions() {
        let mut source = b"original bytes".to_vec();
        let snapshot = UploadSnapshot::capture(&mut source.as_slice(), 100, || false).unwrap();
        source.fill(b'x');
        let mut first = snapshot.reader();
        let mut prefix = [0u8; 3];
        first.read_exact(&mut prefix).unwrap();
        let mut retry = Vec::new();
        snapshot.reader().read_to_end(&mut retry).unwrap();
        assert_eq!(retry, b"original bytes");
        assert_eq!(snapshot.len(), 14);
        assert_eq!(snapshot.sha256(), sha256_hex(b"original bytes"));
    }

    #[test]
    fn empty_exact_limit_and_overflow_have_distinct_outcomes() {
        assert!(UploadSnapshot::capture(&mut &b""[..], 0, || false).unwrap().is_empty());
        assert!(UploadSnapshot::capture(&mut &b"x"[..], 0, || false).is_err());
        assert_eq!(UploadSnapshot::capture(&mut &b"abc"[..], 3, || false).unwrap().len(), 3);
        assert!(UploadSnapshot::capture(&mut &b"abcd"[..], 3, || false).is_err());
        assert!(UploadSnapshot::capture(&mut &b""[..], MAX_UPLOAD_CAPTURE_BYTES + 1, || false).is_err());
    }

    #[test]
    fn cancellation_before_read_and_after_eof_refuses_capture() {
        assert!(UploadSnapshot::capture(&mut &b"abc"[..], 3, || true).is_err());
        let calls = Cell::new(0);
        let result = UploadSnapshot::capture(&mut &b"abc"[..], 3, || {
            calls.set(calls.get() + 1);
            calls.get() >= 3
        });
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
    }

    #[test]
    fn read_failure_does_not_return_partial_capture() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::Other, "fixture read failure"))
            }
        }
        assert!(UploadSnapshot::capture(&mut Failing, 10, || false).is_err());
    }
}
