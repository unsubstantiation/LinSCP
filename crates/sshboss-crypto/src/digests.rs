//! Portable digest and checksum helpers (`SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, `MD5`, `CRC32`)
//! plus lowercase/uppercase hex codecs.

use crc32fast::Hasher as Crc32Hasher;
use md5::{Digest as _, Md5};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
    Sha1,
    Md5,
    Crc32,
}

impl DigestAlgorithm {
    /// Parses SSHBoss / SFTP `check-file-name` algorithm identifiers.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sha-256" | "sha256" => Some(Self::Sha256),
            "sha-384" | "sha384" => Some(Self::Sha384),
            "sha-512" | "sha512" => Some(Self::Sha512),
            "sha-1" | "sha1" => Some(Self::Sha1),
            "md5" => Some(Self::Md5),
            "crc32" => Some(Self::Crc32),
            _ => None,
        }
    }

    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha384 => "sha-384",
            Self::Sha512 => "sha-512",
            Self::Sha1 => "sha-1",
            Self::Md5 => "md5",
            Self::Crc32 => "crc32",
        }
    }
}

pub enum StreamingHasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
    Sha1(Sha1),
    Md5(Md5),
    Crc32(Crc32Hasher),
}

impl StreamingHasher {
    pub fn new(algorithm: DigestAlgorithm) -> Self {
        match algorithm {
            DigestAlgorithm::Sha256 => Self::Sha256(Sha256::new()),
            DigestAlgorithm::Sha384 => Self::Sha384(Sha384::new()),
            DigestAlgorithm::Sha512 => Self::Sha512(Sha512::new()),
            DigestAlgorithm::Sha1 => Self::Sha1(Sha1::new()),
            DigestAlgorithm::Md5 => Self::Md5(Md5::new()),
            DigestAlgorithm::Crc32 => Self::Crc32(Crc32Hasher::new()),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(chunk),
            Self::Sha384(h) => h.update(chunk),
            Self::Sha512(h) => h.update(chunk),
            Self::Sha1(h) => h.update(chunk),
            Self::Md5(h) => h.update(chunk),
            Self::Crc32(h) => h.update(chunk),
        }
    }

    pub fn finalize_hex(self) -> String {
        match self {
            Self::Sha256(h) => {
                let out: [u8; 32] = h.finalize().into();
                hex_encode(&out)
            }
            Self::Sha384(h) => {
                let out: [u8; 48] = h.finalize().into();
                hex_encode(&out)
            }
            Self::Sha512(h) => {
                let out: [u8; 64] = h.finalize().into();
                hex_encode(&out)
            }
            Self::Sha1(h) => {
                let out: [u8; 20] = h.finalize().into();
                hex_encode(&out)
            }
            Self::Md5(h) => {
                let out: [u8; 16] = h.finalize().into();
                hex_encode(&out)
            }
            Self::Crc32(h) => format!("{:08x}", h.finalize()),
        }
    }
}

/// Alias used across streaming protocol engines (`sftp`, `scp`, `webdav`, `s3`, `ftp`).
pub type DigestHasher = StreamingHasher;

pub fn compute_digest(algorithm: DigestAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        DigestAlgorithm::Sha256 => sha256_bytes(data).to_vec(),
        DigestAlgorithm::Sha384 => sha384_bytes(data).to_vec(),
        DigestAlgorithm::Sha512 => sha512_bytes(data).to_vec(),
        DigestAlgorithm::Sha1 => sha1_bytes(data).to_vec(),
        DigestAlgorithm::Md5 => md5_bytes(data).to_vec(),
        DigestAlgorithm::Crc32 => crc32_u32(data).to_be_bytes().to_vec(),
    }
}

pub fn compute_digest_hex(algorithm: DigestAlgorithm, data: &[u8]) -> String {
    match algorithm {
        DigestAlgorithm::Sha256 => sha256_hex(data),
        DigestAlgorithm::Sha384 => sha384_hex(data),
        DigestAlgorithm::Sha512 => sha512_hex(data),
        DigestAlgorithm::Sha1 => sha1_hex(data),
        DigestAlgorithm::Md5 => md5_hex(data),
        DigestAlgorithm::Crc32 => crc32_hex(data),
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

pub fn sha384_bytes(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha384_hex(data: &[u8]) -> String {
    hex_encode(&sha384_bytes(data))
}

pub fn sha512_bytes(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha512_hex(data: &[u8]) -> String {
    hex_encode(&sha512_bytes(data))
}

pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha1_hex(data: &[u8]) -> String {
    hex_encode(&sha1_bytes(data))
}

pub fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn md5_hex(data: &[u8]) -> String {
    hex_encode(&md5_bytes(data))
}

pub fn crc32_u32(data: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

pub fn crc32_hex(data: &[u8]) -> String {
    format!("{:08x}", crc32_u32(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_abc_vectors_match_published_digests() {
        let msg = b"abc";
        assert_eq!(
            sha256_hex(msg),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha384_hex(msg),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            sha512_hex(msg),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(sha1_hex(msg), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(md5_hex(msg), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(crc32_hex(b"123456789"), "cbf43926");
    }

    #[test]
    fn streaming_hasher_matches_oneshot() {
        for alg in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Md5,
            DigestAlgorithm::Crc32,
        ] {
            let mut stream = StreamingHasher::new(alg);
            stream.update(b"hello ");
            stream.update(b"world");
            let streamed = stream.finalize_hex();
            let parsed = DigestAlgorithm::parse(alg.canonical_name()).unwrap();
            let mut full = StreamingHasher::new(parsed);
            full.update(b"hello world");
            assert_eq!(streamed, full.finalize_hex());
        }
    }
}
