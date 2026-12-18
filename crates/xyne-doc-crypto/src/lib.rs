//! Stub of the canvas doc encryption used with `Y_SWEET_STORE_ENCRYPTION`. The real crate is
//! private and replaces this one in the private build. Here nothing encrypts: `DocEncryption`
//! cannot be built, and Y-Sweet refuses to start with store encryption on (`AVAILABLE` is `false`).

use std::convert::Infallible;
use std::time::Instant;
// Unused here; declared so the dependency set stays the same as the private crate's in Cargo.lock.
use aws_lc_rs as _;
use base64 as _;
use dashmap as _;
use serde as _;
use serde_json as _;

/// Whether this build can encrypt docs.
pub const AVAILABLE: bool = false;
/// Start of every encrypted doc. Kept here so a build without encryption refuses such a doc
/// instead of serving its ciphertext.
pub const MAGIC: &[u8; 4] = b"XYD1";

#[derive(Debug, thiserror::Error)]
pub enum DocCryptoError {
    #[error("doc encryption is not available in this build")]
    Unavailable,
}

/// Whether `bytes` start like an encrypted doc.
pub fn is_encrypted_doc(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// A new grant key pair: `(private, public)`.
pub fn generate_grant_key() -> Result<(String, String), DocCryptoError> {
    Err(DocCryptoError::Unavailable)
}

/// A doc's key and its wrapped form (`enc-wdek`).
pub struct DocKey {
    pub key: [u8; 32],
    pub wrapped_key: String,
}

/// Per-doc keys pushed by the backend. Never built in this stub.
pub struct DocEncryption(Infallible);

impl DocEncryption {
    pub fn from_grant_key(_b64: &str) -> Result<Self, DocCryptoError> {
        Err(DocCryptoError::Unavailable)
    }

    pub fn refresh(&self, _doc_id: &str, _wrapped_key: &str, _grant: &str) -> bool {
        match self.0 {}
    }

    pub fn open_grant(
        &self,
        _grant: &str,
        _doc_id: &str,
        _wrapped_key: &str,
    ) -> Result<DocKey, DocCryptoError> {
        match self.0 {}
    }

    pub fn accept(
        &self,
        _doc_id: &str,
        _key: DocKey,
        _grant: &str,
        _stored: Option<&str>,
    ) -> Result<(), DocCryptoError> {
        match self.0 {}
    }

    pub fn for_read(&self, _doc_id: &str, _stored: &str) -> Result<DocKey, DocCryptoError> {
        match self.0 {}
    }

    pub fn for_write(&self, _doc_id: &str) -> Result<DocKey, DocCryptoError> {
        match self.0 {}
    }

    pub fn holds(&self, _doc_id: &str) -> bool {
        match self.0 {}
    }

    pub fn forget(&self, _doc_id: &str) {
        match self.0 {}
    }

    pub fn claim(&self, _doc_id: &str) {
        match self.0 {}
    }

    pub fn release(&self, _doc_id: &str, _loaded_at: Instant) {
        match self.0 {}
    }

    pub fn seal(
        &self,
        _key: &DocKey,
        _doc_id: &str,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, DocCryptoError> {
        match self.0 {}
    }

    pub fn open(
        &self,
        _key: &DocKey,
        _doc_id: &str,
        _sealed: &[u8],
    ) -> Result<Vec<u8>, DocCryptoError> {
        match self.0 {}
    }
}
