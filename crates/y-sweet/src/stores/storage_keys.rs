//! Per-doc storage keys, pushed by the backend.
//!
//! Y-Sweet never asks for a key. The backend sends a doc's key on its own calls in the
//! `x-ysweet-doc-key` header, sealed to Y-Sweet's public key (`doc_keys`), so the backend
//! relaying it cannot read it. Key material must never be logged.

use base64::{engine::general_purpose::STANDARD, Engine};
use dashmap::DashMap;
use serde::Deserialize;
use y_sweet_core::store::{Result, StoreError};

pub const DOC_KEY_HEADER: &str = "x-ysweet-doc-key";

/// A doc's key together with its wrapped form (`enc-wdek`).
#[derive(Clone, PartialEq, Eq)]
pub struct DocKey {
    pub key: [u8; 32],
    pub wrapped_key: String,
}

impl std::fmt::Debug for DocKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DocKey(<redacted>)")
    }
}

/// The `x-ysweet-doc-key` value: base64 of `{"wrappedKey":"...","grant":"..."}`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedDocKey {
    pub wrapped_key: String,
    pub grant: String,
}

impl SealedDocKey {
    pub fn from_header(value: &str) -> Option<Self> {
        let raw = STANDARD.decode(value.trim()).ok()?;
        let key: Self = serde_json::from_slice(&raw).ok()?;
        (!key.wrapped_key.is_empty() && !key.grant.is_empty()).then_some(key)
    }
}

/// Keys of loaded docs. No time or size eviction: a socket can keep a doc loaded for days
/// without a backend call, and its checkpoints still need the key. The server drops a doc's
/// key when it unloads the doc.
#[derive(Default)]
pub struct DocKeys(DashMap<String, DocKey>);

fn invalid(doc_id: &str, msg: &str) -> StoreError {
    StoreError::InvalidKey(format!("doc {doc_id}: {msg}"))
}

impl DocKeys {
    /// `stored` is the `enc-wdek` of the doc's object, if any. A key for another stored key is
    /// refused. A doc with no stored key takes the pushed one.
    pub fn accept(&self, doc_id: &str, key: DocKey, stored: Option<&str>) -> Result<()> {
        if stored.is_some_and(|s| s != key.wrapped_key) {
            return Err(invalid(
                doc_id,
                "the pushed key is not the doc's stored key",
            ));
        }
        self.0.insert(doc_id.to_string(), key);
        Ok(())
    }

    /// The key for an object stored under `stored`. Fails closed without one.
    pub fn for_read(&self, doc_id: &str, stored: &str) -> Result<DocKey> {
        match self.0.get(doc_id) {
            Some(k) if k.wrapped_key == stored => Ok(k.clone()),
            Some(_) => Err(invalid(doc_id, "the held key is not the doc's stored key")),
            None => Err(invalid(doc_id, "no key was pushed for this doc")),
        }
    }

    pub fn for_write(&self, doc_id: &str) -> Result<DocKey> {
        self.0
            .get(doc_id)
            .map(|k| k.clone())
            .ok_or_else(|| invalid(doc_id, "refusing unencrypted write: no key was pushed"))
    }

    pub fn forget(&self, doc_id: &str) {
        self.0.remove(doc_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(w: &str) -> DocKey {
        DocKey {
            key: [1u8; 32],
            wrapped_key: w.to_string(),
        }
    }

    #[test]
    fn debug_does_not_leak_key() {
        let k = DocKey {
            key: [9u8; 32],
            wrapped_key: "ENC:v1|dek|secret".to_string(),
        };
        let s = format!("{:?}", k);
        assert!(!s.contains("secret"));
        assert!(!s.contains('9'));
    }

    #[test]
    fn header_parses() {
        let v = STANDARD.encode(r#"{"wrappedKey":"w","grant":"g"}"#);
        let key = SealedDocKey::from_header(&v).unwrap();
        assert_eq!((key.wrapped_key.as_str(), key.grant.as_str()), ("w", "g"));
        for bad in [
            "not base64!".to_string(),
            STANDARD.encode("{}"),
            STANDARD.encode(r#"{"wrappedKey":"","grant":"g"}"#),
            STANDARD.encode("[]"),
        ] {
            assert!(SealedDocKey::from_header(&bad).is_none());
        }
    }

    #[test]
    fn pushed_key_reads_and_writes() {
        let keys = DocKeys::default();
        keys.accept("d", k("w1"), Some("w1")).unwrap();
        assert_eq!(keys.for_read("d", "w1").unwrap(), k("w1"));
        assert_eq!(keys.for_write("d").unwrap(), k("w1"));
    }

    #[test]
    fn new_doc_takes_pushed_key() {
        let keys = DocKeys::default();
        keys.accept("d", k("fresh"), None).unwrap();
        assert_eq!(keys.for_write("d").unwrap(), k("fresh"));
    }

    #[test]
    fn missing_key_fails_closed() {
        let keys = DocKeys::default();
        assert!(matches!(
            keys.for_read("d", "w1"),
            Err(StoreError::InvalidKey(_))
        ));
        assert!(matches!(
            keys.for_write("d"),
            Err(StoreError::InvalidKey(_))
        ));
        keys.accept("d", k("w1"), None).unwrap();
        keys.forget("d");
        assert!(keys.for_write("d").is_err());
    }

    #[test]
    fn mismatched_key_refused() {
        let keys = DocKeys::default();
        keys.accept("d", k("w1"), Some("w1")).unwrap();
        assert!(matches!(
            keys.accept("d", k("w2"), Some("w1")),
            Err(StoreError::InvalidKey(_))
        ));
        assert_eq!(keys.for_write("d").unwrap(), k("w1"));
        assert!(keys.for_read("d", "w2").is_err());
    }
}
