//! Per-doc storage keys, pushed by the backend.
//!
//! Y-Sweet never asks for a key. The backend sends a doc's key on its own calls in the
//! `x-ysweet-doc-key` header, sealed to Y-Sweet's public key (`doc_keys`), so the backend
//! relaying it cannot read it. Key material must never be logged.

use base64::{engine::general_purpose::STANDARD, Engine};
use dashmap::DashMap;
use serde::Deserialize;
use std::time::{Duration, Instant};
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

/// A pushed key for a doc that is not loaded is dropped this long after its last push. Each
/// ticket pushes the key again, so a later load still has it.
pub const UNLOADED_KEY_TTL: Duration = Duration::from_secs(600);

struct Entry {
    key: DocKey,
    grant: String,
    pushed: Instant,
}

/// Pushed doc keys. A loaded doc keeps its key until it unloads, with no time or size eviction:
/// a socket can keep a doc loaded for days without a backend call, and its checkpoints still
/// need the key.
#[derive(Default)]
pub struct DocKeys {
    keys: DashMap<String, Entry>,
    /// Loads of each doc whose persistence has not finished yet.
    loaded: DashMap<String, usize>,
}

fn invalid(doc_id: &str, msg: &str) -> StoreError {
    StoreError::InvalidKey(format!("doc {doc_id}: {msg}"))
}

impl DocKeys {
    /// True if the doc already holds this exact push, which then counts as pushed now.
    pub fn refresh(&self, doc_id: &str, wrapped_key: &str, grant: &str) -> bool {
        match self.keys.get_mut(doc_id) {
            Some(mut e) if e.key.wrapped_key == wrapped_key && e.grant == grant => {
                e.pushed = Instant::now();
                true
            }
            _ => false,
        }
    }

    /// `stored` is the `enc-wdek` of the doc's object, if any. A key for another stored key is
    /// refused. A doc with no stored key takes the pushed one.
    pub fn accept(
        &self,
        doc_id: &str,
        key: DocKey,
        grant: &str,
        stored: Option<&str>,
    ) -> Result<()> {
        if stored.is_some_and(|s| s != key.wrapped_key) {
            return Err(invalid(
                doc_id,
                "the pushed key is not the doc's stored key",
            ));
        }
        self.keys.insert(
            doc_id.to_string(),
            Entry {
                key,
                grant: grant.to_string(),
                pushed: Instant::now(),
            },
        );
        self.drop_unloaded(UNLOADED_KEY_TTL);
        Ok(())
    }

    /// The key for an object stored under `stored`. Fails closed without one.
    pub fn for_read(&self, doc_id: &str, stored: &str) -> Result<DocKey> {
        match self.keys.get(doc_id) {
            Some(e) if e.key.wrapped_key == stored => Ok(e.key.clone()),
            Some(_) => Err(invalid(doc_id, "the held key is not the doc's stored key")),
            None => Err(invalid(doc_id, "no key was pushed for this doc")),
        }
    }

    pub fn for_write(&self, doc_id: &str) -> Result<DocKey> {
        self.keys
            .get(doc_id)
            .map(|e| e.key.clone())
            .ok_or_else(|| invalid(doc_id, "refusing unencrypted write: no key was pushed"))
    }

    pub fn holds(&self, doc_id: &str) -> bool {
        self.keys.contains_key(doc_id)
    }

    pub fn forget(&self, doc_id: &str) {
        self.keys.remove(doc_id);
    }

    pub fn claim(&self, doc_id: &str) {
        *self.loaded.entry(doc_id.to_string()).or_default() += 1;
    }

    /// Ends a load that started at `loaded_at`. After the last one the key is dropped, unless it
    /// was pushed again since: that push is for the next load.
    pub fn release(&self, doc_id: &str, loaded_at: Instant) {
        if let Some(mut n) = self.loaded.get_mut(doc_id) {
            *n = n.saturating_sub(1);
        }
        self.loaded.remove_if(doc_id, |_, n| *n == 0);
        if !self.loaded.contains_key(doc_id) {
            self.keys.remove_if(doc_id, |_, e| e.pushed <= loaded_at);
        }
    }

    fn drop_unloaded(&self, ttl: Duration) {
        self.keys
            .retain(|id, e| self.loaded.contains_key(id) || e.pushed.elapsed() < ttl);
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
        keys.accept("d", k("w1"), "g", Some("w1")).unwrap();
        assert_eq!(keys.for_read("d", "w1").unwrap(), k("w1"));
        assert_eq!(keys.for_write("d").unwrap(), k("w1"));
    }

    #[test]
    fn new_doc_takes_pushed_key() {
        let keys = DocKeys::default();
        keys.accept("d", k("fresh"), "g", None).unwrap();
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
        keys.accept("d", k("w1"), "g", None).unwrap();
        keys.forget("d");
        assert!(keys.for_write("d").is_err());
    }

    #[test]
    fn mismatched_key_refused() {
        let keys = DocKeys::default();
        keys.accept("d", k("w1"), "g", Some("w1")).unwrap();
        assert!(matches!(
            keys.accept("d", k("w2"), "g", Some("w1")),
            Err(StoreError::InvalidKey(_))
        ));
        assert_eq!(keys.for_write("d").unwrap(), k("w1"));
        assert!(keys.for_read("d", "w2").is_err());
    }

    #[test]
    fn refresh_needs_the_same_push() {
        let keys = DocKeys::default();
        assert!(!keys.refresh("d", "w1", "g"));
        keys.accept("d", k("w1"), "g", None).unwrap();
        assert!(keys.refresh("d", "w1", "g"));
        assert!(!keys.refresh("d", "w1", "other"));
        assert!(!keys.refresh("d", "w2", "g"));
    }

    #[test]
    fn unload_drops_key_unless_pushed_again() {
        let keys = DocKeys::default();
        keys.accept("d", k("w1"), "g", None).unwrap();
        keys.claim("d");
        let loaded_at = Instant::now();
        keys.release("d", loaded_at);
        assert!(keys.for_write("d").is_err());

        // GC, then a reopen pushes before the old load's persistence ends.
        keys.accept("d", k("w1"), "g", None).unwrap();
        keys.claim("d");
        let loaded_at = Instant::now();
        std::thread::sleep(Duration::from_millis(1));
        assert!(keys.refresh("d", "w1", "g"));
        keys.release("d", loaded_at);
        assert!(keys.for_write("d").is_ok());

        // A second load holds the key past the first one's release.
        keys.claim("d");
        keys.claim("d");
        keys.release("d", Instant::now());
        assert!(keys.for_write("d").is_ok());
        keys.release("d", Instant::now());
        assert!(keys.for_write("d").is_err());
    }

    #[test]
    fn unloaded_keys_expire() {
        let keys = DocKeys::default();
        keys.accept("idle", k("w1"), "g", None).unwrap();
        keys.accept("open", k("w1"), "g", None).unwrap();
        keys.claim("open");
        keys.drop_unloaded(Duration::ZERO);
        assert!(keys.for_write("idle").is_err());
        assert!(keys.for_write("open").is_ok());
    }
}
