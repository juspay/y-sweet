//! The `x-ysweet-doc-key` header: a doc's key, pushed by the backend on its own calls, sealed to
//! Y-Sweet's public key so the backend relaying it cannot read it. The store opens and keeps it
//! (`xyne_doc_crypto`). Key material must never be logged.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

pub const DOC_KEY_HEADER: &str = "x-ysweet-doc-key";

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
