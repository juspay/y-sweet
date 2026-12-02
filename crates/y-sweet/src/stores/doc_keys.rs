//! Per-doc keys for the docs Y-Sweet encrypts itself (`Y_SWEET_STORE_ENCRYPTION`).
//!
//! Each doc has its own key, issued by the encryption service and wrapped under the doc's
//! workspace storage key; the wrapped form is kept in the object's metadata (`enc-wdek`), as with
//! CSEK docs. The backend pushes the key on its calls (`storage_keys`), sealed to Y-Sweet's grant
//! key, so the backend relays it without being able to read it.
//!
//! Opening the grant and encrypting the doc are done by `xyne_doc_crypto`. Key material and doc
//! bytes must never be logged.

use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey};
use base64::{engine::general_purpose::STANDARD, Engine};
pub use xyne_doc_crypto::{is_encrypted_doc, open_doc, seal_doc, DocCryptoError};

/// The doc key in `grant`, checked to be for `doc_id` and `wrapped_key` (the `enc-wdek` stored
/// beside the doc).
pub fn doc_key_from_grant(
    grant_key: &DocGrantKey,
    grant: &str,
    doc_id: &str,
    wrapped_key: &str,
) -> Result<[u8; 32], DocCryptoError> {
    xyne_doc_crypto::doc_key_from_grant(&grant_key.0, grant, doc_id, wrapped_key)
}

/// Y-Sweet's RSA private key (`Y_SWEET_WS_GRANT_PRIVATE_KEY`). The encryption service holds only
/// its public key.
pub struct DocGrantKey(OaepPrivateDecryptingKey);

impl DocGrantKey {
    /// `b64` is the PKCS#8 DER of an RSA key of at least 3072 bits.
    pub fn from_base64(b64: &str) -> Result<Self> {
        let raw = STANDARD.decode(b64.trim()).context("not base64")?;
        let key = PrivateDecryptingKey::from_pkcs8(&raw)
            .map_err(|_| anyhow!("must be a PKCS#8 RSA private key"))?;
        if key.key_size_bits() < 3072 {
            bail!("RSA key must be at least 3072 bits");
        }
        Ok(Self(
            OaepPrivateDecryptingKey::new(key).map_err(|_| anyhow!("bad RSA key"))?,
        ))
    }

    /// A new pair: `(private, public)`, base64 DER. The public half goes to the encryption service.
    pub fn generate() -> Result<(String, String)> {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa3072)
            .map_err(|_| anyhow!("keygen failed"))?;
        let private = key.as_der().map_err(|_| anyhow!("export failed"))?;
        let public = key
            .public_key()
            .as_der()
            .map_err(|_| anyhow!("export failed"))?;
        Ok((
            STANDARD.encode(private.as_ref()),
            STANDARD.encode(public.as_ref()),
        ))
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;
    use std::sync::OnceLock;

    /// One test key for the whole run: RSA keygen is slow.
    pub fn private_key() -> &'static str {
        static KEY: OnceLock<(String, String)> = OnceLock::new();
        &KEY.get_or_init(|| DocGrantKey::generate().unwrap()).0
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(DocGrantKey::from_base64(private_key()).is_ok());
        assert!(DocGrantKey::from_base64("not base64!").is_err());
        let small = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
        assert!(
            DocGrantKey::from_base64(&STANDARD.encode(small.as_der().unwrap().as_ref())).is_err()
        );
    }
}
