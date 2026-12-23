//! Signed requests between the Xyne backend and y-sweet, instead of a shared token.
//!
//! The same scheme as the backend's `claw/serviceAuth.ts`: header `x-service-assertion`, an ES256
//! JWT (typ `xyne-service+jwt`) that lives at most 120 s and is bound to one method, path and
//! query. Each side holds its own private key and the other's public key. Calls to y-sweet are
//! also single-use; the used ids are kept in memory.

use anyhow::{bail, Context, Result};
use aws_lc_rs::{
    digest::{digest, SHA256},
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, ParsedPublicKey, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    },
};
use axum::http::{HeaderMap, Method, Uri};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use moka::future::Cache;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;
use std::{
    collections::HashMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub const SERVICE_ASSERTION_HEADER: &str = "x-service-assertion";
const TYP: &str = "xyne-service+jwt";
const BACKEND: &str = "xyne-spaces";
const SELF: &str = "xyne-ysweet";
const LIFETIME_SECONDS: i64 = 60;
const MAX_LIFETIME_SECONDS: i64 = 120;
const CLOCK_SKEW_SECONDS: i64 = 30;
/// Longer than any assertion stays valid (lifetime plus the skew on both ends).
const SEEN_TTL: Duration = Duration::from_secs(240);

#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    iat: i64,
    exp: i64,
    jti: String,
    htm: String,
    htu: String,
    qh: Option<String>,
}

/// The DER in a PEM block; accepts `\n` escapes (a PEM on one env line).
fn pem_der(pem: &str, label: &str) -> Result<Vec<u8>> {
    let pem = pem.replace("\\n", "\n");
    let body = pem
        .trim()
        .strip_prefix(&format!("-----BEGIN {label}-----"))
        .and_then(|p| p.strip_suffix(&format!("-----END {label}-----")))
        .with_context(|| format!("not a PEM {label}"))?;
    let body: String = body.split_whitespace().collect();
    STANDARD.decode(body).context("PEM body is not base64")
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn decode<T: DeserializeOwned>(part: &str) -> Option<T> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).ok()?).ok()
}

fn sha256_hex(value: &str) -> String {
    let hash = digest(&SHA256, value.as_bytes());
    hash.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks that a call came from the backend.
pub struct BackendVerifier {
    keys: HashMap<String, ParsedPublicKey>,
    seen: Cache<String, ()>,
}

impl BackendVerifier {
    /// From `{"<kid>":"<SPKI PEM>"}`. `{}` is valid and refuses every assertion.
    pub fn from_json(raw: &str) -> Result<Self> {
        let pems: HashMap<String, String> =
            serde_json::from_str(raw).context("must be a JSON object of key id to PEM")?;
        let mut keys = HashMap::new();
        for (kid, pem) in pems {
            let der = pem_der(&pem, "PUBLIC KEY").with_context(|| format!("key {kid}"))?;
            let Ok(key) = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &der) else {
                bail!("key {kid}: must be an EC P-256 public key");
            };
            keys.insert(kid, key);
        }
        Ok(Self {
            keys,
            seen: Cache::builder().time_to_live(SEEN_TTL).build(),
        })
    }

    /// `uri` is the one the caller requested, before any prefix is stripped.
    pub async fn verify(
        &self,
        headers: &HeaderMap,
        method: &Method,
        uri: &Uri,
    ) -> Result<(), &'static str> {
        let raw = headers
            .get(SERVICE_ASSERTION_HEADER)
            .ok_or("missing")?
            .to_str()
            .map_err(|_| "malformed")?;
        let claims = self.verify_at(raw, method, uri, now())?;
        // last, so only a genuine assertion takes a slot.
        if !self.seen.entry(claims.jti).or_insert(()).await.is_fresh() {
            return Err("replayed");
        }
        Ok(())
    }

    fn verify_at(
        &self,
        raw: &str,
        method: &Method,
        uri: &Uri,
        now: i64,
    ) -> Result<Claims, &'static str> {
        let (signed, signature) = raw.rsplit_once('.').ok_or("malformed")?;
        let (header, payload) = signed.split_once('.').ok_or("malformed")?;
        let header: Header = decode(header).ok_or("malformed")?;
        if header.alg != "ES256" || header.typ != TYP {
            return Err("wrong-type");
        }
        let key = self.keys.get(&header.kid).ok_or("unknown-key")?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| "bad-signature")?;
        key.verify_sig(signed.as_bytes(), &signature)
            .map_err(|_| "bad-signature")?;

        let claims: Claims = decode(payload).ok_or("malformed")?;
        if claims.iss != BACKEND || claims.aud != SELF || claims.jti.is_empty() {
            return Err("bad-claims");
        }
        if claims.exp.saturating_sub(claims.iat) > MAX_LIFETIME_SECONDS {
            return Err("lifetime-too-long");
        }
        if claims.exp < now - CLOCK_SKEW_SECONDS || claims.iat > now + CLOCK_SKEW_SECONDS {
            return Err("expired");
        }
        let query = uri.query().filter(|q| !q.is_empty()).map(sha256_hex);
        if claims.htm != method.as_str() || claims.htu != uri.path() || claims.qh != query {
            return Err("not-bound-to-request");
        }
        Ok(claims)
    }
}

/// Signs y-sweet's calls to the backend.
pub struct Signer {
    key: EcdsaKeyPair,
    kid: String,
}

impl Signer {
    /// From a PKCS#8 PEM holding an EC P-256 private key.
    pub fn from_pem(pem: &str, kid: &str) -> Result<Self> {
        let der = pem_der(pem, "PRIVATE KEY")?;
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der)
            .map_err(|_| anyhow::anyhow!("must be an EC P-256 private key (PKCS#8)"))?;
        Ok(Self {
            key,
            kid: kid.to_string(),
        })
    }

    /// An assertion for one call to the backend: `path` without a query.
    pub fn assertion(&self, method: &str, path: &str) -> Result<String> {
        let mut jti = [0u8; 16];
        getrandom::getrandom(&mut jti)?;
        let iat = now();
        self.sign(&json!({
            "iss": SELF,
            "aud": BACKEND,
            "iat": iat,
            "exp": iat + LIFETIME_SECONDS,
            "jti": URL_SAFE_NO_PAD.encode(jti),
            "htm": method,
            "htu": path,
        }))
    }

    fn sign(&self, claims: &serde_json::Value) -> Result<String> {
        let header = json!({ "alg": "ES256", "typ": TYP, "kid": self.kid });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .key
            .sign(&SystemRandom::new(), signed.as_bytes())
            .map_err(|_| anyhow::anyhow!("signing failed"))?;
        Ok(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;
    use aws_lc_rs::{
        encoding::{AsDer, PublicKeyX509Der},
        signature::KeyPair,
    };
    use serde_json::Value;

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\\n{}\\n-----END {label}-----\\n",
            STANDARD.encode(der)
        )
    }

    /// A signer, and the public-key map that verifies it.
    pub(crate) fn key_pair(kid: &str) -> (Signer, String) {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        let signer = Signer::from_pem(&pem("PRIVATE KEY", pkcs8.as_ref()), kid).unwrap();
        let spki: PublicKeyX509Der = signer.key.public_key().as_der().unwrap();
        let map = json!({ kid: pem("PUBLIC KEY", spki.as_ref()) }).to_string();
        (signer, map)
    }

    /// An assertion as the backend signs it, with `changes` over its claims.
    pub(crate) fn backend_assertion(
        signer: &Signer,
        method: &str,
        path_and_query: &str,
        changes: Value,
    ) -> String {
        let uri: Uri = path_and_query.parse().unwrap();
        let mut jti = [0u8; 16];
        getrandom::getrandom(&mut jti).unwrap();
        let mut claims = json!({
            "iss": BACKEND, "aud": SELF, "iat": now(), "exp": now() + 60,
            "jti": URL_SAFE_NO_PAD.encode(jti), "htm": method, "htu": uri.path(),
        });
        if let Some(q) = uri.query() {
            claims["qh"] = json!(sha256_hex(q));
        }
        for (k, v) in changes.as_object().unwrap() {
            claims[k] = v.clone();
        }
        signer.sign(&claims).unwrap()
    }

    async fn check(v: &BackendVerifier, token: &str, uri: &str) -> Result<(), &'static str> {
        let mut headers = HeaderMap::new();
        headers.insert(SERVICE_ASSERTION_HEADER, token.parse().unwrap());
        v.verify(&headers, &Method::POST, &uri.parse().unwrap())
            .await
    }

    const URI: &str = "/d/doc1/update?docId=doc1&z=abc";

    #[tokio::test]
    async fn accepts_once() {
        let (signer, map) = key_pair("spaces-1");
        let v = BackendVerifier::from_json(&map).unwrap();
        let token = backend_assertion(&signer, "POST", URI, json!({}));
        assert_eq!(check(&v, &token, URI).await, Ok(()));
        assert_eq!(check(&v, &token, URI).await, Err("replayed"));
    }

    #[tokio::test]
    async fn bound_to_the_request() {
        let (signer, map) = key_pair("spaces-1");
        let v = BackendVerifier::from_json(&map).unwrap();
        let token = backend_assertion(&signer, "POST", URI, json!({}));
        for other in [
            "/d/doc2/update?docId=doc1&z=abc",
            "/d/doc1/update?docId=doc2",
            "/d/doc1/update",
        ] {
            assert_eq!(
                check(&v, &token, other).await,
                Err("not-bound-to-request"),
                "{other}"
            );
        }
        let get = backend_assertion(&signer, "GET", URI, json!({}));
        assert_eq!(check(&v, &get, URI).await, Err("not-bound-to-request"));
        // a query the assertion does not name.
        let bare = backend_assertion(&signer, "POST", "/d/doc1/update", json!({}));
        assert_eq!(check(&v, &bare, URI).await, Err("not-bound-to-request"));
    }

    #[tokio::test]
    async fn refuses_wrong_claims_and_keys() {
        let (signer, map) = key_pair("spaces-1");
        let v = BackendVerifier::from_json(&map).unwrap();
        for (changes, reason) in [
            (json!({ "iss": SELF }), "bad-claims"),
            (json!({ "aud": "xyne-claw-auth" }), "bad-claims"),
            (json!({ "jti": "" }), "bad-claims"),
            (json!({ "iat": now() - 120, "exp": now() - 60 }), "expired"),
            (json!({ "iat": now() + 60, "exp": now() + 120 }), "expired"),
            (json!({ "exp": now() + 3600 }), "lifetime-too-long"),
        ] {
            let token = backend_assertion(&signer, "POST", URI, changes);
            assert_eq!(check(&v, &token, URI).await, Err(reason));
        }

        let (stranger, _) = key_pair("spaces-1");
        let token = backend_assertion(&stranger, "POST", URI, json!({}));
        assert_eq!(check(&v, &token, URI).await, Err("bad-signature"));
        let no_keys = BackendVerifier::from_json("{}").unwrap();
        let token = backend_assertion(&signer, "POST", URI, json!({}));
        assert_eq!(check(&no_keys, &token, URI).await, Err("unknown-key"));
        let (unknown, _) = key_pair("spaces-2");
        let token = backend_assertion(&unknown, "POST", URI, json!({}));
        assert_eq!(check(&v, &token, URI).await, Err("unknown-key"));

        let good = backend_assertion(&signer, "POST", URI, json!({}));
        let (_, rest) = good.split_once('.').unwrap();
        let none = URL_SAFE_NO_PAD
            .encode(json!({ "alg": "none", "typ": TYP, "kid": "spaces-1" }).to_string());
        assert_eq!(
            check(&v, &format!("{none}.{rest}"), URI).await,
            Err("wrong-type")
        );
        for bad in ["", "a.b", "a.b.c"] {
            assert_eq!(check(&v, bad, URI).await, Err("malformed"), "{bad}");
        }
    }

    #[test]
    fn bad_keys_stop_startup() {
        for raw in ["", "[]", r#"{"k":"nope"}"#] {
            assert!(BackendVerifier::from_json(raw).is_err(), "{raw}");
        }
        let rsa = json!({ "k": pem("PUBLIC KEY", &[0u8; 91]) }).to_string();
        assert!(BackendVerifier::from_json(&rsa).is_err());
        // The right shape, but the point is not on the curve.
        let mut spki = key_pair("a")
            .0
            .key
            .public_key()
            .as_der()
            .map(|d: PublicKeyX509Der| d.as_ref().to_vec())
            .unwrap();
        *spki.last_mut().unwrap() ^= 1;
        let off_curve = json!({ "a": pem("PUBLIC KEY", &spki) }).to_string();
        assert!(BackendVerifier::from_json(&off_curve).is_err());
        assert!(Signer::from_pem("nope", "ysweet-1").is_err());
    }
}
