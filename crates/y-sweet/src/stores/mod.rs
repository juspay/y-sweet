pub mod doc_keys;
pub mod filesystem;
pub mod gcs;
pub mod s3;
pub mod storage_keys;

use anyhow::Context;
use doc_keys::WsGrantKey;
use gcs::GcsOptions;
use std::sync::Arc;

/// `Y_SWEET_STORE_ENCRYPTION`: `true` or `false`.
#[derive(Clone, Copy, Debug, PartialEq, clap::ValueEnum)]
pub enum StoreEncryption {
    #[value(name = "false")]
    Off,
    #[value(name = "true")]
    On,
}

/// Builds GCS store options from the encryption-related settings. Fails if encryption is
/// requested without the grant key that opens pushed doc keys, so Y-Sweet never starts up
/// writing docs unencrypted.
///
/// Docs are encrypted by Y-Sweet itself with per-doc keys that the backend pushes sealed to
/// `grant_key`. CSEK docs stay readable.
pub fn gcs_options(
    store_encryption: StoreEncryption,
    grant_key: Option<&str>,
) -> anyhow::Result<GcsOptions> {
    if store_encryption == StoreEncryption::Off {
        return Ok(GcsOptions::default());
    }
    if !xyne_doc_crypto::AVAILABLE {
        anyhow::bail!("Y_SWEET_STORE_ENCRYPTION is not supported by this build");
    }
    let raw = grant_key.filter(|k| !k.is_empty()).ok_or_else(|| {
        anyhow::anyhow!("Y_SWEET_STORE_ENCRYPTION requires Y_SWEET_WS_GRANT_PRIVATE_KEY to be set")
    })?;
    let grant_key =
        Arc::new(WsGrantKey::from_base64(raw).context("Invalid Y_SWEET_WS_GRANT_PRIVATE_KEY")?);
    Ok(GcsOptions {
        encryption: Some(grant_key),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum StoreTarget {
    S3 {
        bucket: String,
        prefix: Option<String>,
    },
    Gcs {
        bucket: String,
        prefix: Option<String>,
    },
    Filesystem(String),
}

fn parse_bucket_url(url_str: &str) -> anyhow::Result<(String, Option<String>)> {
    let url = url::Url::parse(url_str)?;
    let bucket = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Invalid store URL, no bucket: {}", url_str))?
        .to_owned();
    let prefix = url.path().trim_matches('/').to_owned();
    let prefix = (!prefix.is_empty()).then_some(prefix);
    Ok((bucket, prefix))
}

pub fn parse_store_target(store_path: &str) -> anyhow::Result<StoreTarget> {
    if store_path.starts_with("s3://") {
        let (bucket, prefix) = parse_bucket_url(store_path)?;
        Ok(StoreTarget::S3 { bucket, prefix })
    } else if store_path.starts_with("gs://") {
        let (bucket, prefix) = parse_bucket_url(store_path)?;
        Ok(StoreTarget::Gcs { bucket, prefix })
    } else {
        Ok(StoreTarget::Filesystem(store_path.to_string()))
    }
}

pub fn target_from_bucket_env(bucket: &str, prefix: Option<String>) -> anyhow::Result<StoreTarget> {
    if bucket.starts_with("s3://") || bucket.starts_with("gs://") {
        let target = parse_store_target(bucket)?;
        match (target, prefix) {
            (
                StoreTarget::S3 {
                    bucket,
                    prefix: None,
                },
                p,
            ) => Ok(StoreTarget::S3 { bucket, prefix: p }),
            (
                StoreTarget::Gcs {
                    bucket,
                    prefix: None,
                },
                p,
            ) => Ok(StoreTarget::Gcs { bucket, prefix: p }),
            _ => anyhow::bail!(
                "STORAGE_BUCKET must not contain a path when used with STORAGE_PREFIX: {}",
                bucket
            ),
        }
    } else {
        Ok(StoreTarget::S3 {
            bucket: bucket.to_string(),
            prefix,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_s3_url_with_prefix() {
        let t = parse_store_target("s3://my-bucket/some/prefix").unwrap();
        assert!(matches!(t, StoreTarget::S3 { ref bucket, ref prefix }
            if bucket == "my-bucket" && prefix.as_deref() == Some("some/prefix")));
    }

    #[test]
    fn parses_s3_url_without_prefix() {
        let t = parse_store_target("s3://my-bucket").unwrap();
        assert!(matches!(t, StoreTarget::S3 { ref bucket, ref prefix }
            if bucket == "my-bucket" && prefix.is_none()));
    }

    #[test]
    fn parses_gs_url_with_prefix() {
        let t = parse_store_target("gs://my-bucket/docs").unwrap();
        assert!(matches!(t, StoreTarget::Gcs { ref bucket, ref prefix }
            if bucket == "my-bucket" && prefix.as_deref() == Some("docs")));
    }

    #[test]
    fn parses_filesystem_path() {
        let t = parse_store_target("/var/data/ysweet").unwrap();
        assert!(matches!(t, StoreTarget::Filesystem(ref p) if p == "/var/data/ysweet"));
    }

    #[test]
    fn trailing_slash_means_no_prefix() {
        let t = parse_store_target("s3://my-bucket/").unwrap();
        assert!(matches!(t, StoreTarget::S3 { ref prefix, .. } if prefix.is_none()));
    }

    #[test]
    fn bucket_env_bare_name_is_s3() {
        let t = target_from_bucket_env("my-bucket", Some("p".to_string())).unwrap();
        assert!(matches!(t, StoreTarget::S3 { ref bucket, ref prefix }
            if bucket == "my-bucket" && prefix.as_deref() == Some("p")));
    }

    #[test]
    fn bucket_env_gs_scheme_is_gcs() {
        let t = target_from_bucket_env("gs://my-bucket", None).unwrap();
        assert!(matches!(t, StoreTarget::Gcs { ref bucket, .. } if bucket == "my-bucket"));
    }

    #[test]
    fn bucket_env_s3_scheme_is_s3() {
        let t = target_from_bucket_env("s3://my-bucket", None).unwrap();
        assert!(matches!(t, StoreTarget::S3 { ref bucket, .. } if bucket == "my-bucket"));
    }

    #[test]
    fn encryption_requires_grant_key() {
        let key = Some(doc_keys::test::private_key());
        let mode = StoreEncryption::On;
        if !xyne_doc_crypto::AVAILABLE {
            assert!(gcs_options(mode, key).is_err());
            return;
        }
        assert!(gcs_options(mode, None).is_err());
        assert!(gcs_options(mode, Some("")).is_err());
        assert!(gcs_options(mode, Some("not-a-key")).is_err());
        assert!(gcs_options(mode, key).unwrap().encryption.is_some());
    }

    #[test]
    fn encryption_off_needs_no_backend() {
        let options = gcs_options(StoreEncryption::Off, None).unwrap();
        assert!(options.encryption.is_none());
    }

    #[test]
    fn store_encryption_env_values() {
        use clap::ValueEnum;
        for (s, mode) in [
            ("false", StoreEncryption::Off),
            ("true", StoreEncryption::On),
        ] {
            assert_eq!(StoreEncryption::from_str(s, false).unwrap(), mode);
        }
        assert!(StoreEncryption::from_str("read-only", false).is_err());
    }

    #[test]
    fn s3_url_with_no_bucket_is_an_error() {
        assert!(parse_store_target("s3://").is_err());
    }
}
