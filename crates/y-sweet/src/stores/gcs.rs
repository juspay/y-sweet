use super::doc_keys::DocGrantKey;
use super::doc_keys::{doc_key_from_grant, is_encrypted_doc, open_doc, seal_doc};
use super::storage_keys::{DocKey, DocKeys};
use async_trait::async_trait;
use google_cloud_storage::client::{Storage, StorageControl};
use google_cloud_storage::model::Object;
use google_cloud_storage::model_ext::KeyAes256;
use std::sync::{Arc, OnceLock};
use y_sweet_core::store::{Result, Store, StoreError};

/// Object metadata written alongside every encrypted doc, matching the
/// backend's `SafeStorageService` format.
const META_ENC_VERSION: &str = "enc-v";
const META_WRAPPED_KEY: &str = "enc-wdek";
/// A doc GCS holds under a CSEK, from before Y-Sweet encrypted docs itself; read only.
#[cfg(test)]
const ENC_VERSION: &str = "1";
/// A doc encrypted by Y-Sweet itself with its per-doc key (`doc_keys`); no CSEK.
const ENC_VERSION_LOCAL: &str = "3";

const DOC_KEY_SUFFIX: &str = "/data.ysweet";

fn bucket_resource(bucket: &str) -> String {
    format!("projects/_/buckets/{}", bucket)
}

fn prefixed_key(prefix: &Option<String>, key: &str) -> String {
    if let Some(prefix) = prefix {
        format!("{}/{}", prefix, key)
    } else {
        key.to_string()
    }
}

/// How a GCS error is handled. `Storage` (JSON over HTTP) reports an HTTP status;
/// `StorageControl` (gRPC, used for object metadata) reports only a gRPC code, so both
/// are checked.
#[derive(Debug, PartialEq)]
enum GaxErrorKind {
    NotFound,
    NotAuthorized,
    Other,
}

fn gax_error_kind(err: &google_cloud_gax::error::Error) -> GaxErrorKind {
    use google_cloud_gax::error::rpc::Code;
    match err.http_status_code() {
        Some(404) => return GaxErrorKind::NotFound,
        Some(401) | Some(403) => return GaxErrorKind::NotAuthorized,
        _ => {}
    }
    match err.status().map(|s| s.code) {
        Some(Code::NotFound) => GaxErrorKind::NotFound,
        Some(Code::PermissionDenied) | Some(Code::Unauthenticated) => GaxErrorKind::NotAuthorized,
        _ => GaxErrorKind::Other,
    }
}

fn map_gax_error(op: &str, err: google_cloud_gax::error::Error) -> StoreError {
    match gax_error_kind(&err) {
        GaxErrorKind::NotAuthorized => StoreError::NotAuthorized(format!("{}: {}", op, err)),
        GaxErrorKind::NotFound => StoreError::DoesNotExist(format!("{}: {}", op, err)),
        GaxErrorKind::Other => StoreError::ConnectionError(format!("{}: {}", op, err)),
    }
}

fn is_not_found(err: &google_cloud_gax::error::Error) -> bool {
    gax_error_kind(err) == GaxErrorKind::NotFound
}

/// Recovers the doc id from an unprefixed store key (`<docId>/data.ysweet`).
fn doc_id_from_key(key: &str) -> Option<&str> {
    key.strip_suffix(DOC_KEY_SUFFIX)
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

fn wrapped_key_of(object: &Object) -> Option<&str> {
    object
        .metadata
        .get(META_WRAPPED_KEY)
        .map(String::as_str)
        .filter(|w| !w.is_empty())
}

fn enc_version_of(object: &Object) -> Option<&str> {
    object.metadata.get(META_ENC_VERSION).map(String::as_str)
}

fn aes_key(key: &[u8; 32]) -> Result<KeyAes256> {
    KeyAes256::new(key).map_err(|_| StoreError::ConnectionError("invalid CSEK length".to_string()))
}

fn encryption_error(op: &str, doc_id: &str, err: impl std::fmt::Display) -> StoreError {
    StoreError::ConnectionError(format!("{} for doc {}: {}", op, doc_id, err))
}

#[derive(Clone, Default)]
pub struct GcsOptions {
    /// When set, every doc is encrypted here (`enc-v: 3`) with a per-doc key the backend pushes
    /// sealed to the grant key.
    pub encryption: Option<Arc<DocGrantKey>>,
}

struct Encryption {
    /// Opens the doc keys the backend pushes.
    grant_key: Arc<DocGrantKey>,
    keys: DocKeys,
}

pub struct GcsStore {
    storage: Storage,
    control: StorageControl,
    bucket: String,
    prefix: Option<String>,
    bucket_checked: OnceLock<()>,
    encryption: Option<Encryption>,
}

impl GcsStore {
    pub async fn new(bucket: String, prefix: Option<String>) -> anyhow::Result<Self> {
        Self::with_options(bucket, prefix, GcsOptions::default()).await
    }

    pub async fn with_options(
        bucket: String,
        prefix: Option<String>,
        options: GcsOptions,
    ) -> anyhow::Result<Self> {
        let storage = Storage::builder().build().await?;
        let control = StorageControl::builder().build().await?;
        let encryption = options.encryption.map(|grant_key| Encryption {
            grant_key,
            keys: DocKeys::default(),
        });
        Ok(GcsStore {
            storage,
            control,
            bucket,
            prefix,
            bucket_checked: OnceLock::new(),
            encryption,
        })
    }

    /// Fetches object metadata only; needs no CSEK. `None` if absent.
    async fn object_metadata(&self, object_key: &str) -> Result<Option<Object>> {
        match self
            .control
            .get_object()
            .set_bucket(bucket_resource(&self.bucket))
            .set_object(object_key)
            .send()
            .await
        {
            Ok(object) => Ok(Some(object)),
            Err(e) if is_not_found(&e) => Ok(None),
            Err(e) => Err(map_gax_error("get_object", e)),
        }
    }

    async fn read_all(
        &self,
        object_key: &str,
        key: Option<KeyAes256>,
        generation: Option<i64>,
    ) -> Result<Option<Vec<u8>>> {
        let mut req = self
            .storage
            .read_object(bucket_resource(&self.bucket), object_key);
        if let Some(key) = key {
            req = req.set_key(key);
        }
        if let Some(generation) = generation {
            req = req.set_generation(generation);
        }
        let mut resp = match req.send().await {
            Ok(resp) => resp,
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => return Err(map_gax_error("read_object", e)),
        };
        let mut contents = Vec::new();
        while let Some(chunk) = resp
            .next()
            .await
            .transpose()
            .map_err(|e| StoreError::ConnectionError(format!("read_object body: {}", e)))?
        {
            contents.extend_from_slice(&chunk);
        }
        Ok(Some(contents))
    }

    async fn get_encrypted(
        &self,
        enc: &Encryption,
        key: &str,
        object_key: &str,
    ) -> Result<Option<Vec<u8>>> {
        let Some(object) = self.object_metadata(object_key).await? else {
            return Ok(None);
        };
        let Some(wrapped_key) = wrapped_key_of(&object) else {
            // Legacy unencrypted doc: read as-is. Its first write encrypts it with the pushed key.
            return self
                .read_all(object_key, None, Some(object.generation))
                .await;
        };
        let doc_id = doc_id_from_key(key).ok_or_else(|| {
            StoreError::ConnectionError(format!("cannot derive doc id from key {}", key))
        })?;
        let doc_key = enc.keys.for_read(doc_id, wrapped_key)?;
        let plain = if enc_version_of(&object) == Some(ENC_VERSION_LOCAL) {
            let Some(sealed) = self
                .read_all(object_key, None, Some(object.generation))
                .await?
            else {
                return Ok(None);
            };
            open_doc(&doc_key.key, doc_id, &sealed)
                .map_err(|e| encryption_error("decrypt doc", doc_id, e))?
        } else {
            let aes = aes_key(&doc_key.key)?;
            let Some(plain) = self
                .read_all(object_key, Some(aes), Some(object.generation))
                .await?
            else {
                return Ok(None);
            };
            plain
        };
        Ok(Some(plain))
    }

    async fn init_inner(&self) -> Result<()> {
        if self.bucket_checked.get().is_some() {
            return Ok(());
        }
        match self
            .control
            .get_bucket()
            .set_name(bucket_resource(&self.bucket))
            .send()
            .await
        {
            Ok(_) => {
                let _ = self.bucket_checked.set(());
                Ok(())
            }
            Err(e) if is_not_found(&e) => Err(StoreError::BucketDoesNotExist(format!(
                "Bucket {} does not exist.",
                self.bucket
            ))),
            Err(e) => Err(map_gax_error("get_bucket", e)),
        }
    }
}

#[async_trait]
impl Store for GcsStore {
    async fn init(&self) -> Result<()> {
        self.init_inner().await
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.init_inner().await?;
        let object_key = prefixed_key(&self.prefix, key);
        match &self.encryption {
            Some(enc) => self.get_encrypted(enc, key, &object_key).await,
            None => {
                let contents = self.read_all(&object_key, None, None).await?;
                // A doc Y-Sweet encrypted, read with encryption off: refuse rather than hand
                // back ciphertext as the doc.
                if contents.as_deref().is_some_and(is_encrypted_doc) {
                    return Err(StoreError::ConnectionError(format!(
                        "doc {} is encrypted and Y_SWEET_STORE_ENCRYPTION is off",
                        key
                    )));
                }
                Ok(contents)
            }
        }
    }

    async fn set(&self, key: &str, value: Vec<u8>) -> Result<()> {
        self.init_inner().await?;
        let object_key = prefixed_key(&self.prefix, key);
        let write = match &self.encryption {
            Some(enc) => {
                let doc_id = doc_id_from_key(key).ok_or_else(|| {
                    StoreError::ConnectionError(format!(
                        "refusing unencrypted write: cannot derive doc id from key {}",
                        key
                    ))
                })?;
                let doc_key = enc.keys.for_write(doc_id)?;
                // Encrypted here: GCS stores only ciphertext and never sees the key.
                let sealed = seal_doc(&doc_key.key, doc_id, &value)
                    .map_err(|e| encryption_error("encrypt doc", doc_id, e))?;
                self.storage
                    .write_object(
                        bucket_resource(&self.bucket),
                        &object_key,
                        bytes::Bytes::from(sealed),
                    )
                    .set_metadata([
                        (META_ENC_VERSION, ENC_VERSION_LOCAL.to_string()),
                        (META_WRAPPED_KEY, doc_key.wrapped_key),
                    ])
            }
            None => self.storage.write_object(
                bucket_resource(&self.bucket),
                &object_key,
                bytes::Bytes::from(value),
            ),
        };
        write
            .send_buffered()
            .await
            .map_err(|e| map_gax_error("write_object", e))?;
        Ok(())
    }

    async fn remove(&self, key: &str) -> Result<()> {
        self.init_inner().await?;
        if let (Some(enc), Some(doc_id)) = (&self.encryption, doc_id_from_key(key)) {
            enc.keys.forget(doc_id);
        }
        let key = prefixed_key(&self.prefix, key);
        match self
            .control
            .delete_object()
            .set_bucket(bucket_resource(&self.bucket))
            .set_object(&key)
            .send()
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_not_found(&e) => Ok(()),
            Err(e) => Err(map_gax_error("delete_object", e)),
        }
    }

    async fn exists(&self, key: &str) -> Result<bool> {
        self.init_inner().await?;
        let key = prefixed_key(&self.prefix, key);
        Ok(self.object_metadata(&key).await?.is_some())
    }

    async fn push_doc_key(&self, doc_id: &str, wrapped_key: &str, grant: &str) -> Result<()> {
        let Some(enc) = &self.encryption else {
            return Ok(());
        };
        if enc.keys.refresh(doc_id, wrapped_key, grant) {
            return Ok(());
        }
        let key = doc_key_from_grant(&enc.grant_key, grant, doc_id, wrapped_key)
            .map_err(|e| StoreError::InvalidKey(format!("doc {doc_id}: {e}")))?;
        self.init_inner().await?;
        let object_key = prefixed_key(&self.prefix, &format!("{doc_id}{DOC_KEY_SUFFIX}"));
        let object = self.object_metadata(&object_key).await?;
        let key = DocKey {
            key,
            wrapped_key: wrapped_key.to_string(),
        };
        enc.keys
            .accept(doc_id, key, grant, object.as_ref().and_then(wrapped_key_of))
    }

    fn needs_doc_key(&self, doc_id: &str) -> bool {
        self.encryption.as_ref().is_some_and(|enc| !enc.keys.holds(doc_id))
    }

    fn claim_doc_key(&self, doc_id: &str) {
        if let Some(enc) = &self.encryption {
            enc.keys.claim(doc_id);
        }
    }

    fn release_doc_key(&self, doc_id: &str, loaded_at: std::time::Instant) {
        if let Some(enc) = &self.encryption {
            enc.keys.release(doc_id, loaded_at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use google_cloud_gax::error::rpc::{Code, Status};
    use google_cloud_gax::error::Error as GaxError;

    fn grpc_error(code: Code) -> GaxError {
        GaxError::service(Status::default().set_code(code).set_message("test"))
    }

    fn http_error(status: u16) -> GaxError {
        GaxError::http(
            status,
            Default::default(),
            bytes::Bytes::from_static(b"test"),
        )
    }

    #[test]
    fn grpc_not_found_is_not_found() {
        // StorageControl::get_object on a doc that doesn't exist yet (a new canvas).
        assert!(is_not_found(&grpc_error(Code::NotFound)));
        assert!(matches!(
            map_gax_error("get_object", grpc_error(Code::NotFound)),
            StoreError::DoesNotExist(_)
        ));
    }

    #[test]
    fn http_not_found_is_not_found() {
        assert!(is_not_found(&http_error(404)));
    }

    #[test]
    fn auth_errors_map_from_both_forms() {
        for err in [
            grpc_error(Code::PermissionDenied),
            grpc_error(Code::Unauthenticated),
            http_error(401),
            http_error(403),
        ] {
            assert!(!is_not_found(&err));
            assert!(matches!(
                map_gax_error("op", err),
                StoreError::NotAuthorized(_)
            ));
        }
    }

    #[test]
    fn other_errors_are_connection_errors() {
        for err in [grpc_error(Code::Unavailable), http_error(500)] {
            assert!(!is_not_found(&err));
            assert!(matches!(
                map_gax_error("op", err),
                StoreError::ConnectionError(_)
            ));
        }
    }

    #[test]
    fn bucket_resource_name_format() {
        assert_eq!(bucket_resource("my-bucket"), "projects/_/buckets/my-bucket");
    }

    #[test]
    fn prefixed_key_joins_with_slash() {
        assert_eq!(
            prefixed_key(&Some("pre".to_string()), "doc.ysweet"),
            "pre/doc.ysweet"
        );
        assert_eq!(prefixed_key(&None, "doc.ysweet"), "doc.ysweet");
    }

    #[test]
    fn doc_id_is_recovered_from_store_key() {
        assert_eq!(
            doc_id_from_key("canvas-123/data.ysweet"),
            Some("canvas-123")
        );
        assert_eq!(doc_id_from_key("data.ysweet"), None);
        assert_eq!(doc_id_from_key("/data.ysweet"), None);
        assert_eq!(doc_id_from_key("a/b/data.ysweet"), None);
        assert_eq!(doc_id_from_key("canvas-123/other"), None);
    }

    #[test]
    fn wrapped_key_read_from_metadata() {
        let object = Object::new().set_metadata([(META_WRAPPED_KEY, "ENC:v1|dek|abc")]);
        assert_eq!(wrapped_key_of(&object), Some("ENC:v1|dek|abc"));

        let empty = Object::new().set_metadata([(META_WRAPPED_KEY, "")]);
        assert_eq!(wrapped_key_of(&empty), None);

        let plain = Object::new().set_metadata([(META_ENC_VERSION, ENC_VERSION)]);
        assert_eq!(wrapped_key_of(&plain), None);
    }
}
