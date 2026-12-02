pub mod s3;

use async_trait::async_trait;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum StoreError {
    #[error("Store bucket does not exist. {0}")]
    BucketDoesNotExist(String),
    #[error("Object does not exist. {0}")]
    DoesNotExist(String),
    #[error("Not authorized to access store. {0}")]
    NotAuthorized(String),
    #[error("Error connecting to store. {0}")]
    ConnectionError(String),
    #[error("Invalid doc key. {0}")]
    InvalidKey(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

#[cfg(target_arch = "wasm32")]
#[async_trait(?Send)]
pub trait Store: 'static {
    async fn init(&self) -> Result<()>;
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    async fn set(&self, key: &str, value: Vec<u8>) -> Result<()>;
    async fn remove(&self, key: &str) -> Result<()>;
    async fn exists(&self, key: &str) -> Result<bool>;
    /// Takes a doc's key that the backend pushed, sealed to this server. Stores that do not
    /// encrypt ignore it.
    async fn push_doc_key(&self, _doc_id: &str, _wrapped_key: &str, _grant: &str) -> Result<()> {
        Ok(())
    }
    /// Drops a doc's key once the doc is unloaded.
    fn forget_doc_key(&self, _doc_id: &str) {}
}

#[cfg(not(target_arch = "wasm32"))]
#[async_trait]
pub trait Store: Send + Sync {
    async fn init(&self) -> Result<()>;
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    async fn set(&self, key: &str, value: Vec<u8>) -> Result<()>;
    async fn remove(&self, key: &str) -> Result<()>;
    async fn exists(&self, key: &str) -> Result<bool>;
    /// Takes a doc's key that the backend pushed, sealed to this server. Stores that do not
    /// encrypt ignore it.
    async fn push_doc_key(&self, _doc_id: &str, _wrapped_key: &str, _grant: &str) -> Result<()> {
        Ok(())
    }
    /// Drops a doc's key once the doc is unloaded.
    fn forget_doc_key(&self, _doc_id: &str) {}
}
