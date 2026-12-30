use crate::{
    doc_connection::DOC_NAME,
    store::Store,
    sync::{awareness::Awareness, update_decoder::decode_update},
    sync_kv::SyncKv,
};
use anyhow::{anyhow, Context, Result};
use std::sync::{Arc, RwLock};
use yrs::{ReadTxn, StateVector, Subscription, Transact};
use yrs_kvstore::DocOps;

pub struct DocWithSyncKv {
    awareness: Arc<RwLock<Awareness>>,
    sync_kv: Arc<SyncKv>,
    #[allow(unused)] // acts as RAII guard
    subscription: Subscription,
}

impl DocWithSyncKv {
    pub fn awareness(&self) -> Arc<RwLock<Awareness>> {
        self.awareness.clone()
    }

    pub fn sync_kv(&self) -> Arc<SyncKv> {
        self.sync_kv.clone()
    }

    pub async fn new<F>(
        key: &str,
        store: Option<Arc<Box<dyn Store>>>,
        dirty_callback: F,
        skip_gc: bool,
    ) -> Result<Self>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let sync_kv = SyncKv::new(store, key, dirty_callback)
            .await
            .context("Failed to create SyncKv")?;

        let sync_kv = Arc::new(sync_kv);
        let options = yrs::Options {
            skip_gc,
            ..yrs::Options::default()
        };
        let load_doc = {
            let sync_kv = sync_kv.clone();
            move || {
                let doc = yrs::Doc::with_options(options.clone());
                sync_kv
                    .load_doc(DOC_NAME, &mut doc.transact_mut())
                    .map_err(|_| anyhow!("Failed to load doc"))?;
                Ok(doc)
            }
        };

        let mut awareness = Awareness::new(load_doc()?);
        awareness.load_doc = Some(Box::new(load_doc));

        let subscription = {
            let sync_kv = sync_kv.clone();
            awareness.on_doc_update(Arc::new(move |update| {
                sync_kv.push_update(DOC_NAME, update).unwrap();
                sync_kv
                    .flush_doc_with(DOC_NAME, Default::default())
                    .unwrap();
            }))
        };

        Ok(Self {
            awareness: Arc::new(RwLock::new(awareness)),
            sync_kv,
            subscription,
        })
    }

    pub fn as_update(&self) -> Vec<u8> {
        let awareness_guard = self.awareness.read().unwrap();
        let doc = &awareness_guard.doc;

        let txn = doc.transact();

        txn.encode_state_as_update_v1(&StateVector::default())
    }

    pub fn apply_update(&self, update: &[u8]) -> Result<()> {
        let mut awareness_guard = self.awareness.write().unwrap();

        let update = decode_update(update).map_err(|_| anyhow!("Failed to decode update"))?;

        Ok(awareness_guard.apply_doc_update(update)?)
    }
}
