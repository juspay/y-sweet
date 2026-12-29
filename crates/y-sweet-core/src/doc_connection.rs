use crate::api_types::Authorization;
use crate::sync::{
    self,
    awareness::{Awareness, AwarenessUpdateEntry},
    update_decoder::decode_update,
    DefaultProtocol, Message, Protocol, SyncMessage, MSG_SYNC, MSG_SYNC_UPDATE,
};
use serde::Deserialize;
use std::sync::{Arc, OnceLock, RwLock};
use yrs::{
    block::ClientID,
    encoding::write::Write,
    updates::{
        decoder::Decode,
        encoder::{Encode, Encoder, EncoderV1},
    },
    ReadTxn, Subscription, Transact,
};

// TODO: this is an implementation detail and should not be exposed.
pub const DOC_NAME: &str = "doc";

#[cfg(not(feature = "sync"))]
pub(crate) type Callback = Arc<dyn Fn(&[u8]) + 'static>;

#[cfg(feature = "sync")]
pub(crate) type Callback = Arc<dyn Fn(&[u8]) + 'static + Send + Sync>;

const SYNC_STATUS_MESSAGE: u8 = 102;
const MAX_AWARENESS_ENTRY_BYTES: usize = 16 * 1024;

// Only these fields are decoded, so that no other value in the entry can make the decode fail.
#[derive(Deserialize)]
struct EntryState {
    user: Option<EntryUser>,
}

#[derive(Deserialize)]
struct EntryUser {
    id: Option<String>,
}

pub struct DocConnection {
    awareness: Arc<RwLock<Awareness>>,
    #[allow(unused)] // acts as RAII guard
    doc_subscription: Subscription,
    #[allow(unused)] // acts as RAII guard
    awareness_subscription: Subscription,
    authorization: Authorization,
    callback: Callback,
    closed: Arc<OnceLock<()>>,

    /// If the client sends an awareness state, this will be set to its client ID.
    /// It is used to clear the awareness state when a client disconnects.
    client_id: OnceLock<ClientID>,
    user_id: Option<String>,
}

impl DocConnection {
    #[cfg(not(feature = "sync"))]
    pub fn new<F>(
        awareness: Arc<RwLock<Awareness>>,
        authorization: Authorization,
        callback: F,
    ) -> Self
    where
        F: Fn(&[u8]) + 'static,
    {
        Self::new_inner(awareness, authorization, Arc::new(callback))
    }

    #[cfg(feature = "sync")]
    pub fn new<F>(
        awareness: Arc<RwLock<Awareness>>,
        authorization: Authorization,
        callback: F,
    ) -> Self
    where
        F: Fn(&[u8]) + 'static + Send + Sync,
    {
        Self::new_inner(awareness, authorization, Arc::new(callback))
    }

    pub fn new_inner(
        awareness: Arc<RwLock<Awareness>>,
        authorization: Authorization,
        callback: Callback,
    ) -> Self {
        let closed = Arc::new(OnceLock::new());

        let (doc_subscription, awareness_subscription) = {
            let mut awareness = awareness.write().unwrap();

            // Initial handshake is based on this:
            // https://github.com/y-crdt/y-sync/blob/56958e83acfd1f3c09f5dd67cf23c9c72f000707/src/sync.rs#L45-L54

            {
                // Send a server-side state vector, so that the client can send
                // updates that happened offline.
                let sv = awareness.doc().transact().state_vector();
                let sync_step_1 = Message::Sync(SyncMessage::SyncStep1(sv)).encode_v1();
                callback(&sync_step_1);
            }

            {
                // Send the initial awareness state.
                let update = awareness.update().unwrap();
                let awareness = Message::Awareness(update).encode_v1();
                callback(&awareness);
            }

            let doc_subscription = {
                let callback = callback.clone();
                let closed = closed.clone();
                awareness.on_doc_update(Arc::new(move |update| {
                    if closed.get().is_some() {
                        return;
                    }
                    // https://github.com/y-crdt/y-sync/blob/56958e83acfd1f3c09f5dd67cf23c9c72f000707/src/net/broadcast.rs#L47-L52
                    let mut encoder = EncoderV1::new();
                    encoder.write_var(MSG_SYNC);
                    encoder.write_var(MSG_SYNC_UPDATE);
                    encoder.write_buf(update);
                    let msg = encoder.to_vec();
                    callback(&msg);
                }))
            };

            let callback = callback.clone();
            let closed = closed.clone();
            let awareness_subscription = awareness.on_update(move |awareness, e| {
                if closed.get().is_some() {
                    return;
                }

                // https://github.com/y-crdt/y-sync/blob/56958e83acfd1f3c09f5dd67cf23c9c72f000707/src/net/broadcast.rs#L59
                let added = e.added();
                let updated = e.updated();
                let removed = e.removed();
                let mut changed = Vec::with_capacity(added.len() + updated.len() + removed.len());
                changed.extend_from_slice(added);
                changed.extend_from_slice(updated);
                changed.extend_from_slice(removed);

                if let Ok(u) = awareness.update_with_clients(changed) {
                    let msg = Message::Awareness(u).encode_v1();
                    callback(&msg);
                }
            });

            (doc_subscription, awareness_subscription)
        };

        Self {
            awareness,
            doc_subscription,
            awareness_subscription,
            authorization,
            callback,
            client_id: OnceLock::new(),
            user_id: None,
            closed,
        }
    }

    /// Sets the user that the awareness entry of this connection has to belong to.
    pub fn with_user_id(mut self, user_id: Option<String>) -> Self {
        self.user_id = user_id;
        self
    }

    /// Whether `json` names no user, or the user of this connection.
    fn is_own_state(&self, json: &str) -> bool {
        let Some(user_id) = &self.user_id else {
            return true;
        };
        serde_json::from_str::<Option<EntryState>>(json).is_ok_and(|state| {
            let id = state.and_then(|state| state.user?.id);
            id.as_ref().unwrap_or(user_id) == user_id
        })
    }

    fn is_own_entry(
        &self,
        awareness: &Awareness,
        id: ClientID,
        entry: &AwarenessUpdateEntry,
    ) -> bool {
        // Clients also send back the entries of others, but never with a newer clock.
        let replaces_stored = match awareness.meta.get(&id) {
            Some(stored) => {
                let is_owner = stored.owner.is_none() || stored.owner == self.user_id;
                entry.clock > stored.clock && (is_owner || self.user_id.is_none())
            }
            // A `null` for an unknown ID is the entry of a client that is gone.
            None => entry.json != "null",
        };
        entry.json.len() <= MAX_AWARENESS_ENTRY_BYTES
            && replaces_stored
            && self.is_own_state(&entry.json)
            && *self.client_id.get_or_init(|| id) == id
    }

    pub async fn send(&self, update: &[u8]) -> Result<(), anyhow::Error> {
        let msg = Message::decode_v1(update)?;
        let result = self.handle_msg(&DefaultProtocol, msg)?;

        if let Some(result) = result {
            let msg = result.encode_v1();
            (self.callback)(&msg);
        }

        Ok(())
    }

    // Adapted from:
    // https://github.com/y-crdt/y-sync/blob/56958e83acfd1f3c09f5dd67cf23c9c72f000707/src/net/conn.rs#L184C1-L222C1
    pub fn handle_msg<P: Protocol>(
        &self,
        protocol: &P,
        msg: Message,
    ) -> Result<Option<Message>, sync::Error> {
        let can_write = matches!(self.authorization, Authorization::Full);
        let a = &self.awareness;
        match msg {
            Message::Sync(msg) => match msg {
                SyncMessage::SyncStep1(sv) => {
                    let awareness = a.read().unwrap();
                    protocol.handle_sync_step1(&awareness, sv)
                }
                SyncMessage::SyncStep2(update) => {
                    if can_write {
                        let mut awareness = a.write().unwrap();
                        protocol.handle_sync_step2(&mut awareness, decode_update(&update)?)
                    } else {
                        Err(sync::Error::PermissionDenied {
                            reason: "Token does not have write access".to_string(),
                        })
                    }
                }
                SyncMessage::Update(update) => {
                    if can_write {
                        let mut awareness = a.write().unwrap();
                        protocol.handle_update(&mut awareness, decode_update(&update)?)
                    } else {
                        Err(sync::Error::PermissionDenied {
                            reason: "Token does not have write access".to_string(),
                        })
                    }
                }
            },
            Message::Auth(reason) => {
                let awareness = a.read().unwrap();
                protocol.handle_auth(&awareness, reason)
            }
            Message::AwarenessQuery => {
                let awareness = a.read().unwrap();
                protocol.handle_awareness_query(&awareness)
            }
            Message::Awareness(mut update) => {
                let mut awareness = a.write().unwrap();
                update
                    .clients
                    .retain(|id, entry| self.is_own_entry(&awareness, *id, entry));
                let result = protocol.handle_awareness_update(&mut awareness, update);
                let own_id = self.client_id.get();
                if let Some(meta) = own_id.and_then(|id| awareness.meta.get_mut(id)) {
                    if meta.owner.is_none() {
                        meta.owner = self.user_id.clone();
                    }
                }
                result
            }
            Message::Custom(SYNC_STATUS_MESSAGE, data) => {
                // Respond to the client with the same payload it sent.
                Ok(Some(Message::Custom(SYNC_STATUS_MESSAGE, data)))
            }
            Message::Custom(tag, data) => {
                let mut awareness = a.write().unwrap();
                protocol.missing_handle(&mut awareness, tag, data)
            }
        }
    }
}

impl Drop for DocConnection {
    fn drop(&mut self) {
        self.closed.set(()).unwrap();

        // If this client had an awareness state, remove it.
        if let Some(client_id) = self.client_id.get() {
            let mut awareness = self.awareness.write().unwrap_or_else(|e| e.into_inner());
            awareness.remove_state(*client_id);
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        doc_sync::DocWithSyncKv, store::Store, sync::awareness::AwarenessUpdate,
        sync_kv::test::MemoryStore,
    };
    use std::{
        panic::{catch_unwind, AssertUnwindSafe},
        sync::Mutex,
    };
    use yrs::{Doc, GetString, StateVector, Text};

    fn connect(awareness: &Arc<RwLock<Awareness>>, user_id: &str) -> DocConnection {
        DocConnection::new(awareness.clone(), Authorization::Full, |_| {})
            .with_user_id(Some(user_id.to_string()))
    }

    fn state(user_id: &str) -> String {
        format!(r#"{{"user":{{"id":"{user_id}"}}}}"#)
    }

    fn send(connection: &DocConnection, entries: &[(ClientID, u32, &str)]) {
        let entry = |&(id, clock, json): &(ClientID, u32, &str)| {
            let json = json.to_string();
            (id, AwarenessUpdateEntry { clock, json })
        };
        let clients = entries.iter().map(entry).collect();
        let msg = Message::Awareness(AwarenessUpdate { clients });
        connection.handle_msg(&DefaultProtocol, msg).unwrap();
    }

    fn listed(awareness: &Arc<RwLock<Awareness>>) -> Vec<ClientID> {
        let awareness = awareness.read().unwrap();
        let mut ids: Vec<_> = awareness.clients().keys().copied().collect();
        ids.sort();
        ids
    }

    #[test]
    fn entry_of_another_user_is_not_applied() {
        let awareness = Arc::default();
        let (a, b) = (connect(&awareness, "a"), connect(&awareness, "b"));
        send(&a, &[(1, 1, &state("a"))]);

        send(&b, &[(1, 2, &state("b"))]);
        send(&b, &[(1, 2, "{}")]);
        send(&b, &[(1, 2, "null")]);
        assert_eq!(awareness.read().unwrap().clients()[&1], state("a"));

        send(&b, &[(2, 1, &state("a"))]);
        send(&b, &[(2, 1, r#"{"user":{"id":"a"},"name":"\ud83d"}"#)]);
        assert_eq!(listed(&awareness), [1]);

        send(&b, &[(2, 1, r#"{"user":{"id":"b"},"name":"\ud83d"}"#)]);
        assert_eq!(listed(&awareness), [1, 2]);
    }

    #[test]
    fn connection_has_one_entry_of_limited_size() {
        let awareness = Arc::default();
        let connection = DocConnection::new(Arc::clone(&awareness), Authorization::Full, |_| {});
        let json = |len: usize| format!("\"{}\"", "x".repeat(len - 2));
        send(&connection, &[(1, 1, &json(MAX_AWARENESS_ENTRY_BYTES + 1))]);
        assert!(listed(&awareness).is_empty());

        send(&connection, &[(2, 1, &json(MAX_AWARENESS_ENTRY_BYTES))]);
        send(&connection, &[(3, 1, "{}")]);
        send(&connection, &[(4, 1, "{}"), (5, 1, "{}")]);
        assert_eq!(listed(&awareness), [2]);

        drop(connection);
        assert!(listed(&awareness).is_empty());
    }

    #[test]
    fn entries_sent_back_do_not_change_the_owner() {
        let awareness = Arc::default();
        let a = state("a");
        let [first, second, third] = [(); 3].map(|_| connect(&awareness, "a"));
        send(&first, &[(1, 1, &a)]);
        send(&second, &[(2, 1, &a)]);
        send(&third, &[(1, 1, &a)]);
        send(&third, &[(1, 1, &a), (2, 1, &a)]);
        send(&third, &[(3, 1, &a)]);
        assert_eq!(listed(&awareness), [1, 2, 3]);

        drop(third);
        assert_eq!(listed(&awareness), [1, 2]);
    }

    #[test]
    fn null_entry_of_an_unknown_client_is_skipped() {
        let awareness = Arc::default();
        let connection = connect(&awareness, "a");
        send(&connection, &[(1, 5, "null")]);
        send(&connection, &[(2, 1, "null")]);
        send(&connection, &[(2, 2, &state("a"))]);
        assert_eq!(listed(&awareness), [2]);

        send(&connection, &[(2, 3, "null")]);
        assert!(listed(&awareness).is_empty());
        send(&connection, &[(2, 4, &state("a"))]);
        assert_eq!(listed(&awareness), [2]);
    }

    #[test]
    fn same_user_continues_and_removes_its_entry() {
        let awareness = Arc::default();
        let (old, new) = (connect(&awareness, "a"), connect(&awareness, "a"));
        send(&old, &[(1, 1, &state("a"))]);
        let newer = r#"{"user":{"id":"a"},"cursor":1}"#;
        send(&new, &[(1, 2, newer)]);
        assert_eq!(awareness.read().unwrap().clients()[&1], newer);

        send(&new, &[(1, 3, "null")]);
        assert!(listed(&awareness).is_empty());
    }

    #[test]
    fn client_id_belongs_to_its_user_after_a_disconnect() {
        let awareness = Arc::default();
        let (a, b) = (connect(&awareness, "a"), connect(&awareness, "b"));
        send(&a, &[(1, 1, &state("a"))]);
        drop(a);
        send(&b, &[(1, 3, &state("b"))]);
        assert!(listed(&awareness).is_empty());

        // The state does not have to name the user.
        let a = connect(&awareness, "a");
        send(&a, &[(1, 3, "{}")]);
        send(&b, &[(1, 4, &state("b"))]);
        assert_eq!(awareness.read().unwrap().clients()[&1], "{}");

        let no_user = DocConnection::new(Arc::clone(&awareness), Authorization::Full, |_| {});
        send(&no_user, &[(1, 4, "1")]);
        assert_eq!(awareness.read().unwrap().clients()[&1], "1");
    }

    #[tokio::test]
    async fn entry_with_text_that_is_not_utf8_is_not_sent_to_others() {
        let awareness = Arc::default();
        let connection = connect(&awareness, "a");
        let msg = |text: u8| [1, 5, 1, 1, 1, 1, text];
        assert!(connection.send(&msg(0xf0)).await.is_err());
        assert!(listed(&awareness).is_empty());
    }

    fn apply(connection: &DocConnection, update: Vec<u8>) {
        let msg = Message::Sync(SyncMessage::Update(update));
        connection.handle_msg(&DefaultProtocol, msg).unwrap();
    }

    fn insert(client_id: ClientID, text: &str) -> Vec<u8> {
        let doc = Doc::with_client_id(client_id);
        doc.get_or_insert_text("t")
            .push(&mut doc.transact_mut(), text);
        let txn = doc.transact();
        txn.encode_state_as_update_v1(&StateVector::default())
    }

    /// yrs inserts the text item 8:0, and panics on the next item, which has 8:0 as its parent.
    const PANICS: [u8; 17] = [1, 2, 8, 0, 4, 1, 1, b't', 1, b'y', 4, 0, 8, 0, 1, b'x', 0];

    /// How often each of the words is in the doc.
    fn words(awareness: &Arc<RwLock<Awareness>>) -> [usize; 4] {
        let awareness = awareness.read().unwrap();
        let text = awareness.doc().get_or_insert_text("t");
        let text = text.get_string(&awareness.doc().transact());
        ["one ", "two ", "three ", "y"].map(|word| text.matches(word).count())
    }

    #[tokio::test]
    async fn new_doc_replaces_the_doc_after_a_panic_in_yrs() {
        let store: Arc<Box<dyn Store>> = Arc::new(Box::new(MemoryStore::default()));
        let load = || DocWithSyncKv::new("d", Some(store.clone()), || (), true);
        let doc = load().await.unwrap();
        let awareness = doc.awareness();
        let options = awareness.read().unwrap().doc().options().clone();
        let received = Arc::new(Mutex::new(Vec::new()));
        let sent = received.clone();
        let other = DocConnection::new(awareness.clone(), Authorization::Full, move |msg| {
            sent.lock().unwrap().push(msg.to_vec())
        });
        let connection = connect(&awareness, "a");
        send(&connection, &[(1, 1, &state("a"))]);
        apply(&other, insert(7, "one "));
        let before = received.lock().unwrap().len();

        let msg = Message::Sync(SyncMessage::Update(PANICS.to_vec()));
        assert!(connection.handle_msg(&DefaultProtocol, msg).is_err());
        assert!(doc.apply_update(&PANICS).is_err());
        assert_eq!(received.lock().unwrap().len(), before);
        assert_eq!(listed(&awareness), [1]);
        assert_eq!(words(&awareness), [1, 0, 0, 0]);
        assert_eq!(awareness.read().unwrap().doc().options(), &options);

        apply(&connection, insert(9, "two "));
        assert_eq!(received.lock().unwrap().len(), before + 1);
        apply(&connect(&awareness, "c"), insert(10, "three "));
        assert_eq!(received.lock().unwrap().len(), before + 2);
        assert_eq!(words(&awareness), [1, 1, 1, 0]);

        doc.sync_kv().persist().await.unwrap();
        assert_eq!(words(&load().await.unwrap().awareness()), [1, 1, 1, 0]);
    }

    #[test]
    fn doc_is_not_used_after_a_panic_in_yrs_without_a_new_doc() {
        for has_loader in [false, true] {
            let mut awareness = Awareness::default();
            if has_loader {
                awareness.load_doc = Some(Box::new(|| Err(anyhow::anyhow!("not readable"))));
            }
            let awareness = Arc::new(RwLock::new(awareness));
            let connection = connect(&awareness, "a");
            let apply = move || apply(&connection, PANICS.to_vec());
            assert!(catch_unwind(AssertUnwindSafe(apply)).is_err());
            assert!(awareness.is_poisoned());
        }
    }
}
