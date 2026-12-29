use crate::api_types::Authorization;
use crate::sync::{
    self,
    awareness::{Awareness, AwarenessUpdateEntry},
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
    ReadTxn, Subscription, Transact, Update,
};

// TODO: this is an implementation detail and should not be exposed.
pub const DOC_NAME: &str = "doc";

#[cfg(not(feature = "sync"))]
type Callback = Arc<dyn Fn(&[u8]) + 'static>;

#[cfg(feature = "sync")]
type Callback = Arc<dyn Fn(&[u8]) + 'static + Send + Sync>;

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
                let doc = awareness.doc();
                let callback = callback.clone();
                let closed = closed.clone();
                doc.observe_update_v1(move |_, event| {
                    if closed.get().is_some() {
                        return;
                    }
                    // https://github.com/y-crdt/y-sync/blob/56958e83acfd1f3c09f5dd67cf23c9c72f000707/src/net/broadcast.rs#L47-L52
                    let mut encoder = EncoderV1::new();
                    encoder.write_var(MSG_SYNC);
                    encoder.write_var(MSG_SYNC_UPDATE);
                    encoder.write_buf(&event.update);
                    let msg = encoder.to_vec();
                    callback(&msg);
                })
                .unwrap()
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
                        protocol.handle_sync_step2(&mut awareness, Update::decode_v1(&update)?)
                    } else {
                        Err(sync::Error::PermissionDenied {
                            reason: "Token does not have write access".to_string(),
                        })
                    }
                }
                SyncMessage::Update(update) => {
                    if can_write {
                        let mut awareness = a.write().unwrap();
                        protocol.handle_update(&mut awareness, Update::decode_v1(&update)?)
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
            let mut awareness = self.awareness.write().unwrap();
            awareness.remove_state(*client_id);
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::sync::awareness::AwarenessUpdate;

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
}
