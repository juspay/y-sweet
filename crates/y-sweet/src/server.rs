use crate::metrics::Metrics;
use crate::service_auth::{BackendVerifier, Signer, SERVICE_ASSERTION_HEADER};
use crate::stores::storage_keys::{SealedDocKey, DOC_KEY_HEADER};
use anyhow::{anyhow, Result};
use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket},
        DefaultBodyLimit, Extension, OriginalUri, Path, Request, State, WebSocketUpgrade,
    },
    http::{
        header::{HeaderMap, HeaderName},
        Method, StatusCode, Uri,
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_extra::typed_header::TypedHeader;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use dashmap::{mapref::one::MappedRef, DashMap};
use futures::{SinkExt, StreamExt};
use moka::{future::Cache, policy::EvictionPolicy};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::mpsc::{channel, Receiver},
    time::timeout,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use tracing::{span, Instrument, Level};
use url::Url;
use y_sweet_core::{
    api_types::{
        validate_doc_name, AuthDocRequest, Authorization, ClientToken, DocCreationRequest,
        NewDocResponse,
    },
    doc_connection::DocConnection,
    doc_sync::DocWithSyncKv,
    store::{Store, StoreError},
    sync::awareness::Awareness,
    sync_kv::SyncKv,
};

const PLANE_VERIFIED_USER_DATA_HEADER: &str = "x-verified-user-data";

// Every 20 seconds, we send a ping to the client.
const PING_EVERY: Duration = Duration::from_secs(20);
// If we haven't received a pong in the last 40 seconds, we close the connection.
// All modern browsers will respond to websocket pings with a pong message.
const PONG_TIMEOUT: Duration = Duration::from_secs(40);
// A client that reads at least this fast has enough time for a message of any size.
const MIN_BYTES_PER_SECOND: usize = 64 << 10;

// Defaults for the periodic mid-session access re-check; overridable via
// Server::new (see main.rs's Y_SWEET_VALIDATE_* CLI/env options).
pub const DEFAULT_VALIDATE_POLL_EVERY: Duration = Duration::from_secs(10);
pub const DEFAULT_VALIDATE_RETRY_ATTEMPTS: u32 = 3;
pub const DEFAULT_VALIDATE_RETRY_DELAY: Duration = Duration::from_millis(500);

// If more than this waits for a client, we close the connection. The client reconnects and resyncs.
pub const DEFAULT_MAX_QUEUED_BYTES: usize = 64 << 20;
// The same for all connections of one user together.
pub const DEFAULT_MAX_QUEUED_BYTES_PER_USER: usize = 192 << 20;
// A message up to this size can wait behind a doc that is larger than the connection limit.
const SMALL_MESSAGE_BYTES: usize = 64 << 10;

const CONNECT_VALIDATE_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_secs(1),
];

// `~` is outside the base64url and key-id alphabets, so a signed token never starts with this.
const TICKET_PREFIX: &str = "tkt~";
const TICKET_TTL: Duration = Duration::from_secs(30);
const TICKET_MAX_CAPACITY: u64 = 100_000;

// Outlives every ticket issued before the revoke. In memory, so it holds for one replica only.
const REVOKE_MEMORY: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Ticket {
    doc_id: String,
    user_id: String,
    authorization: Authorization,
    // moka's `remove` still returns entries past their TTL until they are evicted.
    expires_at: std::time::Instant,
    sid: Option<String>,
}

/// The length of a message that waits for a client, and the counters that include it.
/// The drop subtracts it, whether the message was sent or not.
struct QueuedBytes(usize, [Arc<AtomicUsize>; 2]);

impl Drop for QueuedBytes {
    fn drop(&mut self) {
        for counter in &self.1 {
            counter.fetch_sub(self.0, Ordering::Relaxed);
        }
    }
}

/// The locks of the docs that are loading.
type LoadingDocs = DashMap<String, Arc<tokio::sync::Mutex<()>>>;

/// The drop removes the lock of the doc if no caller uses it.
struct RemoveUnusedLock<'a>(&'a LoadingDocs, &'a str);

impl Drop for RemoveUnusedLock<'_> {
    fn drop(&mut self) {
        self.0
            .remove_if(self.1, |_, lock| Arc::strong_count(lock) == 1);
    }
}

/// `(authorization, user_id, sid, ticket issued at)`
#[derive(Clone)]
struct VerifiedIdentity(Authorization, Option<String>, Option<String>, Option<std::time::Instant>);

#[derive(Debug)]
pub struct AppError(StatusCode, anyhow::Error);
impl std::error::Error for AppError {}
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        (self.0, format!("Something went wrong: {}", self.1)).into_response()
    }
}
impl<E> From<(StatusCode, E)> for AppError
where
    E: Into<anyhow::Error>,
{
    fn from((status_code, err): (StatusCode, E)) -> Self {
        Self(status_code, err.into())
    }
}
impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Status code: {} {}", self.0, self.1)?;
        Ok(())
    }
}

fn normalize_path_prefix(prefix: String) -> String {
    let trimmed = prefix.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

pub struct Server {
    docs: Arc<DashMap<String, DocWithSyncKv>>,
    /// One lock for each doc that loads now, so that callers who come together load it once.
    loading: LoadingDocs,
    doc_worker_tracker: TaskTracker,
    store: Option<Arc<Box<dyn Store>>>,
    checkpoint_freq: Duration,
    url_prefix: Option<Url>,
    path_prefix: Option<String>,
    cancellation_token: CancellationToken,
    /// Whether to garbage collect docs that are no longer in use.
    /// Disabled for single-doc mode, since we only have one doc.
    doc_gc: bool,
    max_body_size: Option<usize>,
    /// Whether to skip garbage collection in Yrs documents.
    skip_gc: bool,
    metrics: Metrics,
    backend_url: Option<String>,
    /// Checks the backend's signed requests. Without it they are all refused.
    backend_verifier: Option<BackendVerifier>,
    /// Signs the calls to the backend, so it can tell that y-sweet is the caller.
    signer: Option<Signer>,
    http_client: reqwest::Client,
    validate_poll_every: Duration,
    validate_retry_attempts: u32,
    validate_retry_delay: Duration,
    tickets: Cache<String, Ticket>,
    revoked_sids: Cache<String, ()>,
    /// When each doc's sessions were last closed.
    closed_docs: Cache<String, std::time::Instant>,
    /// Every open socket: `conn_id -> (sid, doc_id, cancel)`.
    conns: DashMap<u64, (Option<String>, String, CancellationToken)>,
    next_conn_id: std::sync::atomic::AtomicU64,
    max_queued_bytes: usize,
    max_queued_bytes_per_user: usize,
    /// The bytes that wait for each connected user.
    user_queued_bytes: DashMap<String, Arc<AtomicUsize>>,
}

impl Server {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        store: Option<Box<dyn Store>>,
        checkpoint_freq: Duration,
        url_prefix: Option<Url>,
        path_prefix: Option<String>,
        cancellation_token: CancellationToken,
        doc_gc: bool,
        max_body_size: Option<usize>,
        skip_gc: bool,
        backend_url: Option<String>,
        validate_poll_every: Duration,
        validate_retry_attempts: u32,
        validate_retry_delay: Duration,
    ) -> Result<Self> {
        let docs = Arc::new(DashMap::new());
        let metrics = Metrics::new(docs.clone());
        if backend_url.is_none() {
            tracing::warn!(
                "Y_SWEET_BACKEND_URL is not set. All access-validated requests will be denied."
            );
        }
        Ok(Self {
            docs,
            loading: DashMap::new(),
            doc_worker_tracker: TaskTracker::new(),
            store: store.map(Arc::new),
            checkpoint_freq,
            url_prefix,
            path_prefix: path_prefix
                .map(normalize_path_prefix)
                .filter(|p| !p.is_empty()),
            cancellation_token,
            doc_gc,
            max_body_size,
            skip_gc,
            metrics,
            backend_url,
            backend_verifier: None,
            signer: None,
            http_client: reqwest::Client::new(),
            validate_poll_every,
            validate_retry_attempts,
            validate_retry_delay,
            // moka's default TinyLFU can refuse a new insert when full, so the ticket we hand out
            // would not exist. LRU always stores it and evicts the oldest instead.
            tickets: Cache::builder()
                .time_to_live(TICKET_TTL)
                .max_capacity(TICKET_MAX_CAPACITY)
                .eviction_policy(EvictionPolicy::lru())
                .build(),
            revoked_sids: Cache::builder()
                .time_to_live(REVOKE_MEMORY)
                .eviction_policy(EvictionPolicy::lru())
                .build(),
            closed_docs: Cache::builder()
                .time_to_live(REVOKE_MEMORY)
                .eviction_policy(EvictionPolicy::lru())
                .build(),
            conns: DashMap::new(),
            next_conn_id: Default::default(),
            max_queued_bytes: DEFAULT_MAX_QUEUED_BYTES,
            max_queued_bytes_per_user: DEFAULT_MAX_QUEUED_BYTES_PER_USER,
            user_queued_bytes: DashMap::new(),
        })
    }

    pub fn with_queue_limits(mut self, per_connection: usize, per_user: usize) -> Self {
        self.max_queued_bytes = per_connection;
        self.max_queued_bytes_per_user = per_user;
        self
    }

    /// Signed requests both ways (service_auth.rs).
    pub fn with_service_auth(
        mut self,
        backend_verifier: Option<BackendVerifier>,
        signer: Option<Signer>,
    ) -> Self {
        self.backend_verifier = backend_verifier;
        self.signer = signer;
        self
    }

    /// Whether the backend signed this request.
    /// `uri` is the requested one: the backend signed the whole path, prefix included.
    async fn is_backend(&self, method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
        let Some(verifier) = &self.backend_verifier else {
            return false;
        };
        match verifier.verify(headers, method, uri).await {
            Ok(()) => true,
            Err(reason) => {
                tracing::warn!(reason, path = %uri.path(), "Service assertion refused");
                false
            }
        }
    }

    async fn close_sessions(&self, sids: &[String], doc_ids: &[String]) {
        for sid in sids {
            self.revoked_sids.insert(sid.clone(), ()).await;
        }
        let now = std::time::Instant::now();
        for doc_id in doc_ids {
            self.closed_docs.insert(doc_id.clone(), now).await;
        }
        // A ticket fetched before a migration must not open a socket after it.
        for (ticket, t) in self.tickets.iter() {
            if doc_ids.contains(&t.doc_id) {
                self.tickets.invalidate(ticket.as_str()).await;
            }
        }
        for conn in self.conns.iter() {
            let (sid, doc_id, cancel) = conn.value();
            if sid.as_ref().is_some_and(|s| sids.contains(s)) || doc_ids.contains(doc_id) {
                cancel.cancel();
            }
        }
    }

    /// Calls the Xyne backend to check whether `user_id` currently has the
    /// given `authorization` level of access to `doc_id` — full (edit) or
    /// read-only — so a user downgraded from editor to viewer gets caught
    /// here even though they still technically have *some* access. Fails
    /// closed (denies) if the backend is unconfigured, unreachable, or
    /// returns a non-2xx response.
    async fn validate_user_access(
        &self,
        doc_id: &str,
        user_id: &str,
        authorization: &Authorization,
    ) -> bool {
        let Some(backend_url) = &self.backend_url else {
            return false;
        };
        let url = format!("{}/api/ysweet/validate", backend_url.trim_end_matches('/'));
        let mut req = self.http_client.post(&url).json(&serde_json::json!({
            "docId": doc_id,
            "userId": user_id,
            "authorization": authorization,
        }));
        if let Some(signer) = &self.signer {
            let assertion = Url::parse(&url)
                .map_err(anyhow::Error::from)
                .and_then(|u| signer.assertion("POST", u.path()));
            match assertion {
                Ok(assertion) => req = req.header(SERVICE_ASSERTION_HEADER, assertion),
                Err(e) => tracing::error!(?e, "Failed to sign the access validation call"),
            }
        }
        match req.send().await {
            Ok(resp) => resp.status().is_success(),
            Err(e) => {
                tracing::error!(?e, doc_id = %doc_id, user_id = %user_id, "Failed to reach backend for access validation");
                false
            }
        }
    }

    /// Like `validate_user_access`, but retries transient failures (network
    /// errors, backend hiccups) up to `VALIDATE_RETRY_ATTEMPTS` times before
    /// treating the check as a real denial. Used by the periodic mid-session
    /// poll, where a brief backend blip shouldn't kick an otherwise-valid user.
    async fn validate_user_access_with_retry(
        &self,
        doc_id: &str,
        user_id: &str,
        authorization: &Authorization,
    ) -> bool {
        for attempt in 1..=self.validate_retry_attempts {
            if self
                .validate_user_access(doc_id, user_id, authorization)
                .await
            {
                return true;
            }
            if attempt < self.validate_retry_attempts {
                tokio::time::sleep(self.validate_retry_delay).await;
            }
        }
        false
    }

    /// Like `validate_user_access`, but used for the connect-time check
    /// (WS upgrade, as-update, etc). Retries on a fixed backoff schedule to
    /// ride out read-replica lag right after a canvas is created or a
    /// participant is added, since that check only gets one shot before the
    /// connection is refused.
    async fn validate_user_access_with_connect_retry(
        &self,
        doc_id: &str,
        user_id: &str,
        authorization: &Authorization,
    ) -> bool {
        if self
            .validate_user_access(doc_id, user_id, authorization)
            .await
        {
            return true;
        }
        for delay in CONNECT_VALIDATE_RETRY_DELAYS {
            tokio::time::sleep(delay).await;
            if self
                .validate_user_access(doc_id, user_id, authorization)
                .await
            {
                return true;
            }
        }
        false
    }

    pub async fn doc_exists(&self, doc_id: &str) -> bool {
        if self.docs.contains_key(doc_id) {
            return true;
        }
        if let Some(store) = &self.store {
            store
                .exists(&format!("{}/data.ysweet", doc_id))
                .await
                .unwrap_or_default()
        } else {
            false
        }
    }

    pub async fn create_doc(&self) -> Result<String> {
        let doc_id = nanoid::nanoid!();
        self.load_doc(&doc_id).await?;
        tracing::info!(doc_id=%doc_id, "Created doc");
        Ok(doc_id)
    }

    pub async fn load_doc(&self, doc_id: &str) -> Result<()> {
        let loaded_at = std::time::Instant::now();
        let (send, recv) = channel(1024);

        let dwskv = DocWithSyncKv::new(
            doc_id,
            self.store.clone(),
            move || {
                send.try_send(()).unwrap();
            },
            self.skip_gc,
        )
        .await?;

        dwskv
            .sync_kv()
            .persist()
            .await
            .map_err(|e| anyhow!("Error persisting: {:?}", e))?;
        if let Some(store) = &self.store {
            store.claim_doc_key(doc_id);
        }

        {
            let sync_kv = dwskv.sync_kv();
            let checkpoint_freq = self.checkpoint_freq;
            let doc_id = doc_id.to_string();
            let cancellation_token = self.cancellation_token.clone();

            let metrics = self.metrics.clone();

            // Spawn a task to save the document to the store when it changes.
            self.doc_worker_tracker.spawn(
                Self::doc_persistence_worker(
                    recv,
                    sync_kv,
                    checkpoint_freq,
                    doc_id.clone(),
                    cancellation_token.clone(),
                    metrics.clone(),
                    self.store.clone(),
                    loaded_at,
                )
                .instrument(span!(Level::INFO, "save_loop", doc_id=%doc_id)),
            );

            if self.doc_gc {
                self.doc_worker_tracker.spawn(
                    Self::doc_gc_worker(
                        self.docs.clone(),
                        doc_id.clone(),
                        checkpoint_freq,
                        cancellation_token,
                        metrics,
                    )
                    .instrument(span!(Level::INFO, "gc_loop", doc_id=%doc_id)),
                );
            }
        }

        self.docs.insert(doc_id.to_string(), dwskv);
        Ok(())
    }

    async fn doc_gc_worker(
        docs: Arc<DashMap<String, DocWithSyncKv>>,
        doc_id: String,
        checkpoint_freq: Duration,
        cancellation_token: CancellationToken,
        metrics: Metrics,
    ) {
        let mut checkpoints_without_refs = 0;

        loop {
            tokio::select! {
                _ = tokio::time::sleep(checkpoint_freq) => {
                    if let Some(doc) = docs.get(&doc_id) {
                        let awareness = Arc::downgrade(&doc.awareness());
                        if awareness.strong_count() > 1 {
                            checkpoints_without_refs = 0;
                            tracing::debug!("doc is still alive - it has {} references", awareness.strong_count());
                        } else {
                            checkpoints_without_refs += 1;
                            tracing::info!("doc has only one reference, candidate for GC. checkpoints_without_refs: {}", checkpoints_without_refs);
                        }
                    } else {
                        break;
                    }

                    if checkpoints_without_refs >= 2 {
                        tracing::info!("GCing doc");
                        if let Some(doc) = docs.get(&doc_id) {
                            doc.sync_kv().shutdown();
                        }

                        docs.remove(&doc_id);
                        metrics.documents_gc.add(1, &[]);
                        break;
                    }
                }
                _ = cancellation_token.cancelled() => {
                    break;
                }
            };
        }
        tracing::info!("Exiting gc_loop");
    }

    #[allow(clippy::too_many_arguments)]
    async fn doc_persistence_worker(
        mut recv: Receiver<()>,
        sync_kv: Arc<SyncKv>,
        checkpoint_freq: Duration,
        doc_id: String,
        cancellation_token: CancellationToken,
        metrics: Metrics,
        store: Option<Arc<Box<dyn Store>>>,
        loaded_at: std::time::Instant,
    ) {
        let mut last_save = std::time::Instant::now();

        loop {
            let is_done = tokio::select! {
                v = recv.recv() => v.is_none(),
                _ = cancellation_token.cancelled() => true,
                _ = tokio::time::sleep(checkpoint_freq) => {
                    sync_kv.is_shutdown()
                }
            };

            tracing::info!("Received signal. done: {}", is_done);
            let now = std::time::Instant::now();
            if !is_done && now - last_save < checkpoint_freq {
                let sleep = tokio::time::sleep(checkpoint_freq - (now - last_save));
                tokio::pin!(sleep);
                tracing::info!("Throttling.");

                loop {
                    tokio::select! {
                        _ = &mut sleep => {
                            break;
                        }
                        v = recv.recv() => {
                            tracing::info!("Received dirty while throttling.");
                            if v.is_none() {
                                break;
                            }
                        }
                        _ = cancellation_token.cancelled() => {
                            tracing::info!("Received cancellation while throttling.");
                            break;
                        }

                    }
                    tracing::info!("Done throttling.");
                }
            }
            tracing::info!("Persisting.");
            let persist_start = std::time::Instant::now();
            if let Err(e) = sync_kv.persist().await {
                tracing::error!(doc_id = %doc_id, ?e, "Error persisting.");
                metrics.persistence_errors.add(1, &[]);
            } else {
                let elapsed_ms = persist_start.elapsed().as_secs_f64() * 1000.0;
                metrics.persistence_latency_ms.record(elapsed_ms, &[]);
                metrics.persistence_ops.add(1, &[]);
                tracing::info!("Done persisting.");
            }
            last_save = std::time::Instant::now();

            if is_done {
                break;
            }
        }
        if let Some(store) = &store {
            store.release_doc_key(&doc_id, loaded_at);
        }
        tracing::info!("Terminating loop for {}", doc_id);
    }

    pub async fn get_or_create_doc(
        &self,
        doc_id: &str,
    ) -> Result<MappedRef<'_, String, DocWithSyncKv, DocWithSyncKv>> {
        if !self.docs.contains_key(doc_id) {
            // Declared first, so that it drops after `lock`, also when this future is cancelled.
            let _remove_unused = RemoveUnusedLock(&self.loading, doc_id);
            let lock = self.loading.entry(doc_id.to_string()).or_default().clone();
            let _guard = lock.lock().await;
            if !self.docs.contains_key(doc_id) {
                tracing::info!(doc_id=%doc_id, "Loading doc");
                self.load_doc(doc_id).await?;
                self.metrics.documents_loaded.add(1, &[]);
            }
        }

        Ok(self
            .docs
            .get(doc_id)
            .ok_or_else(|| anyhow!("Failed to get-or-create doc"))?
            .map(|d| d))
    }

    /// Hands the store the doc key the backend pushed, before the doc is loaded. A bad key is a
    /// 400: the doc never falls back to plaintext.
    async fn push_doc_key(&self, headers: &HeaderMap, doc_id: &str) -> Result<(), AppError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let Some(value) = headers.get(DOC_KEY_HEADER) else {
            // without a key every persist of this doc fails: refuse now instead of losing edits later.
            if store.needs_doc_key(doc_id) {
                return Err(AppError(
                    StatusCode::BAD_REQUEST,
                    anyhow!("{DOC_KEY_HEADER} required"),
                ));
            }
            return Ok(());
        };
        let key = value
            .to_str()
            .ok()
            .and_then(SealedDocKey::from_header)
            .ok_or_else(|| {
                AppError(
                    StatusCode::BAD_REQUEST,
                    anyhow!("Malformed {DOC_KEY_HEADER}"),
                )
            })?;
        store
            .push_doc_key(doc_id, &key.wrapped_key, &key.grant)
            .await
            .map_err(|e| match e {
                StoreError::InvalidKey(_) => AppError(StatusCode::BAD_REQUEST, e.into()),
                e => AppError(StatusCode::INTERNAL_SERVER_ERROR, e.into()),
            })
    }

    pub async fn redact_error_middleware(req: Request, next: Next) -> impl IntoResponse {
        let resp = next.run(req).await;
        if resp.status().is_server_error() || resp.status().is_client_error() {
            // If we should redact errors, copy over only the status code and
            // not the response body.
            return resp.status().into_response();
        }
        resp
    }

    pub fn routes(self: &Arc<Self>) -> Router {
        let protected = Router::new()
            .route("/doc/:doc_id/as-update", get(get_doc_as_update_deprecated))
            .route("/doc/:doc_id/update", post(update_doc_deprecated))
            .route("/d/:doc_id/as-update", get(get_doc_as_update))
            .route("/d/:doc_id/update", post(update_doc))
            .route(
                "/d/:doc_id/ws/:doc_id2",
                get(handle_socket_upgrade_full_path),
            )
            .route_layer(middleware::from_fn_with_state(
                self.clone(),
                validate_user_middleware,
            ));

        let backend_only = Router::new()
            .route("/check_store", post(check_store))
            .route("/check_store", get(check_store_deprecated))
            .route("/doc/new", post(new_doc))
            .route("/doc/:doc_id/auth", post(auth_doc))
            .route("/internal/close-sessions", post(close_sessions))
            .route_layer(middleware::from_fn_with_state(
                self.clone(),
                require_backend_middleware,
            ));

        Router::new()
            .route("/ready", get(ready))
            .merge(backend_only)
            .merge(protected)
            .with_state(self.clone())
    }

    pub fn single_doc_routes(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/ws/:doc_id", get(handle_socket_upgrade_single))
            // Also served here, not just in `routes`, so the container has a
            // cheap health probe. The alternative on this router is /as-update,
            // which calls get_or_create_doc and encodes the whole document --
            // far too expensive to hit every few seconds from a kubelet.
            .route("/ready", get(ready))
            .route("/as-update", get(get_doc_as_update_single))
            .route("/update", post(update_doc_single))
            .with_state(self.clone())
    }

    async fn serve_internal(
        self: Arc<Self>,
        listener: TcpListener,
        redact_errors: bool,
        routes: Router,
    ) -> Result<()> {
        let token = self.cancellation_token.clone();

        let mut app = if let Some(max_body_size) = self.max_body_size {
            routes.layer(DefaultBodyLimit::max(max_body_size))
        } else {
            routes
        };

        app = if redact_errors {
            app
        } else {
            app.layer(middleware::from_fn(Self::redact_error_middleware))
        };

        if let Some(path_prefix) = &self.path_prefix {
            app = app.clone().nest(path_prefix, app);
        }

        axum::serve(listener, app.into_make_service())
            .with_graceful_shutdown(async move { token.cancelled().await })
            .await?;

        self.doc_worker_tracker.close();
        self.doc_worker_tracker.wait().await;

        Ok(())
    }

    pub async fn serve(self, listener: TcpListener, redact_errors: bool) -> Result<()> {
        let s = Arc::new(self);
        let routes = s.routes();
        s.serve_internal(listener, redact_errors, routes).await
    }

    pub async fn serve_doc(self, listener: TcpListener, redact_errors: bool) -> Result<()> {
        let s = Arc::new(self);
        let routes = s.single_doc_routes();
        s.serve_internal(listener, redact_errors, routes).await
    }

    async fn issue_ticket(
        &self,
        doc_id: &str,
        user_id: String,
        authorization: Authorization,
        sid: Option<String>,
    ) -> Result<String> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes)?;
        let ticket = format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
        self.tickets
            .insert(
                ticket.clone(),
                Ticket {
                    doc_id: doc_id.to_string(),
                    user_id,
                    authorization,
                    expires_at: std::time::Instant::now() + TICKET_TTL,
                    sid,
                },
            )
            .await;
        Ok(ticket)
    }

    /// Redeems a single-use ticket.
    async fn verify_ticket(&self, token: &str, doc_id: &str) -> Result<VerifiedIdentity, AppError> {
        match self.tickets.remove(token).await {
            Some(t)
                if t.sid
                    .as_ref()
                    .is_some_and(|s| self.revoked_sids.contains_key(s)) =>
            {
                Err(AppError(
                    StatusCode::UNAUTHORIZED,
                    anyhow!("Session revoked"),
                ))
            }
            Some(t) if t.doc_id == doc_id && std::time::Instant::now() < t.expires_at => {
                Ok(VerifiedIdentity(t.authorization, Some(t.user_id), t.sid, Some(t.expires_at - TICKET_TTL)))
            }
            _ => Err(AppError(
                StatusCode::UNAUTHORIZED,
                anyhow!("Invalid or used ticket"),
            )),
        }
    }

    fn get_single_doc_id(&self) -> Result<String, AppError> {
        self.docs
            .iter()
            .next()
            .map(|entry| entry.key().clone())
            .ok_or_else(|| AppError(StatusCode::NOT_FOUND, anyhow!("No document found")))
    }
}

// All authorization types allow reading the document; `validate_user_middleware` checked the caller.
async fn get_doc_as_update(
    State(server_state): State<Arc<Server>>,
    Path(doc_id): Path<String>,
) -> Result<Response, AppError> {
    let dwskv = server_state
        .get_or_create_doc(&doc_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(dwskv.as_update().into_response())
}

async fn get_doc_as_update_deprecated(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    tracing::warn!("/doc/:doc_id/as-update is deprecated; call /doc/:doc_id/auth instead and then call as-update on the returned base URL.");
    get_doc_as_update(State(server_state), Path(doc_id)).await
}

async fn update_doc_deprecated(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
    identity: Extension<VerifiedIdentity>,
    body: Bytes,
) -> Result<Response, AppError> {
    tracing::warn!("/doc/:doc_id/update is deprecated; call /doc/:doc_id/auth instead and then call update on the returned base URL.");
    update_doc(Path(doc_id), State(server_state), identity, body).await
}

async fn get_doc_as_update_single(
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    let doc_id = server_state.get_single_doc_id()?;
    get_doc_as_update(State(server_state), Path(doc_id)).await
}

async fn update_doc(
    Path(doc_id): Path<String>,
    State(server_state): State<Arc<Server>>,
    Extension(VerifiedIdentity(authorization, ..)): Extension<VerifiedIdentity>,
    body: Bytes,
) -> Result<Response, AppError> {
    update_doc_inner(doc_id, server_state, authorization, body).await
}

async fn update_doc_inner(
    doc_id: String,
    server_state: Arc<Server>,
    authorization: Authorization,
    body: Bytes,
) -> Result<Response, AppError> {
    if !matches!(authorization, Authorization::Full) {
        return Err(AppError(StatusCode::FORBIDDEN, anyhow!("Unauthorized.")));
    }

    let dwskv = server_state
        .get_or_create_doc(&doc_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let start = std::time::Instant::now();
    if let Err(err) = dwskv.apply_update(&body) {
        tracing::error!(doc_id = %doc_id, ?err, "Failed to apply update");
        return Err(AppError(StatusCode::INTERNAL_SERVER_ERROR, err));
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    server_state.metrics.http_latency_ms.record(elapsed_ms, &[]);
    server_state.metrics.http_updates.add(1, &[]);

    Ok(StatusCode::OK.into_response())
}

async fn update_doc_single(
    State(server_state): State<Arc<Server>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    let doc_id = server_state.get_single_doc_id()?;
    // the doc server is meant to be run in Plane, so we expect verified plane
    // headers to be used for authorization.
    let authorization = get_authorization_from_plane_header(headers)?;
    update_doc_inner(doc_id, server_state, authorization, body).await
}

async fn handle_socket_upgrade(
    ws: WebSocketUpgrade,
    Path(doc_id): Path<String>,
    authorization: Authorization,
    user_id: Option<String>,
    sid: Option<String>,
    issued: Option<std::time::Instant>,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    // Read-only clients may open a stored doc that is not loaded yet, but never create one.
    if !matches!(authorization, Authorization::Full) && !server_state.doc_exists(&doc_id).await {
        return Err(AppError(
            StatusCode::NOT_FOUND,
            anyhow!("Doc {} not found", doc_id),
        ));
    }

    let dwskv = server_state
        .get_or_create_doc(&doc_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let awareness = dwskv.awareness();
    let cancellation_token = server_state.cancellation_token.clone();
    let metrics = server_state.metrics.clone();
    let server_state_for_socket = server_state.clone();

    Ok(ws.on_upgrade(move |socket| {
        handle_socket(
            socket,
            awareness,
            authorization,
            user_id,
            cancellation_token,
            metrics,
            doc_id,
            server_state_for_socket,
            sid,
            issued,
        )
    }))
}

async fn handle_socket_upgrade_full_path(
    ws: WebSocketUpgrade,
    Path((doc_id, doc_id2)): Path<(String, String)>,
    State(server_state): State<Arc<Server>>,
    Extension(VerifiedIdentity(authorization, user_id, sid, issued)): Extension<VerifiedIdentity>,
) -> Result<Response, AppError> {
    if doc_id != doc_id2 {
        return Err(AppError(
            StatusCode::BAD_REQUEST,
            anyhow!("For Yjs compatibility, the doc_id appears twice in the URL. It must be the same in both places, but we got {} and {}.", doc_id, doc_id2),
        ));
    }
    handle_socket_upgrade(
        ws,
        Path(doc_id),
        authorization,
        user_id,
        sid,
        issued,
        State(server_state),
    )
    .await
}

async fn handle_socket_upgrade_single(
    ws: WebSocketUpgrade,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
    State(server_state): State<Arc<Server>>,
) -> Result<Response, AppError> {
    let single_doc_id = server_state.get_single_doc_id()?;
    if doc_id != single_doc_id {
        return Err(AppError(
            StatusCode::NOT_FOUND,
            anyhow!("Document not found"),
        ));
    }

    // the doc server is meant to be run in Plane, so we expect verified plane
    // headers to be used for authorization. Plane mode carries no userId claim,
    // so the periodic mid-session poll never runs for these connections.
    let authorization = get_authorization_from_plane_header(headers)?;
    handle_socket_upgrade(
        ws,
        Path(single_doc_id),
        authorization,
        None,
        None,
        None,
        State(server_state),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_socket(
    socket: WebSocket,
    awareness: Arc<RwLock<Awareness>>,
    authorization: Authorization,
    user_id: Option<String>,
    cancellation_token: CancellationToken,
    metrics: Metrics,
    doc_id: String,
    server_state: Arc<Server>,
    sid: Option<String>,
    issued: Option<std::time::Instant>,
) {
    let conn_cancel = CancellationToken::new();
    let _cancel_on_exit = conn_cancel.clone().drop_guard();
    let conn_id = server_state
        .next_conn_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    server_state
        .conns
        .insert(conn_id, (sid.clone(), doc_id.clone(), conn_cancel.clone()));
    // A revoke between the ticket check and the insert above would otherwise miss this socket.
    if sid.is_some_and(|s| server_state.revoked_sids.contains_key(&s)) {
        conn_cancel.cancel();
    }
    // the same for a ticket redeemed before its doc's sessions were closed.
    if let (Some(issued), Some(closed)) = (issued, server_state.closed_docs.get(&doc_id).await) {
        if issued <= closed {
            conn_cancel.cancel();
        }
    }

    metrics.active_connections.add(1, &[]);
    let (mut sink, mut stream) = socket.split();
    let (send, mut recv) = channel::<(Vec<u8>, QueuedBytes)>(1024);

    let last_pong = Arc::new(RwLock::new(tokio::time::Instant::now()));
    let last_pong_clone = last_pong.clone();
    let pong_metrics = metrics.clone();
    let pong_doc_id = doc_id.clone();
    let conn_cancel_ping = conn_cancel.clone();
    let conn_cancel_writer = conn_cancel.clone();

    let writer = async move {
        let mut ticker = tokio::time::interval(PING_EVERY);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_ping_sent: Option<tokio::time::Instant> = None;

        loop {
            tokio::select! {
                msg = recv.recv() => {
                    let Some((msg, _queued)) = msg else {
                        break;
                    };
                    let limit = PONG_TIMEOUT + Duration::from_secs((msg.len() / MIN_BYTES_PER_SECOND) as u64);
                    if timeout(limit, sink.send(Message::Binary(msg))).await.is_err() {
                        tracing::info!(doc_id = %pong_doc_id, "Send timeout, closing connection");
                        conn_cancel_ping.cancel();
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let pong_overdue = last_pong_clone.read().expect("Failed to get read lock on last_pong").elapsed() > PONG_TIMEOUT;
                    if pong_overdue && last_ping_sent.is_some_and(|t| t.elapsed() < PONG_TIMEOUT) {
                        tracing::info!(doc_id = %pong_doc_id, "Pong timeout, closing connection");
                        pong_metrics.pong_timeouts.add(1, &[]);
                        let _ = timeout(PONG_TIMEOUT, sink.send(Message::Close(None))).await;
                        conn_cancel_ping.cancel();
                        break;
                    }
                    if let Ok(Ok(())) = timeout(PONG_TIMEOUT, sink.send(Message::Ping(vec![]))).await {
                        last_ping_sent = Some(tokio::time::Instant::now());
                    } else {
                        conn_cancel_ping.cancel();
                        break;
                    }
                }
            }
        }
    };
    // A send to a client that does not read never returns, so the cancel has to stop it.
    let writer_task = tokio::spawn(async move {
        tokio::select! {
            _ = writer => {}
            _ = conn_cancel_writer.cancelled() => {}
        }
    });

    // Periodically re-checks with the Xyne backend that this connection's
    // user still has access, so a mid-session permission revocation closes
    // the connection instead of leaving it open until the client reconnects.
    // Only runs when the ticket carried a userId.
    if let Some(user_id) = user_id.clone() {
        let server_state_poll = server_state.clone();
        let doc_id_poll = doc_id.clone();
        let conn_cancel_poll = conn_cancel.clone();
        let authorization_poll = authorization.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(server_state_poll.validate_poll_every);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // The first tick fires immediately; skip it since access was
            // already checked once by validate_user_middleware at connect time.
            ticker.tick().await;

            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if !server_state_poll.validate_user_access_with_retry(&doc_id_poll, &user_id, &authorization_poll).await {
                            tracing::info!(doc_id = %doc_id_poll, user_id = %user_id, "Access revoked mid-session; closing connection");
                            conn_cancel_poll.cancel();
                            break;
                        }
                    }
                    _ = conn_cancel_poll.cancelled() => {
                        break;
                    }
                }
            }
        });
    }

    let conn_cancel_send = conn_cancel.clone();
    let send_doc_id = doc_id.clone();
    let max_queued_bytes = [
        server_state.max_queued_bytes,
        server_state.max_queued_bytes_per_user,
    ];
    let user_queued_bytes = user_id.as_ref().map(|user_id| {
        let counter = server_state.user_queued_bytes.entry(user_id.clone());
        counter.or_default().clone()
    });
    let queued_bytes = [Arc::default(), user_queued_bytes.unwrap_or_default()];
    let connection = DocConnection::new(awareness, authorization, move |bytes| {
        if conn_cancel_send.is_cancelled() {
            return;
        }
        let mut max_queued_bytes = max_queued_bytes;
        if bytes.len() <= SMALL_MESSAGE_BYTES {
            max_queued_bytes[0] = usize::MAX;
        }
        // Checked before the add, so that one message above the limit can still be sent.
        let mut limits = queued_bytes.iter().zip(max_queued_bytes);
        if limits.all(|(counter, max)| counter.load(Ordering::Relaxed) <= max) {
            for counter in &queued_bytes {
                counter.fetch_add(bytes.len(), Ordering::Relaxed);
            }
            let queued = QueuedBytes(bytes.len(), queued_bytes.clone());
            if send.try_send((bytes.to_vec(), queued)).is_ok() {
                return;
            }
        }
        tracing::warn!(doc_id = %send_doc_id, "Client does not read its messages, closing connection");
        conn_cancel_send.cancel();
    })
    .with_user_id(user_id.clone());

    loop {
        tokio::select! {
            msg = stream.next() => {
                let Some(msg) = msg else {
                    break;
                };
                let msg = match msg {
                    Ok(Message::Binary(bytes)) => bytes,
                    Ok(Message::Close(_)) => break,
                    Ok(Message::Pong(_)) => {
                        *last_pong.write().expect("Failed to get write lock on last_pong") = tokio::time::Instant::now();
                        continue;
                    }
                    Err(_e) => {
                        tracing::warn!(doc_id = %doc_id, "WebSocket stream error");
                        metrics.websocket_failures.add(1, &[]);
                        break;
                    }
                    _ => {
                        tracing::warn!(doc_id = %doc_id, "Received non-binary message");
                        continue;
                    }
                };

                let start = std::time::Instant::now();
                if let Err(e) = connection.send(&msg).await {
                    tracing::warn!(doc_id = %doc_id, ?e, "Error handling message");
                }
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                metrics.sync_latency_ms.record(elapsed_ms, &[]);
                metrics.sync_updates.add(1, &[]);
            }
            _ = cancellation_token.cancelled() => {
                tracing::debug!(doc_id = %doc_id, "Closing doc connection due to server cancel...");
                break;
            }
            _ = conn_cancel.cancelled() => {
                tracing::debug!(doc_id = %doc_id, "Closing doc connection: pong timeout, access lost or session closed");
                break;
            }
        }
    }

    server_state.conns.remove(&conn_id);
    metrics.active_connections.add(-1, &[]);

    if let Some(user_id) = user_id {
        // The callback and the writer share the counter, so both have to end first.
        drop(connection);
        conn_cancel.cancel();
        let _ = writer_task.await;
        server_state
            .user_queued_bytes
            .remove_if(&user_id, |_, counter| Arc::strong_count(counter) == 1);
    }
}

async fn check_store(State(server_state): State<Arc<Server>>) -> Result<Json<Value>, AppError> {
    if server_state.store.is_none() {
        return Ok(Json(json!({"ok": false, "error": "No store set."})));
    };

    // The check_store endpoint for the native server is kind of moot, since
    // the server will not start if store is not ok.
    Ok(Json(json!({"ok": true})))
}

async fn check_store_deprecated(
    State(server_state): State<Arc<Server>>,
) -> Result<Json<Value>, AppError> {
    tracing::warn!(
        "GET check_store is deprecated, use POST check_store with an empty body instead."
    );
    check_store(State(server_state)).await
}

/// Always returns a 200 OK response, as long as we are listening.
async fn ready() -> Result<Json<Value>, AppError> {
    Ok(Json(json!({"ok": true})))
}

async fn new_doc(
    State(server_state): State<Arc<Server>>,
    Json(body): Json<DocCreationRequest>,
) -> Result<Json<NewDocResponse>, AppError> {
    let doc_id = if let Some(doc_id) = body.doc_id {
        if !validate_doc_name(doc_id.as_str()) {
            Err((StatusCode::BAD_REQUEST, anyhow!("Invalid document name")))?
        }

        server_state
            .get_or_create_doc(doc_id.as_str())
            .await
            .map_err(|e| {
                tracing::error!(?e, "Failed to create doc");
                (StatusCode::INTERNAL_SERVER_ERROR, e)
            })?;

        doc_id
    } else {
        server_state.create_doc().await.map_err(|d| {
            tracing::error!(?d, "Failed to create doc");
            (StatusCode::INTERNAL_SERVER_ERROR, d)
        })?
    };

    Ok(Json(NewDocResponse { doc_id }))
}

async fn auth_doc(
    TypedHeader(host): TypedHeader<headers::Host>,
    State(server_state): State<Arc<Server>>,
    Path(doc_id): Path<String>,
    headers: HeaderMap,
    body: Option<Json<AuthDocRequest>>,
) -> Result<Json<ClientToken>, AppError> {
    let Json(AuthDocRequest {
        authorization,
        user_id,
        sid,
    }) = body.unwrap_or_default();

    let Some(user_id) = user_id else {
        Err((StatusCode::FORBIDDEN, anyhow!("userId is required")))?
    };
    if sid
        .as_ref()
        .is_some_and(|s| server_state.revoked_sids.contains_key(s))
    {
        Err((StatusCode::UNAUTHORIZED, anyhow!("Session revoked")))?;
    }

    server_state.push_doc_key(&headers, &doc_id).await?;

    // the backend opens a canvas's doc here on first use, so a missing doc is created.
    if !server_state.doc_exists(&doc_id).await {
        if !validate_doc_name(&doc_id) {
            Err((StatusCode::BAD_REQUEST, anyhow!("Invalid document name")))?;
        }
        server_state
            .get_or_create_doc(&doc_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }

    let token = server_state
        .issue_ticket(&doc_id, user_id, authorization, sid)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let url = if let Some(url_prefix) = &server_state.url_prefix {
        let mut url_prefix = url_prefix.clone();
        let scheme = if url_prefix.scheme() == "https" {
            "wss"
        } else {
            "ws"
        };
        url_prefix.set_scheme(scheme).unwrap();
        let mut url_str = url_prefix.to_string();
        if !url_str.ends_with('/') {
            url_str.push('/');
        }
        // TODO: nothing in y-sweet or xyne-spaces reads `?docId=` (added in aba7029). Check the
        // ingress, LB and log rules, then remove it here, below and in the three URL tests.
        format!("{url_str}d/{doc_id}/ws?docId={doc_id}")
    } else {
        format!("ws://{host}/d/{doc_id}/ws?docId={doc_id}")
    };

    let base_url = if let Some(url_prefix) = &server_state.url_prefix {
        let mut url_prefix = url_prefix.to_string();
        if !url_prefix.ends_with('/') {
            url_prefix = format!("{url_prefix}/");
        }

        format!("{url_prefix}d/{doc_id}")
    } else {
        format!("http://{host}/d/{doc_id}")
    };

    Ok(Json(ClientToken {
        url,
        base_url: Some(base_url),
        doc_id,
        token: Some(token),
        authorization,
    }))
}

#[derive(Deserialize)]
struct CloseSessionsRequest {
    #[serde(default)]
    sids: Vec<String>,
    #[serde(default, rename = "docIds")]
    doc_ids: Vec<String>,
}

/// Closes every socket of these auth sessions and refuses their unused tickets. Closes every
/// socket of these docs and drops their unused tickets; clients reconnect with a new ticket.
async fn close_sessions(
    State(server_state): State<Arc<Server>>,
    Json(body): Json<CloseSessionsRequest>,
) -> Result<StatusCode, AppError> {
    server_state.close_sessions(&body.sids, &body.doc_ids).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Runs in front of the routes only the backend calls.
async fn require_backend_middleware(
    State(server_state): State<Arc<Server>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> Result<Response, AppError> {
    if !server_state.is_backend(&method, &uri, &headers).await {
        return Err(AppError(StatusCode::UNAUTHORIZED, anyhow!("Unauthorized.")));
    }
    Ok(next.run(req).await)
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

/// Runs in front of `as-update`, `update`, and the WebSocket-upgrade routes.
/// `as-update` and `update` are the backend's: it checked access before calling.
/// A socket redeems a ticket, and the Xyne backend confirms its user still has access to this
/// doc. 401 without a valid key or ticket, 403 if access is denied.
async fn validate_user_middleware(
    State(server_state): State<Arc<Server>>,
    Path(params): Path<HashMap<String, String>>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    mut req: Request,
    next: Next,
) -> Result<Response, AppError> {
    let doc_id = params
        .get("doc_id")
        .cloned()
        .ok_or_else(|| AppError(StatusCode::BAD_REQUEST, anyhow!("Missing doc_id")))?;

    // Only `/d/:doc_id/ws/:doc_id2` has a second doc id.
    let websocket = params.contains_key("doc_id2");
    if !websocket {
        if !server_state.is_backend(&method, &uri, &headers).await {
            return Err(AppError(StatusCode::UNAUTHORIZED, anyhow!("Unauthorized.")));
        }
        server_state.push_doc_key(&headers, &doc_id).await?;
        req.extensions_mut()
            .insert(VerifiedIdentity(Authorization::Full, None, None, None));
        return Ok(next.run(req).await);
    }

    let token = extract_request_token(&req)
        .ok_or_else(|| AppError(StatusCode::UNAUTHORIZED, anyhow!("Missing token")))?;

    let identity = server_state.verify_ticket(&token, &doc_id).await?;
    let (authorization, user_id) = (identity.0, identity.1.clone());
    req.extensions_mut().insert(identity);

    let Some(user_id) = user_id else {
        return Err(AppError(
            StatusCode::FORBIDDEN,
            anyhow!("Token has no associated userId"),
        ));
    };

    if !server_state
        .validate_user_access_with_connect_retry(&doc_id, &user_id, &authorization)
        .await
    {
        return Err(AppError(StatusCode::FORBIDDEN, anyhow!("Access denied")));
    }

    Ok(next.run(req).await)
}

fn extract_request_token(req: &Request) -> Option<String> {
    if let Some(query) = req.uri().query() {
        if let Some((_, v)) =
            url::form_urlencoded::parse(query.as_bytes()).find(|(k, _)| k == "token")
        {
            return Some(v.into_owned());
        }
    }
    bearer_token(req.headers()).map(str::to_string)
}

#[derive(Deserialize)]
struct PlaneVerifiedUserData {
    authorization: Authorization,
}

fn get_authorization_from_plane_header(headers: HeaderMap) -> Result<Authorization, AppError> {
    if let Some(token) = headers.get(HeaderName::from_static(PLANE_VERIFIED_USER_DATA_HEADER)) {
        let token_str = token.to_str().map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let user_data: PlaneVerifiedUserData =
            serde_json::from_str(token_str).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        Ok(user_data.authorization)
    } else {
        Err((StatusCode::UNAUTHORIZED, anyhow!("No token provided.")))?
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::service_auth::test::{backend_assertion, key_pair};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
    use y_sweet_core::api_types::Authorization;

    /// The backend's key pair in these tests.
    fn backend() -> &'static (Signer, String) {
        static KEYS: std::sync::OnceLock<(Signer, String)> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| key_pair("spaces-ysweet-1"))
    }

    fn backend_verifier() -> Option<BackendVerifier> {
        Some(BackendVerifier::from_json(&backend().1).unwrap())
    }

    /// The backend's assertion for one request to `url`.
    fn signed(method: &str, url: &str) -> String {
        let path = Url::parse(url).unwrap().path().to_string();
        backend_assertion(&backend().0, method, &path, json!({}))
    }

    #[tokio::test]
    async fn test_auth_doc() {
        let server_state = Server::new(
            None,
            Duration::from_secs(60),
            None,
            None,
            CancellationToken::new(),
            true,
            None,
            false,
            None,
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap();

        let doc_id = server_state.create_doc().await.unwrap();

        let token = auth_doc(
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(Arc::new(server_state)),
            Path(doc_id.clone()),
            HeaderMap::new(),
            Some(Json(AuthDocRequest {
                authorization: Authorization::Full,
                user_id: Some("u1".to_string()),
                ..Default::default()
            })),
        )
        .await
        .unwrap();

        let expected_url = format!("ws://localhost/d/{doc_id}/ws?docId={doc_id}");
        assert_eq!(token.url, expected_url);
        assert_eq!(token.doc_id, doc_id);
        assert!(token.token.as_deref().unwrap().starts_with(TICKET_PREFIX));
    }

    #[tokio::test]
    async fn test_auth_doc_with_prefix() {
        let prefix: Url = "https://foo.bar".parse().unwrap();
        let server_state = Server::new(
            None,
            Duration::from_secs(60),
            Some(prefix),
            None,
            CancellationToken::new(),
            true,
            None,
            false,
            None,
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap();

        let doc_id = server_state.create_doc().await.unwrap();

        let token = auth_doc(
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(Arc::new(server_state)),
            Path(doc_id.clone()),
            HeaderMap::new(),
            Some(Json(AuthDocRequest {
                user_id: Some("u1".to_string()),
                ..Default::default()
            })),
        )
        .await
        .unwrap();

        let expected_url = format!("wss://foo.bar/d/{doc_id}/ws?docId={doc_id}");
        assert_eq!(token.url, expected_url);
        assert_eq!(token.doc_id, doc_id);
        assert!(token.token.as_deref().unwrap().starts_with(TICKET_PREFIX));
    }

    #[tokio::test]
    async fn test_auth_doc_with_prefix_and_path() {
        let prefix: Url = "https://foo.bar/my-prefix".parse().unwrap();
        let server_state = Server::new(
            None,
            Duration::from_secs(60),
            Some(prefix),
            None,
            CancellationToken::new(),
            true,
            None,
            false,
            None,
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap();

        let doc_id = server_state.create_doc().await.unwrap();

        let token = auth_doc(
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(Arc::new(server_state)),
            Path(doc_id.clone()),
            HeaderMap::new(),
            Some(Json(AuthDocRequest {
                user_id: Some("u1".to_string()),
                ..Default::default()
            })),
        )
        .await
        .unwrap();

        let expected_url = format!("wss://foo.bar/my-prefix/d/{doc_id}/ws?docId={doc_id}");
        assert_eq!(token.url, expected_url);
        let expected_base_url = format!("https://foo.bar/my-prefix/d/{doc_id}");
        assert_eq!(token.base_url, Some(expected_base_url));
        assert_eq!(token.doc_id, doc_id);
        assert!(token.token.as_deref().unwrap().starts_with(TICKET_PREFIX));
    }

    #[test]
    fn test_normalize_path_prefix() {
        assert_eq!(normalize_path_prefix("/ysweet".to_string()), "/ysweet");
        assert_eq!(normalize_path_prefix("ysweet".to_string()), "/ysweet");
        assert_eq!(normalize_path_prefix("/ysweet/".to_string()), "/ysweet");
        assert_eq!(normalize_path_prefix("  /ysweet/  ".to_string()), "/ysweet");
        assert_eq!(normalize_path_prefix("/a/b/c".to_string()), "/a/b/c");
        assert_eq!(normalize_path_prefix("".to_string()), "");
        assert_eq!(normalize_path_prefix("/".to_string()), "");
    }

    #[tokio::test]
    async fn test_empty_path_prefix_is_none() {
        for p in ["", "/", "   "] {
            let server = Server::new(
                None,
                Duration::from_secs(60),
                None,
                Some(p.to_string()),
                CancellationToken::new(),
                true,
                None,
                false,
                None,
                DEFAULT_VALIDATE_POLL_EVERY,
                DEFAULT_VALIDATE_RETRY_ATTEMPTS,
                DEFAULT_VALIDATE_RETRY_DELAY,
            )
            .await
            .unwrap();
            assert_eq!(server.path_prefix, None, "prefix {p:?} should be None");
        }
    }

    #[tokio::test]
    async fn test_path_prefix_normalized_on_server() {
        let server = Server::new(
            None,
            Duration::from_secs(60),
            None,
            Some("ysweet/".to_string()),
            CancellationToken::new(),
            true,
            None,
            false,
            None,
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap();
        assert_eq!(server.path_prefix.as_deref(), Some("/ysweet"));
    }

    async fn ticket_server() -> (Arc<Server>, String) {
        let server = Server::new(
            None,
            Duration::from_secs(60),
            None,
            None,
            CancellationToken::new(),
            true,
            None,
            false,
            None,
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap();
        let doc_id = server.create_doc().await.unwrap();
        (Arc::new(server), doc_id)
    }

    async fn request_token(server: &Arc<Server>, doc_id: &str) -> String {
        auth_request(server, doc_id).await.unwrap().0.token.unwrap()
    }

    /// As the backend asks for a ticket.
    async fn auth_request(
        server: &Arc<Server>,
        doc_id: &str,
    ) -> Result<Json<ClientToken>, AppError> {
        auth_doc(
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(server.clone()),
            Path(doc_id.to_string()),
            HeaderMap::new(),
            Some(Json(AuthDocRequest {
                authorization: Authorization::ReadOnly,
                user_id: Some("u1".to_string()),
                ..Default::default()
            })),
        )
        .await
    }

    #[tokio::test]
    async fn test_ticket_is_single_use() {
        let (server, doc_id) = ticket_server().await;
        let ticket = request_token(&server, &doc_id).await;
        assert!(ticket.starts_with(TICKET_PREFIX));

        let VerifiedIdentity(authorization, user_id, ..) =
            server.verify_ticket(&ticket, &doc_id).await.unwrap();
        assert!(authorization == Authorization::ReadOnly);
        assert_eq!(user_id.as_deref(), Some("u1"));

        let err = server.verify_ticket(&ticket, &doc_id).await.err().unwrap();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_expired_ticket_rejected() {
        let (server, doc_id) = ticket_server().await;
        let ticket = request_token(&server, &doc_id).await;
        let mut entry = server.tickets.get(&ticket).await.unwrap();
        entry.expires_at = std::time::Instant::now() - Duration::from_millis(1);
        server.tickets.insert(ticket.clone(), entry).await;

        let err = server.verify_ticket(&ticket, &doc_id).await.err().unwrap();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_ticket_doc_mismatch_rejected() {
        let (server, doc_id) = ticket_server().await;
        let ticket = request_token(&server, &doc_id).await;
        let err = server
            .verify_ticket(&ticket, "other-doc")
            .await
            .err()
            .unwrap();
        assert_eq!(err.0, StatusCode::UNAUTHORIZED);
    }

    type Client = tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    async fn connect(url: &str) -> Result<Client, tokio_tungstenite::tungstenite::Error> {
        tokio_tungstenite::connect_async(url)
            .await
            .map(|(ws, _)| ws)
    }

    async fn next_binary(ws: &mut Client) -> Option<Vec<u8>> {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .ok()??
            {
                Ok(WsMessage::Binary(b)) => return Some(b),
                Ok(WsMessage::Ping(_) | WsMessage::Pong(_)) => continue,
                _ => return None,
            }
        }
    }

    /// True if the server closes the socket within 5 s, skipping any data frames when `skip_data`.
    async fn closes(ws: &mut Client, skip_data: bool) -> bool {
        loop {
            match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
                Err(_) => return false,
                Ok(Some(Ok(WsMessage::Binary(_)))) if !skip_data => return false,
                Ok(Some(Ok(WsMessage::Binary(_) | WsMessage::Ping(_) | WsMessage::Pong(_)))) => {}
                Ok(_) => return true,
            }
        }
    }

    const SYNC_STEP_1_EMPTY: [u8; 4] = [0, 0, 1, 0];

    async fn assert_plain_sync(ws: &mut Client) {
        assert_eq!(next_binary(ws).await.unwrap()[..2], [0, 0]);
        ws.send(WsMessage::Binary(SYNC_STEP_1_EMPTY.to_vec()))
            .await
            .unwrap();
        let mut saw_step_2 = false;
        while let Some(frame) = next_binary(ws).await {
            if frame[..2] == [0, 1] {
                saw_step_2 = true;
                break;
            }
        }
        assert!(saw_step_2);
    }

    #[tokio::test]
    async fn test_ws_sync() {
        let (server, doc_id, url) = served().await;
        let ticket = server_ticket(&server, &doc_id, None).await;
        let mut ws = connect(&format!("{url}?token={ticket}")).await.unwrap();
        assert_plain_sync(&mut ws).await;
    }

    /// A y-sweet with auth and a backend that allows every validate call.
    async fn served() -> (Arc<Server>, String, String) {
        served_with_limits(DEFAULT_MAX_QUEUED_BYTES, DEFAULT_MAX_QUEUED_BYTES_PER_USER).await
    }

    async fn served_with_limits(
        per_connection: usize,
        per_user: usize,
    ) -> (Arc<Server>, String, String) {
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_url = format!("http://{}", backend.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/api/ysweet/validate",
            axum::routing::post(|| async { Json(json!({ "ok": true })) }),
        );
        tokio::spawn(async move { axum::serve(backend, app).await });

        let server = Server::new(
            None,
            Duration::from_secs(60),
            None,
            None,
            CancellationToken::new(),
            true,
            None,
            false,
            Some(backend_url),
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap()
        .with_service_auth(backend_verifier(), None)
        .with_queue_limits(per_connection, per_user);
        let doc_id = server.create_doc().await.unwrap();
        let server = Arc::new(server);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}/d/{doc_id}/ws/{doc_id}",
            listener.local_addr().unwrap()
        );
        let routes = server.routes();
        tokio::spawn(server.clone().serve_internal(listener, false, routes));
        (server, doc_id, url)
    }

    #[tokio::test]
    async fn test_close_sessions() {
        let (server, doc_id, url) = served().await;
        let ticket = server_ticket(&server, &doc_id, Some("s1")).await;
        let unused = server_ticket(&server, &doc_id, Some("s1")).await;
        let other = server_ticket(&server, &doc_id, Some("s2")).await;
        let mut ws = connect(&format!("{url}?token={ticket}")).await.unwrap();
        let mut kept = connect(&format!("{url}?token={other}")).await.unwrap();
        assert!(next_binary(&mut ws).await.is_some());
        assert!(next_binary(&mut kept).await.is_some());

        server.close_sessions(&["s1".to_string()], &[]).await;
        assert!(closes(&mut ws, true).await);
        assert!(connect(&format!("{url}?token={unused}")).await.is_err());
        let res = server_auth(
            &server,
            &doc_id,
            AuthDocRequest {
                user_id: Some("u1".to_string()),
                sid: Some("s1".to_string()),
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(res, Err(AppError(StatusCode::UNAUTHORIZED, _))));
        assert!(!closes(&mut kept, true).await);
    }

    #[tokio::test]
    async fn test_client_close_cancels_the_connection_token() {
        let (server, doc_id, url) = served().await;
        let ticket = server_ticket(&server, &doc_id, None).await;
        let mut ws = connect(&format!("{url}?token={ticket}")).await.unwrap();
        assert!(next_binary(&mut ws).await.is_some());
        let token = server.conns.iter().next().unwrap().2.clone();
        assert!(!token.is_cancelled());

        ws.close(None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), token.cancelled())
            .await
            .unwrap();
    }

    fn fill_doc(server: &Server, doc_id: &str, len: usize) {
        use yrs::{Doc, ReadTxn, StateVector, Text, Transact};

        let doc = Doc::new();
        let text = doc.get_or_insert_text("t");
        text.insert(&mut doc.transact_mut(), 0, &"x".repeat(len));
        let update = doc
            .transact()
            .encode_state_as_update_v1(&StateVector::default());
        let doc = server.docs.get(doc_id).unwrap();
        doc.apply_update(&update).unwrap();
    }

    /// A client of `user_id`, and the token of its connection.
    async fn connect_as(
        server: &Arc<Server>,
        doc_id: &str,
        url: &str,
        user_id: &str,
    ) -> (Client, CancellationToken) {
        let ticket = server
            .issue_ticket(doc_id, user_id.to_string(), Authorization::Full, None)
            .await
            .unwrap();
        let mut ws = connect(&format!("{url}?token={ticket}")).await.unwrap();
        assert!(next_binary(&mut ws).await.is_some());
        let newest = server.conns.iter().max_by_key(|conn| *conn.key());
        let token = newest.unwrap().2.clone();
        assert!(!token.is_cancelled());
        (ws, token)
    }

    #[tokio::test]
    async fn test_awareness_entry_belongs_to_the_ticket_user() {
        use y_sweet_core::sync::Message;
        use yrs::{updates::encoder::Encode, Doc};

        let (server, doc_id, url) = served().await;
        let (mut ws, _) = connect_as(&server, &doc_id, &url, "u1").await;
        for (client_id, user_id) in [(1, "u2"), (2, "u1")] {
            let mut client = Awareness::new(Doc::with_client_id(client_id));
            client.set_local_state(json!({ "user": { "id": user_id } }).to_string());
            let entry = Message::Awareness(client.update().unwrap()).encode_v1();
            ws.send(WsMessage::Binary(entry)).await.unwrap();
        }

        let awareness = server.docs.get(&doc_id).unwrap().awareness();
        while !awareness.read().unwrap().clients().contains_key(&2) {
            next_binary(&mut ws).await.unwrap();
        }
        assert_eq!(awareness.read().unwrap().clients().len(), 1);
    }

    #[tokio::test]
    async fn test_connection_ends_normally_after_a_panic_in_yrs() {
        let (server, doc_id, url) = served().await;
        let (mut ws, token) = connect_as(&server, &doc_id, &url, "u1").await;
        // yrs inserts the text item 8:0, and panics on the next item, which has 8:0 as its parent.
        let update = [1, 2, 8, 0, 4, 1, 1, b't', 1, b'y', 4, 0, 8, 0, 1, b'x', 0];
        let msg = [&[0, 2, update.len() as u8], &update[..]].concat();
        ws.send(WsMessage::Binary(msg)).await.unwrap();
        assert_full_reply(&mut ws, 0).await;
        assert!(!token.is_cancelled());

        ws.close(None).await.unwrap();
        let closed = async {
            while !server.conns.is_empty() || !server.user_queued_bytes.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), closed)
            .await
            .unwrap();
    }

    async fn request_without_reading(ws: &mut Client, requests: usize) {
        for _ in 0..requests {
            let request = WsMessage::Binary(SYNC_STEP_1_EMPTY.to_vec());
            // Fails once the server closes the socket.
            if ws.send(request).await.is_err() {
                break;
            }
        }
    }

    async fn assert_full_reply(ws: &mut Client, doc_len: usize) {
        ws.send(WsMessage::Binary(SYNC_STEP_1_EMPTY.to_vec()))
            .await
            .unwrap();
        let reply = loop {
            let frame = next_binary(ws).await.unwrap();
            if frame[..2] == [0, 1] {
                break frame;
            }
        };
        assert!(reply.len() > doc_len);
    }

    async fn assert_unread_replies_close(doc_len: usize, requests: usize) {
        let (server, doc_id, url) = served().await;
        fill_doc(&server, &doc_id, doc_len);
        let (mut ws, token) = connect_as(&server, &doc_id, &url, "u1").await;
        request_without_reading(&mut ws, requests).await;
        tokio::time::timeout(Duration::from_secs(5), token.cancelled())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_too_many_unread_bytes_close_the_socket() {
        // Fewer requests than the channel has slots, and less than DEFAULT_MAX_QUEUED_BYTES_PER_USER.
        assert_unread_replies_close(1 << 20, 120).await;
    }

    #[tokio::test]
    async fn test_too_many_unread_messages_close_the_socket() {
        // All replies together stay below DEFAULT_MAX_QUEUED_BYTES.
        assert_unread_replies_close(1 << 10, 15_000).await;
    }

    /// Asks for a doc of 8 MiB and then sends a status, before it reads a reply.
    async fn open_large_doc(per_connection: usize, per_user: usize) -> (Client, CancellationToken) {
        let (server, doc_id, url) = served_with_limits(per_connection, per_user).await;
        fill_doc(&server, &doc_id, 8 << 20);
        let (mut ws, token) = connect_as(&server, &doc_id, &url, "u1").await;
        for request in [&SYNC_STEP_1_EMPTY[..], &[102, 1, 0]] {
            ws.send(WsMessage::Binary(request.to_vec())).await.unwrap();
        }
        (ws, token)
    }

    #[tokio::test]
    async fn test_doc_larger_than_the_connection_limit_opens() {
        let (mut ws, token) = open_large_doc(1 << 20, DEFAULT_MAX_QUEUED_BYTES_PER_USER).await;
        // Time for the status to arrive while the doc still waits.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut replies = Vec::new();
        while replies.len() < 2 {
            let frame = next_binary(&mut ws).await.expect("the socket closed");
            if frame[0] != 1 {
                replies.push((frame[0], frame.len() > 8 << 20));
            }
        }
        assert_eq!(replies, [(0, true), (102, false)]);
        assert!(!token.is_cancelled());
    }

    #[tokio::test]
    async fn test_small_message_counts_for_the_user_limit() {
        let (_ws, token) = open_large_doc(DEFAULT_MAX_QUEUED_BYTES, 1 << 20).await;
        tokio::time::timeout(Duration::from_secs(5), token.cancelled())
            .await
            .unwrap();
    }

    /// A client that has not read its doc of 8 MiB yet. The time is paused.
    async fn unread_large_doc() -> (Client, CancellationToken) {
        let (server, doc_id, url) = served().await;
        fill_doc(&server, &doc_id, 8 << 20);
        let (mut ws, token) = connect_as(&server, &doc_id, &url, "u1").await;
        request_without_reading(&mut ws, 1).await;
        let queued = server.user_queued_bytes.get("u1").unwrap().clone();
        while queued.load(Ordering::Relaxed) < 8 << 20 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::pause();
        (ws, token)
    }

    #[tokio::test]
    async fn test_client_that_never_reads_is_closed() {
        let (_ws, token) = unread_large_doc().await;
        timeout(Duration::from_secs(600), token.cancelled())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_slow_client_has_time_for_a_large_message() {
        let (mut ws, token) = unread_large_doc().await;
        tokio::time::sleep(PONG_TIMEOUT * 2).await;
        tokio::time::resume();
        assert_full_reply(&mut ws, 8 << 20).await;
        assert_full_reply(&mut ws, 8 << 20).await;
        assert!(!token.is_cancelled());
    }

    #[tokio::test]
    async fn test_client_that_reads_stays_connected() {
        let (server, doc_id, url) = served().await;
        fill_doc(&server, &doc_id, 1 << 20);
        let (mut ws, token) = connect_as(&server, &doc_id, &url, "u1").await;
        // All replies together pass DEFAULT_MAX_QUEUED_BYTES.
        for _ in 0..70 {
            assert_full_reply(&mut ws, 1 << 20).await;
        }
        assert!(!token.is_cancelled());
    }

    // The replies of one connection of `unread_connections` stay below this.
    const TEST_USER_LIMIT: usize = 24 << 20;

    /// Connections of "u1" to a document of 1 MiB. Each one leaves 20 replies unread.
    async fn unread_connections(
        server: &Arc<Server>,
        doc_id: &str,
        url: &str,
    ) -> Vec<(Client, CancellationToken)> {
        let mut conns = Vec::new();
        for _ in 0..5 {
            conns.push(connect_as(server, doc_id, url, "u1").await);
        }
        for (ws, _) in &mut conns {
            request_without_reading(ws, 20).await;
        }
        let closed = conns.iter().map(|(_, token)| Box::pin(token.cancelled()));
        tokio::time::timeout(Duration::from_secs(5), futures::future::select_all(closed))
            .await
            .expect("no connection closed");
        conns
    }

    #[tokio::test]
    async fn test_unread_bytes_of_one_user_count_together() {
        let (server, doc_id, url) =
            served_with_limits(DEFAULT_MAX_QUEUED_BYTES, TEST_USER_LIMIT).await;
        fill_doc(&server, &doc_id, 1 << 20);
        let (mut other, other_token) = connect_as(&server, &doc_id, &url, "u2").await;

        let conns = unread_connections(&server, &doc_id, &url).await;
        assert!(conns.iter().any(|(_, token)| !token.is_cancelled()));
        assert_full_reply(&mut other, 1 << 20).await;
        assert!(!other_token.is_cancelled());
    }

    #[tokio::test]
    async fn test_closed_connections_give_their_unread_bytes_back() {
        async fn wait_for(server: &Server, bytes: Option<usize>) {
            let queued = || {
                let counter = server.user_queued_bytes.get("u1");
                counter.map(|n| n.load(Ordering::Relaxed))
            };
            let wait = async {
                while queued() != bytes {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let done = tokio::time::timeout(Duration::from_secs(5), wait).await;
            assert!(done.is_ok(), "{:?} instead of {bytes:?}", queued());
        }

        let (server, doc_id, url) =
            served_with_limits(DEFAULT_MAX_QUEUED_BYTES, TEST_USER_LIMIT).await;
        fill_doc(&server, &doc_id, 1 << 20);
        // Keeps the user's counter in use while the others close.
        let idle = connect_as(&server, &doc_id, &url, "u1").await;

        drop(unread_connections(&server, &doc_id, &url).await);
        wait_for(&server, Some(0)).await;
        let (mut ws, token) = connect_as(&server, &doc_id, &url, "u1").await;
        assert_full_reply(&mut ws, 1 << 20).await;
        assert!(!token.is_cancelled());

        drop((idle, ws));
        wait_for(&server, None).await;
    }

    #[tokio::test]
    async fn test_close_sessions_route_needs_the_backend() {
        let (_server, _doc_id, url) = served().await;
        let base = url.replace("ws://", "http://");
        let route = format!(
            "{}/internal/close-sessions",
            &base[..base.find("/d/").unwrap()]
        );
        for bearer in [None, Some("wrong")] {
            let mut req = reqwest::Client::new()
                .post(&route)
                .json(&serde_json::json!({ "sids": ["s1"] }));
            if let Some(b) = bearer {
                req = req.bearer_auth(b);
            }
            assert_eq!(
                req.send().await.unwrap().status(),
                reqwest::StatusCode::UNAUTHORIZED
            );
        }
    }

    async fn server_auth(
        server: &Arc<Server>,
        doc_id: &str,
        request: AuthDocRequest,
    ) -> Result<Json<ClientToken>, AppError> {
        auth_doc(
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(server.clone()),
            Path(doc_id.to_string()),
            HeaderMap::new(),
            Some(Json(request)),
        )
        .await
    }

    /// A ticket the way the backend asks for one.
    async fn server_ticket(server: &Arc<Server>, doc_id: &str, sid: Option<&str>) -> String {
        let token = server_auth(
            server,
            doc_id,
            AuthDocRequest {
                user_id: Some("u1".to_string()),
                sid: sid.map(str::to_string),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .0;
        token.token.unwrap()
    }

    fn http_base(url: &str) -> String {
        let base = url.replace("ws://", "http://");
        base[..base.find("/d/").unwrap()].to_string()
    }

    #[tokio::test]
    async fn test_backend_only_routes_need_the_backend() {
        let (_server, doc_id, url) = served().await;
        let base = http_base(&url);
        let client = reqwest::Client::new();
        let old_token = y_sweet_core::auth::Authenticator::gen_key()
            .unwrap()
            .server_token();
        let paths = [
            "/check_store".to_string(),
            "/doc/new".to_string(),
            format!("/doc/{doc_id}/auth"),
            "/internal/close-sessions".to_string(),
        ];
        for path in &paths {
            let url = format!("{base}{path}");
            let req = || client.post(&url).json(&json!({ "userId": "u1" }));
            for wrong in [
                req(),
                req().bearer_auth(&old_token),
                req().header(SERVICE_ASSERTION_HEADER, "wrong"),
                req().header(SERVICE_ASSERTION_HEADER, signed("POST", &base)),
            ] {
                let status = wrong.send().await.unwrap().status();
                assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{path}");
            }
            let ok = req()
                .header(SERVICE_ASSERTION_HEADER, signed("POST", &url))
                .send()
                .await
                .unwrap()
                .status();
            assert!(ok.is_success(), "{path}: {ok}");
        }
    }

    /// Only signed requests open the backend's routes.
    #[tokio::test]
    async fn test_signed_requests() {
        let (backend_key, keys) = key_pair("spaces-ysweet-1");
        let (own_key, _) = key_pair("ysweet-1");
        // The backend's side: it keeps the headers of the last access check.
        let seen: Arc<RwLock<Option<HeaderMap>>> = Default::default();
        let seen_by_backend = seen.clone();
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_url = format!("http://{}", backend.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/api/ysweet/validate",
            axum::routing::post(move |headers: HeaderMap| async move {
                *seen_by_backend.write().unwrap() = Some(headers);
                Json(json!({ "ok": true }))
            }),
        );
        tokio::spawn(async move { axum::serve(backend, app).await });

        let server = Server::new(
            None,
            Duration::from_secs(60),
            None,
            Some("/ysweet".to_string()),
            CancellationToken::new(),
            true,
            None,
            false,
            Some(backend_url),
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap()
        .with_service_auth(
            Some(BackendVerifier::from_json(&keys).unwrap()),
            Some(own_key),
        );
        let server = Arc::new(server);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let routes = server.routes();
        tokio::spawn(server.clone().serve_internal(listener, true, routes));

        let client = reqwest::Client::new();
        let post = |path: &str, assertion: Option<String>| {
            let req = client
                .post(format!("http://{host}{path}"))
                .json(&json!({ "userId": "u1", "authorization": "full" }));
            match assertion {
                Some(a) => req.header(SERVICE_ASSERTION_HEADER, a),
                None => req.bearer_auth("anything"),
            }
            .send()
        };
        let sign = |path: &str| backend_assertion(&backend_key, "POST", path, json!({}));

        // with and without the path prefix, which is part of what the backend signs.
        for path in ["/doc/d1/auth?docId=d1&z=1", "/ysweet/doc/d1/auth"] {
            assert_eq!(post(path, None).await.unwrap().status(), 401, "{path}");
            let token = sign(path);
            assert_eq!(
                post(path, Some(token.clone())).await.unwrap().status(),
                200,
                "{path}"
            );
            assert_eq!(
                post(path, Some(token)).await.unwrap().status(),
                401,
                "replay"
            );
        }
        let other_doc = sign("/doc/d1/auth");
        assert_eq!(
            post("/doc/d2/auth", Some(other_doc))
                .await
                .unwrap()
                .status(),
            401
        );
        for (method, path) in [("GET", "/d/d1/as-update"), ("GET", "/doc/d1/as-update")] {
            let url = format!("http://{host}{path}");
            assert_eq!(client.get(&url).send().await.unwrap().status(), 401);
            let token = backend_assertion(&backend_key, method, path, json!({}));
            let res = client
                .get(&url)
                .header(SERVICE_ASSERTION_HEADER, token)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), 200, "{path}");
        }

        // a socket opens with a ticket only, and its access check is signed.
        let ws = format!("ws://{host}/d/d1/ws/d1");
        assert!(connect(&ws).await.is_err());
        let path = "/doc/d1/auth";
        let res = post(path, Some(sign(path))).await.unwrap();
        let token: ClientToken = res.json().await.unwrap();
        let mut socket = connect(&format!("{ws}?token={}", token.token.unwrap()))
            .await
            .unwrap();
        assert!(next_binary(&mut socket).await.is_some());
        let headers = seen.read().unwrap().clone().unwrap();
        assert!(headers.contains_key(SERVICE_ASSERTION_HEADER));
        assert!(!headers.contains_key("authorization"));
    }

    #[tokio::test]
    async fn test_backend_on_as_update_and_update() {
        let (server, doc_id, url) = served().await;
        let base = http_base(&url);
        let client = reqwest::Client::new();

        let doc = yrs::Doc::new();
        let text = doc.get_or_insert_text("t");
        {
            use yrs::Text;
            text.insert(&mut yrs::Transact::transact_mut(&doc), 0, "hi-api");
        }
        let update = yrs::ReadTxn::encode_state_as_update_v1(
            &yrs::Transact::transact(&doc),
            &yrs::StateVector::default(),
        );
        let update_url = format!("{base}/d/{doc_id}/update");
        let as_update_url = format!("{base}/d/{doc_id}/as-update");
        let res = client
            .post(&update_url)
            .header(SERVICE_ASSERTION_HEADER, signed("POST", &update_url))
            .body(update)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let res = client
            .get(&as_update_url)
            .header(SERVICE_ASSERTION_HEADER, signed("GET", &as_update_url))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        let body = res.bytes().await.unwrap();
        assert!(body.windows(6).any(|w| w == b"hi-api"));

        // Unsigned, every route but /ready and the ticket socket answers 401.
        for (method, path) in [
            ("GET", format!("/d/{doc_id}/as-update")),
            ("POST", format!("/d/{doc_id}/update")),
            ("POST", "/doc/new".to_string()),
            ("POST", format!("/doc/{doc_id}/auth")),
            ("POST", "/check_store".to_string()),
            ("POST", "/internal/close-sessions".to_string()),
        ] {
            for bearer in [None, Some("wrong")] {
                let mut req = client
                    .request(method.parse().unwrap(), format!("{base}{path}"))
                    .header("content-type", "application/json")
                    .body("{}");
                if let Some(b) = bearer {
                    req = req.bearer_auth(b);
                }
                let status = req.send().await.unwrap().status();
                assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED, "{method} {path}");
            }
        }
        // A ticket is only for the socket.
        let ticket = request_token(&server, &doc_id).await;
        let res = client
            .get(format!("{base}/d/{doc_id}/as-update?token={ticket}"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ready = client.get(format!("{base}/ready")).send().await.unwrap();
        assert_eq!(ready.status(), reqwest::StatusCode::OK);

        // The backend's assertion never opens a socket.
        let mut req =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                url.as_str(),
            )
            .unwrap();
        req.headers_mut().insert(
            SERVICE_ASSERTION_HEADER,
            signed("GET", &url.replace("ws://", "http://"))
                .parse()
                .unwrap(),
        );
        assert!(tokio_tungstenite::connect_async(req).await.is_err());
    }

    #[tokio::test]
    async fn test_auth_creates_missing_doc() {
        let (server, _, _) = served().await;
        let request = || AuthDocRequest {
            user_id: Some("u1".to_string()),
            ..Default::default()
        };
        let token = server_auth(&server, "new-doc", request()).await.unwrap().0;
        assert!(server.doc_exists("new-doc").await);
        assert!(token.token.as_deref().unwrap().starts_with(TICKET_PREFIX));

        let res = server_auth(&server, "bad doc", request()).await;
        assert!(matches!(res, Err(AppError(StatusCode::BAD_REQUEST, _))));
    }

    #[tokio::test]
    async fn test_close_by_doc_and_plain_sid() {
        let (server, doc_a, url_a) = served().await;
        let doc_b = server.create_doc().await.unwrap();
        let url_b = url_a.replace(&doc_a, &doc_b);
        let open = |url: String, ticket: String| async move {
            let mut ws = connect(&format!("{url}?token={ticket}")).await.unwrap();
            assert!(next_binary(&mut ws).await.is_some());
            ws
        };
        let unused_a = server_ticket(&server, &doc_a, None).await;
        let unused_b = server_ticket(&server, &doc_b, None).await;
        let mut a1 = open(url_a.clone(), server_ticket(&server, &doc_a, None).await).await;
        let mut a2 = open(
            url_a.clone(),
            server_ticket(&server, &doc_a, Some("s9")).await,
        )
        .await;
        let mut b = open(
            url_b.clone(),
            server_ticket(&server, &doc_b, Some("s1")).await,
        )
        .await;

        let close_url = format!("{}/internal/close-sessions", http_base(&url_a));
        let res = reqwest::Client::new()
            .post(&close_url)
            .header(SERVICE_ASSERTION_HEADER, signed("POST", &close_url))
            .json(&serde_json::json!({ "docIds": [doc_a] }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::NO_CONTENT);
        assert!(closes(&mut a1, true).await);
        assert!(closes(&mut a2, true).await);
        assert!(!closes(&mut b, true).await);
        assert!(connect(&format!("{url_a}?token={unused_a}")).await.is_err());
        let mut b2 = open(url_b.clone(), unused_b).await;
        assert!(!closes(&mut b2, true).await);
        open(url_a.clone(), server_ticket(&server, &doc_a, None).await).await;

        // A plain socket with a sid closes with its session, and the session gets no new ticket.
        let unused = server_ticket(&server, &doc_b, Some("s1")).await;
        server.close_sessions(&["s1".to_string()], &[]).await;
        assert!(closes(&mut b, true).await);
        assert!(connect(&format!("{url_b}?token={unused}")).await.is_err());
        let res = server_auth(
            &server,
            &doc_b,
            AuthDocRequest {
                user_id: Some("u1".to_string()),
                sid: Some("s1".to_string()),
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(res, Err(AppError(StatusCode::UNAUTHORIZED, _))));
    }

    /// Each error sent here fails one `get`. The others wait until the sender is dropped.
    type Gate = Arc<tokio::sync::Mutex<UnboundedReceiver<StoreError>>>;

    /// Records the key calls a doc gets, in order.
    #[derive(Clone, Default)]
    struct KeyLog(Arc<std::sync::Mutex<Vec<String>>>, Option<Gate>);

    impl KeyLog {
        fn events(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
        fn log(&self, e: String) {
            self.0.lock().unwrap().push(e);
        }
    }

    #[async_trait::async_trait]
    impl Store for KeyLog {
        async fn init(&self) -> y_sweet_core::store::Result<()> {
            Ok(())
        }
        async fn get(&self, key: &str) -> y_sweet_core::store::Result<Option<Vec<u8>>> {
            self.log(format!("get {key}"));
            if let Some(gate) = &self.1 {
                if let Some(e) = gate.lock().await.recv().await {
                    return Err(e);
                }
            }
            Ok(None)
        }
        async fn set(&self, _key: &str, _value: Vec<u8>) -> y_sweet_core::store::Result<()> {
            Ok(())
        }
        async fn remove(&self, _key: &str) -> y_sweet_core::store::Result<()> {
            Ok(())
        }
        async fn exists(&self, _key: &str) -> y_sweet_core::store::Result<bool> {
            Ok(false)
        }
        async fn push_doc_key(
            &self,
            doc_id: &str,
            wrapped_key: &str,
            _grant: &str,
        ) -> y_sweet_core::store::Result<()> {
            if wrapped_key == "mismatch" {
                return Err(StoreError::InvalidKey("mismatch".into()));
            }
            self.log(format!("push {doc_id} {wrapped_key}"));
            Ok(())
        }
        fn release_doc_key(&self, doc_id: &str, _loaded_at: std::time::Instant) {
            self.log(format!("release {doc_id}"));
        }
    }

    fn doc_key_headers(wrapped_key: &str) -> HeaderMap {
        let json = format!(r#"{{"wrappedKey":"{wrapped_key}","grant":"g"}}"#);
        let mut h = HeaderMap::new();
        h.insert(
            DOC_KEY_HEADER,
            base64::engine::general_purpose::STANDARD
                .encode(json)
                .parse()
                .unwrap(),
        );
        h
    }

    async fn key_log_server(checkpoint: Duration) -> (Arc<Server>, KeyLog) {
        let log = KeyLog::default();
        let server = Server::new(
            Some(Box::new(log.clone())),
            checkpoint,
            None,
            None,
            CancellationToken::new(),
            true,
            None,
            false,
            None,
            DEFAULT_VALIDATE_POLL_EVERY,
            DEFAULT_VALIDATE_RETRY_ATTEMPTS,
            DEFAULT_VALIDATE_RETRY_DELAY,
        )
        .await
        .unwrap()
        .with_service_auth(backend_verifier(), None);
        (Arc::new(server), log)
    }

    async fn auth_with(
        server: &Arc<Server>,
        doc_id: &str,
        headers: HeaderMap,
    ) -> Result<Json<ClientToken>, AppError> {
        auth_doc(
            TypedHeader(headers::Host::from(http::uri::Authority::from_static(
                "localhost",
            ))),
            State(server.clone()),
            Path(doc_id.to_string()),
            headers,
            Some(Json(AuthDocRequest {
                user_id: Some("u1".to_string()),
                ..Default::default()
            })),
        )
        .await
    }

    #[tokio::test]
    async fn test_pushed_key_reaches_store_before_load() {
        let (server, log) = key_log_server(Duration::from_secs(60)).await;
        assert!(auth_with(&server, "d1", doc_key_headers("w1"))
            .await
            .is_ok());
        assert_eq!(log.events()[..2], ["push d1 w1", "get d1/data.ysweet"]);

        // HTTP doc routes take the header too.
        let routes = server.routes();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(server.clone().serve_internal(listener, false, routes));
        let url = format!("{base}/d/d1/as-update");
        let res = reqwest::Client::new()
            .get(&url)
            .header(SERVICE_ASSERTION_HEADER, signed("GET", &url))
            .headers(doc_key_headers("w2"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        assert!(log.events().contains(&"push d1 w2".to_string()));
    }

    #[tokio::test]
    async fn test_bad_pushed_key_is_400() {
        let (server, log) = key_log_server(Duration::from_secs(60)).await;
        let mut malformed = HeaderMap::new();
        malformed.insert(DOC_KEY_HEADER, "not base64!".parse().unwrap());
        for headers in [malformed, doc_key_headers("mismatch")] {
            let res = auth_with(&server, "d1", headers).await;
            assert!(matches!(res, Err(AppError(StatusCode::BAD_REQUEST, _))));
        }
        // Refused before the doc was loaded.
        assert!(log.events().is_empty());
        assert!(!server.docs.contains_key("d1"));
    }

    #[tokio::test]
    async fn test_key_kept_while_loaded_and_dropped_on_unload() {
        let (server, log) = key_log_server(Duration::from_millis(50)).await;
        assert!(auth_with(&server, "d1", doc_key_headers("w1"))
            .await
            .is_ok());
        let awareness = server.docs.get("d1").unwrap().awareness();

        // Many idle checkpoints while a socket holds the doc: the key stays.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!log.events().iter().any(|e| e.starts_with("release")));

        drop(awareness);
        for _ in 0..100 {
            if log.events().contains(&"release d1".to_string()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!server.docs.contains_key("d1"));
        assert_eq!(log.events().last().unwrap(), "release d1");
    }

    async fn gated_server() -> (Arc<Server>, KeyLog, UnboundedSender<StoreError>) {
        let (mut server, mut log) = key_log_server(Duration::from_secs(60)).await;
        let (sender, gate) = unbounded_channel();
        log.1 = Some(Arc::new(tokio::sync::Mutex::new(gate)));
        let store: Box<dyn Store> = Box::new(log.clone());
        Arc::get_mut(&mut server).unwrap().store = Some(Arc::new(store));
        (server, log, sender)
    }

    async fn open_d1(server: &Server) -> Result<Arc<RwLock<Awareness>>> {
        Ok(server.get_or_create_doc("d1").await?.awareness())
    }

    #[tokio::test]
    async fn test_overlapping_opens_load_a_doc_once() {
        let (server, log, gate) = gated_server().await;
        let mut first = Box::pin(open_d1(&server));
        assert!(futures::poll!(&mut first).is_pending());
        assert_eq!(log.events(), ["get d1/data.ysweet"]);
        let mut others = futures::future::join_all((0..5).map(|_| open_d1(&server)));
        assert!(futures::poll!(&mut others).is_pending());

        drop(gate);
        let (first, others) = tokio::join!(first, others);
        let first = first.unwrap();
        assert_eq!(log.events(), ["get d1/data.ysweet"]);
        for other in others {
            assert!(Arc::ptr_eq(&first, &other.unwrap()));
        }
        assert!(server.loading.is_empty());
    }

    #[tokio::test]
    async fn test_cancelled_open_does_not_leave_its_lock() {
        let (server, log, _gate) = gated_server().await;
        let mut first = Box::pin(open_d1(&server));
        assert!(futures::poll!(&mut first).is_pending());
        let mut second = Box::pin(open_d1(&server));
        assert!(futures::poll!(&mut second).is_pending());

        // The second open still waits for the lock, so a third one has to share it.
        drop(first);
        let mut third = Box::pin(open_d1(&server));
        assert!(futures::poll!(&mut third).is_pending());
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(log.events().len(), 2);

        drop((second, third));
        assert!(server.loading.is_empty());
    }

    #[tokio::test]
    async fn test_waiting_open_loads_the_doc_after_a_failed_load() {
        let (server, log, gate) = gated_server().await;
        let mut first = Box::pin(open_d1(&server));
        assert!(futures::poll!(&mut first).is_pending());
        let mut second = Box::pin(open_d1(&server));
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(log.events().len(), 1);

        gate.send(StoreError::ConnectionError("down".into()))
            .unwrap();
        drop(gate);
        let (first, second) = tokio::join!(first, second);
        assert!(first.is_err());
        assert!(second.is_ok());
        assert_eq!(log.events().len(), 2);
        assert!(server.loading.is_empty());
    }
}
