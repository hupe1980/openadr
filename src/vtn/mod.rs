//! The VTN server.
//!
//! [`Vtn::builder`] assembles storage, authentication and a notification transport into an
//! [`axum::Router`]. `build()` exists only once `storage()` has been called, so a VTN without a
//! store is a compile error.
//!
//! Guide: <https://hupe1980.github.io/openadr/docs/vtn/>.
//!
//! ```no_run
//! use openadr::vtn::{Vtn, auth::{StaticTokenAuth}, store::MemoryStorage};
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let vtn = Vtn::builder()
//!     .storage(MemoryStorage::shared())
//!     .authenticator(std::sync::Arc::new(
//!         StaticTokenAuth::new("http://localhost:3000/auth/token")
//!             .with_business_logic("bl-token", "bl".parse()?),
//!     ))
//!     .build();
//! vtn.serve("0.0.0.0:3000").await?;
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;

use axum::{
    Router,
    routing::{get, post},
};

use crate::core::{Clock, SystemClock};
use crate::model::notifier::MqttNotifierBinding;
use crate::schema::Policy;

pub mod api;
pub mod auth;
pub mod dispatch;
pub mod error;
pub mod etag;
pub mod inspector;
pub mod metrics;
pub mod notify;
pub mod openapi;
pub mod retention;
mod server;
pub mod store;

#[cfg(feature = "tls")]
#[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
pub mod tls;

pub use dispatch::{DispatchConfig, Dispatcher};
pub use error::ApiError;
pub use metrics::Metrics;
pub use retention::{Retention, RetentionConfig, Swept};
pub use server::ListenerPolicy;

use auth::SharedAuthenticator;
use store::SharedStorage;

/// How the VTN behaves.
#[derive(Debug, Clone)]
pub struct VtnConfig {
    /// Path the API is mounted under, e.g. `/openadr3/1.1.0`.
    pub base_path: String,
    /// How strictly payload values are checked against the enumerations.
    pub payload_policy: Policy,
    /// The MQTT binding to advertise from `GET /notifiers`, if any.
    pub mqtt: Option<MqttNotifierBinding>,
    /// Prefix for MQTT topic names, so one broker can serve several VTNs.
    pub mqtt_topic_prefix: String,
    /// Broker usernames that may subscribe to collection-wide MQTT topics.
    ///
    /// A VEN's own `…/vens/{venID}/…` topics are authorized by its `clientID`; collection-wide
    /// topics carry every object, so they need an explicit list. Empty (the default) is the safe
    /// choice. Stated here because the broker's ACL callback carries a username, not a token.
    pub mqtt_business_logic_clients: Vec<crate::model::ClientId>,
    /// The secret the broker presents on its callbacks. `None`, the default, serves no callbacks.
    ///
    /// Without it anyone who reaches the VTN could ask which client owns which VEN.
    pub mqtt_callback_secret: Option<api::broker::CallbackSecret>,
    /// The `clientID` the VTN's own publisher connects to the broker as.
    ///
    /// `POST /internal/mqtt/acl` refuses every publish so no client can forge a dispatch. When the
    /// broker authenticates the VTN through `POST /internal/mqtt/auth`, this names the one identity
    /// exempt from that, publishing only under
    /// [`mqtt_topic_prefix`](VtnConfig::mqtt_topic_prefix). `None`, the default, keeps the blanket
    /// refusal, which suits a broker that authenticates the VTN by other means.
    pub mqtt_publisher_client: Option<crate::model::ClientId>,
    /// Whether `GET` responses carry `ETag` and honour `If-None-Match`. On by default: clients
    /// poll, and a `304` saves the whole body.
    pub http_caching: bool,
    /// Whether `/_inspect` — the read-only inspector page — is served. Off by default.
    pub inspector: bool,
    /// Largest request body accepted, in bytes.
    pub max_body_bytes: usize,
    /// How long a request may take before it is abandoned.
    pub request_timeout: std::time::Duration,
    /// Which webhook callback URLs a subscription may name — the same policy the transport applies
    /// before every delivery.
    pub callback_policy: notify::CallbackPolicy,
    /// How the notification queue is drained.
    pub dispatch: DispatchConfig,
    /// How many subscriptions one client may hold, and how much one of them may have queued.
    pub subscriber_limits: notify::SubscriberLimits,
    /// What is aged out, and how often.
    ///
    /// Reports are kept for ever by default: they are settlement data, so deleting them is the
    /// operator's call. Notifications that were given up on go after 30 days.
    pub retention: RetentionConfig,
    /// WebSocket notifications at `GET /notifiers/ws` `[Def §Notifications > WebSocket]`. `None`,
    /// the default, is off: `GET /notifiers` reports `WEBSOCKET: false` and such subscriptions are
    /// refused.
    pub websocket: Option<WebSocketPolicy>,
    /// The limits of the VTN's own listener.
    pub listener: ListenerPolicy,
}

/// How the VTN serves WebSocket notifications `[Def §Notifications > WebSocket]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSocketPolicy {
    /// Refuse an upgrade that did not arrive over this VTN's own TLS listener
    /// `[Def §Security > WebSocket]`.
    ///
    /// On by default: the upgrade carries a bearer token, which `ws://` would expose. Turn it off
    /// only behind a same-host TLS proxy or on loopback. Forwarded-protocol headers are ignored.
    pub require_tls: bool,
    /// Close every connection this long after it opened, so a revoked token does not stay
    /// connected; the client reconnects with a fresh one.
    pub max_age: std::time::Duration,
    /// Notifications queued per connection before the client counts as too slow and is dropped.
    pub queue: usize,
    /// How often an open connection is pinged. A client silent for two of these, or one that does
    /// not take a frame within one, is gone and its connection is closed.
    pub ping_interval: std::time::Duration,
}

impl Default for WebSocketPolicy {
    fn default() -> Self {
        Self {
            require_tls: true,
            max_age: std::time::Duration::from_secs(60 * 60),
            queue: 64,
            ping_interval: std::time::Duration::from_secs(30),
        }
    }
}

impl WebSocketPolicy {
    /// Upgrades over plain HTTP too: tests, and `openadr dev` on loopback.
    pub fn without_tls() -> Self {
        Self {
            require_tls: false,
            ..Self::default()
        }
    }
}

impl Default for VtnConfig {
    fn default() -> Self {
        Self {
            base_path: crate::DEFAULT_BASE_PATH.to_string(),
            payload_policy: Policy::default(),
            mqtt: None,
            mqtt_topic_prefix: String::new(),
            mqtt_business_logic_clients: Vec::new(),
            mqtt_callback_secret: None,
            mqtt_publisher_client: None,
            http_caching: true,
            inspector: false,
            max_body_bytes: 8 * 1024 * 1024,
            request_timeout: std::time::Duration::from_secs(30),
            callback_policy: notify::CallbackPolicy::default(),
            dispatch: DispatchConfig::default(),
            subscriber_limits: notify::SubscriberLimits::default(),
            retention: RetentionConfig::default(),
            websocket: None,
            listener: ListenerPolicy::default(),
        }
    }
}

/// Everything a handler needs.
#[derive(Clone)]
pub struct AppState {
    /// The backing store.
    pub storage: SharedStorage,
    /// How credentials are resolved.
    pub authenticator: SharedAuthenticator,
    /// Where time comes from, in whole seconds (see [`VtnBuilder::clock`]).
    pub clock: Arc<dyn Clock>,
    /// Server behaviour.
    pub config: Arc<VtnConfig>,
    /// Where notifications go.
    pub notifier: Arc<dyn notify::Notifier>,
    /// Counters and histograms, served at `GET /metrics`.
    pub metrics: Metrics,
    /// The open WebSocket connections, when [`VtnConfig::websocket`] is on.
    #[cfg(feature = "websocket")]
    pub websockets: Option<Arc<notify::WebSocketHub>>,
}

/// Request extension marking arrival over this VTN's own TLS listener; checked for
/// [`WebSocketPolicy::require_tls`]. An extension because a client cannot forge it.
#[cfg(any(feature = "tls", feature = "websocket"))]
#[cfg_attr(not(feature = "tls"), allow(dead_code))] // Without a TLS listener, nothing is over TLS.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServedOverTls;

impl AppState {
    /// Whether `GET /notifiers/ws` is served, so `WEBSOCKET` subscriptions can be delivered.
    ///
    /// Asks the hub, not [`Notifier::handles`](notify::Notifier::handles), which a recording or
    /// null notifier answers `true` for every channel.
    pub fn serves_websocket(&self) -> bool {
        #[cfg(feature = "websocket")]
        return self.websockets.is_some();
        #[cfg(not(feature = "websocket"))]
        false
    }

    /// The instant to stamp `createdDateTime` and `modificationDateTime` with: the clock, which
    /// ticks in the whole seconds the wire carries `[Def §Datetime]` `[CL API-04]`.
    pub fn stamp(&self) -> crate::model::Timestamp {
        self.clock.now()
    }
}

/// The VTN's clock: the injected one, floored to the second.
///
/// Every instant a VTN records — object stamps, outbox and breaker times, leases, retention cut-offs
/// — comes from here, and every one of them may be served, so none can carry a fraction the wire
/// would refuse `[CL API-04]`. One floor here rather than one per call site.
#[derive(Debug)]
struct WholeSeconds(Arc<dyn Clock>);

impl Clock for WholeSeconds {
    fn now(&self) -> crate::model::Timestamp {
        self.0.now().floor_second()
    }
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// A configured VTN.
#[derive(Debug, Clone)]
pub struct Vtn {
    state: AppState,
    dispatcher: Dispatcher,
    retention: Retention,
    #[cfg(feature = "mqtt")]
    uploads: Option<notify::UploadIngest>,
}

/// Marks a builder that has not been given a storage backend yet.
#[derive(Debug, Clone, Copy)]
pub struct NeedsStorage;

/// Marks a builder that is ready to [`build`](VtnBuilder::build).
#[derive(Debug, Clone, Copy)]
pub struct Ready;

/// Builds a [`Vtn`].
///
/// The type parameter tracks whether storage has been supplied: [`VtnBuilder::build`] exists only
/// on `VtnBuilder<Ready>`.
pub struct VtnBuilder<State = NeedsStorage> {
    storage: Option<SharedStorage>,
    authenticator: Option<SharedAuthenticator>,
    clock: Arc<dyn Clock>,
    config: VtnConfig,
    /// What granular setters asked for, applied *after* [`VtnBuilder::config`] whatever the call
    /// order, so `.mqtt(b).config(c)` does not lose `b`.
    overrides: Overrides,
    notifier: Option<Arc<dyn notify::Notifier>>,
    /// The broker connection for the MQTT upload ingest, when uploads are offered.
    #[cfg(feature = "mqtt")]
    uploads: Option<notify::MqttConfig>,
    state: core::marker::PhantomData<State>,
}

/// Configuration a granular setter supplied, kept apart so call order cannot lose it.
#[derive(Debug, Default, Clone)]
struct Overrides {
    base_path: Option<String>,
    payload_policy: Option<Policy>,
    mqtt: Option<MqttNotifierBinding>,
    mqtt_business_logic_clients: Option<Vec<crate::model::ClientId>>,
    mqtt_callback_secret: Option<api::broker::CallbackSecret>,
    mqtt_publisher_client: Option<crate::model::ClientId>,
    callback_policy: Option<notify::CallbackPolicy>,
    dispatch: Option<DispatchConfig>,
    websocket: Option<WebSocketPolicy>,
}

impl Overrides {
    /// Lay the explicit values over a configuration.
    fn apply(self, config: &mut VtnConfig) {
        if let Some(v) = self.base_path {
            config.base_path = v;
        }
        if let Some(v) = self.payload_policy {
            config.payload_policy = v;
        }
        if let Some(v) = self.mqtt {
            config.mqtt = Some(v);
        }
        if let Some(v) = self.mqtt_business_logic_clients {
            config.mqtt_business_logic_clients = v;
        }
        if let Some(v) = self.mqtt_callback_secret {
            config.mqtt_callback_secret = Some(v);
        }
        if let Some(v) = self.mqtt_publisher_client {
            config.mqtt_publisher_client = Some(v);
        }
        if let Some(v) = self.callback_policy {
            config.callback_policy = v;
        }
        if let Some(v) = self.dispatch {
            config.dispatch = v;
        }
        if let Some(v) = self.websocket {
            config.websocket = Some(v);
        }
    }
}

impl<S> std::fmt::Debug for VtnBuilder<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VtnBuilder")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Default for VtnBuilder<NeedsStorage> {
    fn default() -> Self {
        Self {
            storage: None,
            authenticator: None,
            clock: Arc::new(SystemClock),
            config: VtnConfig::default(),
            overrides: Overrides::default(),
            notifier: None,
            #[cfg(feature = "mqtt")]
            uploads: None,
            state: core::marker::PhantomData,
        }
    }
}

impl VtnBuilder<NeedsStorage> {
    /// Set the backing store, which is what makes the builder buildable.
    pub fn storage(self, storage: SharedStorage) -> VtnBuilder<Ready> {
        VtnBuilder {
            storage: Some(storage),
            authenticator: self.authenticator,
            clock: self.clock,
            config: self.config,
            overrides: self.overrides,
            notifier: self.notifier,
            #[cfg(feature = "mqtt")]
            uploads: self.uploads,
            state: core::marker::PhantomData,
        }
    }
}

impl<S> VtnBuilder<S> {
    /// Set the authenticator.
    pub fn authenticator(mut self, authenticator: SharedAuthenticator) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Override the clock, for tests and deterministic replay. The VTN reads it floored to the
    /// whole second, because everything it stamps may be served.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replace the whole configuration.
    ///
    /// Values from granular setters still win, whichever order the calls were made in.
    pub fn config(mut self, config: VtnConfig) -> Self {
        self.config = config;
        self
    }

    /// Mount the API under a path.
    pub fn base_path(mut self, path: impl Into<String>) -> Self {
        self.overrides.base_path = Some(path.into());
        self
    }

    /// Set the payload validation policy.
    pub fn payload_policy(mut self, policy: Policy) -> Self {
        self.overrides.payload_policy = Some(policy);
        self
    }

    /// Advertise an MQTT notifier binding.
    ///
    /// Turns the broker fan-out on: `GET /notifiers` names the broker, topic endpoints answer, and
    /// every write queues a copy per entitled VEN. Install a notifier that
    /// [`handles`](notify::Notifier::handles) [`Channel::Mqtt`](notify::Channel::Mqtt) too, or
    /// [`VtnBuilder::build`] logs an error.
    pub fn mqtt(mut self, binding: MqttNotifierBinding) -> Self {
        self.overrides.mqtt = Some(binding);
        self
    }

    /// Name the broker usernames allowed to subscribe to collection-wide MQTT topics.
    pub fn mqtt_business_logic_clients(
        mut self,
        clients: impl IntoIterator<Item = crate::model::ClientId>,
    ) -> Self {
        self.overrides.mqtt_business_logic_clients = Some(clients.into_iter().collect());
        self
    }

    /// Serve the broker's authorization callbacks to whoever presents this secret.
    ///
    /// See [`api::broker`].
    pub fn mqtt_callback_secret(mut self, secret: api::broker::CallbackSecret) -> Self {
        self.overrides.mqtt_callback_secret = Some(secret);
        self
    }

    /// Name the `clientID` the VTN's own publisher connects to the broker as.
    ///
    /// See [`VtnConfig::mqtt_publisher_client`].
    pub fn mqtt_publisher_client(mut self, client: crate::model::ClientId) -> Self {
        self.overrides.mqtt_publisher_client = Some(client);
        self
    }

    /// Set where notifications are delivered.
    pub fn notifier(mut self, notifier: Arc<dyn notify::Notifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    /// Set which callback URLs subscriptions may name.
    pub fn callback_policy(mut self, policy: notify::CallbackPolicy) -> Self {
        self.overrides.callback_policy = Some(policy);
        self
    }

    /// Set how the notification queue is drained.
    pub fn dispatch(mut self, config: DispatchConfig) -> Self {
        self.overrides.dispatch = Some(config);
        self
    }

    /// Serve WebSocket notifications at `GET /notifiers/ws` `[Def §Notifications > WebSocket]`.
    ///
    /// `GET /notifiers` then reports `WEBSOCKET: true`.
    #[cfg(feature = "websocket")]
    #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
    pub fn websocket(mut self, policy: WebSocketPolicy) -> Self {
        self.overrides.websocket = Some(policy);
        self
    }

    /// Take report uploads over MQTT `[Def §MQTT Upstream]`, connecting to the broker with
    /// `config` (the VTN's publisher identity).
    ///
    /// The binding then advertises `upstreamSupported: true`. [`Vtn::serve`] runs the ingest; an
    /// embedder running the router itself spawns [`Vtn::uploads`].
    #[cfg(feature = "mqtt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
    pub fn mqtt_uploads(mut self, config: notify::MqttConfig) -> Self {
        self.uploads = Some(config);
        self
    }
}

impl VtnBuilder<Ready> {
    /// Finish.
    ///
    /// The authenticator defaults to [`AnonymousAuth`](auth::AnonymousAuth): a read-only public
    /// VTN.
    pub fn build(mut self) -> Vtn {
        self.overrides.apply(&mut self.config);
        // `upstreamSupported` is true exactly when an ingest runs.
        #[cfg(feature = "mqtt")]
        let uploads = self.uploads.take();
        #[cfg(not(feature = "mqtt"))]
        let uploads: Option<()> = None;
        if let Some(binding) = self.config.mqtt.as_mut() {
            binding.upstream_supported = uploads.is_some();
        } else if uploads.is_some() {
            tracing::error!(
                "MQTT uploads were configured without an MQTT binding; they stay off. Advertise \
                 the broker with `VtnBuilder::mqtt` too."
            );
        }
        #[cfg(not(feature = "websocket"))]
        if self.config.websocket.take().is_some() {
            tracing::error!(
                "WebSocket notifications were configured but this build lacks the `websocket` \
                 feature; they stay off"
            );
        }
        let config = Arc::new(self.config);
        // The hub claims only the WebSocket channel, so it goes in front of the embedder's
        // transports.
        #[cfg(feature = "websocket")]
        let websockets = config.websocket.as_ref().map(|policy| {
            let storage = self.storage.clone().expect("a ready builder has storage");
            Arc::new(notify::WebSocketHub::new(policy.queue, storage))
        });
        let notifier = self.notifier;
        #[cfg(feature = "websocket")]
        let notifier = match &websockets {
            Some(hub) => {
                let set = notify::Notifiers::new().with(hub.clone());
                let set = match notifier {
                    Some(rest) => set.with(rest),
                    None => set,
                };
                Some(set.shared() as Arc<dyn notify::Notifier>)
            }
            None => notifier,
        };
        let authenticator = self.authenticator.unwrap_or_else(|| {
            Arc::new(auth::AnonymousAuth::new(format!(
                "{}/auth/token",
                config.base_path
            )))
        });
        let metrics = Metrics::new();
        let state = AppState {
            metrics: metrics.clone(),
            storage: self
                .storage
                .expect("VtnBuilder<Ready> is only reachable through `storage`"),
            authenticator,
            clock: Arc::new(WholeSeconds(self.clock)),
            config: config.clone(),
            // An empty set rather than `NullNotifier`, so `GET /notifiers` reports
            // `WEBHOOK: false` and undeliverable subscriptions are refused.
            notifier: notifier.unwrap_or_else(|| Arc::new(notify::Notifiers::new())),
            #[cfg(feature = "websocket")]
            websockets,
        };
        // A binding with no broker transport dead-letters every MQTT notification; say so now.
        if config.mqtt.is_some() && !state.notifier.handles(notify::Channel::Mqtt) {
            tracing::error!(
                notifier = state.notifier.name(),
                "an MQTT binding is advertised but no transport publishes to a broker; every \
                 broker notification will be queued and then abandoned. Install \
                 `MqttNotifier` (feature `mqtt`), or drop the binding."
            );
        }

        let dispatcher = Dispatcher::new(
            state.storage.clone(),
            state.notifier.clone(),
            state.clock.clone(),
            config.dispatch.clone(),
        )
        .with_metrics(metrics.clone());
        let retention = Retention::new(
            state.storage.clone(),
            state.clock.clone(),
            config.retention.clone(),
        )
        .with_metrics(metrics);
        #[cfg(feature = "mqtt")]
        let uploads = uploads
            .filter(|_| state.config.mqtt_uploads())
            .map(|config| notify::UploadIngest::new(state.clone(), config));
        Vtn {
            state,
            dispatcher,
            retention,
            #[cfg(feature = "mqtt")]
            uploads,
        }
    }
}

impl VtnConfig {
    /// Whether VENs may upload reports over MQTT: the MQTT binding is offered and says
    /// `upstreamSupported` `[Def §MQTT Upstream]`. Read from the advertised binding so every
    /// consumer agrees.
    pub fn mqtt_uploads(&self) -> bool {
        self.mqtt.as_ref().is_some_and(|b| b.upstream_supported)
    }
}

impl Vtn {
    /// Start building. Supply a storage backend to reach [`VtnBuilder::build`].
    pub fn builder() -> VtnBuilder<NeedsStorage> {
        VtnBuilder::default()
    }

    /// The application state, for tests and embedding.
    pub fn state(&self) -> &AppState {
        &self.state
    }

    /// The queue drainer.
    ///
    /// [`Vtn::serve`] spawns it; an embedder running the router itself must call
    /// [`Dispatcher::spawn`] or nothing is delivered. Tests want the deterministic
    /// [`Dispatcher::drain`].
    pub fn dispatcher(&self) -> &Dispatcher {
        &self.dispatcher
    }

    /// The retention sweeper.
    ///
    /// [`Vtn::serve`] spawns it when `VtnConfig::retention` asks for anything; an embedder running
    /// the router itself must too. Tests want [`Retention::sweep`], which is deterministic.
    pub fn retention(&self) -> &Retention {
        &self.retention
    }

    /// The MQTT upload ingest, when [`VtnBuilder::mqtt_uploads`] configured one.
    ///
    /// [`Vtn::serve`] spawns it. Tests call [`UploadIngest::handle`](notify::UploadIngest::handle),
    /// which files one message deterministically.
    #[cfg(feature = "mqtt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
    pub fn uploads(&self) -> Option<&notify::UploadIngest> {
        self.uploads.as_ref()
    }

    /// The axum router, mounted under the configured base path.
    ///
    /// The API is also mounted at the root, for clients configured with a bare base URL.
    pub fn router(&self) -> Router {
        let api = self.api_router();
        let base = self
            .state
            .config
            .base_path
            .trim_end_matches('/')
            .to_string();

        let mut router = Router::new()
            .route("/health", get(api::health))
            // Operational endpoints: root only, easy to keep off a public listener.
            .route("/admin/outbox", get(api::admin_outbox))
            .route("/admin/outbox/retry", post(api::admin_outbox_retry))
            .route("/admin/subscribers", get(api::admin_subscribers))
            .route("/metrics", get(metrics::scrape))
            .merge(api.clone());
        // Private to the VTN and its broker, so root only, and only with a secret to check.
        if self.state.config.mqtt_callback_secret.is_some() {
            router = router.merge(api::broker::routes());
        }
        if self.state.config.inspector {
            router = router.merge(inspector::routes(&base));
        }

        if !base.is_empty() {
            router = router.nest(&base, api);
        }

        let config = &self.state.config;
        // Layer order matters (last `.layer` is outermost):
        // * body limit and timeout innermost, so `problem_responses` turns their bare bodies into
        //   `problem` documents;
        // * `problem_responses` inside compression, since it reads the error body back;
        // * metrics outside `problem_responses`, so it counts the status the client saw.
        router
            .fallback(api::not_found)
            // `max_body_bytes` is the one limit; axum's own 2 MB default would undercut it.
            .layer(axum::extract::DefaultBodyLimit::disable())
            .layer(tower_http::limit::RequestBodyLimitLayer::new(
                config.max_body_bytes,
            ))
            // 504 rather than 408: the deadline was the server's, not the client's.
            .layer(tower_http::timeout::TimeoutLayer::with_status_code(
                axum::http::StatusCode::GATEWAY_TIMEOUT,
                config.request_timeout,
            ))
            .layer(axum::middleware::from_fn(api::problem_responses))
            .layer(axum::middleware::from_fn_with_state(
                self.state.clone(),
                metrics::track,
            ))
            // Encouraged by the specification for bandwidth-constrained links.
            .layer(tower_http::compression::CompressionLayer::new())
            .layer(
                tower_http::trace::TraceLayer::new_for_http().make_span_with(
                    |request: &axum::http::Request<_>| {
                        tracing::info_span!(
                            "request",
                            method = %request.method(),
                            path = %request.uri().path(),
                            request_id = request
                                .headers()
                                .get(api::REQUEST_ID_HEADER)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("-"),
                        )
                    },
                ),
            )
            // Outermost, so `x-request-id`, `problem.instance` and the log span share one id. A
            // proxy-supplied id is kept.
            .layer(tower_http::request_id::PropagateRequestIdLayer::x_request_id())
            .layer(tower_http::request_id::SetRequestIdLayer::x_request_id(
                tower_http::request_id::MakeRequestUuid,
            ))
            .with_state(self.state.clone())
    }

    fn api_router(&self) -> Router<AppState> {
        let router = Router::new();
        // Routed only when on, so a VTN without it answers `404` before asking for a token.
        #[cfg(feature = "websocket")]
        let router = if self.state.websockets.is_some() {
            router.route("/notifiers/ws", get(api::ws::connect))
        } else {
            router
        };
        router
            // Under the base path too, so a proxy exposing only the base path still serves it.
            // Unauthenticated: clients read it before they have a credential.
            .route(
                "/openapi.json",
                get(openapi::Served::new(&self.state.config)),
            )
            .route(
                "/programs",
                get(api::programs::list).post(api::programs::create),
            )
            .route(
                "/programs/{id}",
                get(api::programs::get)
                    .put(api::programs::update)
                    .delete(api::programs::delete),
            )
            .route("/events", get(api::events::list).post(api::events::create))
            .route(
                "/events/{id}",
                get(api::events::get)
                    .put(api::events::update)
                    .delete(api::events::delete),
            )
            .route(
                "/reports",
                get(api::reports::list).post(api::reports::create),
            )
            .route(
                "/reports/{id}",
                get(api::reports::get)
                    .put(api::reports::update)
                    .delete(api::reports::delete),
            )
            .route(
                "/subscriptions",
                get(api::subscriptions::list).post(api::subscriptions::create),
            )
            .route(
                "/subscriptions/{id}",
                get(api::subscriptions::get)
                    .put(api::subscriptions::update)
                    .delete(api::subscriptions::delete),
            )
            .route("/vens", get(api::vens::list).post(api::vens::create))
            .route(
                "/vens/{id}",
                get(api::vens::get)
                    .put(api::vens::update)
                    .delete(api::vens::delete),
            )
            .route(
                "/resources",
                get(api::resources::list).post(api::resources::create),
            )
            .route(
                "/resources/{id}",
                get(api::resources::get)
                    .put(api::resources::update)
                    .delete(api::resources::delete),
            )
            .route("/auth/server", get(api::auth_server))
            .route("/auth/token", post(api::auth_token))
            .route("/notifiers", get(api::notifiers::describe))
            .route(
                "/notifiers/mqtt/topics/programs",
                get(api::notifiers::programs),
            )
            .route(
                "/notifiers/mqtt/topics/programs/{id}",
                get(api::notifiers::program_by_id),
            )
            .route("/notifiers/mqtt/topics/events", get(api::notifiers::events))
            .route(
                "/notifiers/mqtt/topics/programs/{id}/events",
                get(api::notifiers::program_events),
            )
            .route(
                "/notifiers/mqtt/topics/reports",
                get(api::notifiers::reports),
            )
            .route(
                "/notifiers/mqtt/topics/subscriptions",
                get(api::notifiers::subscriptions),
            )
            .route("/notifiers/mqtt/topics/vens", get(api::notifiers::vens))
            .route(
                "/notifiers/mqtt/topics/upload/report",
                get(api::notifiers::upload_report),
            )
            .route(
                "/notifiers/mqtt/topics/vens/{id}",
                get(api::notifiers::ven_by_id),
            )
            .route(
                "/notifiers/mqtt/topics/resources",
                get(api::notifiers::resources),
            )
            .route(
                "/notifiers/mqtt/topics/vens/{id}/events",
                get(api::notifiers::ven_events),
            )
            .route(
                "/notifiers/mqtt/topics/vens/{id}/programs",
                get(api::notifiers::ven_programs),
            )
            .route(
                "/notifiers/mqtt/topics/vens/{id}/resources",
                get(api::notifiers::ven_resources),
            )
            // Extensions: see `api::notifiers`.
            .route(
                "/notifiers/mqtt/topics/vens/{id}/reports",
                get(api::notifiers::ven_reports),
            )
            .route(
                "/notifiers/mqtt/topics/vens/{id}/subscriptions",
                get(api::notifiers::ven_subscriptions),
            )
    }

    /// Bind and serve until shut down.
    pub async fn serve(&self, addr: impl tokio::net::ToSocketAddrs) -> std::io::Result<()> {
        self.serve_on(tokio::net::TcpListener::bind(addr).await?)
            .await
    }

    /// Serve plain HTTP on a listener already bound by the application, so it can learn the port,
    /// or that the port is taken, before it does anything else.
    pub async fn serve_on(&self, listener: tokio::net::TcpListener) -> std::io::Result<()> {
        tracing::info!(
            addr = ?listener.local_addr()?,
            base_path = %self.state.config.base_path,
            scheme = "http",
            "VTN listening"
        );
        self.run(listener, server::Transport::Plain).await
    }

    /// The same, over TLS.
    ///
    /// With a client CA in the [`TlsConfig`](tls::TlsConfig), peers without a certificate from
    /// that CA never reach a handler. That is a network gate, not an identity — see [`tls`].
    #[cfg(feature = "tls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
    pub async fn serve_tls(
        &self,
        addr: impl tokio::net::ToSocketAddrs,
        config: tls::TlsConfig,
    ) -> std::io::Result<()> {
        // Before binding, so a bad certificate reads as a configuration error.
        let server_config = config
            .server_config()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        self.serve_tls_on(listener, server_config).await
    }

    /// Serve HTTPS on a listener already bound by the application.
    /// Prepare the server configuration with [`tls::TlsConfig::server_config`].
    #[cfg(feature = "tls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "tls")))]
    pub async fn serve_tls_on(
        &self,
        listener: tokio::net::TcpListener,
        server_config: rustls::ServerConfig,
    ) -> std::io::Result<()> {
        tracing::info!(
            addr = ?listener.local_addr()?,
            base_path = %self.state.config.base_path,
            scheme = "https",
            key_exchange = ?server_config.crypto_provider().kx_groups.first().map(|g| g.name()),
            "VTN listening"
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        self.run(listener, server::Transport::Tls(acceptor)).await
    }

    /// The background tasks and the accept loop, for every `serve*`.
    async fn run(
        &self,
        listener: tokio::net::TcpListener,
        transport: server::Transport,
    ) -> std::io::Result<()> {
        let background = self.spawn_background();
        let result = server::serve(
            listener,
            self.router(),
            transport,
            self.state.config.listener.clone(),
            shutdown_signal(),
        )
        .await;
        background.abort();
        result
    }

    /// Start everything that runs beside the router, and hand back one handle for all of it.
    /// Shared by every `serve*` so their background tasks cannot drift apart.
    fn spawn_background(&self) -> Background {
        #[cfg(feature = "mqtt")]
        let uploads = self
            .uploads
            .clone()
            .and_then(|ingest| match ingest.spawn() {
                Ok(task) => Some(task),
                Err(e) => {
                    tracing::error!(error = %e, "MQTT upload ingest not started");
                    None
                }
            });
        #[cfg(not(feature = "mqtt"))]
        let uploads = None;
        Background {
            dispatcher: self.dispatcher.clone().spawn(),
            sweeper: self.retention.clone().spawn(),
            uploads,
        }
    }
}

/// The tasks that run beside the router, stopped together.
struct Background {
    dispatcher: tokio::task::JoinHandle<()>,
    /// `None` when retention is off, which is the default.
    sweeper: Option<tokio::task::JoinHandle<()>>,
    /// `None` unless MQTT uploads are offered.
    uploads: Option<tokio::task::JoinHandle<()>>,
}

impl Background {
    /// Stop all of them. The queue is durable, so pending work is picked up on next start.
    fn abort(self) {
        self.dispatcher.abort();
        if let Some(sweeper) = self.sweeper {
            sweeper.abort();
        }
        if let Some(uploads) = self.uploads {
            uploads.abort();
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutting down");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{MqttAuthentication, Serialization};

    #[test]
    fn a_granular_setter_survives_a_whole_configuration_being_replaced() {
        // `.mqtt(x).config(y)` must not discard `x`.
        let binding = MqttNotifierBinding {
            upstream_supported: false,
            uris: vec!["mqtts://broker.test:8883".into()],
            serialization: Serialization::Json,
            authentication: MqttAuthentication::Anonymous,
        };

        for (order, vtn) in [
            (
                "setter first",
                Vtn::builder()
                    .storage(store::MemoryStorage::shared())
                    .mqtt(binding.clone())
                    .base_path("/custom")
                    .config(VtnConfig::default())
                    .build(),
            ),
            (
                "config first",
                Vtn::builder()
                    .storage(store::MemoryStorage::shared())
                    .config(VtnConfig::default())
                    .mqtt(binding.clone())
                    .base_path("/custom")
                    .build(),
            ),
        ] {
            assert_eq!(
                vtn.state().config.mqtt.as_ref(),
                Some(&binding),
                "the broker binding was lost ({order})"
            );
            assert_eq!(vtn.state().config.base_path, "/custom", "({order})");
        }

        // And a configuration nothing overrides is used exactly as given.
        let vtn = Vtn::builder()
            .storage(store::MemoryStorage::shared())
            .config(VtnConfig {
                base_path: "/from-config".into(),
                ..Default::default()
            })
            .build();
        assert_eq!(vtn.state().config.base_path, "/from-config");
    }
}
