//! HTTP clients for the two roles.
//!
//! The role is a type parameter, so the compiler enforces what the specification's scopes describe:
//! [`Client<BusinessLogic>`] can create events, [`Client<VirtualEndNode>`] cannot, and asking for
//! the wrong one is a compile error rather than a `403` in production.
//!
//! Guide, including a VEN polling loop: <https://hupe1980.github.io/openadr/docs/client/>.
//!
//! ```no_run
//! use openadr::client::{Client, BusinessLogic, Credentials};
//! # async fn run() -> Result<(), openadr::client::ClientError> {
//! let client = Client::<BusinessLogic>::builder("https://vtn.example.com/openadr3/1.1.0")?
//!     .credentials(Credentials::new("client-id", "client-secret"))
//!     .build()?;
//!
//! let programs = client.programs().list().await?;
//! # Ok(())
//! # }
//! ```

use std::{
    marker::PhantomData,
    sync::Arc,
    time::{Duration as StdDuration, Instant},
};

use reqwest::{Method, StatusCode, header};
use serde::{Serialize, de::DeserializeOwned};
use url::Url;

#[cfg(feature = "websocket")]
mod ws;
#[cfg(feature = "websocket")]
#[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
pub use ws::{CloseFrame, Notifications};

use crate::model::{
    AuthServerInfo, ClientCredentialResponse, Event, EventRequest, NotifiersResponse, ObjectId,
    Problem, Program, ProgramRequest, Report, ReportRequest, Resource, ResourceRequest,
    Subscription, SubscriptionRequest, Target, TopicsResponse, Ven, VenRequest,
    adapt::{AdapterChain, WireAdapter},
};

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// TLS requires the embedding application to install a provider.
    #[error(transparent)]
    MissingCryptoProvider(#[from] crate::MissingCryptoProvider),
    /// A private trust bundle contained no certificates.
    #[error("empty CA bundle: provide a PEM-encoded CERTIFICATE")]
    EmptyCaBundle,
    /// The base URL could not be parsed or joined.
    #[error("invalid URL: {0}")]
    Url(#[from] url::ParseError),
    /// The transport failed.
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
    /// The VTN returned a problem.
    #[error("{} {}: {}", status, problem.title.as_deref().unwrap_or("error"),
            problem.detail.as_deref().unwrap_or("no detail"))]
    Api {
        /// The HTTP status.
        status: StatusCode,
        /// The problem body.
        problem: Box<Problem>,
        /// How long the VTN asked to be left alone (`Retry-After`), if it said.
        retry_after: Option<StdDuration>,
    },
    /// The request body could not be written, such as a decimal JSON cannot carry exactly.
    /// Nothing was sent; retrying sends nothing either.
    #[error("could not encode the request: {0}")]
    Encode(String),
    /// The VTN returned something unparseable.
    #[error("could not decode the response: {0}")]
    Decode(String),
    /// The authorization server refused the grant, and said why `[API authError]`.
    ///
    /// `invalid_client` is a wrong ID or secret — reconfigure, do not retry. The others name a
    /// request this crate built wrongly or a server that disagrees about the grant.
    #[error("{status} {}{}", error.error.as_str(),
            error.error_description.as_deref().map(|d| format!(": {d}")).unwrap_or_default())]
    TokenRefused {
        /// The HTTP status, `400` or `401`.
        status: StatusCode,
        /// The RFC 6749 error body.
        error: Box<crate::model::OAuthError>,
    },
    /// The token server answered with something that is not a token, or is one this client must not
    /// send its secret to.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// A WebSocket was refused before it opened, or failed after: a `ws://` URL without
    /// [`ClientBuilder::allow_insecure_websocket`], a VTN that did not switch protocols properly,
    /// or a broken connection.
    #[cfg(feature = "websocket")]
    #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
    #[error("websocket: {0}")]
    WebSocket(String),
}

impl ClientError {
    /// The HTTP status, when the VTN answered at all.
    ///
    /// `None` for a transport failure, which is the distinction that matters: a `404` is the VTN
    /// saying "not here", and a refused connection is the VTN saying nothing.
    pub fn status(&self) -> Option<u16> {
        match self {
            ClientError::Api { status, .. } | ClientError::TokenRefused { status, .. } => {
                Some(status.as_u16())
            }
            _ => None,
        }
    }

    /// Whether the same request may succeed later without anyone changing anything.
    ///
    /// True for a VTN that cannot be reached, is overloaded (`408`, `429`) or failing (`5xx`).
    /// False for everything a person has to look at: a refused credential, a refused body.
    pub fn is_retriable(&self) -> bool {
        match self {
            ClientError::Transport(e) => !e.is_builder(),
            ClientError::Api { status, .. } | ClientError::TokenRefused { status, .. } => {
                status.is_server_error()
                    || matches!(
                        *status,
                        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                    )
            }
            #[cfg(feature = "websocket")]
            ClientError::WebSocket(_) => true,
            _ => false,
        }
    }

    /// How long the VTN asked to be left alone (`Retry-After`), if it said.
    pub fn retry_after(&self) -> Option<StdDuration> {
        match self {
            ClientError::Api { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

/// OAuth2 client-credentials, plus where to redeem them.
#[derive(Clone)]
pub struct Credentials {
    client_id: String,
    client_secret: String,
    token_url: Option<Url>,
    scopes: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the secret, not even in a panic message.
        f.debug_struct("Credentials")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("token_url", &self.token_url)
            .finish()
    }
}

impl Credentials {
    /// The `clientID` half, which is not a secret.
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Credentials whose token endpoint will be discovered from `GET /auth/server`.
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            token_url: None,
            scopes: None,
        }
    }

    /// Pin the token endpoint instead of discovering it.
    pub fn with_token_url(mut self, url: Url) -> Self {
        self.token_url = Some(url);
        self
    }

    /// Request specific scopes.
    pub fn with_scopes(mut self, scopes: impl Into<String>) -> Self {
        self.scopes = Some(scopes.into());
        self
    }
}

/// A cached access token.
struct CachedToken {
    value: String,
    /// When to stop using it. Refreshed early so a request never races the expiry.
    refresh_at: Instant,
}

/// Marks a client that acts as business logic.
#[derive(Debug, Clone, Copy)]
pub struct BusinessLogic;

/// Marks a client that acts as a virtual end node.
#[derive(Debug, Clone, Copy)]
pub struct VirtualEndNode;

/// Sealed marker for the two roles.
pub trait Role: Send + Sync + 'static {}
impl Role for BusinessLogic {}
impl Role for VirtualEndNode {}

/// Builds a [`Client`].
pub struct ClientBuilder<R> {
    base: Url,
    credentials: Option<Credentials>,
    bearer_token: Option<String>,
    timeout: StdDuration,
    user_agent: String,
    trusted_roots: Vec<reqwest::Certificate>,
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    broker_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    allow_insecure_broker: bool,
    adapters: AdapterChain,
    #[cfg(feature = "websocket")]
    allow_insecure_websocket: bool,
    role: PhantomData<R>,
}

// Only the origin is safe to log. The URL, credentials and cached tokens can contain secrets.
impl<R> std::fmt::Debug for ClientBuilder<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("origin", &self.base.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

impl<R: Role> ClientBuilder<R> {
    /// Provide credentials. Without them the client sends unauthenticated requests, which is what a
    /// public tariff server expects.
    ///
    /// `[Def §VEN Enrollment]` names the three things a VEN must let an end user configure — the
    /// VTN URL, the `clientID` and the `clientSecret` — and they are the three arguments of
    /// [`Client::builder`] and this method. Nothing here is compiled in or read from a fixed path,
    /// which is what makes reconfiguration the caller's to expose rather than this crate's to
    /// prevent.
    pub fn credentials(mut self, credentials: Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// Present a fixed bearer token instead of minting one.
    ///
    /// For deployments where the credential does not come from an OAuth2 exchange: a pre-shared
    /// token, or a gateway that has already authenticated the caller with mutual TLS.
    pub fn bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Per-request timeout.
    pub fn timeout(mut self, timeout: StdDuration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Trust additional PEM-encoded CA certificates for a private VTN.
    /// Platform roots and server name verification remain enabled. MQTT push and upload trust them
    /// too.
    pub fn trust_root_pem(mut self, pem: &[u8]) -> Result<Self, ClientError> {
        let roots = reqwest::Certificate::from_pem_bundle(pem)?;
        if roots.is_empty() {
            return Err(ClientError::EmptyCaBundle);
        }
        self.trusted_roots.extend(roots);
        #[cfg(all(feature = "ven", feature = "mqtt"))]
        {
            use rustls::pki_types::{CertificateDer, pem::PemObject};
            // Unreadable entries were refused above.
            self.broker_roots
                .extend(CertificateDer::pem_slice_iter(pem).flatten());
        }
        Ok(self)
    }

    /// Override the `User-Agent`.
    pub fn user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    /// Speak to a peer that bends the schema.
    ///
    /// Deployed profiles deviate — Fluvius' NetFlex NL.2.4 sent `reportDescriptor.frequency` as an
    /// ISO duration where the schema says integer. An [adapter](crate::model::adapt) rewrites the JSON
    /// on the way out and back, so the deviation is a named, tested transformation at the edge
    /// rather than a hole in [`ReportDescriptor`](crate::model::ReportDescriptor) that every other
    /// deployment would also have to live with.
    ///
    /// A chain is a pipeline: adapters apply in the order they were added on the way **out**
    /// (canonical → the peer's shape) and in reverse on the way **in**, so that the chain undoes
    /// itself exactly.
    pub fn adapter(mut self, adapter: impl WireAdapter + 'static) -> Self {
        self.adapters = std::mem::take(&mut self.adapters).with(adapter);
        self
    }

    /// Let [`Client::notifications`] open a `ws://` connection to an `http://` base.
    ///
    /// Off by default, because the bearer token rides the upgrade request in the clear. For tests
    /// and `openadr dev` on loopback; a VTN refuses such an upgrade too unless its operator
    /// configured it to.
    #[cfg(feature = "websocket")]
    #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
    pub fn allow_insecure_websocket(mut self) -> Self {
        self.allow_insecure_websocket = true;
        self
    }

    /// Let the VEN runtime send its access token to a broker the VTN names with `mqtt://`.
    ///
    /// Off by default, because the token is the broker password and would cross the network in the
    /// clear. For tests on loopback.
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    #[cfg_attr(docsrs, doc(cfg(all(feature = "ven", feature = "mqtt"))))]
    pub fn allow_insecure_broker(mut self) -> Self {
        self.allow_insecure_broker = true;
        self
    }

    /// Finish.
    pub fn build(self) -> Result<Client<R>, ClientError> {
        // `reqwest` is built without a crypto provider of its own, so the process default has to
        // exist before a client does. See `crate::crypto`.
        crate::crypto::install_crypto_provider()?;
        // The WebSocket twin is built now rather than on first use, so a bad trust bundle fails
        // here once rather than at every reconnect. HTTP/1.1 only, because the upgrade is an
        // HTTP/1.1 mechanism; and no overall timeout, which would cut a healthy socket off.
        #[cfg(feature = "websocket")]
        let websocket = ws::Settings {
            http: reqwest::Client::builder()
                .tls_backend_rustls()
                .tls_certs_merge(self.trusted_roots.clone())
                .connect_timeout(self.timeout)
                .user_agent(self.user_agent.clone())
                .redirect(reqwest::redirect::Policy::none())
                .http1_only()
                .build()?,
            allow_insecure: self.allow_insecure_websocket,
            handshake_timeout: self.timeout,
        };
        let http = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_merge(self.trusted_roots)
            .timeout(self.timeout)
            .user_agent(self.user_agent)
            // A redirect would carry the token request's body, and so the secret, elsewhere. No
            // OpenADR endpoint redirects.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Client {
            inner: Arc::new(Inner {
                base: self.base,
                http,
                credentials: self.credentials,
                bearer_token: self.bearer_token,
                token: tokio::sync::Mutex::new(None),
                #[cfg(all(feature = "ven", feature = "mqtt"))]
                broker_roots: self.broker_roots,
                #[cfg(all(feature = "ven", feature = "mqtt"))]
                allow_insecure_broker: self.allow_insecure_broker,
                adapters: self.adapters,
                #[cfg(feature = "websocket")]
                websocket,
            }),
            role: PhantomData,
        })
    }
}

struct Inner {
    base: Url,
    http: reqwest::Client,
    credentials: Option<Credentials>,
    bearer_token: Option<String>,
    /// Held while a token is fetched, so requests that need one at once share it.
    token: tokio::sync::Mutex<Option<CachedToken>>,
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    broker_roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    allow_insecure_broker: bool,
    adapters: AdapterChain,
    #[cfg(feature = "websocket")]
    websocket: ws::Settings,
}

/// A VTN client.
pub struct Client<R> {
    inner: Arc<Inner>,
    role: PhantomData<R>,
}

// Only the origin is safe to log. The URL, credentials and cached tokens can contain secrets.
impl<R> std::fmt::Debug for Client<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("origin", &self.inner.base.origin().ascii_serialization())
            .finish_non_exhaustive()
    }
}

impl<R> Clone for Client<R> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            role: PhantomData,
        }
    }
}

impl<R: Role> Client<R> {
    /// Start building a client against a VTN base URL.
    ///
    /// A trailing slash is added if missing: without one, joining a relative path would replace the
    /// last segment rather than extend it, which silently drops `/openadr3/1.1.0` from the URL.
    pub fn builder(base_url: &str) -> Result<ClientBuilder<R>, ClientError> {
        let mut base = base_url.to_string();
        if !base.ends_with('/') {
            base.push('/');
        }
        Ok(ClientBuilder {
            base: Url::parse(&base)?,
            credentials: None,
            bearer_token: None,
            timeout: StdDuration::from_secs(30),
            user_agent: concat!("openadr-rs/", env!("CARGO_PKG_VERSION")).to_string(),
            trusted_roots: Vec::new(),
            #[cfg(all(feature = "ven", feature = "mqtt"))]
            broker_roots: Vec::new(),
            #[cfg(all(feature = "ven", feature = "mqtt"))]
            allow_insecure_broker: false,
            adapters: AdapterChain::new(),
            #[cfg(feature = "websocket")]
            allow_insecure_websocket: false,
            role: PhantomData,
        })
    }

    /// The base URL.
    pub fn base_url(&self) -> &Url {
        &self.inner.base
    }

    /// The `clientID` these credentials authenticate as, if the client has any.
    ///
    /// `None` for a pre-shared bearer token: the identity is inside the token and this client never
    /// looks. Anything that has to *name* the identity out of band — the MQTT username, which the
    /// VTN's broker callback derives authorization from `[Def §Notifier Constants]` — needs it configured
    /// explicitly rather than guessed.
    pub fn client_id(&self) -> Option<&str> {
        self.inner.credentials.as_ref().map(Credentials::client_id)
    }

    /// The CA certificates added with [`ClientBuilder::trust_root_pem`].
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    pub(crate) fn broker_roots(&self) -> &[rustls::pki_types::CertificateDer<'static>] {
        &self.inner.broker_roots
    }

    /// Whether [`ClientBuilder::allow_insecure_broker`] was said.
    #[cfg(all(feature = "ven", feature = "mqtt"))]
    pub(crate) fn allows_insecure_broker(&self) -> bool {
        self.inner.allow_insecure_broker
    }

    /// Where this VTN says tokens come from.
    ///
    /// Sent without a token: the specification marks this endpoint unauthenticated, and it has to
    /// be — it is how a client discovers where to get a token in the first place.
    pub async fn auth_server(&self) -> Result<AuthServerInfo, ClientError> {
        self.send(Method::GET, "auth/server", None::<&()>, &[], None)
            .await
    }

    /// The VTN's own clock, from the `Date` header of an unauthenticated request.
    ///
    /// `None` when the VTN — or a proxy in front of it — sends no `Date`, which is legal and which
    /// a caller must treat as "unknown" rather than as agreement.
    ///
    /// Exists because every interval in OpenADR is an absolute instant, so a client whose clock is
    /// wrong acts at the wrong time and reports compliance it did not achieve. `Date` is the only
    /// reference the protocol offers, and second precision is enough for the question being asked.
    pub async fn server_time(&self) -> Result<Option<crate::model::Timestamp>, ClientError> {
        let (_, headers, _) = self
            .send_raw(Method::GET, "auth/server", None::<&()>, &[], None, None)
            .await?;
        let Some(date) = headers.get(header::DATE).and_then(|v| v.to_str().ok()) else {
            return Ok(None);
        };
        Ok(parse_http_date(date))
    }

    /// What push transports this VTN offers.
    pub async fn notifiers(&self) -> Result<NotifiersResponse, ClientError> {
        self.request(Method::GET, "notifiers", None::<&()>, &[])
            .await
    }

    /// MQTT topic names for a collection or a scoped path, e.g. `vens/ven-1/events`.
    pub async fn mqtt_topics(&self, path: &str) -> Result<TopicsResponse, ClientError> {
        self.request(
            Method::GET,
            &format!("notifiers/mqtt/topics/{path}"),
            None::<&()>,
            &[],
        )
        .await
    }

    /// A `GET` against an arbitrary path under the base URL, decoded as JSON.
    ///
    /// A path that names another origin is refused: the request carries the token.
    ///
    /// The escape hatch under the typed collections. It exists for the two things a typed API
    /// cannot serve: a VTN extension this crate does not model, and a tool that wants the VTN's
    /// bytes rather than this crate's reading of them — which is what makes `openadr get` usable
    /// for comparing two implementations.
    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &Query,
    ) -> Result<T, ClientError> {
        self.request(Method::GET, path, None::<&()>, &query.pairs)
            .await
    }

    /// Every object of a collection at an arbitrary path, following the VTN's `next` links to the
    /// end `[Def §Pagination]`.
    ///
    /// The end of a collection is the absence of a `Link: rel="next"`, never a short page
    /// `[CL API-15]`: a VTN may serve fewer than asked for. Pages are fetched sequentially, each
    /// from the link the previous one named, resolved against the URL it came with (RFC 8288).
    ///
    /// # Errors
    ///
    /// Besides a failed request, [`ClientError::Decode`] when the walk cannot be completed: a link
    /// that cannot be read, leads to another origin, returns to a page already read, or follows
    /// more than [`MAX_PAGES`] others. A partial collection is never returned as a whole one.
    pub async fn get_all_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &Query,
    ) -> Result<Vec<T>, ClientError> {
        let mut url = self.url_for(path, &query.with_page(0, crate::model::MAX_PAGE_LIMIT))?;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        while seen.insert(url.clone()) {
            if seen.len() > MAX_PAGES {
                return Err(ClientError::Decode(format!(
                    "the collection has more than {MAX_PAGES} pages"
                )));
            }
            let (_, headers, bytes) = self
                .authorized(Method::GET, &url, None::<&()>, None)
                .await?;
            let page: Vec<T> = self.decode(&bytes)?;
            out.extend(page);
            let Some(target) = next_link(&headers)? else {
                return Ok(out);
            };
            let next = url
                .join(&target)
                .map_err(|e| ClientError::Decode(format!("the VTN's next link {target:?}: {e}")))?;
            self.require_own_origin(&next)?;
            url = next;
        }
        Err(ClientError::Decode(format!(
            "the VTN's next links lead back to {url}"
        )))
    }

    /// A `POST`, `PUT` or `DELETE` against an arbitrary path, with an optional JSON body.
    pub async fn send_json<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<T, ClientError> {
        let method = Method::from_bytes(method.as_bytes())
            .map_err(|e| ClientError::Decode(format!("invalid HTTP method: {e}")))?;
        self.request(method, path, body, &[]).await
    }

    /// One HTTP exchange, with nothing interpreted.
    ///
    /// Status, headers and bytes exactly as they arrived — a non-2xx is a *response*, not an error.
    /// Every other method on this client turns a `4xx` into [`ClientError::Api`], which is right for
    /// a program acting on the result and wrong for one *checking* it: a conformance run asserts on
    /// the status, the `problem` body and the headers, and a helpful error type has already thrown
    /// two of the three away.
    ///
    /// Carries the client's token, if it has one. Extra headers are appended verbatim.
    pub async fn exchange(
        &self,
        method: &str,
        path: &str,
        query: &Query,
        body: Option<&serde_json::Value>,
        headers: &[(String, String)],
    ) -> Result<RawResponse, ClientError> {
        let method = Method::from_bytes(method.as_bytes())
            .map_err(|e| ClientError::Decode(format!("invalid HTTP method: {e}")))?;
        let token = self.access_token().await?;

        let url = self.url_for(path, &query.pairs)?;
        let mut request = self.inner.http.request(method, url);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(name.as_str(), value.as_str());
        }
        if let Some(body) = body {
            request = request.json(body);
        }

        let response = request.send().await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = read_body(response).await?;
        Ok(RawResponse {
            status,
            headers,
            body,
        })
    }

    /// A conditional `GET` against an arbitrary path, as JSON.
    ///
    /// `None` when the VTN answers `304`, exactly as [`Collection::list_if_changed`].
    pub async fn list_json_if_changed<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &Query,
        etag: Option<&str>,
    ) -> Result<Option<Tagged<T>>, ClientError> {
        self.request_if_changed(path, &query.pairs, etag).await
    }

    /// Programmes.
    pub fn programs(&self) -> Collection<'_, R, Program, ProgramRequest> {
        Collection::new(self, "programs")
    }

    /// Events.
    pub fn events(&self) -> Collection<'_, R, Event, EventRequest> {
        Collection::new(self, "events")
    }

    /// Reports.
    pub fn reports(&self) -> Collection<'_, R, Report, ReportRequest> {
        Collection::new(self, "reports")
    }

    /// Subscriptions.
    pub fn subscriptions(&self) -> Collection<'_, R, Subscription, SubscriptionRequest> {
        Collection::new(self, "subscriptions")
    }

    /// VENs.
    pub fn vens(&self) -> Collection<'_, R, Ven, VenRequest> {
        Collection::new(self, "vens")
    }

    /// Resources.
    pub fn resources(&self) -> Collection<'_, R, Resource, ResourceRequest> {
        Collection::new(self, "resources")
    }

    /// A bearer token, minted or reused.
    ///
    /// Public because OpenADR itself sends this credential somewhere other than an HTTP header: the
    /// MQTT binding presents the access token as the broker password `[Def §Notifier Constants]`. A caller
    /// doing that gets token caching and renewal for free instead of running a second OAuth2 client
    /// beside this one — and, more to the point, gets the *same* token, so revoking the credential
    /// closes both surfaces at once.
    ///
    /// `None` when the client has neither a pre-shared token nor credentials, which is the
    /// anonymous reader of a public tariff server.
    pub async fn access_token(&self) -> Result<Option<String>, ClientError> {
        // A fixed token wins: it is what the operator explicitly configured.
        if let Some(token) = &self.inner.bearer_token {
            return Ok(Some(token.clone()));
        }
        let Some(credentials) = self.inner.credentials.as_ref() else {
            return Ok(None);
        };
        let mut cached = self.inner.token.lock().await;
        if let Some(token) = cached.as_ref().filter(|t| Instant::now() < t.refresh_at) {
            return Ok(Some(token.value.clone()));
        }
        let token = self.mint(credentials).await?;
        let value = token.value.clone();
        *cached = Some(token);
        Ok(Some(value))
    }

    /// Stop using a token somebody refused. The next request fetches another.
    ///
    /// Does nothing to a token already replaced, or to a pre-shared one: there is no other to get.
    pub async fn discard_token(&self, refused: &str) {
        let mut cached = self.inner.token.lock().await;
        if cached.as_ref().is_some_and(|t| t.value == refused) {
            *cached = None;
        }
    }

    /// Exchange the credentials for a token `[RFC 6749 §4.4]`.
    async fn mint(&self, credentials: &Credentials) -> Result<CachedToken, ClientError> {
        let token_url = match &credentials.token_url {
            Some(pinned) => pinned.clone(),
            None => discovered_token_url(&self.inner.base, &self.auth_server().await?.token_url)?,
        };
        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", credentials.client_id.as_str()),
            ("client_secret", credentials.client_secret.as_str()),
        ];
        if let Some(scopes) = &credentials.scopes {
            form.push(("scope", scopes.as_str()));
        }
        let response = self.inner.http.post(token_url).form(&form).send().await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = read_body(response).await?;
        if !status.is_success() {
            return Err(match serde_json::from_slice(&body) {
                Ok(error) => ClientError::TokenRefused {
                    status,
                    error: Box::new(error),
                },
                Err(_) => api_error(status, &headers, &body),
            });
        }
        let token: ClientCredentialResponse =
            serde_json::from_slice(&body).map_err(|e| ClientError::Auth(e.to_string()))?;
        // Refresh at 90% of the lifetime. Capped at a day: a longer one gains nothing, and a
        // lifetime is a number a server chose.
        let lifetime = token.expires_in.unwrap_or(3600).clamp(1, 24 * 60 * 60);
        Ok(CachedToken {
            value: token.access_token,
            refresh_at: Instant::now()
                + StdDuration::from_secs(lifetime * 9 / 10).max(StdDuration::from_secs(1)),
        })
    }

    /// Issue an authenticated request and decode the response.
    async fn request<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        query: &[(String, String)],
    ) -> Result<T, ClientError> {
        let url = self.url_for(path, query)?;
        let (_, _, bytes) = self.authorized(method, &url, body, None).await?;
        self.decode(&bytes)
    }

    /// Send with the access token. If the VTN refuses the token, fetch another and repeat once: a
    /// `401` means nothing was done `[RFC 9110 §15.5.2]`.
    async fn authorized<B: Serialize>(
        &self,
        method: Method,
        url: &Url,
        body: Option<&B>,
        if_none_match: Option<&str>,
    ) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), ClientError> {
        let token = self.access_token().await?;
        let first = self
            .send_to(
                method.clone(),
                url.clone(),
                body,
                token.clone(),
                if_none_match,
            )
            .await;
        match (first, token) {
            (Err(e), Some(token))
                if e.status() == Some(401) && self.inner.bearer_token.is_none() =>
            {
                self.discard_token(&token).await;
                let token = self.access_token().await?;
                self.send_to(method, url.clone(), body, token, if_none_match)
                    .await
            }
            (result, _) => result,
        }
    }

    /// Decode a response body, running the inbound adapter chain first.
    ///
    /// Every path that turns bytes into a typed value goes through here, including the conditional
    /// reads, which decode bytes of their own. Adapting in only one of them would give a client
    /// speaking to a peer that bends the schema the adapters on `list()` and not on
    /// `list_if_changed()`.
    fn decode<T: DeserializeOwned>(&self, bytes: &[u8]) -> Result<T, ClientError> {
        decode_with(&self.inner.adapters, bytes)
    }

    /// Issue a conditional request, returning `None` when the VTN answers `304`.
    async fn request_if_changed<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(String, String)],
        since: Option<&str>,
    ) -> Result<Option<Tagged<T>>, ClientError> {
        let url = self.url_for(path, query)?;
        let (status, headers, bytes) = self
            .authorized(Method::GET, &url, None::<&()>, since)
            .await?;
        if status == StatusCode::NOT_MODIFIED {
            return Ok(None);
        }
        let etag = headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let more = next_link(&headers)?.is_some();
        let value = self.decode(&bytes)?;
        Ok(Some(Tagged { value, etag, more }))
    }

    /// Issue a request with an explicit (possibly absent) token.
    ///
    /// Kept separate from [`Client::request`] so that token discovery cannot recurse into itself.
    async fn send<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        query: &[(String, String)],
        token: Option<String>,
    ) -> Result<T, ClientError> {
        let (_, _, bytes) = self
            .send_raw(method, path, body, query, token, None)
            .await?;
        self.decode(&bytes)
    }

    /// The transport itself: everything above decodes what this returns.
    async fn send_raw<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        query: &[(String, String)],
        token: Option<String>,
        if_none_match: Option<&str>,
    ) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), ClientError> {
        let url = self.url_for(path, query)?;
        self.send_to(method, url, body, token, if_none_match).await
    }

    /// The endpoint URL for a path relative to the base, with a query.
    fn url_for(&self, path: &str, query: &[(String, String)]) -> Result<Url, ClientError> {
        let mut url = self.inner.base.join(path)?;
        self.require_own_origin(&url)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Refuse a URL that would take the credential to another origin.
    fn require_own_origin(&self, url: &Url) -> Result<(), ClientError> {
        if url.origin() == self.inner.base.origin() {
            return Ok(());
        }
        Err(ClientError::Decode(format!(
            "{url} is at another origin than the VTN; not sending the credential there"
        )))
    }

    /// Send to a resolved URL.
    async fn send_to<B: Serialize>(
        &self,
        method: Method,
        url: Url,
        body: Option<&B>,
        token: Option<String>,
        if_none_match: Option<&str>,
    ) -> Result<(StatusCode, header::HeaderMap, Vec<u8>), ClientError> {
        let mut request = self.inner.http.request(method, url);
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        if let Some(tag) = if_none_match {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        if let Some(body) = body {
            // Serialised here, not by reqwest, so a refused body is `Encode` rather than a
            // transport error. Adapters rewrite through `serde_json::Value`, one extra pass paid
            // only by a client that asked for an adapter.
            let bytes = if self.inner.adapters.is_empty() {
                serde_json::to_vec(body)
            } else {
                serde_json::to_value(body).and_then(|mut json| {
                    self.inner.adapters.outbound(&mut json);
                    serde_json::to_vec(&json)
                })
            }
            .map_err(|e| ClientError::Encode(e.to_string()))?;
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(bytes);
        }

        let response = request.send().await?;
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = read_body(response).await?;

        if status == StatusCode::NOT_MODIFIED {
            return Ok((status, headers, bytes));
        }
        if !status.is_success() {
            return Err(api_error(status, &headers, &bytes));
        }
        Ok((status, headers, bytes))
    }
}

/// The largest response body read: a full page of the largest objects 1.1.0 allows, several times
/// over.
const MAX_BODY: usize = 64 * 1024 * 1024;

/// The most pages one collection walk reads.
pub const MAX_PAGES: usize = 10_000;

/// Decode a body, running a peer's inbound adapters first. See [`Client::decode`].
fn decode_with<T: DeserializeOwned>(
    adapters: &AdapterChain,
    bytes: &[u8],
) -> Result<T, ClientError> {
    if adapters.is_empty() {
        return serde_json::from_slice(bytes).map_err(|e| ClientError::Decode(e.to_string()));
    }
    let mut json: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|e| ClientError::Decode(e.to_string()))?;
    adapters.inbound(&mut json);
    serde_json::from_value(json).map_err(|e| ClientError::Decode(e.to_string()))
}

/// Read a body, refusing one larger than [`MAX_BODY`] while it arrives.
async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, ClientError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(ClientError::Decode(format!(
                "the response is larger than {MAX_BODY} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// `Retry-After` in either of its forms `[RFC 9110 §10.2.3]`. A date is measured from the
/// response's own `Date`, so neither clock has to be right.
fn retry_after(headers: &header::HeaderMap) -> Option<StdDuration> {
    let text = |name| headers.get(name).and_then(|v| v.to_str().ok());
    let value = text(header::RETRY_AFTER)?.trim();
    if let Ok(seconds) = value.parse() {
        return Some(StdDuration::from_secs(seconds));
    }
    let until = parse_http_date(value)?.as_second();
    let now = parse_http_date(text(header::DATE)?)?.as_second();
    Some(StdDuration::from_secs(
        u64::try_from(until - now).unwrap_or(0),
    ))
}

/// A refusal, from its status, headers and body.
fn api_error(status: StatusCode, headers: &header::HeaderMap, bytes: &[u8]) -> ClientError {
    // Every error carries a problem body; fall back to a synthetic one if this peer does not.
    let problem = serde_json::from_slice::<Problem>(bytes).unwrap_or_else(|_| {
        Problem::new(
            status.as_u16(),
            "unexpected",
            status.canonical_reason().unwrap_or("Error"),
        )
        .with_detail(String::from_utf8_lossy(bytes).to_string())
    });
    ClientError::Api {
        status,
        problem: Box::new(problem),
        retry_after: retry_after(headers),
    }
}

/// The target of the `rel="next"` link in a `Link` header `[RFC 8288 §3]`, unresolved.
///
/// An unreadable header is an error rather than "no next page", which would pass one page off as
/// the whole collection.
pub(crate) fn next_link(headers: &header::HeaderMap) -> Result<Option<String>, ClientError> {
    for value in headers.get_all(header::LINK) {
        let unreadable = || ClientError::Decode(format!("unreadable Link header: {value:?}"));
        let mut rest = value.to_str().map_err(|_| unreadable())?.trim_start();
        while !rest.is_empty() {
            // The target ends at `>`: a comma or semicolon before it is part of the URL.
            let (target, after) = rest
                .strip_prefix('<')
                .and_then(|r| r.split_once('>'))
                .ok_or_else(unreadable)?;
            let (params, after) = after.split_at(link_end(after));
            if link_params(params).any(is_rel_next) {
                return Ok(Some(target.to_string()));
            }
            rest = after.trim_start_matches([',', ' ', '\t']);
        }
    }
    Ok(None)
}

/// Where a link's parameters end: the first comma outside quotes.
fn link_end(params: &str) -> usize {
    let mut quoted = false;
    params
        .find(|c| {
            quoted ^= c == '"';
            c == ',' && !quoted
        })
        .unwrap_or(params.len())
}

fn link_params(params: &str) -> impl Iterator<Item = &str> {
    let mut quoted = false;
    params.split(move |c| {
        quoted ^= c == '"';
        c == ';' && !quoted
    })
}

fn is_rel_next(param: &str) -> bool {
    param.split_once('=').is_some_and(|(name, value)| {
        name.trim().eq_ignore_ascii_case("rel")
            && value
                .trim()
                .trim_matches('"')
                .split_ascii_whitespace()
                .any(|rel| rel.eq_ignore_ascii_case("next"))
    })
}

/// Parse an RFC 9110 `Date` header — `Sun, 06 Nov 1994 08:49:37 GMT`.
///
/// Hand-written because `jiff` parses RFC 2822 and RFC 3339 and this is neither: it is IMF-fixdate,
/// which is RFC 2822 with a fixed field order and `GMT` where an offset belongs. Swapping `GMT`
/// for `+0000` makes it the former, which is one substitution against a dependency.
fn parse_http_date(value: &str) -> Option<crate::model::Timestamp> {
    let trimmed = value.trim();
    let rfc2822 = trimmed
        .strip_suffix("GMT")
        .map(|head| format!("{head}+0000"));
    let candidate = rfc2822.as_deref().unwrap_or(trimmed);
    jiff::fmt::rfc2822::parse(candidate)
        .ok()
        .map(|zoned| crate::model::Timestamp(zoned.timestamp()))
}

/// One HTTP response, uninterpreted. See [`Client::exchange`].
#[derive(Debug, Clone)]
pub struct RawResponse {
    /// The status, whatever it was.
    pub status: StatusCode,
    /// Every response header.
    pub headers: header::HeaderMap,
    /// The body bytes, possibly empty.
    pub body: Vec<u8>,
}

impl RawResponse {
    /// The body as JSON, or `None` if it is empty or not JSON.
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The body as a `problem`, or `None` if it is not one.
    pub fn problem(&self) -> Option<Problem> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The target of the `rel="next"` link, unresolved. [`Client::get_all_json`] follows them all.
    ///
    /// # Errors
    ///
    /// When the `Link` header cannot be read.
    pub fn next_link(&self) -> Result<Option<String>, ClientError> {
        next_link(&self.headers)
    }

    /// One header, as a string.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// Whether the response carries a `problem+json` content type.
    pub fn is_problem_json(&self) -> bool {
        self.header("content-type")
            .is_some_and(|v| v.starts_with("application/problem+json"))
    }
}

/// A representation and the tag that identifies it.
///
/// OpenADR has no delta sync: a client that wants to know whether anything changed re-reads the
/// collection, and every deployment does exactly that on a timer. Keeping the tag turns the next
/// poll into a `304` with no body — see [`Collection::list_if_changed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tagged<T> {
    /// The decoded body.
    pub value: T,
    /// The `ETag` the VTN returned. Hand it back on the next read.
    ///
    /// `None` from a VTN that does not implement caching, in which case every read returns a body.
    pub etag: Option<String>,
    /// Whether the VTN linked a next page `[CL API-16]`.
    ///
    /// A collection read is one page; `true` says the value is not the whole collection, which a
    /// reader cannot otherwise tell from a VTN that pages smaller than it asked for.
    pub more: bool,
}

/// Filters shared by every list endpoint.
#[derive(Debug, Clone, Default)]
pub struct Query {
    pairs: Vec<(String, String)>,
}

impl Query {
    /// An empty query.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a target. Repeat for several.
    pub fn target(mut self, target: &Target) -> Self {
        self.pairs.push(("targets".into(), target.to_string()));
        self
    }

    /// Add several targets.
    pub fn targets(mut self, targets: &[Target]) -> Self {
        for t in targets {
            self.pairs.push(("targets".into(), t.to_string()));
        }
        self
    }

    /// Restrict to one programme.
    pub fn program(mut self, id: &ObjectId) -> Self {
        self.pairs.push(("programID".into(), id.to_string()));
        self
    }

    /// Restrict to one event, for `GET /reports`.
    pub fn event(mut self, id: &ObjectId) -> Self {
        self.pairs.push(("eventID".into(), id.to_string()));
        self
    }

    /// Restrict to one VEN, for `GET /resources`.
    pub fn ven(mut self, id: &ObjectId) -> Self {
        self.pairs.push(("venID".into(), id.to_string()));
        self
    }

    /// Look a programme up by name.
    ///
    /// Not declared by `openadr3.yaml`. Finding one tariff among hundreds otherwise means paging
    /// the whole collection, so this crate's VTN accepts it; another VTN may not, and answers as it
    /// would to any unknown query parameter.
    pub fn program_name(mut self, name: &crate::model::ProgramName) -> Self {
        self.pairs.push(("programName".into(), name.to_string()));
        self
    }

    /// Look a VEN up by name.
    pub fn ven_name(mut self, name: &crate::model::VenName) -> Self {
        self.pairs.push(("venName".into(), name.to_string()));
        self
    }

    /// Look a resource up by name, within its VEN.
    pub fn resource_name(mut self, name: &crate::model::ResourceName) -> Self {
        self.pairs.push(("resourceName".into(), name.to_string()));
        self
    }

    /// Restrict to one reporting or subscribing client.
    pub fn client_name(mut self, name: &crate::model::ClientName) -> Self {
        self.pairs.push(("clientName".into(), name.to_string()));
        self
    }

    /// Restrict subscriptions to those watching an object type.
    pub fn watching(mut self, object: crate::model::ObjectType) -> Self {
        self.pairs
            .push(("objects".into(), object.as_str().to_string()));
        self
    }

    /// Drop events whose intervals have elapsed.
    pub fn active(mut self, active: bool) -> Self {
        self.pairs.push(("active".into(), active.to_string()));
        self
    }

    /// Skip records, for pagination.
    pub fn skip(mut self, skip: usize) -> Self {
        self.pairs.push(("skip".into(), skip.to_string()));
        self
    }

    /// Limit the page size, capped by the schema at
    /// [`MAX_PAGE_LIMIT`](crate::model::MAX_PAGE_LIMIT).
    ///
    /// Worth setting even when the default would do: the schema gives `limit` a *maximum* and no
    /// *default*, so a VTN sent no `limit` may answer with a page of any size. A caller that infers
    /// "that was the whole collection" from a page shorter than 50 is reading its own assumption
    /// rather than the VTN's answer.
    pub fn limit(mut self, limit: usize) -> Self {
        self.pairs.push(("limit".into(), limit.to_string()));
        self
    }

    /// An arbitrary parameter, for VTN extensions such as `programName`.
    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.pairs.push((key.into(), value.into()));
        self
    }

    /// The parameters as they will be sent.
    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// The first value for a key.
    pub fn value(&self, key: &str) -> Option<String> {
        self.pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }

    /// Drop every occurrence of a key.
    pub fn without(mut self, key: &str) -> Self {
        self.pairs.retain(|(k, _)| k != key);
        self
    }

    fn with_page(&self, skip: usize, limit: usize) -> Vec<(String, String)> {
        let mut pairs: Vec<(String, String)> = self
            .pairs
            .iter()
            .filter(|(k, _)| k != "skip" && k != "limit")
            .cloned()
            .collect();
        pairs.push(("skip".into(), skip.to_string()));
        pairs.push(("limit".into(), limit.to_string()));
        pairs
    }
}

/// Typed access to one collection.
#[derive(Debug)]
pub struct Collection<'c, R, T, Q> {
    client: &'c Client<R>,
    path: &'static str,
    _types: PhantomData<(T, Q)>,
}

impl<'c, R: Role, T: DeserializeOwned, Q: Serialize> Collection<'c, R, T, Q> {
    fn new(client: &'c Client<R>, path: &'static str) -> Self {
        Self {
            client,
            path,
            _types: PhantomData,
        }
    }

    /// One page of objects.
    pub async fn list(&self) -> Result<Vec<T>, ClientError> {
        self.list_with(&Query::new()).await
    }

    /// One page, filtered.
    pub async fn list_with(&self, query: &Query) -> Result<Vec<T>, ClientError> {
        self.client
            .request(Method::GET, self.path, None::<&()>, &query.pairs)
            .await
    }

    /// Every matching object, following the VTN's `next` links to the end `[Def §Pagination]`.
    ///
    /// See [`Client::get_all_json`], which this is with the collection's type.
    pub async fn list_all(&self, query: &Query) -> Result<Vec<T>, ClientError> {
        self.client.get_all_json(self.path, query).await
    }

    /// One page, or `None` if nothing has changed since `etag`.
    ///
    /// The counterpart of the VTN's `ETag`: pass the tag from the previous read and a poll that
    /// finds nothing new costs a `304` with no body rather than the whole collection again. OpenADR
    /// has no delta sync, so for a client that polls this is the difference between a kilobyte and
    /// a megabyte per cycle.
    ///
    /// A VTN with caching switched off never answers `304`, so this simply always returns the page.
    pub async fn list_if_changed(
        &self,
        query: &Query,
        etag: Option<&str>,
    ) -> Result<Option<Tagged<Vec<T>>>, ClientError> {
        self.client
            .request_if_changed(self.path, &query.pairs, etag)
            .await
    }

    /// One object, or `None` if it has not changed since `etag`.
    pub async fn get_if_changed(
        &self,
        id: &ObjectId,
        etag: Option<&str>,
    ) -> Result<Option<Tagged<T>>, ClientError> {
        self.client
            .request_if_changed(&format!("{}/{id}", self.path), &[], etag)
            .await
    }

    /// Fetch one object.
    pub async fn get(&self, id: &ObjectId) -> Result<T, ClientError> {
        self.client
            .request(
                Method::GET,
                &format!("{}/{id}", self.path),
                None::<&()>,
                &[],
            )
            .await
    }

    /// Fetch one object, or `None` if the VTN says it does not exist.
    ///
    /// A targeted object the caller may not see also reads as absent, which is deliberate.
    pub async fn try_get(&self, id: &ObjectId) -> Result<Option<T>, ClientError> {
        match self.get(id).await {
            Ok(v) => Ok(Some(v)),
            Err(ClientError::Api { status, .. }) if status == StatusCode::NOT_FOUND => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Writes that both roles may perform.
impl<R: Role, T: DeserializeOwned, Q: Serialize> Collection<'_, R, T, Q> {
    async fn create_inner(&self, request: &Q) -> Result<T, ClientError> {
        self.client
            .request(Method::POST, self.path, Some(request), &[])
            .await
    }

    async fn update_inner(&self, id: &ObjectId, request: &Q) -> Result<T, ClientError> {
        self.client
            .request(
                Method::PUT,
                &format!("{}/{id}", self.path),
                Some(request),
                &[],
            )
            .await
    }

    async fn delete_inner(&self, id: &ObjectId) -> Result<T, ClientError> {
        self.client
            .request(
                Method::DELETE,
                &format!("{}/{id}", self.path),
                None::<&()>,
                &[],
            )
            .await
    }
}

/// Programmes and events are business logic's to write.
macro_rules! bl_writes {
    ($t:ty, $q:ty) => {
        impl Collection<'_, BusinessLogic, $t, $q> {
            /// Create.
            pub async fn create(&self, request: &$q) -> Result<$t, ClientError> {
                self.create_inner(request).await
            }
            /// Replace.
            pub async fn update(&self, id: &ObjectId, request: &$q) -> Result<$t, ClientError> {
                self.update_inner(id, request).await
            }
            /// Delete.
            pub async fn delete(&self, id: &ObjectId) -> Result<$t, ClientError> {
                self.delete_inner(id).await
            }
        }
    };
}

bl_writes!(Program, ProgramRequest);
bl_writes!(Event, EventRequest);

/// Reports are the VEN's to write.
macro_rules! ven_writes {
    ($t:ty, $q:ty) => {
        impl Collection<'_, VirtualEndNode, $t, $q> {
            /// Create.
            pub async fn create(&self, request: &$q) -> Result<$t, ClientError> {
                self.create_inner(request).await
            }
            /// Replace.
            pub async fn update(&self, id: &ObjectId, request: &$q) -> Result<$t, ClientError> {
                self.update_inner(id, request).await
            }
            /// Delete.
            pub async fn delete(&self, id: &ObjectId) -> Result<$t, ClientError> {
                self.delete_inner(id).await
            }
        }
    };
}

ven_writes!(Report, ReportRequest);

/// Subscriptions, VENs and resources are writable by both roles: "VENs and BL can write to
/// subscriptions" `[API write_subscriptions]`.
macro_rules! both_writes {
    ($t:ty, $q:ty) => {
        impl<R: Role> Collection<'_, R, $t, $q> {
            /// Create.
            pub async fn create(&self, request: &$q) -> Result<$t, ClientError> {
                self.create_inner(request).await
            }
            /// Replace.
            pub async fn update(&self, id: &ObjectId, request: &$q) -> Result<$t, ClientError> {
                self.update_inner(id, request).await
            }
            /// Delete.
            pub async fn delete(&self, id: &ObjectId) -> Result<$t, ClientError> {
                self.delete_inner(id).await
            }
        }
    };
}

both_writes!(Subscription, SubscriptionRequest);
both_writes!(Ven, VenRequest);
both_writes!(Resource, ResourceRequest);

/// Business logic may also delete reports, which is how orphaned data is cleaned up.
impl Collection<'_, BusinessLogic, Report, ReportRequest> {
    /// Delete a report.
    pub async fn delete(&self, id: &ObjectId) -> Result<Report, ClientError> {
        self.delete_inner(id).await
    }
}

/// The token server a VTN names. An encrypted VTN may not send the client secret out unencrypted.
fn discovered_token_url(vtn: &Url, named: &str) -> Result<Url, ClientError> {
    let url = Url::parse(named)?;
    if vtn.scheme() == "https" && url.scheme() != "https" {
        return Err(ClientError::Auth(format!(
            "the VTN is reached over https but names an unencrypted token server ({}); not \
             sending the client secret there. If that is intended, name it with \
             Credentials::with_token_url",
            url.origin().ascii_serialization()
        )));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encrypted_vtn_cannot_name_an_unencrypted_token_server() {
        let vtn = |scheme| Url::parse(&format!("{scheme}://vtn.example.com/")).unwrap();
        let named = "http://id.example.com/token";
        let refused = discovered_token_url(&vtn("https"), named).unwrap_err();
        assert!(
            refused.to_string().contains("http://id.example.com"),
            "{refused}"
        );
        assert!(discovered_token_url(&vtn("http"), named).is_ok());
        assert!(discovered_token_url(&vtn("https"), "https://id.example.com/token").is_ok());
    }

    #[test]
    fn debug_output_omits_credentials_and_cached_tokens() {
        // 032-tls-provider/SR-002
        let builder = Client::<VirtualEndNode>::builder("https://vtn.invalid/path-secret/")
            .unwrap()
            .bearer_token("bearer-secret")
            .credentials(Credentials::new("id", "client-secret"));
        let before = format!("{builder:?}");
        let client = builder.build().unwrap();
        *client.inner.token.try_lock().unwrap() = Some(CachedToken {
            value: "cache-secret".into(),
            refresh_at: Instant::now(),
        });
        for output in [before, format!("{client:?}")] {
            assert!(output.contains("vtn.invalid"));
            assert!(!output.contains("secret"));
        }
    }

    #[tokio::test]
    async fn a_body_json_cannot_carry_is_refused_before_sending() {
        // Port 9 on a reserved name: an `Encode` error proves no connection was attempted.
        let client = Client::<BusinessLogic>::builder("http://vtn.invalid:9/")
            .unwrap()
            .build()
            .unwrap();
        let cap = crate::model::Decimal::new(9_007_199_254_740_993, 3);
        let event = EventRequest::new("p1".parse().unwrap()).with_intervals(vec![
            crate::model::Interval::new(
                0,
                vec![crate::model::ValuesMap::single(
                    "IMPORT_CAPACITY_LIMIT".parse().unwrap(),
                    cap,
                )],
            ),
        ]);
        let err = client.events().create(&event).await.unwrap_err();
        assert!(
            matches!(err, ClientError::Encode(ref m) if m.contains("9007199254740.993")),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_sub_second_start_is_refused_before_sending() {
        // Sent floored, a cap built for 16:00:00.5 would start half a second early.
        let client = Client::<BusinessLogic>::builder("http://vtn.invalid:9/")
            .unwrap()
            .build()
            .unwrap();
        let start: crate::model::Timestamp = "2026-01-01T16:00:00Z".parse().unwrap();
        let start = start
            .checked_add(core::time::Duration::from_millis(500))
            .unwrap();
        let event = EventRequest::new("p1".parse().unwrap()).with_interval_period(
            crate::model::IntervalPeriod::new(
                crate::model::StartTime::At(start),
                "PT1H".parse().unwrap(),
            ),
        );
        let err = client.events().create(&event).await.unwrap_err();
        assert!(
            matches!(err, ClientError::Encode(ref m)
                if m.contains("2026-01-01T16:00:00.5Z") && m.contains("floor_second")),
            "{err}"
        );
    }

    #[test]
    fn a_missing_trailing_slash_does_not_eat_the_base_path() {
        // `Url::join` replaces the last segment when the base has no trailing slash, which silently
        // turns `/openadr3/1.1.0` into nothing. This is a real and easily-missed footgun.
        let client = Client::<BusinessLogic>::builder("https://vtn.example.com/openadr3/1.1.0")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            client.base_url().join("programs").unwrap().as_str(),
            "https://vtn.example.com/openadr3/1.1.0/programs"
        );
    }

    #[test]
    fn a_trailing_slash_is_left_alone() {
        let client = Client::<BusinessLogic>::builder("https://vtn.example.com/openadr3/1.1.0/")
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(
            client.base_url().join("events").unwrap().as_str(),
            "https://vtn.example.com/openadr3/1.1.0/events"
        );
    }

    #[test]
    fn queries_accumulate_repeated_targets() {
        let q = Query::new()
            .target(&Target::new("group1").unwrap())
            .target(&Target::new("group2").unwrap())
            .active(true);
        assert_eq!(q.pairs.len(), 3);
        assert_eq!(q.pairs.iter().filter(|(k, _)| k == "targets").count(), 2);
    }

    #[test]
    fn paging_replaces_rather_than_appends_bounds() {
        let q = Query::new().limit(10).skip(0);
        let paged = q.with_page(50, 50);
        assert_eq!(paged.iter().filter(|(k, _)| k == "limit").count(), 1);
        assert_eq!(paged.iter().find(|(k, _)| k == "skip").unwrap().1, "50");
    }

    #[test]
    fn credentials_never_print_their_secret() {
        let c = Credentials::new("id", "hunter2");
        let rendered = format!("{c:?}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(rendered.contains("id"));
    }
}
