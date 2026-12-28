//! `openadr vtn`: a VTN from the command line.
//!
//! An option is one field in one of the structs below, with its help text, and one line where it
//! takes effect. What depends on another option says so with `requires`, so the parser refuses it
//! alone instead of ignoring it.

use std::sync::Arc;
use std::time::Duration;

use clap::{ArgGroup, Args};
use openadr::discovery::Advertisement;
use openadr::model::ClientId;
use openadr::schema::Policy;
use openadr::vtn::api::broker::CallbackSecret;
use openadr::vtn::auth::{
    AnonymousAuth, Authenticator, InternalAuth, JwtAuthenticator, JwtConfig, Scope, Scopes,
    StaticTokenAuth,
};
use openadr::vtn::notify::{
    CallbackPolicy, MqttConfig, MqttNotifier, Notifiers, WebhookConfig, WebhookNotifier,
};
use openadr::vtn::store::{
    BreakerPolicy, MemoryStorage, PostgresStorage, SharedStorage, SqliteStorage,
};
use openadr::vtn::tls::TlsConfig;
use openadr::vtn::{Vtn, VtnConfig, WebSocketPolicy};

use super::args::{Listen, Result, duration, env, some_duration, usage};

/// Run a Virtual Top Node.
///
/// For a first look use `openadr dev`, which adds clients and data.
#[derive(Debug, Args)]
#[command(after_help = "\
Reports are kept for good unless --report-retention deletes them; GET /metrics shows how many
there are. Subscribers' bearer tokens are stored as given unless a storage key seals them.

  export OPENADR_VTN_STORAGE_KEY=\"$(openssl rand -hex 32)\"   # keep it: it opens the database
  openadr vtn --database ./openadr.sqlite \\
      --client-hashed \"bl-1:$(openadr hash-secret \"$SECRET\"):bl\"

A secret on the command line can be read by every user of this host. The options that take one
name the environment variable that keeps it out of the process table; the option wins.

https://hupe1980.github.io/openadr/docs/cli/ describes every option.")]
pub struct VtnArgs {
    /// Address and port to listen on
    #[arg(long, value_name = "HOST:PORT", default_value = "0.0.0.0:3000")]
    listen: Listen,

    /// How clients reach this VTN, for /auth/server [default: the --listen address]
    #[arg(long, value_name = "URL")]
    public_url: Option<String>,

    #[command(flatten)]
    auth: AuthArgs,

    #[command(flatten)]
    tls: TlsArgs,

    #[command(flatten)]
    server: ServerArgs,
}

/// Who may call. One of the three ways; without any, everybody may read public objects.
#[derive(Debug, Default, Args)]
#[command(
    next_help_heading = "Authentication (one way)",
    group = ArgGroup::new("registered").args(["client", "client_hashed"]).multiple(true),
    group = ArgGroup::new("tokens").args(["bl_token", "ven_token"]).multiple(true)
        .conflicts_with_all(["registered", "jwks_url"]),
    group = ArgGroup::new("delegated").args(["jwks_url"]).conflicts_with("registered"),
)]
pub struct AuthArgs {
    /// Register a client of this VTN's own token endpoint; ROLE is `bl` or `ven`. Repeatable
    #[arg(long, value_name = "ID:SECRET:ROLE")]
    client: Vec<String>,

    /// The same with the output of `openadr hash-secret`, which keeps the secret out of the
    /// process table. Repeatable
    #[arg(long, value_name = "ID:HASH:ROLE")]
    client_hashed: Vec<String>,

    /// Sign issued tokens with this key, so that they survive a restart and other instances
    /// accept them [env: OPENADR_VTN_TOKEN_KEY] [default: a new random key]
    #[arg(long, value_name = "SECRET", requires = "registered")]
    token_key: Option<String>,

    /// Lifetime of an issued token
    #[arg(long, value_name = "FOR", requires = "registered", value_parser = some_duration)]
    token_ttl: Option<Duration>,

    /// Accept tokens signed by a key in this JSON Web Key Set
    #[arg(long, value_name = "URL")]
    jwks_url: Option<String>,

    /// Require this `iss` claim
    #[arg(long, value_name = "ISS", requires = "jwks_url")]
    issuer: Option<String>,

    /// Require this `aud` claim. Repeatable
    #[arg(long, value_name = "AUD", requires = "jwks_url")]
    audience: Vec<String>,

    /// The token endpoint /auth/server names [default: this VTN's own]
    #[arg(long, value_name = "URL")]
    token_url: Option<String>,

    /// Accept this fixed token as business logic, for development
    #[arg(long, value_name = "TOKEN")]
    bl_token: Option<String>,

    /// Accept this fixed token as a VEN, for development
    #[arg(long, value_name = "TOKEN")]
    ven_token: Option<String>,

    /// Let callers without a token read public objects
    #[arg(long, conflicts_with = "jwks_url")]
    anonymous: bool,
}

#[derive(Debug, Default, Args)]
#[command(next_help_heading = "TLS")]
pub struct TlsArgs {
    /// Serve HTTPS with this certificate chain
    #[arg(long, value_name = "PEM", requires = "tls_key")]
    tls_cert: Option<String>,

    /// The private key of --tls-cert (PKCS#8, PKCS#1 or SEC1)
    #[arg(long, value_name = "PEM", requires = "tls_cert")]
    tls_key: Option<String>,

    /// Refuse connections without a client certificate of this CA. It does not say who the caller
    /// is; the token does
    #[arg(long, value_name = "PEM", requires = "tls_cert")]
    tls_client_ca: Option<String>,

    /// Accept connections without a client certificate too, during a migration
    #[arg(long, requires = "tls_client_ca")]
    tls_client_optional: bool,
}

impl TlsArgs {
    fn load(&self) -> Result<Option<TlsConfig>> {
        let (Some(cert), Some(key)) = (&self.tls_cert, &self.tls_key) else {
            return Ok(None);
        };
        let mut tls = TlsConfig::from_pem_files(cert, key)?;
        if let Some(ca) = &self.tls_client_ca {
            tls = tls.with_client_ca_file(ca)?;
        }
        if self.tls_client_optional {
            tls = tls.allowing_anonymous_clients();
        }
        Ok(Some(tls))
    }
}

/// What `vtn` and `dev` share: everything but who may call and where to listen.
#[derive(Debug, Args)]
#[command(next_help_heading = "Serving")]
pub struct ServerArgs {
    /// Path the API is served under
    #[arg(long, value_name = "PATH", default_value = openadr::DEFAULT_BASE_PATH)]
    pub base_path: String,

    /// What to do with a payload that breaks the enumerations: off, warn or strict
    #[arg(long, value_name = "MODE", default_value = "warn", value_parser = str::parse::<Policy>)]
    payload_validation: Policy,

    /// Send no ETag and ignore If-None-Match
    #[arg(long)]
    no_cache: bool,

    /// Serve a read-only page about the VTN's contents at /_inspect; loopback only
    #[arg(long)]
    pub inspector: bool,

    /// Say that data in memory, or an inspector, on a public address is what you want
    #[arg(long)]
    pub ephemeral: bool,

    #[command(flatten)]
    pub storage: StorageArgs,

    #[command(flatten)]
    pub webhook: WebhookArgs,

    #[command(flatten)]
    pub websocket: WebSocketArgs,

    #[command(flatten)]
    mqtt: MqttArgs,

    #[command(flatten)]
    mdns: MdnsArgs,
}

#[derive(Debug, Args)]
#[command(next_help_heading = "Storage")]
pub struct StorageArgs {
    /// A SQLite file or a postgres:// URL [env: OPENADR_VTN_DATABASE] [default: in memory]
    #[arg(long, value_name = "PATH|URL")]
    pub database: Option<String>,

    /// Seal subscribers' bearer tokens with this 32-byte AES key, in hex or base64. Without the
    /// key they cannot be read again. Repeat it to change keys: the first seals, all of them open
    /// [env: OPENADR_VTN_STORAGE_KEY, several separated by commas]
    #[arg(long, value_name = "KEY")]
    storage_key: Vec<String>,

    /// Delete reports older than this [default: keep them]
    #[arg(long, value_name = "FOR", value_parser = some_duration)]
    report_retention: Option<Duration>,
}

#[derive(Debug, Args)]
#[command(next_help_heading = "Webhooks")]
pub struct WebhookArgs {
    /// Refuse webhook subscriptions. The specification requires every VTN to support them
    #[arg(long)]
    no_webhooks: bool,

    /// Sign each delivery with this HMAC key [env: OPENADR_VTN_WEBHOOK_KEY]
    #[arg(long, value_name = "SECRET", conflicts_with = "no_webhooks")]
    pub webhook_key: Option<String>,

    /// Accept callbacks on private addresses and plain http, for local development. Any subscriber
    /// can then make this VTN call into its own network
    #[arg(long, conflicts_with = "no_webhooks")]
    webhook_allow_private: bool,

    /// Cut a subscriber off after this many notifications given up in a row; 0 never does
    #[arg(long, value_name = "N", default_value_t = 3)]
    breaker_threshold: u32,

    /// How long a subscriber stays cut off before one delivery is tried
    #[arg(long, value_name = "FOR", default_value = "15m", value_parser = duration)]
    breaker_cooldown: Duration,
}

#[derive(Debug, Args)]
#[command(next_help_heading = "WebSocket")]
pub struct WebSocketArgs {
    /// Serve notifications over WebSocket at /notifiers/ws
    #[arg(long)]
    pub websocket: bool,

    /// Accept WebSockets that did not arrive over --tls-cert: behind a proxy that ends TLS, or on
    /// loopback
    #[arg(long, requires = "websocket")]
    pub websocket_without_tls: bool,
}

#[derive(Debug, Args)]
#[command(next_help_heading = "MQTT")]
pub struct MqttArgs {
    /// Publish notifications to this broker, mqtt://host:1883 or mqtts://host:8883
    #[arg(long, value_name = "URL")]
    mqtt_broker: Option<String>,

    /// The broker URL clients are told [default: --mqtt-broker]
    #[arg(long, value_name = "URL", requires = "mqtt_broker")]
    mqtt_advertise: Option<String>,

    /// The user name this VTN connects with
    #[arg(long, value_name = "NAME", requires = "mqtt_broker")]
    mqtt_username: Option<String>,

    /// The password this VTN connects with [env: OPENADR_VTN_MQTT_PASSWORD]
    #[arg(long, value_name = "SECRET", requires = "mqtt_username")]
    mqtt_password: Option<String>,

    /// Prefix of every topic [default: openadr3/<specification version>]
    #[arg(long, value_name = "PREFIX", requires = "mqtt_broker")]
    mqtt_topic_prefix: Option<String>,

    /// Publish with the retain flag
    #[arg(long, requires = "mqtt_broker")]
    mqtt_retain: bool,

    /// Take reports that VENs publish on their upload topics
    #[arg(long, requires = "mqtt_broker")]
    mqtt_uploads: bool,

    /// Answer the broker's authorization callbacks when it presents this secret of 16 or more
    /// letters and digits. Without it the broker must confine each VEN by other means
    /// [env: OPENADR_VTN_MQTT_CALLBACK_SECRET]
    #[arg(long, value_name = "SECRET", requires = "mqtt_broker", value_parser = callback_secret)]
    mqtt_callback_secret: Option<CallbackSecret>,

    /// Let this clientID subscribe to every topic under the prefix, through the callbacks.
    /// Repeatable
    #[arg(long, value_name = "ID", requires = "mqtt_broker")]
    mqtt_bl_client: Vec<ClientId>,

    /// The clientID this VTN itself connects as, when the broker asks the callbacks about it like
    /// about any client. Without it the broker refuses the VTN
    #[arg(long, value_name = "ID", requires = "mqtt_broker")]
    mqtt_publisher_client: Option<ClientId>,
}

/// Any of these turns the advertisement on.
#[derive(Debug, Args)]
#[command(next_help_heading = "Local discovery")]
pub struct MdnsArgs {
    /// Advertise this VTN on the local network as _openadr3._tcp
    #[arg(long)]
    mdns: bool,

    /// Name of the advertised instance [default: openadr-vtn]
    #[arg(long, value_name = "NAME")]
    mdns_name: Option<String>,

    /// The .local host name to announce [default: <NAME>.local]
    #[arg(long, value_name = "HOST")]
    mdns_host: Option<String>,

    /// A programName for local VENs to follow. Repeatable
    #[arg(long, value_name = "NAME")]
    mdns_program: Vec<String>,
}

/// A VTN ready to be served.
pub struct Setup {
    pub listen: Listen,
    /// Bound to `listen` already: a taken port is known before anything is opened, written or
    /// printed, and nobody can take it in between.
    pub listener: std::net::TcpListener,
    pub authenticator: Arc<dyn Authenticator>,
    /// For the mDNS record: whether a client needs a token at all.
    pub requires_auth: bool,
    pub tls: Option<TlsConfig>,
    pub server: ServerArgs,
}

/// Start logging. `RUST_LOG` overrides `default`.
pub fn log(default: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env();
    tracing_subscriber::fmt()
        .with_env_filter(filter.unwrap_or_else(|_| default.into()))
        .init();
}

pub fn run(mut args: VtnArgs) -> Result {
    log("openadr=info,warn");
    args.server.read_environment()?;
    args.server.check(&args.listen)?;
    args.auth.check()?;
    let tls = args.tls.load()?;
    let (listen, listener) = args.listen.bind()?;
    let scheme = if tls.is_some() { "https" } else { "http" };
    let public = args
        .public_url
        .unwrap_or_else(|| format!("{scheme}://{}", listen.reachable()));
    let own_tokens = format!(
        "{}{}/auth/token",
        public.trim_end_matches('/'),
        args.server.base_path
    );
    let requires_auth = args.auth.requires_token();
    let setup = Setup {
        authenticator: args.auth.authenticator(own_tokens)?,
        requires_auth,
        listen,
        listener,
        tls,
        server: args.server,
    };
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(setup))
}

/// Serve until the process is told to stop.
pub async fn serve(setup: Setup) -> Result {
    let Setup {
        listen,
        listener,
        authenticator,
        requires_auth,
        tls,
        server,
    } = setup;
    let callbacks = server.webhook.callback_policy();
    let mut config = VtnConfig {
        base_path: server.base_path.clone(),
        payload_policy: server.payload_validation,
        http_caching: !server.no_cache,
        inspector: server.inspector,
        callback_policy: callbacks.clone(),
        websocket: server.websocket.policy(tls.is_some()),
        ..Default::default()
    };
    config.retention.reports = server.storage.report_retention;
    config.dispatch.breaker = server.webhook.breaker();
    server.mqtt.configure(&mut config);

    let mut notifiers = Notifiers::new();
    if let Some(webhooks) = server.webhook.notifier(callbacks)? {
        notifiers = notifiers.with(webhooks);
    }
    let mut builder = Vtn::builder()
        .storage(server.storage.open().await?)
        .authenticator(authenticator)
        .config(config);
    if let Some(mqtt) = server.mqtt.connection() {
        if server.mqtt.mqtt_uploads {
            // The same identity: only the publisher may read the upload topics.
            builder = builder.mqtt_uploads(mqtt.clone());
        }
        tracing::info!(broker = %mqtt.url, "MQTT delivery enabled");
        notifiers = notifiers.with(MqttNotifier::connect(mqtt)?);
    }
    if !notifiers.is_empty() {
        builder = builder.notifier(notifiers.shared());
    }
    let vtn = builder.build();

    // Held while serving; dropping it withdraws the record.
    let _advertisement =
        server
            .mdns
            .advertise(&listen, &server.base_path, requires_auth, tls.is_some())?;

    let listener = tokio::net::TcpListener::from_std(listener)?;
    let served = match tls {
        Some(tls) => vtn.serve_tls_on(listener, tls.server_config()?).await,
        None => vtn.serve_on(listener).await,
    };
    served.map_err(|e| format!("serving on {listen}: {e}").into())
}

impl AuthArgs {
    /// Whether a caller needs a token at all.
    fn requires_token(&self) -> bool {
        !self.client.is_empty()
            || !self.client_hashed.is_empty()
            || self.jwks_url.is_some()
            || self.bl_token.is_some()
            || self.ven_token.is_some()
    }

    fn check(&self) -> Result {
        for spec in &self.client {
            registration("--client", spec)?;
        }
        for spec in &self.client_hashed {
            registration("--client-hashed", spec)?;
        }
        Ok(())
    }

    fn authenticator(self, own_tokens: String) -> Result<Arc<dyn Authenticator>> {
        let requires_token = self.requires_token();
        let token_url = self.token_url.unwrap_or(own_tokens);
        if let Some(jwks_url) = self.jwks_url {
            let mut config = JwtConfig::new(jwks_url, token_url);
            if let Some(issuer) = self.issuer {
                config = config.with_issuer(issuer);
            }
            if self.audience.is_empty() {
                tracing::warn!(
                    "no --audience: a token this authorization server issued for any application \
                     is accepted here"
                );
            } else {
                config = config.with_audiences(self.audience);
            }
            return Ok(Arc::new(JwtAuthenticator::new(config)?));
        }
        if !self.client.is_empty() || !self.client_hashed.is_empty() {
            let mut auth = InternalAuth::builder(token_url);
            for spec in &self.client {
                let (id, secret, scopes) = registration("--client", spec)?;
                auth = auth.client(id, secret, scopes)?;
            }
            for spec in &self.client_hashed {
                let (id, hash, scopes) = registration("--client-hashed", spec)?;
                auth = auth.client_hashed(id, hash, scopes);
            }
            match self.token_key.or_else(|| env("OPENADR_VTN_TOKEN_KEY")) {
                Some(key) => {
                    auth = auth
                        .signing_key(key.into_bytes())
                        .map_err(|e| usage(format!("--token-key: {e}")))?;
                }
                None => tracing::warn!(
                    "no --token-key: tokens stop working at a restart, and no other instance \
                     accepts them"
                ),
            }
            if let Some(ttl) = self.token_ttl {
                auth = auth.ttl(ttl);
            }
            if self.anonymous {
                auth = auth.allowing_anonymous();
            }
            return Ok(Arc::new(auth.build()));
        }
        if !requires_token {
            if !self.anonymous {
                eprintln!(
                    "warning: nobody can write to this VTN, and everybody can read its public \
                     objects. Register a client with --client-hashed or name a key set with \
                     --jwks-url; --anonymous says this is what you want"
                );
            }
            return Ok(Arc::new(AnonymousAuth::new(token_url)));
        }
        let mut auth = StaticTokenAuth::new(token_url);
        if let Some(token) = self.bl_token {
            auth = auth.with_business_logic(token, ClientId::new("business-logic")?);
        }
        if let Some(token) = self.ven_token {
            auth = auth.with_ven(token, ClientId::new("ven")?);
        }
        if self.anonymous {
            auth = auth.allowing_anonymous();
        }
        Ok(Arc::new(auth))
    }
}

/// `id:secret:role`. The secret may contain colons. An error does not repeat the value, which holds
/// the secret.
fn registration<'a>(flag: &str, spec: &'a str) -> Result<(&'a str, &'a str, Scopes)> {
    let parts = spec
        .rsplit_once(':')
        .and_then(|(rest, role)| rest.split_once(':').map(|(id, secret)| (id, secret, role)))
        .filter(|(id, secret, _)| !id.is_empty() && !secret.is_empty());
    let scopes = match parts {
        Some((_, _, "bl")) => Scopes::new(Scope::BUSINESS_LOGIC),
        Some((_, _, "ven")) => Scopes::new(Scope::VEN),
        _ => {
            return Err(usage(format!(
                "{flag} takes three parts, <ID:SECRET:ROLE>, and ROLE is bl or ven"
            )));
        }
    };
    let (id, secret, _) = parts.expect("matched above");
    Ok((id, secret, scopes))
}

impl ServerArgs {
    /// Fill in the secrets the command line left out. A variable without the option it belongs to
    /// is ignored: an environment is shared by more commands than this one.
    fn read_environment(&mut self) -> Result {
        let storage = &mut self.storage;
        storage.database = storage
            .database
            .take()
            .or_else(|| env("OPENADR_VTN_DATABASE"));
        if storage.storage_key.is_empty()
            && storage.database.is_some()
            && let Some(keys) = env("OPENADR_VTN_STORAGE_KEY")
        {
            storage.storage_key = keys.split(',').map(str::to_string).collect();
        }
        if self.webhook.webhook_key.is_none() {
            self.webhook.webhook_key = env("OPENADR_VTN_WEBHOOK_KEY");
        }
        let mqtt = &mut self.mqtt;
        if mqtt.mqtt_username.is_some() && mqtt.mqtt_password.is_none() {
            mqtt.mqtt_password = env("OPENADR_VTN_MQTT_PASSWORD");
        }
        if mqtt.mqtt_broker.is_some()
            && mqtt.mqtt_callback_secret.is_none()
            && let Some(secret) = env("OPENADR_VTN_MQTT_CALLBACK_SECRET")
        {
            let secret = callback_secret(&secret)
                .map_err(|e| usage(format!("OPENADR_VTN_MQTT_CALLBACK_SECRET: {e}")))?;
            mqtt.mqtt_callback_secret = Some(secret);
        }
        Ok(())
    }

    /// Refuse what the parser cannot judge: options against the address, and options whose other
    /// half may come from the environment. Before anything is bound, opened or written.
    pub fn check(&self, listen: &Listen) -> Result {
        let public = !self.ephemeral && !listen.is_loopback();
        if public && self.inspector {
            return Err(usage(format!(
                "--inspector on {listen} would show the VTN's contents to the network. Listen on \
                 loopback, or pass --ephemeral for a container you publish only to yourself"
            )));
        }
        if !self.storage.storage_key.is_empty() && self.storage.database.is_none() {
            return Err(usage(
                "--storage-key seals what a --database keeps, and there is none",
            ));
        }
        if public && self.storage.database.is_none() {
            return Err(usage(format!(
                "the VTN on {listen} would keep everything in memory and lose it at a restart. \
                 Pass --database <PATH|URL>, or --ephemeral if that is what you want"
            )));
        }
        let mqtt = &self.mqtt;
        for (given, option) in [
            (!mqtt.mqtt_bl_client.is_empty(), "--mqtt-bl-client"),
            (
                mqtt.mqtt_publisher_client.is_some(),
                "--mqtt-publisher-client",
            ),
        ] {
            if given && mqtt.mqtt_callback_secret.is_none() {
                return Err(usage(format!(
                    "{option} says whom the broker's authorization callbacks let through, and they \
                     are not served without --mqtt-callback-secret"
                )));
            }
        }
        Ok(())
    }
}

impl StorageArgs {
    async fn open(&self) -> Result<SharedStorage> {
        let keys = self.storage_key.iter().map(|key| storage_key(key));
        let keys = keys.collect::<Result<Vec<_>>>()?;
        let Some(database) = &self.database else {
            return Ok(MemoryStorage::shared());
        };
        if keys.is_empty() {
            tracing::warn!(
                "no --storage-key: subscribers' bearer tokens are readable in this database and \
                 its backups"
            );
        }
        let sealed = !keys.is_empty();
        if is_postgres_url(database) {
            let store = PostgresStorage::open(database).await?;
            let store = store.with_encryption_keys(&keys)?;
            log_resealed(store.reseal_credentials().await?);
            // Without the URL, which carries a password.
            tracing::info!(sealed, "using PostgreSQL");
            Ok(Arc::new(store))
        } else {
            let store = SqliteStorage::open(database).await?;
            let store = store.with_encryption_keys(&keys)?;
            log_resealed(store.reseal_credentials().await?);
            tracing::info!(path = %database, sealed, "using SQLite");
            Ok(Arc::new(store))
        }
    }
}

fn log_resealed(rows: u64) {
    if rows > 0 {
        tracing::info!(rows, "sealed stored credentials with the first storage key");
    }
}

/// Whether a `--database` value names a server rather than a file.
fn is_postgres_url(value: &str) -> bool {
    value.starts_with("postgres://") || value.starts_with("postgresql://")
}

/// 32 bytes, as `openssl rand -hex 32` or `openssl rand -base64 32` prints them.
fn storage_key(value: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;
    let value = value.trim();
    let hex = || -> Option<Vec<u8>> {
        let digits = (0..value.len()).step_by(2);
        digits
            .map(|i| u8::from_str_radix(value.get(i..i + 2)?, 16).ok())
            .collect()
    };
    let bytes = match hex() {
        Some(bytes) if bytes.len() == 32 => Some(bytes),
        _ => base64::engine::general_purpose::STANDARD.decode(value).ok(),
    };
    bytes.filter(|b| b.len() == 32).ok_or_else(|| {
        usage(
            "--storage-key takes 32 bytes in hex or base64, like the output of \
             `openssl rand -hex 32`",
        )
    })
}

impl WebhookArgs {
    /// One policy for the API and the transport, so both judge a URL the same way.
    fn callback_policy(&self) -> CallbackPolicy {
        if self.webhook_allow_private {
            eprintln!(
                "warning: --webhook-allow-private lets any subscriber make this VTN call into \
                 its own network"
            );
            CallbackPolicy::permissive()
        } else {
            CallbackPolicy::default()
        }
    }

    fn breaker(&self) -> BreakerPolicy {
        if self.breaker_threshold == 0 {
            return BreakerPolicy::disabled();
        }
        BreakerPolicy {
            threshold: self.breaker_threshold,
            cooldown: self.breaker_cooldown,
        }
    }

    fn notifier(&self, policy: CallbackPolicy) -> Result<Option<Arc<WebhookNotifier>>> {
        if self.no_webhooks {
            return Ok(None);
        }
        if self.webhook_key.is_none() {
            tracing::warn!(
                "no --webhook-key: a receiver cannot tell that a delivery comes from this VTN"
            );
        }
        Ok(Some(WebhookNotifier::shared(WebhookConfig {
            signing_key: self.webhook_key.clone(),
            policy,
            ..Default::default()
        })?))
    }
}

impl WebSocketArgs {
    fn policy(&self, tls: bool) -> Option<WebSocketPolicy> {
        if !self.websocket {
            return None;
        }
        if !tls && !self.websocket_without_tls {
            tracing::warn!(
                "--websocket without TLS refuses every connection, because the bearer token would \
                 travel in the clear. Pass --tls-cert, or --websocket-without-tls if a proxy in \
                 front of this VTN ends TLS"
            );
        }
        Some(WebSocketPolicy {
            require_tls: !self.websocket_without_tls,
            ..Default::default()
        })
    }
}

/// An error does not repeat the value, which is the secret.
fn callback_secret(text: &str) -> std::result::Result<CallbackSecret, String> {
    CallbackSecret::new(text).map_err(|e| e.to_string())
}

impl MqttArgs {
    /// What the API says about the broker, and whom its callbacks let through.
    fn configure(&self, config: &mut VtnConfig) {
        config.mqtt_topic_prefix = self
            .mqtt_topic_prefix
            .clone()
            .unwrap_or_else(|| format!("openadr3/{}", openadr::SPEC_VERSION));
        config.mqtt_business_logic_clients = self.mqtt_bl_client.clone();
        config.mqtt_publisher_client = self.mqtt_publisher_client.clone();
        config.mqtt_callback_secret = self.mqtt_callback_secret.clone();
        let Some(broker) = &self.mqtt_broker else {
            return;
        };
        config.mqtt = Some(openadr::model::MqttNotifierBinding {
            upstream_supported: false,
            uris: vec![
                self.mqtt_advertise
                    .clone()
                    .unwrap_or_else(|| broker.clone()),
            ],
            serialization: openadr::model::Serialization::Json,
            authentication: openadr::model::MqttAuthentication::Oauth2BearerToken {
                username: openadr::model::MqttAuthentication::CLIENT_ID_PLACEHOLDER.to_string(),
            },
        });
        if self.mqtt_callback_secret.is_none() {
            tracing::warn!(
                "no --mqtt-callback-secret: the broker cannot ask this VTN who may read a topic. \
                 Unless it confines each VEN by other means, every VEN can read every topic"
            );
            return;
        }
        if self.mqtt_bl_client.is_empty() {
            tracing::warn!(
                "no --mqtt-bl-client: the broker callbacks let nobody subscribe to topics about \
                 whole collections"
            );
        }
        if self.mqtt_publisher_client.is_none()
            && (self.mqtt_username.is_some() || self.mqtt_uploads)
        {
            tracing::warn!(
                "no --mqtt-publisher-client: a broker that asks this VTN's callbacks refuses the \
                 VTN's own messages and its subscription to uploads"
            );
        }
    }

    fn connection(&self) -> Option<MqttConfig> {
        Some(MqttConfig {
            url: self.mqtt_broker.clone()?,
            username: self.mqtt_username.clone(),
            password: self.mqtt_password.clone(),
            retain: self.mqtt_retain,
            ..Default::default()
        })
    }
}

impl MdnsArgs {
    fn advertise(
        &self,
        listen: &Listen,
        base_path: &str,
        requires_auth: bool,
        tls: bool,
    ) -> Result<Option<Advertisement>> {
        let on = self.mdns
            || self.mdns_name.is_some()
            || self.mdns_host.is_some()
            || !self.mdns_program.is_empty();
        if !on {
            return Ok(None);
        }
        let instance = self.mdns_name.as_deref().unwrap_or("openadr-vtn");
        let mut service = openadr::discovery::VtnService::new(instance, listen.port)
            .with_base_path(base_path)
            .with_program_names(self.mdns_program.clone())
            .requiring_auth(requires_auth);
        if tls {
            service = service.with_tls();
        }
        if let Some(host) = &self.mdns_host {
            service = service.with_hostname(host);
        }
        // Derived from the advertised URL, so the two cannot differ.
        let openapi_url = service.openapi_url();
        Ok(Some(Advertisement::start(
            &service.with_openapi_url(openapi_url),
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    #[test]
    fn a_storage_key_reads_in_either_shape_an_operator_generates() {
        // `openssl rand -hex 32` and `openssl rand -base64 32`.
        let hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        assert_eq!(storage_key(hex).unwrap().len(), 32);
        let text = format!("  {}\n", base64(&[7; 32]));
        assert_eq!(storage_key(&text).unwrap(), vec![7; 32]);
        // 64 characters of base64 are 48 bytes, and not hex.
        for wrong in ["  ".to_string(), base64(&[1; 16]), base64(&[9; 48])] {
            let error = storage_key(&wrong).unwrap_err().to_string();
            assert!(error.contains("--storage-key"), "{error}");
            assert!(error.contains("32 bytes"), "{error}");
        }
    }

    #[test]
    fn a_registration_error_names_the_flag_and_not_the_secret() {
        let (id, secret, _) = registration("--client", "bl-1:a:b:bl").unwrap();
        assert_eq!((id, secret), ("bl-1", "a:b"));
        for wrong in ["bl-1", "bl-1:hunter2", "bl-1:hunter2:admin", ":hunter2:bl"] {
            let error = registration("--client", wrong).unwrap_err().to_string();
            assert!(error.contains("--client"), "{error}");
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn a_postgres_url_is_not_mistaken_for_a_file_path() {
        for url in ["postgres://user:pw@db/openadr", "postgresql://localhost/x"] {
            assert!(is_postgres_url(url), "{url}");
        }
        for path in ["/var/lib/openadr.sqlite", "postgres-backup.sqlite"] {
            assert!(!is_postgres_url(path), "{path}");
        }
    }
}
