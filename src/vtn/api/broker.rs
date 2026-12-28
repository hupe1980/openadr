//! The broker's authorization callbacks: EMQX's HTTP backends at `/internal/mqtt/{auth,acl}`, and
//! `mosquitto-go-auth`'s `http` backend at `/internal/mosquitto/{auth,acl}`.
//!
//! The VTN must stop a VEN subscribing to topics that expose objects it may not see, by means the
//! spec leaves to the implementation `[Def §Targeted Objects]`.
//!
//! **Who may ask.** Every call carries the [`CallbackSecret`], as `Authorization: Bearer <secret>`
//! (EMQX) or as the password of HTTP Basic (Mosquitto, whose plug-in can only put it in the host).
//! Without a configured secret the routes do not exist. A call without the right one gets the same
//! refusal as everything else.
//!
//! **`auth`** checks the OpenADR token, sent as the MQTT password `[Def §Notifier Constants]`,
//! through the REST API's [`Authenticator`](crate::vtn::auth::Authenticator). The username must be
//! the caller's own `clientID`, so `acl` can trust it without a token.
//!
//! **`acl`** decides from the username and topic:
//!
//! * any topic under the prefix, to read: a username in
//!   [`mqtt_business_logic_clients`](crate::vtn::VtnConfig::mqtt_business_logic_clients) (empty by
//!   default). Uploads excepted.
//! * `<prefix>/{collection}/vens/{venID}/{operation}`, to read: the VEN's own `clientID` (the rule
//!   [`ven_by_id`](super::notifiers::ven_by_id) applies).
//! * `<prefix>/upload/reports/{venID}` `[Def §MQTT Upstream]` `[Def §VEN PUSH]`: publish only by
//!   that VEN; read only by the VTN's publisher. Denied when `upstreamSupported` is off.
//! * any other publish: refused, except by
//!   [`mqtt_publisher_client`](crate::vtn::VtnConfig::mqtt_publisher_client) under the topic
//!   prefix, since the VTN's own fan-out authenticates against the same broker.
//!
//! **Refusing.** The two brokers read a refusal differently, which is why each has its own paths.
//! EMQX decides from the body of a `200`; any other status is *its* error, and it moves on to the
//! next rule or to `no_match`. `mosquitto-go-auth` decides from the status by default. So EMQX gets
//! `200 {"result":"deny"}` and Mosquitto `403 {"ok":false}`. Neither is told why: the reason goes
//! to the VTN's log, since "belongs to another client" and "no such VEN" are answers about other
//! clients.

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;

use crate::model::{ClientId, ObjectType};
use crate::vtn::notify::Topics;

use super::super::{
    AppState,
    auth::{bearer_from_header, constant_time_eq},
};

/// The secret a broker proves itself with on every callback.
#[derive(Clone, PartialEq, Eq)]
pub struct CallbackSecret(String);

/// A [`CallbackSecret`] that is too short or cannot travel in a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a broker callback secret needs at least {} letters, digits, `-`, `_`, `.` or `~`; \
     try `openssl rand -hex 32`",
    CallbackSecret::MIN_LENGTH
)]
pub struct WeakCallbackSecret;

impl CallbackSecret {
    /// The shortest secret accepted.
    pub const MIN_LENGTH: usize = 16;

    /// Accept a secret. Only characters that need no escaping in a header or a URL, because
    /// Mosquitto's plug-in carries it in one.
    pub fn new(secret: impl Into<String>) -> Result<Self, WeakCallbackSecret> {
        let secret = secret.into();
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_.~".contains(&b);
        if secret.len() < Self::MIN_LENGTH || !secret.bytes().all(plain) {
            return Err(WeakCallbackSecret);
        }
        Ok(Self(secret))
    }

    /// Whether a request's `Authorization` header presents this secret.
    fn presented_in(&self, headers: &HeaderMap) -> bool {
        use base64::Engine as _;
        let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        if let Some(bearer) = bearer_from_header(Some(value)) {
            return constant_time_eq(bearer, &self.0);
        }
        value
            .split_once(' ')
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
            .and_then(|(_, encoded)| {
                base64::engine::general_purpose::STANDARD
                    .decode(encoded.trim())
                    .ok()
            })
            .and_then(|pair| String::from_utf8(pair).ok())
            .and_then(|pair| {
                pair.split_once(':')
                    .map(|(_, password)| constant_time_eq(password, &self.0))
            })
            .unwrap_or(false)
    }
}

impl std::fmt::Debug for CallbackSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CallbackSecret(<redacted>)")
    }
}

/// The callback routes, mounted at the root only.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/internal/mqtt/auth", post(emqx_auth))
        .route("/internal/mqtt/acl", post(emqx_acl))
        .route("/internal/mosquitto/auth", post(mosquitto_auth))
        .route("/internal/mosquitto/acl", post(mosquitto_acl))
}

/// What either broker asks when a client connects.
#[derive(Deserialize)]
struct AuthRequest {
    /// Must be the caller's OpenADR `clientID`.
    username: String,
    /// Carries the OpenADR access token.
    password: String,
}

/// What EMQX asks before a publish or a subscription.
#[derive(Deserialize)]
struct EmqxAcl {
    username: String,
    topic: String,
    action: EmqxAction,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum EmqxAction {
    Subscribe,
    Publish,
}

/// What `mosquitto-go-auth` asks before a subscription, a publish, and each delivery.
#[derive(Deserialize)]
struct MosquittoAcl {
    username: String,
    topic: String,
    /// Mosquitto's access bits: 1 deliver, 2 publish, 3 both, 4 subscribe.
    acc: u8,
}

/// What a client wants to do with a topic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Subscribe to a filter, or be handed a message that matched one.
    Read,
    Publish,
}

/// Why a callback was refused. For the VTN's log only.
type Refusal = &'static str;

async fn emqx_auth(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    emqx_answer(decide_auth(&state, &headers, &body).await)
}

async fn emqx_acl(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let decision = async {
        let ask: EmqxAcl = read(&state, &headers, &body)?;
        let action = match ask.action {
            EmqxAction::Subscribe => Action::Read,
            EmqxAction::Publish => Action::Publish,
        };
        decide_acl(&state, &ask.username, &ask.topic, action).await
    };
    emqx_answer(decision.await)
}

async fn mosquitto_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mosquitto_answer(decide_auth(&state, &headers, &body).await)
}

async fn mosquitto_acl(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let decision = async {
        let ask: MosquittoAcl = read(&state, &headers, &body)?;
        let actions: &[Action] = match ask.acc {
            1 | 4 => &[Action::Read],
            2 => &[Action::Publish],
            3 => &[Action::Read, Action::Publish],
            _ => return Err("an access type this VTN does not know"),
        };
        for action in actions {
            decide_acl(&state, &ask.username, &ask.topic, *action).await?;
        }
        Ok(())
    };
    mosquitto_answer(decision.await)
}

fn emqx_answer(decision: Result<(), Refusal>) -> Response {
    let result = if allowed(decision) { "allow" } else { "deny" };
    Json(serde_json::json!({ "result": result })).into_response()
}

fn mosquitto_answer(decision: Result<(), Refusal>) -> Response {
    if allowed(decision) {
        Json(serde_json::json!({ "ok": true, "error": "" })).into_response()
    } else {
        let body = Json(serde_json::json!({ "ok": false, "error": "denied" }));
        (StatusCode::FORBIDDEN, body).into_response()
    }
}

fn allowed(decision: Result<(), Refusal>) -> bool {
    decision
        .inspect_err(|reason| tracing::info!(reason, "broker callback refused"))
        .is_ok()
}

/// Check the broker's secret, then read what it asks.
fn read<T: serde::de::DeserializeOwned>(
    state: &AppState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<T, Refusal> {
    let secret = state.config.mqtt_callback_secret.as_ref();
    if !secret.is_some_and(|secret| secret.presented_in(headers)) {
        return Err("the caller did not present --mqtt-callback-secret");
    }
    if state.config.mqtt.is_none() {
        return Err("this VTN offers no MQTT notifier");
    }
    serde_json::from_slice(body).map_err(|_| "unreadable request")
}

async fn decide_auth(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Result<(), Refusal> {
    let ask: AuthRequest = read(state, headers, body)?;
    // The token arrives as the password; a `Bearer `-prefixed value is accepted too.
    let token = bearer_from_header(Some(&ask.password)).unwrap_or(ask.password.trim());
    let principal = state
        .authenticator
        .authenticate(Some(token))
        .await
        .map_err(|e| {
            tracing::debug!(error = %e, username = %ask.username, "broker credential refused");
            "the credential was refused"
        })?;
    // An anonymous principal has no identity to confine, so there is no per-VEN privacy.
    let client_id = principal
        .client_id
        .ok_or("the credential identifies no client")?;
    // `acl` sees only the username, so it must be the identity the token proved.
    if client_id.as_str() != ask.username {
        return Err("the MQTT username is not the credential's clientID");
    }
    Ok(())
}

async fn decide_acl(
    state: &AppState,
    username: &str,
    topic: &str,
    action: Action,
) -> Result<(), Refusal> {
    let config = &state.config;
    let username = ClientId::new(username).map_err(|_| "the username is no valid clientID")?;
    let is_publisher = config.mqtt_publisher_client.as_ref() == Some(&username);

    // Uploads `[Def §MQTT Upstream]`. The VTN never sees an MQTT publisher, so this is the only
    // identity check an upload gets: one VEN, its own topic.
    let topics = Topics::new(&config.mqtt_topic_prefix);
    if topics.is_upload(topic) {
        if !config.mqtt_uploads() {
            return Err("this VTN takes no uploads over MQTT");
        }
        let ven_id = topics.upload_report_ven(topic);
        return match action {
            // Only the VTN's ingest reads uploads; business logic reads reports over REST.
            Action::Read
                if is_publisher
                    && (ven_id.is_some() || topic == topics.upload_reports_filter()) =>
            {
                Ok(())
            }
            Action::Read => Err("only the VTN reads upload topics"),
            Action::Publish => {
                let ven_id = ven_id.ok_or("not an upload topic this VTN hands out")?;
                require_ven_of(state, &ven_id, &username).await
            }
        };
    }

    let prefix = config.mqtt_topic_prefix.trim_end_matches('/');
    let ours = prefix.is_empty() || topic.starts_with(&format!("{prefix}/"));
    match action {
        // A publisher could forge a dispatch instruction, so only the VTN's own fan-out may.
        Action::Publish if is_publisher && ours => Ok(()),
        Action::Publish => Err("only the VTN publishes, and only under its own prefix"),
        // Before the per-VEN rule: discovery hands business logic every VEN's topics too.
        Action::Read if config.mqtt_business_logic_clients.contains(&username) && ours => Ok(()),
        Action::Read => {
            let ven_id =
                ven_scope(prefix, topic).ok_or("collection-wide topics are business logic's")?;
            let ven_id = crate::model::ObjectId::new(&ven_id)
                .map_err(|_| "the topic names no valid venID")?;
            require_ven_of(state, &ven_id, &username).await
        }
    }
}

/// The check `GET /notifiers/mqtt/topics/vens/{venID}/…` makes, so a VEN reaches only topics it
/// could have discovered. A store that cannot answer refuses.
async fn require_ven_of(
    state: &AppState,
    ven_id: &crate::model::ObjectId,
    client_id: &ClientId,
) -> Result<(), Refusal> {
    match state.storage.get_ven(ven_id).await {
        Ok(ven) if ven.client_id == *client_id => Ok(()),
        Ok(_) => Err("that VEN belongs to another client"),
        Err(_) => Err("no such VEN"),
    }
}

/// The `venID` a topic is scoped to, if it is one of the two per-VEN shapes
/// [`Topics::ven_scoped`](crate::vtn::notify::Topics::ven_scoped) produces after the prefix:
///
/// * `{collection}/vens/{venID}/{operation}` for an object that belongs to a VEN;
/// * `vens/{venID}/{operation}` for the VEN object itself.
///
/// Matched by exact segment count, so the collection topic `vens/create` is not read as the VEN
/// with id `create`.
fn ven_scope(prefix: &str, topic: &str) -> Option<String> {
    let prefix = prefix.trim_end_matches('/');
    let rest = if prefix.is_empty() {
        topic
    } else {
        topic.strip_prefix(prefix)?.strip_prefix('/')?
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let ven_id = match parts.as_slice() {
        // The VEN object's own topic.
        [collection, ven_id, _operation] if *collection == ObjectType::Ven.collection() => ven_id,
        // Anything else belonging to a VEN.
        [collection, "vens", ven_id, _operation]
            if ObjectType::ALL
                .iter()
                .any(|t| t.collection() == *collection) =>
        {
            ven_id
        }
        _ => return None,
    };
    // A wildcard id would match every VEN's topics.
    if ven_id.contains('+') || ven_id.contains('#') || ven_id.is_empty() {
        return None;
    }
    Some((*ven_id).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_callback_secret_is_long_plain_and_never_printed() {
        assert!(CallbackSecret::new("short").is_err());
        assert!(CallbackSecret::new("has spaces in it, so no").is_err());
        let secret = CallbackSecret::new("0123456789abcdef").unwrap();
        assert!(!format!("{secret:?}").contains("0123"));

        let presented = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::AUTHORIZATION, value.parse().unwrap());
            secret.presented_in(&headers)
        };
        assert!(presented("Bearer 0123456789abcdef"));
        // `vtn:0123456789abcdef`, as Go's HTTP client sends the userinfo of a URL.
        assert!(presented("Basic dnRuOjAxMjM0NTY3ODlhYmNkZWY="));
        assert!(!presented("Bearer 0123456789abcdeX"));
        assert!(!presented("0123456789abcdef"));
        assert!(!secret.presented_in(&HeaderMap::new()));
    }

    #[test]
    fn a_ven_scoped_topic_yields_its_ven() {
        assert_eq!(
            ven_scope("openadr3", "openadr3/events/vens/ven-1/create").as_deref(),
            Some("ven-1")
        );
        assert_eq!(
            ven_scope("openadr3", "openadr3/events/vens/ven-1/+").as_deref(),
            Some("ven-1")
        );
        assert_eq!(
            ven_scope("openadr3", "openadr3/resources/vens/ven-1/update").as_deref(),
            Some("ven-1")
        );
        // The VEN object's own topic is `vens/{venID}/…`.
        assert_eq!(
            ven_scope("openadr3", "openadr3/vens/ven-1/update").as_deref(),
            Some("ven-1")
        );
        assert_eq!(
            ven_scope("", "events/vens/ven-1/create").as_deref(),
            Some("ven-1")
        );
    }

    #[test]
    fn a_collection_topic_is_not_ven_scoped() {
        assert_eq!(ven_scope("openadr3", "openadr3/events/create"), None);
        assert_eq!(ven_scope("openadr3", "openadr3/events/+"), None);
        assert_eq!(
            ven_scope("openadr3", "openadr3/events/programs/prg-1/create"),
            None
        );
        assert_eq!(
            ven_scope("openadr3", "other/events/vens/ven-1/create"),
            None
        );
        // `vens/create` is the collection topic, not "the VEN called create".
        assert_eq!(ven_scope("openadr3", "openadr3/vens/create"), None);
        assert_eq!(ven_scope("openadr3", "openadr3/vens/+"), None);
    }

    #[test]
    fn a_wildcard_where_the_ven_id_belongs_is_not_a_ven_scope() {
        // One filter for everybody's topics.
        assert_eq!(ven_scope("openadr3", "openadr3/events/vens/+/create"), None);
        assert_eq!(ven_scope("openadr3", "openadr3/events/vens/#"), None);
        // And neither is a filter that reaches past the operation segment.
        assert_eq!(
            ven_scope("openadr3", "openadr3/events/vens/ven-1/create/extra"),
            None
        );
    }
}
