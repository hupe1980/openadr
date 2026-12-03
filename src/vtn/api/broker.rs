//! `/internal/mqtt/auth` and `/internal/mqtt/acl`: the broker's HTTP authorization callbacks
//! (EMQX HTTP backends, `mosquitto-go-auth`'s `http` backend).
//!
//! The VTN must stop a VEN subscribing to topics that expose objects it may not see, by means the
//! spec leaves to the implementation `[Def §Targeted Objects]`.
//!
//! **`/auth`** checks the OpenADR token, sent as the MQTT password `[Def §Notifier Constants]`,
//! through the REST API's [`Authenticator`](crate::vtn::auth::Authenticator). The username must be
//! the caller's own `clientID`, so `/acl` can trust it without a token.
//!
//! **`/acl`** decides from the username and topic:
//!
//! * `<prefix>/{collection}/vens/{venID}/{operation}`: allowed when that VEN's `clientID` is the
//!   username (the rule [`ven_by_id`](super::notifiers::ven_by_id) applies).
//! * any other topic is collection-wide: allowed only for a username in
//!   [`mqtt_business_logic_clients`](crate::vtn::VtnConfig::mqtt_business_logic_clients) (empty by
//!   default).
//! * `<prefix>/upload/reports/{venID}` `[Def §MQTT Upstream]` `[Def §VEN PUSH]`: publish only by
//!   that VEN; subscribe only by the VTN's publisher on the `+` filter. Denied when
//!   `upstreamSupported` is off.
//! * any other publish: refused, except by
//!   [`mqtt_publisher_client`](crate::vtn::VtnConfig::mqtt_publisher_client) under the topic
//!   prefix, since the VTN's own fan-out authenticates against the same broker.
//!
//! Answers are `{"result": "allow"}`, not `problem` bodies: this is a private contract with the
//! broker, not an OpenADR endpoint. Expose it to the broker only.

use axum::{
    Json,
    extract::State,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::model::{ClientId, ObjectType};

use super::super::{AppState, auth::bearer_from_header};

/// What the broker asks when a client connects. Field names follow EMQX's default template;
/// `mosquitto-go-auth` sends the same.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthRequest {
    /// The MQTT username. Must be the caller's OpenADR `clientID`.
    #[serde(default)]
    pub username: String,
    /// The MQTT password, which carries the OpenADR access token.
    #[serde(default)]
    pub password: String,
    /// The MQTT client identifier, for logs.
    #[serde(default, rename = "clientid")]
    pub client_id: Option<String>,
}

/// What the broker asks before a subscription.
#[derive(Debug, Clone, Deserialize)]
pub struct AclRequest {
    /// The MQTT username, already proven by [`AuthRequest`].
    #[serde(default)]
    pub username: String,
    /// `subscribe` or `publish`.
    #[serde(default)]
    pub action: String,
    /// The topic filter the client asked for.
    #[serde(default)]
    pub topic: String,
    /// The MQTT client identifier, for logs.
    #[serde(default, rename = "clientid")]
    pub client_id: Option<String>,
}

/// The answer, in the shape EMQX expects. Always `200`: EMQX treats a non-2xx as a broker error and
/// applies its own fallback, so a refusal must be a successful "deny".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Decision {
    /// `allow` or `deny`.
    pub result: &'static str,
    /// Why, for the broker's log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Decision {
    /// Permit.
    pub fn allow() -> Self {
        Self {
            result: "allow",
            reason: None,
        }
    }

    /// Refuse, saying why.
    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            result: "deny",
            reason: Some(reason.into()),
        }
    }
}

impl IntoResponse for Decision {
    fn into_response(self) -> Response {
        (axum::http::StatusCode::OK, Json(self)).into_response()
    }
}

/// `POST /internal/mqtt/auth`
pub async fn authenticate(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<AuthRequest>(&body) else {
        return Decision::deny("unreadable authentication request").into_response();
    };
    decide_auth(&state, &request).await.into_response()
}

/// `POST /internal/mqtt/acl`
pub async fn authorize(State(state): State<AppState>, body: axum::body::Bytes) -> Response {
    let Ok(request) = serde_json::from_slice::<AclRequest>(&body) else {
        return Decision::deny("unreadable authorization request").into_response();
    };
    decide_acl(&state, &request).await.into_response()
}

/// Refuse unless this VTN actually offers a broker.
fn broker_configured(state: &AppState) -> Result<(), Decision> {
    if state.config.mqtt.is_some() {
        Ok(())
    } else {
        Err(Decision::deny("this VTN offers no MQTT notifier"))
    }
}

async fn decide_auth(state: &AppState, request: &AuthRequest) -> Decision {
    if let Err(denied) = broker_configured(state) {
        return denied;
    }
    // The token arrives as the password; a `Bearer `-prefixed value is accepted too.
    let principal = match state
        .authenticator
        .authenticate(bearer_from_header(Some(&request.password)).or(Some(request.password.trim())))
        .await
    {
        Ok(principal) => principal,
        Err(e) => return Decision::deny(e.to_string()),
    };

    let Some(client_id) = principal.client_id else {
        // An anonymous principal has no identity to confine, so there is no per-VEN privacy.
        return Decision::deny("this credential identifies no client");
    };
    if client_id.as_str() != request.username {
        // `/acl` sees only the username, so it must be the identity the token proved.
        return Decision::deny(format!(
            "the MQTT username must be the credential's clientID ({client_id})"
        ));
    }
    Decision::allow()
}

async fn decide_acl(state: &AppState, request: &AclRequest) -> Decision {
    if let Err(denied) = broker_configured(state) {
        return denied;
    }
    let Ok(username) = ClientId::new(&request.username) else {
        return Decision::deny("the MQTT username is not a valid clientID");
    };

    let topics = crate::vtn::notify::Topics::new(&state.config.mqtt_topic_prefix);
    let subscribing = request.action.eq_ignore_ascii_case("subscribe");
    let is_publisher = state
        .config
        .mqtt_publisher_client
        .as_ref()
        .is_some_and(|id| *id == username);

    // Uploads `[Def §MQTT Upstream]`. The VTN never sees an MQTT publisher, so this is the only
    // identity check an upload gets: one VEN, its own topic.
    if topics.is_upload(&request.topic) {
        if !state.config.mqtt_uploads() {
            return Decision::deny("this VTN takes no uploads over MQTT");
        }
        if subscribing {
            // Only the VTN's ingest reads uploads; business logic reads reports over REST.
            return if is_publisher && request.topic == topics.upload_reports_filter() {
                Decision::allow()
            } else {
                Decision::deny("only the VTN subscribes to upload topics")
            };
        }
        let Some(ven_id) = topics.upload_report_ven(&request.topic) else {
            return Decision::deny("not an upload topic this VTN hands out");
        };
        return match state.storage.get_ven(&ven_id).await {
            Ok(ven) if ven.client_id == username => Decision::allow(),
            Ok(_) => Decision::deny("that upload topic belongs to another VEN"),
            // Fail closed, as for subscriptions.
            Err(_) => Decision::deny("no such VEN"),
        };
    }

    // Publishing is the VTN's alone, since a publisher could forge a dispatch instruction. Its own
    // fan-out authenticates here too, so the one configured identity may publish, under this
    // VTN's prefix only.
    if !subscribing {
        let prefix = state.config.mqtt_topic_prefix.trim_end_matches('/');
        let under_prefix = prefix.is_empty() || request.topic.starts_with(&format!("{prefix}/"));
        return match (is_publisher, under_prefix) {
            (true, true) => Decision::allow(),
            (true, false) => Decision::deny(
                "the VTN's publisher may only publish under this VTN's own topic prefix",
            ),
            (false, _) => Decision::deny("only the VTN publishes to these topics"),
        };
    }

    match ven_scope(&state.config.mqtt_topic_prefix, &request.topic) {
        Some(ven_id) => {
            // Same check as `GET /notifiers/mqtt/topics/vens/{venID}/…`, so a VEN can subscribe
            // only to topics it could have discovered.
            let Ok(id) = crate::model::ObjectId::new(&ven_id) else {
                return Decision::deny("the topic names no valid venID");
            };
            match state.storage.get_ven(&id).await {
                Ok(ven) if ven.client_id == username => Decision::allow(),
                Ok(_) => Decision::deny("that VEN belongs to another client"),
                // Fail closed.
                Err(_) => Decision::deny("no such VEN"),
            }
        }
        None => {
            if state.config.mqtt_business_logic_clients.contains(&username) {
                Decision::allow()
            } else {
                Decision::deny(
                    "collection-wide topics carry every object's full target set and are business \
                     logic's",
                )
            }
        }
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
