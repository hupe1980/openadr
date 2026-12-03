//! Notifier discovery: `GET /notifiers` and the MQTT topic endpoints.
//!
//! OpenADR 3 (since 3.1.0) generalised push delivery. A client asks the VTN which *notifier bindings* it
//! supports, then asks for the topic names it may subscribe to. Everything below the REST layer —
//! connecting to a broker, subscribing — happens in the binding's own protocol.

use crate::std_shim::{String, Vec};
use serde::{Deserialize, Serialize};

/// Message serialization used by a notifier binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Serialization {
    /// The only format the specification defines.
    #[default]
    Json,
}

/// How a client authenticates to the VTN's MQTT broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method")]
pub enum MqttAuthentication {
    /// No authentication — appropriate for a public tariff server or a home LAN.
    #[serde(rename = "ANONYMOUS")]
    Anonymous,
    /// The OAuth2 access token, presented as the MQTT password.
    #[serde(rename = "OAUTH2_BEARER_TOKEN")]
    Oauth2BearerToken {
        /// Either the literal `{clientID}` — meaning "send your own client id" — or a fixed string.
        username: String,
    },
    /// Mutual TLS.
    #[serde(rename = "CERTIFICATE", rename_all = "camelCase")]
    Certificate {
        /// PEM of the certificate authority.
        ca_cert: String,
        /// PEM of the client certificate.
        client_cert: String,
        /// PEM of the client private key.
        client_key: String,
    },
}

impl MqttAuthentication {
    /// The username placeholder meaning "use your own client id".
    pub const CLIENT_ID_PLACEHOLDER: &'static str = "{clientID}";

    /// The username to send, given the caller's own client id if it knows one.
    ///
    /// `None` in the two cases a caller has to treat differently and cannot confuse here: a binding
    /// that wants no username at all, and one that wants the caller's `clientID` where the caller
    /// does not know its own — which is the pre-shared-token case, since the identity is inside the
    /// token and this crate's client never opens it.
    ///
    /// The placeholder rule lives here and nowhere else. It was written out a second time in the
    /// VEN's MQTT subscriber, which is how a rule with two implementations gets one of them wrong.
    pub fn resolve_username<'a>(&'a self, client_id: Option<&'a str>) -> Option<&'a str> {
        match self {
            MqttAuthentication::Oauth2BearerToken { username } => {
                if username == Self::CLIENT_ID_PLACEHOLDER {
                    client_id
                } else {
                    Some(username)
                }
            }
            _ => None,
        }
    }
}

/// Everything a client needs to reach the VTN's MQTT broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MqttNotifierBinding {
    /// Broker URIs, e.g. `mqtts://broker.example.com:8883`.
    #[serde(rename = "URIS")]
    pub uris: Vec<String>,
    /// Message format.
    pub serialization: Serialization,
    /// Authentication method.
    pub authentication: MqttAuthentication,
    /// Whether clients may publish to the VTN's upload topics `[Def §MQTT Upstream]`.
    #[serde(
        rename = "upstreamSupported",
        default,
        skip_serializing_if = "core::ops::Not::not"
    )]
    pub upstream_supported: bool,
}

/// Response of `GET /notifiers`.
///
/// `[Def §Notifier Constants]` require `WEBHOOK` to be `true`;
/// the key exists so a future revision can make webhooks optional without changing the discovery
/// shape. This VTN reports whether a transport is actually installed, which is a documented
/// departure — a `true` a subscriber cannot rely on costs it real notifications.
///
/// `[Def §Notifier Constants]` is the other requirement here: the binding tells a client the authentication
/// method and what it needs to connect, which is [`MqttAuthentication`] — including the certificate,
/// key and CA that `[Def §Notifier Constants]` requires of a VTN offering mTLS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifiersResponse {
    /// Whether webhook subscriptions are available. Must be `true`.
    #[serde(rename = "WEBHOOK")]
    pub webhook: bool,
    /// Whether the WebSocket binding is offered `[Def §Notifications]`.
    #[serde(
        rename = "WEBSOCKET",
        default,
        skip_serializing_if = "core::ops::Not::not"
    )]
    pub websocket: bool,
    /// MQTT binding details, when the VTN has a broker.
    #[serde(rename = "MQTT", default, skip_serializing_if = "Option::is_none")]
    pub mqtt: Option<MqttNotifierBinding>,
}

impl Default for NotifiersResponse {
    fn default() -> Self {
        Self {
            webhook: true,
            websocket: false,
            mqtt: None,
        }
    }
}

/// Topic names for the operations on one subscribable object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub struct NotifierTopics {
    /// Topic for creations. Absent for endpoints scoped to one object: a thing that does not exist
    /// yet cannot be watched for creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create: Option<String>,
    /// Topic for updates.
    pub update: String,
    /// Topic for deletions.
    pub delete: String,
    /// Wildcard topic covering every operation, when the binding supports wildcards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<String>,
}

/// Response of a `/notifiers/{binding}/topics/...` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopicsResponse {
    /// The topics.
    pub topics: NotifierTopics,
}

impl TopicsResponse {
    /// Build the standard `create`/`update`/`delete`/`+` set under a topic prefix.
    pub fn under(prefix: &str) -> Self {
        Self {
            topics: NotifierTopics {
                create: Some(crate::std_shim::format!("{prefix}/create")),
                update: crate::std_shim::format!("{prefix}/update"),
                delete: crate::std_shim::format!("{prefix}/delete"),
                all: Some(crate::std_shim::format!("{prefix}/+")),
            },
        }
    }

    /// The answer of `GET /notifiers/mqtt/topics/upload/report`: one topic for every operation.
    ///
    /// The request body's `operation` already says which, so one requestor-specific topic is the
    /// whole answer `[Def §MQTT Upstream]`. `ALL` is omitted: it names a wildcard, and a wildcard
    /// cannot be published to.
    pub fn upload(topic: &str) -> Self {
        Self {
            topics: NotifierTopics {
                create: Some(topic.into()),
                update: topic.into(),
                delete: topic.into(),
                all: None,
            },
        }
    }

    /// The same, minus `create`, for a topic scoped to a single existing object.
    pub fn under_without_create(prefix: &str) -> Self {
        let mut r = Self::under(prefix);
        r.topics.create = None;
        r
    }
}

/// What `mqttUploadRequest.operation` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum UploadOperation {
    /// Create the object — the one operation a VTN can act on.
    Post,
    /// Update it. `object` is a `reportRequest`, which names no report, so nothing says which.
    Put,
    /// Delete it, with the same gap.
    Delete,
}

/// A message a VEN publishes on its upload topic `[Def §MQTT Upstream]` `[CL API-12]`.
///
/// `object` is a [`ReportRequest`](crate::model::ReportRequest) because the schema's `oneOf` has
/// exactly that one member; the VEN's identity comes from the topic, never from the body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MqttUploadRequest {
    /// Always [`ObjectType::Report`](crate::model::ObjectType::Report) in this revision.
    pub object_type: crate::model::ObjectType,
    /// What to do with `object`.
    pub operation: UploadOperation,
    /// The report.
    pub object: crate::model::ReportRequest,
}

impl MqttUploadRequest {
    /// Create a report: the request every VTN that offers upload acts on.
    pub fn post(report: crate::model::ReportRequest) -> Self {
        Self {
            object_type: crate::model::ObjectType::Report,
            operation: UploadOperation::Post,
            object: report,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_upload_request_reads_the_yaml_shape() {
        let json = r#"{"objectType": "REPORT", "operation": "POST",
            "object": {"eventID": "e1", "clientName": "ven-a", "resources": []}}"#;
        let request: MqttUploadRequest = serde_json::from_str(json).unwrap();
        assert_eq!(request.operation, UploadOperation::Post);
        let back = serde_json::to_value(&request).unwrap();
        assert_eq!(back["objectType"], "REPORT");
        assert_eq!(back["object"]["eventID"], "e1");
        assert!(serde_json::from_str::<MqttUploadRequest>(&json.replace("POST", "PATCH")).is_err());
        let topics = serde_json::to_value(TopicsResponse::upload("p/upload/reports/v1")).unwrap();
        assert_eq!(topics["topics"]["CREATE"], "p/upload/reports/v1");
        assert!(topics["topics"].get("ALL").is_none());
    }
    use super::*;

    #[test]
    fn notifiers_response_uses_uppercase_binding_keys() {
        let r = NotifiersResponse {
            webhook: true,
            websocket: false,
            mqtt: Some(MqttNotifierBinding {
                upstream_supported: false,
                uris: crate::std_shim::vec!["mqtts://broker.example.com".into()],
                serialization: Serialization::Json,
                authentication: MqttAuthentication::Anonymous,
            }),
        };
        let v: serde_json::Value = serde_json::to_value(&r).unwrap();
        assert_eq!(v["WEBHOOK"], true);
        assert_eq!(v["MQTT"]["URIS"][0], "mqtts://broker.example.com");
        assert_eq!(v["MQTT"]["authentication"]["method"], "ANONYMOUS");
        assert_eq!(v["MQTT"]["serialization"], "JSON");
        // Both 1.1.0 flags are optional and default `false`: absent, not `false`, when unoffered.
        assert!(v.get("WEBSOCKET").is_none() && v["MQTT"].get("upstreamSupported").is_none());
    }

    #[test]
    fn a_1_1_0_vtn_offering_websocket_and_upload_is_read() {
        let v = serde_json::json!({
            "WEBHOOK": true,
            "WEBSOCKET": true,
            "MQTT": {
                "URIS": ["mqtts://b"], "serialization": "JSON",
                "authentication": {"method": "ANONYMOUS"}, "upstreamSupported": true
            }
        });
        let r: NotifiersResponse = serde_json::from_value(v).unwrap();
        assert!(r.websocket);
        assert!(r.mqtt.unwrap().upstream_supported);
    }

    #[test]
    fn an_mtls_binding_names_the_three_files_a_client_needs() {
        // `[Def §Notifier Constants]`: "A VTN MAY support MQTT broker authentication via mTLS. If so, the
        // VTN's response to `GET /notifiers` MUST provide the required certificate authority (CA),
        // client certificate, and client certificate key."
        //
        // Asserted against the worked example's own spelling rather than against a round trip. A
        // round trip cannot see a symmetric rename: writer and reader would agree on `ca_cert` and
        // no client on the other end of a real deployment would (D-100).
        let r = NotifiersResponse {
            webhook: true,
            websocket: false,
            mqtt: Some(MqttNotifierBinding {
                upstream_supported: false,
                uris: crate::std_shim::vec!["mqtts://broker.example.com".into()],
                serialization: Serialization::Json,
                authentication: MqttAuthentication::Certificate {
                    ca_cert: "ca-pem".into(),
                    client_cert: "cert-pem".into(),
                    client_key: "key-pem".into(),
                },
            }),
        };
        let v: serde_json::Value = serde_json::to_value(&r).unwrap();
        let authentication = &v["MQTT"]["authentication"];
        assert_eq!(authentication["method"], "CERTIFICATE");
        assert_eq!(authentication["caCert"], "ca-pem");
        assert_eq!(authentication["clientCert"], "cert-pem");
        assert_eq!(authentication["clientKey"], "key-pem");
        // All three, and nothing else: a client reading this has everything it needs to connect and
        // is told nothing it should not have to guess at.
        let keys: crate::std_shim::Vec<&str> = authentication
            .as_object()
            .expect("the binding is an object")
            .keys()
            .map(crate::std_shim::String::as_str)
            .collect();
        assert_eq!(keys, ["method", "caCert", "clientCert", "clientKey"]);
    }

    #[test]
    fn client_id_placeholder_resolves() {
        let a = MqttAuthentication::Oauth2BearerToken {
            username: "{clientID}".into(),
        };
        assert_eq!(a.resolve_username(Some("ven-7")), Some("ven-7"));
        assert_eq!(
            a.resolve_username(None),
            None,
            "a placeholder with no clientID resolves to nothing"
        );
        let b = MqttAuthentication::Oauth2BearerToken {
            username: "oauth2".into(),
        };
        assert_eq!(b.resolve_username(Some("ven-7")), Some("oauth2"));
        assert_eq!(
            b.resolve_username(None),
            Some("oauth2"),
            "a fixed username needs no clientID"
        );
    }

    #[test]
    fn topic_sets_match_the_documented_layout() {
        let t = TopicsResponse::under("events/programs/44");
        assert_eq!(
            t.topics.create.as_deref(),
            Some("events/programs/44/create")
        );
        assert_eq!(t.topics.all.as_deref(), Some("events/programs/44/+"));

        let scoped = TopicsResponse::under_without_create("programs/44");
        assert!(scoped.topics.create.is_none());
        assert_eq!(scoped.topics.update, "programs/44/update");
    }

    #[test]
    fn topics_serialise_with_uppercase_operation_keys() {
        let v = serde_json::to_value(TopicsResponse::under("programs")).unwrap();
        assert_eq!(v["topics"]["CREATE"], "programs/create");
        assert_eq!(v["topics"]["ALL"], "programs/+");
    }
}
