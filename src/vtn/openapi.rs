//! `GET /openapi.json` — what *this* VTN serves, as a machine-readable document.
//!
//! The target of the mDNS `openapi_url` key `[Def §Discovery and Configuration of Local VTNs]`.
//!
//! The base is `openadr3.yaml` transcoded to `openapi.json` by `cargo xtask codegen`. At serve time
//! it is narrowed to this deployment: `servers` names the base path, disabled optional endpoints
//! are removed, and endpoints this VTN adds carry `x-openadr-extension`.
//!
//! Unauthenticated: clients read it before they have a credential, and it discloses no object.

use axum::{
    body::Bytes,
    response::{IntoResponse, Response},
};

use super::etag::{Cached, entity_tag};

/// The Alliance's document, transcoded to JSON. © OpenADR Alliance, Apache License 2.0.
const DOCUMENT: &str = include_str!("openapi.json");

/// Paths that exist only when this VTN has an MQTT broker to point at.
const MQTT_PREFIX: &str = "/notifiers/mqtt/";

/// The WebSocket notifier `[CL API-11]`, served only when configured.
const WEBSOCKET_PATH: &str = "/notifiers/ws";

/// The MQTT upload topic endpoint `[CL API-12]`, served only when uploads are.
const UPLOAD_PATH: &str = "/notifiers/mqtt/topics/upload/report";

/// `GET /openapi.json`: the document, built once per router. It changes only with the
/// configuration, and parsing 80 kB per anonymous request is work a stranger could order.
#[derive(Debug, Clone)]
pub(super) struct Served {
    body: Bytes,
    etag: Option<String>,
}

impl Served {
    pub(super) fn new(config: &super::VtnConfig) -> Self {
        let body = Bytes::from(document(config).to_string());
        let etag = config.http_caching.then(|| entity_tag(&body));
        Self { body, etag }
    }
}

impl<S> axum::handler::Handler<(), S> for Served {
    type Future = std::future::Ready<Response>;

    fn call(self, request: axum::extract::Request, _state: S) -> Self::Future {
        let answer = Cached::tagged(self.body, self.etag, None, request.headers());
        std::future::ready(answer.into_response())
    }
}

/// The document as this VTN serves it, for embedders that serve it elsewhere.
pub fn document(config: &super::VtnConfig) -> serde_json::Value {
    let mut document: serde_json::Value =
        serde_json::from_str(DOCUMENT).expect("the generated document is valid JSON");
    let Some(root) = document.as_object_mut() else {
        return document;
    };

    // Relative, so it resolves correctly behind any hostname or proxy.
    let base = config.base_path.trim_end_matches('/');
    root.insert(
        "servers".into(),
        serde_json::json!([{
            "url": if base.is_empty() { "/" } else { base },
            "description": "this VTN",
        }]),
    );

    if let Some(info) = root.get_mut("info").and_then(|i| i.as_object_mut()) {
        info.insert(
            "x-openadr-implementation".into(),
            serde_json::json!({
                "name": env!("CARGO_PKG_NAME"),
                "version": env!("CARGO_PKG_VERSION"),
                "specVersion": crate::SPEC_VERSION,
            }),
        );
    }

    let Some(paths) = root.get_mut("paths").and_then(|p| p.as_object_mut()) else {
        return document;
    };

    // Optional features that are off are not described.
    if config.websocket.is_none() {
        paths.remove(WEBSOCKET_PATH);
    }
    if !config.mqtt_uploads() {
        paths.remove(UPLOAD_PATH);
    }

    if config.mqtt.is_none() {
        paths.retain(|path, _| !path.starts_with(MQTT_PREFIX));
    } else {
        for (path, summary) in EXTENSION_TOPICS {
            paths.insert((*path).into(), topic_operation(summary));
        }
    }

    document
}

/// Topic endpoints this VTN serves that 3.1.0 does not declare: they name the private topics the
/// fan-out publishes a VEN's own reports and subscriptions to.
const EXTENSION_TOPICS: &[(&str, &str)] = &[
    (
        "/notifiers/mqtt/topics/vens/{venID}/reports",
        "topic names for operations on this VEN's own reports",
    ),
    (
        "/notifiers/mqtt/topics/vens/{venID}/subscriptions",
        "topic names for operations on this VEN's own subscriptions",
    ),
];

fn topic_operation(summary: &str) -> serde_json::Value {
    serde_json::json!({
        "get": {
            "tags": ["MQTT_notifier"],
            "summary": summary,
            "x-openadr-extension": "not declared by openadr3.yaml; see the VTN's spec notes",
            "parameters": [{
                "name": "venID",
                "in": "path",
                "required": true,
                "schema": { "$ref": "#/components/schemas/objectID" },
            }],
            "security": [{ "oAuth2ClientCredentials": ["read_ven_objects"] }],
            "responses": {
                "200": {
                    "description": "OK",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/notifierOperationsTopics" },
                        },
                    },
                },
                "403": { "$ref": "#/components/responses/forbidden" },
                "404": { "$ref": "#/components/responses/notFound" },
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vtn::VtnConfig;

    fn config() -> VtnConfig {
        VtnConfig {
            base_path: "/openadr3/1.1.0".into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_document_names_this_vtn_rather_than_a_mock() {
        let document = document(&config());
        assert_eq!(document["servers"][0]["url"], "/openadr3/1.1.0");
        // The published file points at SwaggerHub's mock server.
        assert!(
            !document.to_string().contains("swaggerhub"),
            "the mock server survived into the served document"
        );
    }

    #[test]
    fn a_vtn_with_no_broker_describes_no_broker_endpoints() {
        let document = document(&config());
        let paths = document["paths"].as_object().unwrap();
        assert!(
            paths.keys().all(|p| !p.starts_with(MQTT_PREFIX)),
            "a VTN that answers 501 for every topic endpoint described them anyway"
        );
        // And the rest is still there.
        assert!(paths.contains_key("/programs"));
        assert!(paths.contains_key("/notifiers"));
    }

    #[test]
    fn a_vtn_with_a_broker_describes_its_extensions_as_extensions() {
        let config = VtnConfig {
            mqtt: Some(crate::model::MqttNotifierBinding {
                upstream_supported: false,
                uris: vec!["mqtts://broker.test:8883".into()],
                serialization: crate::model::Serialization::Json,
                authentication: crate::model::MqttAuthentication::Anonymous,
            }),
            ..config()
        };
        let document = super::document(&config);
        let paths = document["paths"].as_object().unwrap();
        assert!(paths.contains_key("/notifiers/mqtt/topics/programs"));
        let extension = &paths["/notifiers/mqtt/topics/vens/{venID}/reports"]["get"];
        assert!(
            extension["x-openadr-extension"].is_string(),
            "an endpoint the document does not declare was served as if it did"
        );
    }

    #[test]
    fn program_name_is_described_as_the_document_declares_it() {
        // 1.1.0 declares `?programName=` itself `[CL API-19]`, so it is no extension.
        let document = document(&config());
        let parameters = document["paths"]["/programs"]["get"]["parameters"]
            .as_array()
            .unwrap();
        let program_name = parameters
            .iter()
            .find(|p| p["name"] == "programName")
            .expect("1.1.0 declares ?programName=");
        assert!(program_name.get("x-openadr-extension").is_none());
    }

    #[test]
    fn the_document_says_where_it_came_from() {
        let document = document(&config());
        let source = document["info"]["x-openadr-source"].as_str().unwrap();
        assert!(source.contains("OpenADR Alliance"), "{source}");
        assert!(source.contains("Apache-2.0"), "{source}");
        assert_eq!(
            document["info"]["x-openadr-implementation"]["specVersion"],
            crate::SPEC_VERSION
        );
    }
}
