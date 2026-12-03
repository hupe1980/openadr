//! Reports uploaded over MQTT `[Def §MQTT Upstream]` `[CL API-12]`.
//!
//! A VEN publishes an `mqttUploadRequest` on the topic `GET /notifiers/mqtt/topics/upload/report`
//! gave it, [`Topics::upload_report`](super::Topics::upload_report), and this task files it.
//!
//! An MQTT message carries no verifiable identity, so the broker's ACL is the identity check:
//! `/internal/mqtt/acl` lets only the owning VEN's `clientID` publish on an upload topic, and the
//! owner is taken from the topic, never the body. Without that ACL anyone who can publish can file
//! reports as any VEN.
//!
//! Filing goes through `store_report`, the same function as `POST /reports`. Only `POST` is acted
//! on: a `reportRequest` names no report, so `PUT` and `DELETE` are dropped, counted and logged.
//! Each message yields one `openadr_mqtt_uploads_total{outcome}` increment and, when dropped, one
//! log line.
//!
//! Uploads are QoS 1 (at least once), so a redelivered message is stored twice. The spec defines no
//! idempotency key and a content hash would merge legitimate identical readings, so duplicates are
//! kept.

use std::sync::Arc;

use crate::model::{MqttUploadRequest, ObjectType, UploadOperation};
use crate::mqtt::{BrokerAddress, Connection, ConnectionConfig, Incoming, QoS};
use crate::vtn::AppState;

use super::{MqttConfig, MqttError, Topics};

/// Files reports VENs publish on their upload topics.
/// Built from [`VtnBuilder::mqtt_uploads`](crate::vtn::VtnBuilder::mqtt_uploads) and spawned by
/// [`Vtn::serve`](crate::vtn::Vtn::serve). Tests call [`UploadIngest::handle`] directly.
#[derive(Debug, Clone)]
pub struct UploadIngest {
    state: AppState,
    config: MqttConfig,
}

/// What became of one upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadOutcome {
    /// Filed as a report, with this id.
    Stored(crate::model::ObjectId),
    /// Dropped, for the reason given. The label is the `outcome` of the counter.
    Dropped(&'static str),
}

impl UploadIngest {
    /// An ingest for a VTN's state, connecting with `config`.
    /// `config` names the broker and the VTN publisher's credentials, the only identity
    /// `/internal/mqtt/acl` lets subscribe to upload topics.
    pub fn new(state: AppState, config: MqttConfig) -> Self {
        Self { state, config }
    }

    /// Connect, subscribe to every VEN's upload topic, and file what arrives, until aborted.
    /// The subscription is renewed after every reconnect.
    pub fn spawn(self) -> Result<tokio::task::JoinHandle<()>, MqttError> {
        let address = BrokerAddress::parse(&self.config.url)?;
        let filter = self.topics().upload_reports_filter();
        let (events, mut incoming) = tokio::sync::mpsc::channel(64);
        let connection = Connection::open(
            address,
            ConnectionConfig {
                // Its own session: two connections sharing a client identifier kick each other off.
                client_id: format!("{}-uploads", self.config.client_id),
                username: self.config.username.clone(),
                password: self.config.password.clone(),
                keep_alive: self.config.keep_alive,
                ack_timeout: self.config.publish_timeout,
                ..Default::default()
            },
            vec![(filter, QoS::AtLeastOnce)],
            events,
        );
        Ok(tokio::spawn(async move {
            // Held for the life of the task: dropping it disconnects.
            let _connection: Arc<Connection> = connection;
            while let Some(event) = incoming.recv().await {
                match event {
                    Incoming::Message { topic, payload } => {
                        self.handle(&topic, &payload).await;
                    }
                    Incoming::Connected(_) => tracing::info!("upload ingest connected"),
                    Incoming::Disconnected(why) => {
                        tracing::warn!(reason = %why, "upload ingest disconnected")
                    }
                }
            }
        }))
    }

    /// File one message, as it arrived on `topic`.
    pub async fn handle(&self, topic: &str, payload: &[u8]) -> UploadOutcome {
        let outcome = self.file(topic, payload).await;
        let label = match &outcome {
            UploadOutcome::Stored(_) => "stored",
            UploadOutcome::Dropped(reason) => reason,
        };
        self.state.metrics.record_upload(label);
        outcome
    }

    async fn file(&self, topic: &str, payload: &[u8]) -> UploadOutcome {
        // Size check before parsing, as on the REST path (SR-004).
        if payload.len() > self.state.config.max_body_bytes {
            tracing::warn!(%topic, bytes = payload.len(), "upload dropped: larger than max_body_bytes");
            return UploadOutcome::Dropped("too_large");
        }
        let Some(ven_id) = self.topics().upload_report_ven(topic) else {
            // The subscription filter admits only upload topics, so this is a broker misrouting.
            tracing::warn!(%topic, "upload dropped: not an upload topic");
            return UploadOutcome::Dropped("malformed");
        };
        let request: MqttUploadRequest = match serde_json::from_slice(payload) {
            Ok(request) => request,
            Err(e) => {
                tracing::warn!(%topic, error = %e, "upload dropped: not an mqttUploadRequest");
                return UploadOutcome::Dropped("malformed");
            }
        };
        if request.object_type != ObjectType::Report {
            tracing::warn!(%topic, object_type = %request.object_type.as_str(), "upload dropped: only reports are uploaded");
            return UploadOutcome::Dropped("malformed");
        }
        if request.operation != UploadOperation::Post {
            // `[CL API-12]`: a `reportRequest` names no report to replace or remove.
            tracing::warn!(
                %topic, operation = ?request.operation,
                "upload dropped: only POST is defined — a reportRequest names no report to update \
                 or delete [CL API-12]"
            );
            return UploadOutcome::Dropped("operation");
        }
        // The owner comes from the topic, which the broker's ACL bound to that VEN's `clientID`.
        let owner = match self.state.storage.get_ven(&ven_id).await {
            Ok(ven) => ven.client_id,
            Err(e) => {
                tracing::warn!(%topic, error = %e, "upload dropped: the topic names no VEN");
                return UploadOutcome::Dropped("unknown_ven");
            }
        };
        match crate::vtn::api::reports::store_report(&self.state, owner, request.object).await {
            Ok(report) => UploadOutcome::Stored(report.id),
            Err(e) => {
                tracing::warn!(%topic, error = %e, "upload refused, as POST /reports would refuse it");
                UploadOutcome::Dropped("refused")
            }
        }
    }

    fn topics(&self) -> Topics {
        Topics::new(self.state.config.mqtt_topic_prefix.clone())
    }
}
