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
//! A message is acknowledged once it is stored or finally refused. One the storage cannot take is
//! tried again, and a VTN that stops first is sent it again.
//!
//! Uploads are QoS 1 (at least once), so a redelivered message is stored twice. The spec defines no
//! idempotency key and a content hash would merge legitimate identical readings, so duplicates are
//! kept.

use std::sync::Arc;
use std::time::Duration;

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
    /// Not filed, because the storage failed. The same message may be filed later.
    Deferred,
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
                credentials: self.config.credentials(),
                trusted_roots: self.config.trusted_roots.clone(),
                keep_alive: self.config.keep_alive,
                ack_timeout: self.config.publish_timeout,
                max_backoff: super::mqtt::RECONNECT_WITHIN,
            },
            vec![(filter, QoS::AtLeastOnce)],
            events,
        );
        Ok(tokio::spawn(async move {
            // Held for the life of the task: dropping it disconnects.
            let _connection: Arc<Connection> = connection;
            while let Some(event) = incoming.recv().await {
                match event {
                    Incoming::Message {
                        topic,
                        payload,
                        receipt,
                    } => {
                        // The broker keeps an unacknowledged message, so waiting here loses
                        // nothing: a VTN stopped meanwhile is sent it again.
                        let settled = until_settled(
                            crate::pace::Backoff::new(
                                Duration::from_millis(250),
                                Duration::from_secs(30),
                                crate::pace::seed_from(&topic),
                            ),
                            || self.handle(&topic, &payload),
                            || self.state.storage.healthy(),
                        )
                        .await;
                        if settled {
                            receipt.acknowledge();
                        } else {
                            tracing::error!(%topic, "upload set aside: the storage is well and \
                                still cannot take it; the broker will send it again");
                        }
                    }
                    Incoming::Connected(_) => {}
                    Incoming::Subscribed => tracing::info!("upload ingest connected"),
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
            UploadOutcome::Deferred => "deferred",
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
        // The rules `POST /reports` applies to a VEN's body, applied to the one this message carries.
        #[derive(serde::Deserialize)]
        struct Carried {
            object: crate::vtn::api::Claims,
        }
        let claimed = crate::vtn::api::refuse_nul(payload)
            .and_then(|()| Ok(serde_json::from_slice::<Carried>(payload)?))
            .and_then(|carried| carried.object.refuse());
        if let Err(e) = claimed {
            tracing::warn!(%topic, error = %e, "upload refused, as POST /reports would refuse it");
            return UploadOutcome::Dropped("refused");
        }
        // The owner comes from the topic, which the broker's ACL bound to that VEN's `clientID`.
        let owner = match self.state.storage.get_ven(&ven_id).await {
            Ok(ven) => ven.client_id,
            Err(crate::vtn::store::StorageError::NotFound { .. }) => {
                tracing::warn!(%topic, "upload dropped: the topic names no VEN");
                return UploadOutcome::Dropped("unknown_ven");
            }
            Err(e) => {
                tracing::error!(%topic, error = %e, "upload deferred: the storage failed");
                return UploadOutcome::Deferred;
            }
        };
        match crate::vtn::api::reports::store_report(&self.state, owner, request.object).await {
            Ok(report) => UploadOutcome::Stored(report.id),
            Err(e) if e.status().is_server_error() => {
                tracing::error!(%topic, error = %e, "upload deferred: the storage failed");
                UploadOutcome::Deferred
            }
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

/// How often one message may fail on storage that is otherwise well.
const TRIES: u32 = 5;

/// Try until the message is stored or refused. `false` when it alone cannot be stored: it must not
/// hold up every other VEN's reports.
async fn until_settled<A, H>(
    mut backoff: crate::pace::Backoff,
    mut attempt: impl FnMut() -> A,
    mut healthy: impl FnMut() -> H,
) -> bool
where
    A: Future<Output = UploadOutcome>,
    H: Future<Output = bool>,
{
    let mut failed_while_healthy = 0;
    while attempt().await == UploadOutcome::Deferred {
        if healthy().await {
            failed_while_healthy += 1;
        }
        if failed_while_healthy == TRIES {
            return false;
        }
        tokio::time::sleep(backoff.next()).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Settle a message that fails `failures` times, on storage that is well or not.
    async fn settle(failures: u32, well: bool) -> (bool, u32) {
        let mut tries = 0;
        let quick = Duration::from_micros(1);
        let settled = until_settled(
            crate::pace::Backoff::new(quick, quick, 1),
            || {
                tries += 1;
                let outcome = match tries > failures {
                    true => UploadOutcome::Dropped("refused"),
                    false => UploadOutcome::Deferred,
                };
                async { outcome }
            },
            || async { well },
        )
        .await;
        (settled, tries)
    }

    #[tokio::test]
    async fn an_outage_is_waited_out_and_a_poisoned_message_is_set_aside() {
        assert_eq!(settle(100, false).await, (true, 101), "the outage ended");
        assert_eq!(settle(4, true).await, (true, 5));
        assert_eq!(settle(100, true).await, (false, 5), "it held up the queue");
    }
}
