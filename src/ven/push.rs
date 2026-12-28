//! The VEN side of MQTT push `[CL 3.1.0 issue 114]`, for a VEN that cannot receive an inbound
//! `POST`.
//!
//! A message is a hint, not an instruction: its payload is ignored, the subscriber calls
//! [`Waker::wake`], and the runtime's conditional sync re-reads from the VTN. A broker is a third
//! party, so the worst a hostile one can do is make the VEN poll more often; and since polling
//! continues, a missed message costs latency, not correctness `[Def §Notifications > MQTT]`.
//!
//! Topics are discovered from the VTN (`GET /notifiers`, then
//! `/notifiers/mqtt/topics/vens/{venID}/…`), never constructed locally, so the names cannot drift
//! from the VTN's.
//!
//! [`VenRuntime::run`] connects this itself when [`VenConfig::push`](super::VenConfig::push) says
//! [`Push::Mqtt`](super::Push::Mqtt).

use std::sync::Arc;
use std::time::Duration as StdDuration;

use super::{Meter, VenError, VenRuntime, Waker};
use crate::client::{Client, VirtualEndNode};
use crate::model::{MqttAuthentication, MqttNotifierBinding, ObjectId};
use crate::mqtt::{
    BrokerAddress, BrokerCredentials, Connection, ConnectionConfig, Incoming, Login, MqttError, QoS,
};

/// How the subscriber behaves.
#[derive(Debug, Clone)]
pub struct MqttPushConfig {
    /// Client identifier presented to the broker. Must be unique per connection, since a broker
    /// evicts the older session holding a client id.
    ///
    /// `None` derives one from the VEN's id.
    pub client_id: Option<String>,
    /// Keep-alive interval.
    pub keep_alive: StdDuration,
    /// Longest pause between reconnection attempts.
    ///
    /// The transport backs off exponentially from 250 ms up to this.
    pub max_backoff: StdDuration,
}

impl Default for MqttPushConfig {
    fn default() -> Self {
        Self {
            client_id: None,
            keep_alive: StdDuration::from_secs(30),
            max_backoff: StdDuration::from_secs(30),
        }
    }
}

/// A live subscription to this VEN's notification topics.
///
/// Dropping it stops the subscriber; the VEN keeps polling.
#[derive(Debug)]
pub struct MqttPush {
    topics: Vec<String>,
    broker: BrokerAddress,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MqttPush {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MqttPush {
    /// Discover the broker and this VEN's topics, connect, and wake the runtime on every message.
    ///
    /// Returns `Ok(None)` when the VTN offers no broker, which is legal: MQTT is optional
    /// `[Def §Notifications > MQTT]`.
    ///
    /// # Errors
    ///
    /// [`VenError::NotRegistered`] before [`VenRuntime::register`] (topics are named after the
    /// VEN's id), or any failure discovering the binding and topics.
    pub async fn connect<M: Meter>(
        ven: &VenRuntime<M>,
        config: MqttPushConfig,
    ) -> Result<Option<Self>, VenError> {
        let ven_id = ven.ven_id().ok_or(VenError::NotRegistered)?;
        Self::start(ven.client(), &ven_id, ven.waker(), config).await
    }

    /// The same, for a caller wiring the parts together itself.
    pub async fn start(
        client: &Client<VirtualEndNode>,
        ven_id: &ObjectId,
        waker: Waker,
        config: MqttPushConfig,
    ) -> Result<Option<Self>, VenError> {
        let notifiers = client.notifiers().await?;
        let Some(binding) = notifiers.mqtt else {
            tracing::info!("this VTN offers no MQTT notifier; the VEN will poll");
            return Ok(None);
        };
        let broker = choose_broker(&binding, client.allows_insecure_broker())?;

        let topics = Self::discover(client, ven_id).await?;
        if topics.is_empty() {
            return Err(VenError::Protocol(
                "the VTN named no topics this VEN may subscribe to".into(),
            ));
        }

        let client_id = config
            .client_id
            .clone()
            .unwrap_or_else(|| format!("openadr-ven-{ven_id}"));

        let credentials = broker_credentials(client, binding.authentication)?;

        // QoS 1: the broker holds messages while the VEN is disconnected, and a duplicate hint is
        // harmless.
        let filters: Vec<(String, QoS)> = topics
            .iter()
            .map(|t| (t.clone(), QoS::AtLeastOnce))
            .collect();

        // The connection subscribes on every connect, and retries a subscription the broker refused.
        let (events, incoming) = tokio::sync::mpsc::channel(32);
        let connection = Connection::open(
            broker.clone(),
            ConnectionConfig {
                client_id,
                credentials,
                trusted_roots: client.broker_roots().to_vec(),
                keep_alive: config.keep_alive,
                max_backoff: config.max_backoff,
                ..Default::default()
            },
            filters,
            events,
        );

        let task = tokio::spawn(run(incoming, waker, connection));
        tracing::info!(broker = %broker, topics = topics.len(), "subscribed to VTN notifications");
        Ok(Some(Self {
            topics,
            broker,
            task,
        }))
    }

    /// The topics being watched, in subscription order.
    pub fn topics(&self) -> &[String] {
        &self.topics
    }

    /// The broker in use.
    pub fn broker(&self) -> &BrokerAddress {
        &self.broker
    }

    /// Ask the VTN which topics this VEN may subscribe to.
    ///
    /// One wildcard topic per endpoint where the VTN offers `ALL`, the individual operations
    /// otherwise.
    async fn discover(
        client: &Client<VirtualEndNode>,
        ven_id: &ObjectId,
    ) -> Result<Vec<String>, VenError> {
        // Its own `ven` and `resource` objects too: they carry what it has been granted.
        let paths = [
            format!("vens/{ven_id}/events"),
            format!("vens/{ven_id}/programs"),
            format!("vens/{ven_id}"),
            format!("vens/{ven_id}/resources"),
        ];

        let mut topics = Vec::new();
        for path in paths {
            // The `ven` and `resource` endpoints are extensions; a VTN may not serve them.
            let response = match client.mqtt_topics(&path).await {
                Ok(response) => response,
                Err(e) if e.status() == Some(404) => {
                    tracing::debug!(path, "this VTN does not offer that topic endpoint");
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let t = response.topics;
            match t.all {
                Some(all) => topics.push(all),
                None => {
                    topics.extend(t.create);
                    topics.push(t.update);
                    topics.push(t.delete);
                }
            }
        }
        topics.sort();
        topics.dedup();
        Ok(topics)
    }
}

/// The broker to connect to: the first of the binding's URIs with TLS, whatever their order.
///
/// Without one, a broker that wants the access token as its password is refused unless
/// `allow_insecure` says otherwise.
fn choose_broker(
    binding: &MqttNotifierBinding,
    allow_insecure: bool,
) -> Result<BrokerAddress, VenError> {
    // A URI of a kind this client does not speak, such as MQTT over WebSocket, is not for it.
    let usable: Vec<_> = binding
        .uris
        .iter()
        .filter_map(|uri| BrokerAddress::parse(uri).ok())
        .collect();
    if let Some(broker) = usable.iter().find(|b| b.is_tls()) {
        return Ok(broker.clone());
    }
    let Some(broker) = usable.first() else {
        return Err(VenError::Protocol(
            "the MQTT binding names no mqtts:// or mqtt:// broker".into(),
        ));
    };
    let sends_token = matches!(
        binding.authentication,
        MqttAuthentication::Oauth2BearerToken { .. }
    );
    if sends_token && !allow_insecure {
        return Err(VenError::Protocol(format!(
            "refusing {broker}: the access token would cross the network in the clear. Have the \
             VTN name an mqtts:// broker, or use allow_insecure_broker() for local testing"
        )));
    }
    Ok(broker.clone())
}

/// The username and password to present to the VTN's broker, fetched for every connect because an
/// access token expires while a connection lives.
///
/// `[Def §Notifier Constants]`: the access token is the password and the username is the client id
/// the token proves ([`MqttAuthentication::resolve_username`]), since the broker's ACL is keyed on
/// it. An unknown username is an error rather than sent empty, which would only fail as an endless
/// reconnect.
fn broker_credentials(
    client: &Client<VirtualEndNode>,
    authentication: MqttAuthentication,
) -> Result<BrokerCredentials, VenError> {
    if !matches!(authentication, MqttAuthentication::Oauth2BearerToken { .. }) {
        return Ok(BrokerCredentials::default());
    }
    let username = authentication
        .resolve_username(client.client_id())
        .ok_or_else(|| {
            VenError::Protocol(
                "the broker wants this VEN's clientID as its MQTT username, and a pre-shared \
                 bearer token does not say what that is — configure client credentials, or a \
                 fixed username in the VTN's binding"
                    .into(),
            )
        })?
        .to_string();
    let client = client.clone();
    Ok(BrokerCredentials::per_connect(move |refused| {
        let (client, username) = (client.clone(), username.clone());
        async move {
            let failed = |e: crate::client::ClientError| MqttError::Login(e.to_string());
            let mut token = client.access_token().await.map_err(failed)?;
            if refused && let Some(refused) = token.take() {
                client.discard_token(&refused).await;
                token = client.access_token().await.map_err(failed)?;
            }
            Ok(Login {
                username: Some(username),
                password: token,
            })
        }
    }))
}

/// Files this VEN's reports over the VTN's broker instead of `POST /reports`
/// `[Def §MQTT Upstream]` `[CL API-12]`.
///
/// Meant for high-frequency telemetry. Install it with
/// [`VenRuntime::upload_over`](super::VenRuntime::upload_over) and
/// [`VenRuntime::submit_due_reports`](super::VenRuntime::submit_due_reports) uses it.
///
/// MQTT has no reply: a report the VTN refuses is dropped there and this side sees only the
/// broker's acknowledgement. Use REST when a refusal must reach the VEN.
#[derive(Debug)]
pub struct MqttUpload {
    topic: String,
    connection: Arc<Connection>,
    publish_timeout: StdDuration,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MqttUpload {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MqttUpload {
    /// Ask the VTN for this VEN's upload topic and connect to its broker.
    ///
    /// `Ok(None)` when the VTN offers no MQTT binding or does not say `upstreamSupported`; keep
    /// filing over REST then.
    pub async fn connect<M: Meter>(ven: &VenRuntime<M>) -> Result<Option<Self>, VenError> {
        let ven_id = ven.ven_id().ok_or(VenError::NotRegistered)?;
        let client = ven.client();
        let notifiers = client.notifiers().await?;
        let Some(binding) = notifiers.mqtt.filter(|b| b.upstream_supported) else {
            tracing::info!("this VTN takes no reports over MQTT; filing over REST");
            return Ok(None);
        };
        let broker = choose_broker(&binding, client.allows_insecure_broker())?;
        // The VTN names the topic; this side never builds one.
        let topics = client.mqtt_topics("upload/report").await?.topics;
        let topic = topics.create.unwrap_or(topics.update);
        let credentials = broker_credentials(client, binding.authentication)?;
        let (events, mut incoming) = tokio::sync::mpsc::channel(8);
        let connection = Connection::open(
            broker,
            ConnectionConfig {
                client_id: format!("openadr-ven-{ven_id}-upload"),
                credentials,
                trusted_roots: client.broker_roots().to_vec(),
                ..Default::default()
            },
            Vec::new(),
            events,
        );
        let task = tokio::spawn(async move {
            while let Some(event) = incoming.recv().await {
                if let Incoming::Disconnected(why) = event {
                    tracing::warn!(reason = %why, "MQTT upload connection lost; reconnecting");
                }
            }
        });
        tracing::info!(%topic, "filing reports over MQTT");
        Ok(Some(Self {
            topic,
            connection,
            publish_timeout: StdDuration::from_secs(15),
            task,
        }))
    }

    /// The topic reports are published on.
    pub fn topic(&self) -> &str {
        &self.topic
    }

    /// Publish one report at QoS 1, returning once the broker has acknowledged it.
    ///
    /// The acknowledgement is the broker's, not the VTN's: see the type's documentation.
    pub async fn upload(&self, report: &crate::model::ReportRequest) -> Result<(), VenError> {
        let body = serde_json::to_vec(&crate::model::MqttUploadRequest::post(report.clone()))
            .map_err(|e| VenError::Protocol(e.to_string()))?;
        tokio::time::timeout(
            self.publish_timeout,
            self.connection
                .publish(&self.topic, body, QoS::AtLeastOnce, false),
        )
        .await
        .map_err(|_| VenError::Broker("the upload was not acknowledged in time".into()))?
        .map_err(|e| VenError::Broker(format!("upload not published: {e}")))
    }
}

/// Wake the runtime on every message that arrives, and on every reconnect.
///
/// The payload is deliberately never bound, so it cannot be acted on or logged.
///
/// Owns the connection, so aborting this task (dropping [`MqttPush`]) closes the socket.
async fn run(
    mut incoming: tokio::sync::mpsc::Receiver<Incoming>,
    waker: Waker,
    connection: Arc<Connection>,
) {
    let _connection = connection;
    while let Some(event) = incoming.recv().await {
        match event {
            Incoming::Message { topic, receipt, .. } => {
                tracing::debug!(%topic, "notification received; syncing early");
                waker.wake();
                receipt.acknowledge();
            }
            Incoming::Connected(ack) => {
                tracing::info!(
                    session_present = ack.session_present,
                    "connected to the MQTT broker"
                );
            }
            // Whatever changed before this may have been missed, so re-read
            // `[Def §Notifications > MQTT]`.
            Incoming::Subscribed => waker.wake(),
            Incoming::Disconnected(why) => {
                tracing::warn!(reason = %why, "MQTT connection lost; reconnecting")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Serialization;

    #[test]
    fn a_token_goes_to_a_broker_with_tls_only() {
        let binding = |uris: &[&str], authentication: &MqttAuthentication| MqttNotifierBinding {
            upstream_supported: false,
            uris: uris.iter().map(ToString::to_string).collect(),
            serialization: Serialization::Json,
            authentication: authentication.clone(),
        };
        let token = MqttAuthentication::Oauth2BearerToken {
            username: "ven".into(),
        };
        let chosen = |uris: &[&str], authentication, insecure| {
            choose_broker(&binding(uris, authentication), insecure).map(|b| b.to_string())
        };
        let both = ["wss://b/mqtt", "mqtt://b", "mqtts://b"];
        for insecure in [false, true] {
            assert_eq!(chosen(&both, &token, insecure).unwrap(), "mqtts://b:8883");
        }
        let plain = ["mqtt://b"];
        let refused = chosen(&plain, &token, false).unwrap_err().to_string();
        assert!(refused.contains("in the clear"), "{refused}");
        assert_eq!(chosen(&plain, &token, true).unwrap(), "mqtt://b:1883");
        // Nothing secret in it.
        let anonymous = MqttAuthentication::Anonymous;
        assert_eq!(chosen(&plain, &anonymous, false).unwrap(), "mqtt://b:1883");
        assert!(chosen(&["wss://b/mqtt"], &anonymous, true).is_err());
    }
}
