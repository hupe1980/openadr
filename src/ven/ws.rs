//! The VEN's half of WebSocket push `[Def §Notifications > WebSocket]`.
//!
//! As with [`MqttPush`](super::MqttPush), a notification is only a hint: each frame wakes the
//! runtime, which re-reads from the VTN, so a missed frame costs latency, not correctness. Unlike
//! MQTT it needs no broker, only an outbound HTTPS connection.
//!
//! [`VenRuntime::run`] connects this itself when [`VenConfig::push`](super::VenConfig::push) says
//! [`Push::WebSocket`](super::Push::WebSocket).

use std::time::{Duration as StdDuration, Instant};

use futures_util::StreamExt as _;

use super::{Meter, VenError, VenRuntime, Waker};
use crate::client::{Client, VirtualEndNode};
use crate::model::{
    ClientName, Mechanism, ObjectOperation, ObjectType, Operation, Subscription,
    SubscriptionRequest,
};
use crate::pace::{Backoff, pause};

/// What a VEN watches: its events and programmes, and its own `ven` and `resource` objects, whose
/// change is a change to what it has been granted.
const WATCHED: [ObjectType; 4] = [
    ObjectType::Event,
    ObjectType::Program,
    ObjectType::Ven,
    ObjectType::Resource,
];

/// A live WebSocket to the VTN that wakes the runtime on every notification.
///
/// Dropping it closes the connection; polling continues, so that is safe.
#[derive(Debug)]
pub struct WebSocketPush {
    subscription: Subscription,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for WebSocketPush {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl WebSocketPush {
    /// Make sure this VEN has a `WEBSOCKET` subscription, connect, and wake the runtime on every
    /// frame. Reconnects after a close, with a fresh token, until dropped.
    ///
    /// Returns `Ok(None)` when the VTN does not offer WebSocket (`WEBSOCKET: false` in
    /// `GET /notifiers`). The subscription, one whose every entry is `WEBSOCKET` under this
    /// runtime's `clientName`, is found or created once and reused across restarts.
    pub async fn connect<M: Meter>(ven: &VenRuntime<M>) -> Result<Option<Self>, VenError> {
        let client = ven.client();
        if !client.notifiers().await?.websocket {
            return Ok(None);
        }
        let subscription = ensure_subscription(client, &ven.config.client_name).await?;
        // Connect here so a refusal (no `wss`, missing scope) is returned to the caller.
        let first = client.notifications().await?;
        let task = tokio::spawn(run(
            client.clone(),
            ven.waker(),
            first,
            ven.config.randomization_seed,
        ));
        tracing::info!(subscription = %subscription.id, "listening for VTN notifications over WebSocket");
        Ok(Some(Self { subscription, task }))
    }

    /// The `WEBSOCKET` subscription the VTN delivers on this connection.
    pub fn subscription(&self) -> &Subscription {
        &self.subscription
    }
}

/// This client's all-`WEBSOCKET` subscription, created if there is none.
async fn ensure_subscription(
    client: &Client<VirtualEndNode>,
    client_name: &ClientName,
) -> Result<Subscription, VenError> {
    // A VEN reads only its own subscriptions, so no filter beyond the shape is needed.
    let existing = client.subscriptions().list().await?;
    if let Some(found) = existing.into_iter().find(|s| {
        s.content.client_name == *client_name
            && !s.content.object_operations.is_empty()
            && s.content
                .object_operations
                .iter()
                .all(|op| op.mechanism == Mechanism::WebSocket)
    }) {
        return Ok(found);
    }
    let request = SubscriptionRequest::new(
        client_name.clone(),
        vec![ObjectOperation::websocket(
            WATCHED.to_vec(),
            vec![Operation::Create, Operation::Update, Operation::Delete],
        )],
    );
    Ok(client.subscriptions().create(&request).await?)
}

/// Wake on every frame; reconnect after every close but a replacement.
async fn run(
    client: Client<VirtualEndNode>,
    waker: Waker,
    mut stream: crate::client::Notifications,
    seed: u64,
) {
    let mut backoff = Backoff::new(
        StdDuration::from_millis(250),
        StdDuration::from_secs(60),
        seed,
    );
    let mut opened = Instant::now();
    loop {
        while let Some(item) = stream.next().await {
            match item {
                Ok(_) => waker.wake(),
                // A frame this crate cannot read is still a sign something changed.
                Err(crate::client::ClientError::Decode(e)) => {
                    tracing::debug!(error = %e, "unreadable notification; waking anyway");
                    waker.wake();
                }
                Err(e) => {
                    tracing::warn!(error = %e, "websocket failed");
                    break;
                }
            }
        }
        if let Some(close) = stream.close_frame() {
            if close.replaced() {
                // Another process holds this clientID's socket; reconnecting would evict each
                // other for ever. Polling still runs.
                tracing::warn!(
                    "another connection from this clientID replaced the WebSocket; not \
                     reconnecting, polling continues"
                );
                return;
            }
            tracing::info!(code = close.code, reason = %close.reason, "websocket closed by the VTN");
        }
        // There is no replay, so whatever arrived while disconnected is read now.
        waker.wake();
        backoff.after(opened.elapsed());
        loop {
            tokio::time::sleep(backoff.next()).await;
            match client.notifications().await {
                Ok(next) => {
                    stream = next;
                    opened = Instant::now();
                    // And whatever arrived while reconnecting.
                    waker.wake();
                    break;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "websocket reconnect failed");
                    tokio::time::sleep(pause(e.retry_after())).await;
                }
            }
        }
    }
}
