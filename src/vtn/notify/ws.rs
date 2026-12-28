//! WebSocket notifications `[Def §Notifications > WebSocket]` `[CL API-11]`.
//!
//! A `WEBSOCKET` subscription names no URL: the fan-out routes it to the subscribing client's own
//! connection, [`Route::Socket`](super::Route::Socket), with the same filter, target hiding and
//! outbox durability as a webhook. This hub holds one connection per `clientID` and hands each
//! frame to it.
//!
//! - **Keyed by the principal.** A connection is registered under its token's `clientID`; a client
//!   cannot name another (SR-007).
//! - **One connection per client.** A newer one replaces the old, which is closed with `4009`, so a
//!   half-open socket cannot hold a reconnecting client's notifications.
//! - **Bounded.** Each connection queues at most [`WebSocketPolicy::queue`] frames; a client that
//!   fills it is dropped with `1013` and re-reads over REST (SR-008).
//! - **Never more than the connection may read.** The subscription may have been made with a wider
//!   token than the one the connection presented, so a frame for a connection without `read_all` is
//!   held to what its client could read over REST at that moment.
//! - **No replay.** A notification for a client that is connected to no VTN instance waits
//!   [`DispatchConfig::socket_ttl`](crate::vtn::DispatchConfig) for it and is then dropped; the
//!   client re-reads over REST.
//!
//! [`WebSocketPolicy::queue`]: crate::vtn::WebSocketPolicy::queue

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use tokio::sync::{mpsc, oneshot};

use crate::core::{Access, Role};
use crate::model::ClientId;
use crate::model::notification::{AnyObject, Notification};
use crate::vtn::store::SharedStorage;

use super::{Channel, Delivery, DeliveryFailure, Notifier, Route};

/// Why the VTN closed a connection, with the close code it sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// A newer connection from the same `clientID` took over: `4009`.
    Replaced,
    /// The client fell behind and its queue filled: `1013` (try again later).
    TooSlow,
    /// The connection reached its maximum age: `1000`. The client reconnects with a fresh token.
    Expired,
}

impl CloseReason {
    /// The RFC 6455 close code.
    pub fn code(self) -> u16 {
        match self {
            CloseReason::Replaced => 4009,
            CloseReason::TooSlow => 1013,
            CloseReason::Expired => 1000,
        }
    }

    /// The close frame's reason text.
    pub fn text(self) -> &'static str {
        match self {
            CloseReason::Replaced => "replaced by a newer connection",
            CloseReason::TooSlow => "notification queue full; reconnect and re-read",
            CloseReason::Expired => "maximum connection age reached; reconnect",
        }
    }
}

/// One registered connection, as its writer sees it.
#[derive(Debug)]
pub struct Registration {
    /// Identifies this connection, so its writer can unregister it without removing a newer one.
    pub id: u64,
    /// The notification bodies to send, one text frame each.
    pub frames: mpsc::Receiver<String>,
    /// Fires when the hub wants this connection closed, and why.
    pub close: oneshot::Receiver<CloseReason>,
}

struct Slot {
    id: u64,
    /// Whether the token this connection presented carried `read_all`.
    reads_everything: bool,
    frames: mpsc::Sender<String>,
    close: oneshot::Sender<CloseReason>,
}

/// Holds one WebSocket connection per `clientID` and delivers [`Route::Socket`] frames to it.
///
/// Built when [`VtnBuilder::websocket`](crate::vtn::VtnBuilder::websocket) is set; also the
/// registry `GET /notifiers/ws` registers in.
pub struct WebSocketHub {
    slots: Mutex<HashMap<ClientId, Slot>>,
    next: AtomicU64,
    queue: usize,
    storage: SharedStorage,
}

impl std::fmt::Debug for WebSocketHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketHub")
            .field("connected", &self.lock().len())
            .field("queue", &self.queue)
            .finish()
    }
}

impl WebSocketHub {
    /// A hub whose connections each queue at most `queue` frames, reading grants from `storage`.
    pub fn new(queue: usize, storage: SharedStorage) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            queue: queue.max(1),
            storage,
        }
    }

    /// Register a connection for `client_id`, replacing — and closing with `4009` — any older one.
    /// `reads_everything` is what its token says: see
    /// [`Scopes::reads_everything`](crate::vtn::auth::Scopes::reads_everything).
    pub fn register(&self, client_id: ClientId, reads_everything: bool) -> Registration {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let (frames_tx, frames) = mpsc::channel(self.queue);
        let (close_tx, close) = oneshot::channel();
        let old = self.lock().insert(
            client_id,
            Slot {
                id,
                reads_everything,
                frames: frames_tx,
                close: close_tx,
            },
        );
        if let Some(old) = old {
            // The old writer may already be gone; then there is nobody to tell.
            let _ = old.close.send(CloseReason::Replaced);
        }
        Registration { id, frames, close }
    }

    /// Forget connection `id` of `client_id`, if it is still the registered one.
    /// Called by a writer on exit. The id check stops a replaced connection from unregistering its
    /// successor.
    pub fn unregister(&self, client_id: &ClientId, id: u64) {
        let mut slots = self.lock();
        if slots.get(client_id).is_some_and(|slot| slot.id == id) {
            slots.remove(client_id);
        }
    }

    /// The clients connected to this VTN instance. Another instance sharing the store has its own.
    pub fn connected(&self) -> Vec<ClientId> {
        self.lock().keys().cloned().collect()
    }

    /// The notification as `client_id`'s own connection may hear it, or `None` for nothing to send.
    async fn readable(
        &self,
        client_id: &ClientId,
        notification: &Notification,
    ) -> Result<Option<Notification>, DeliveryFailure> {
        let Some(everything) = self.lock().get(client_id).map(|slot| slot.reads_everything) else {
            return Ok(None);
        };
        if everything {
            return Ok(Some(notification.clone()));
        }
        let mut readable = notification.clone();
        let owner = match &notification.object {
            AnyObject::Ven(v) => Some(&v.client_id),
            AnyObject::Resource(r) => Some(&r.client_id),
            AnyObject::Report(r) => Some(&r.client_id),
            AnyObject::Subscription(s) => Some(&s.client_id),
            _ => None,
        };
        if super::is_owned_type(notification.object.object_type()) {
            return Ok((owner == Some(client_id)).then_some(readable));
        }
        let grant = self
            .storage
            .grant_for(client_id)
            .await
            .map_err(|e| DeliveryFailure::retriable(e.to_string()))?;
        let access = Access::by_id(Role::Ven {
            client_id: client_id.clone(),
            grant,
        });
        let Some(object) = super::for_recipient(&notification.object, &access) else {
            return Ok(None);
        };
        readable.object = object;
        Ok(Some(readable))
    }

    /// Queue one frame for `client_id`. Nothing connected is not an error: there is no replay.
    fn send(&self, client_id: &ClientId, frame: String) {
        let mut slots = self.lock();
        let Some(slot) = slots.get(client_id) else {
            return;
        };
        match slot.frames.try_send(frame) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!(%client_id, "websocket client fell behind; closing its connection");
                if let Some(slot) = slots.remove(client_id) {
                    let _ = slot.close.send(CloseReason::TooSlow);
                }
            }
            // The writer exited without unregistering yet; it is about to.
            Err(mpsc::error::TrySendError::Closed(_)) => {
                slots.remove(client_id);
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ClientId, Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Notifier for WebSocketHub {
    fn handles(&self, channel: Channel) -> bool {
        channel == Channel::WebSocket
    }

    async fn deliver(&self, delivery: &Delivery, _attempt: u32) -> Result<(), DeliveryFailure> {
        let Route::Socket { client_id } = &delivery.route else {
            return Err(DeliveryFailure::permanent(
                "the WebSocket hub was handed a delivery for another channel",
            ));
        };
        let Some(notification) = self.readable(client_id, &delivery.notification).await? else {
            return Ok(());
        };
        // The webhook body, byte for byte.
        let frame = serde_json::to_string(&notification)
            .map_err(|e| DeliveryFailure::permanent(e.to_string()))?;
        self.send(client_id, frame);
        Ok(())
    }

    fn sockets(&self) -> Option<Vec<ClientId>> {
        Some(self.lock().keys().cloned().collect())
    }

    fn name(&self) -> &'static str {
        "websocket"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Operation, Program, ProgramRequest};

    fn client(name: &str) -> ClientId {
        ClientId::new(name).unwrap()
    }

    fn hub(queue: usize) -> WebSocketHub {
        WebSocketHub::new(queue, crate::vtn::store::MemoryStorage::shared())
    }

    fn delivery(to: &str) -> Delivery {
        let program = Program {
            id: "p1".parse().unwrap(),
            created_date_time: crate::model::Timestamp::UNIX_EPOCH,
            modification_date_time: crate::model::Timestamp::UNIX_EPOCH,
            object_type: crate::model::ObjectType::Program,
            content: ProgramRequest::new("tou".parse().unwrap()),
        };
        Delivery {
            subscription_id: None,
            route: Route::Socket {
                client_id: client(to),
            },
            notification: Notification::new(Operation::Create, AnyObject::Program(program)),
        }
    }

    #[tokio::test]
    async fn a_frame_reaches_only_its_clients_connection() {
        let hub = hub(4);
        let mut a = hub.register(client("ven-a"), false);
        let mut b = hub.register(client("ven-b"), false);
        hub.deliver(&delivery("ven-a"), 1).await.unwrap();
        let frame = a.frames.try_recv().expect("ven-a gets its frame");
        assert!(frame.contains("\"operation\":\"CREATE\""), "{frame}");
        assert!(b.frames.try_recv().is_err(), "ven-b must get nothing");
    }

    #[tokio::test]
    async fn nobody_connected_is_complete_not_failed() {
        let hub = hub(4);
        hub.deliver(&delivery("ven-a"), 1).await.unwrap();
    }

    #[tokio::test]
    async fn a_second_connection_closes_the_first_with_4009() {
        let hub = hub(4);
        let mut first = hub.register(client("ven-a"), false);
        let mut second = hub.register(client("ven-a"), false);
        assert_eq!(first.close.try_recv(), Ok(CloseReason::Replaced));
        assert_eq!(CloseReason::Replaced.code(), 4009);
        hub.deliver(&delivery("ven-a"), 1).await.unwrap();
        assert!(second.frames.try_recv().is_ok());
        assert!(first.frames.try_recv().is_err());
        // The replaced writer exiting late must not unregister its successor.
        hub.unregister(&client("ven-a"), first.id);
        assert_eq!(hub.connected(), vec![client("ven-a")]);
        hub.unregister(&client("ven-a"), second.id);
        assert_eq!(hub.connected(), Vec::new());
    }

    #[tokio::test]
    async fn a_client_that_falls_behind_is_dropped_with_1013() {
        let hub = hub(2);
        let mut slow = hub.register(client("ven-a"), false);
        for _ in 0..3 {
            hub.deliver(&delivery("ven-a"), 1).await.unwrap();
        }
        assert_eq!(slow.close.try_recv(), Ok(CloseReason::TooSlow));
        assert_eq!(CloseReason::TooSlow.code(), 1013);
        assert!(hub.connected().is_empty());
    }

    #[test]
    fn it_claims_only_the_websocket_channel() {
        let hub = hub(1);
        assert!(hub.handles(Channel::WebSocket));
        assert!(!hub.handles(Channel::Webhook) && !hub.handles(Channel::Mqtt));
    }
}
