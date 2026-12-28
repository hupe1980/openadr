//! Push delivery.
//!
//! One change of state produces one notification, which then fans out to whoever is entitled to it:
//! webhook subscribers, MQTT topics, or nothing at all. The fan-out is where object privacy is
//! easiest to get wrong — publishing an event to a shared topic hands every VEN its competitors'
//! dispatch — so recipients are computed here, through the same [`Access`] the read path uses.

use async_trait::async_trait;
use std::sync::{Arc, Mutex};

mod callback;
#[cfg(feature = "mqtt")]
mod mqtt;
#[cfg(feature = "mqtt")]
mod upload;
#[cfg(feature = "webhook")]
mod webhook;
#[cfg(feature = "websocket")]
mod ws;

pub use callback::{CallbackPolicy, CallbackRejected, is_private};
#[cfg(feature = "mqtt")]
#[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
pub use mqtt::{MqttConfig, MqttError, MqttNotifier};
#[cfg(feature = "mqtt")]
#[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
pub use upload::{UploadIngest, UploadOutcome};
#[cfg(feature = "webhook")]
#[cfg_attr(docsrs, doc(cfg(feature = "webhook")))]
pub use webhook::{WebhookConfig, WebhookError, WebhookNotifier};
#[cfg(feature = "websocket")]
#[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
pub use ws::{CloseReason, Registration, WebSocketHub};

use crate::core::{Access, Role};
use crate::model::{
    ClientId, Mechanism, ObjectId, ObjectType, Operation, Subscription,
    notification::{AnyObject, Notification},
};
use crate::vtn::store::{Subscriber, SubscriberHealth};

/// Which transport a queued delivery belongs to.
///
/// A delivery is claimed by exactly one, which is what lets several transports share one outbox
/// without either of them guessing. Before this was a type, a webhook transport handed an MQTT
/// entry back as *delivered* — the queue row was removed and nothing had been published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Channel {
    /// An HTTP callback named by a REST subscription.
    Webhook,
    /// A topic on a message broker.
    Mqtt,
    /// A client's open WebSocket to the VTN `[Def §Notifications > WebSocket]`.
    WebSocket,
}

impl Channel {
    /// Every channel. Each has its own delivery slots, so a dead broker cannot hold up a socket.
    pub const ALL: [Channel; 3] = [Channel::Webhook, Channel::Mqtt, Channel::WebSocket];
}

impl core::fmt::Display for Channel {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Channel::Webhook => "webhook",
            Channel::Mqtt => "mqtt",
            Channel::WebSocket => "websocket",
        })
    }
}

/// Where a notification is going, and what the transport needs to send it there.
///
/// A sum rather than three `Option`s: "a callback URL and a topic" and "neither" were both
/// representable before, and the second one was silently treated as success.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Route {
    /// POST to a subscriber's callback.
    Webhook {
        /// Where to POST.
        callback_url: String,
        /// The token the receiver expects, if it asked for one.
        bearer_token: Option<String>,
    },
    /// Publish to a broker topic.
    Topic {
        /// The topic name, as the `/notifiers/.../topics/...` endpoints report it.
        topic: String,
    },
    /// Send over the WebSocket this client has open, if it has one `[Def §Notifications > WebSocket]`.
    ///
    /// Keyed by the subscription owner's `clientID`, which is also the only key the socket was
    /// registered under — the token that opened it proved that identity (SR-007).
    Socket {
        /// Whose socket.
        client_id: ClientId,
    },
}

impl Route {
    /// The part of the destination a receiver sees one object's changes on.
    ///
    /// Two notifications about one object on one line must arrive in the order they happened. For a
    /// broker the line is the topic *without* its operation: `…/update` and `…/delete` are
    /// different topics and one receiver.
    pub(crate) fn line(&self) -> &str {
        match self {
            Route::Webhook { callback_url, .. } => callback_url,
            Route::Topic { topic } => topic.rsplit_once('/').map_or(topic, |(root, _)| root),
            Route::Socket { client_id } => client_id.as_str(),
        }
    }

    /// Where this goes, as an operator reads it.
    pub(crate) fn destination(&self) -> &str {
        match self {
            Route::Webhook { callback_url, .. } => callback_url,
            Route::Topic { topic } => topic,
            Route::Socket { client_id } => client_id.as_str(),
        }
    }

    /// Which transport owns this route.
    pub fn channel(&self) -> Channel {
        match self {
            Route::Webhook { .. } => Channel::Webhook,
            Route::Topic { .. } => Channel::Mqtt,
            Route::Socket { .. } => Channel::WebSocket,
        }
    }

    /// The callback URL, for a webhook route.
    pub fn callback_url(&self) -> Option<&str> {
        match self {
            Route::Webhook { callback_url, .. } => Some(callback_url),
            _ => None,
        }
    }

    /// The bearer token, for a webhook route that asked for one.
    pub fn bearer_token(&self) -> Option<&str> {
        match self {
            Route::Webhook { bearer_token, .. } => bearer_token.as_deref(),
            _ => None,
        }
    }

    /// The topic, for a broker route.
    pub fn topic(&self) -> Option<&str> {
        match self {
            Route::Topic { topic } => Some(topic),
            _ => None,
        }
    }

    /// The client whose socket this goes to, for a WebSocket route.
    pub fn socket_client(&self) -> Option<&ClientId> {
        match self {
            Route::Socket { client_id } => Some(client_id),
            _ => None,
        }
    }
}

/// A notification bound for one recipient.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivery {
    /// The subscription that asked for it, if this came from the REST subscription mechanism.
    pub subscription_id: Option<ObjectId>,
    /// Where it is going.
    pub route: Route,
    /// The body.
    pub notification: Notification,
}

impl Delivery {
    /// Which transport owns this delivery.
    pub fn channel(&self) -> Channel {
        self.route.channel()
    }
}

/// Why one delivery attempt did not succeed.
///
/// The dispatcher makes exactly one decision from this — try again, or stop — so the type carries
/// exactly that, plus a message for the operator. Anything richer would be a transport's private
/// vocabulary leaking into the scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryFailure {
    /// What went wrong, for logs and for the outbox row.
    pub message: String,
    /// Whether trying again could plausibly work.
    ///
    /// A refused connection or a `503` is worth another attempt. A `400` is the receiver saying
    /// "not this, ever", and retrying it eight times only generates traffic and delays the point
    /// at which an operator sees the entry in the dead count.
    pub retriable: bool,
}

impl DeliveryFailure {
    /// A failure worth another attempt.
    pub fn retriable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retriable: true,
        }
    }

    /// A failure that no number of attempts would fix.
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retriable: false,
        }
    }
}

impl core::fmt::Display for DeliveryFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DeliveryFailure {}

/// Where notifications go.
///
/// A transport reports whether one attempt succeeded and does *not* retry: scheduling the next
/// attempt belongs to the dispatcher, which has the durable record of how many have been made
/// (see [`crate::vtn::Dispatcher`]). A transport that retried internally would hold a lease open
/// for the whole sequence and would lose its count on restart.
#[async_trait]
pub trait Notifier: Send + Sync + 'static {
    /// Which channels this transport can actually send on.
    ///
    /// The dispatcher asks before it hands anything over, so a delivery no transport claims is
    /// *recorded as undeliverable* rather than quietly completed — which is what a VTN advertising
    /// an MQTT binding with no publisher behind it would otherwise report.
    fn handles(&self, channel: Channel) -> bool;

    /// Attempt one delivery.
    ///
    /// Only ever called with a delivery whose channel [`Notifier::handles`] accepted.
    ///
    /// `attempt` is 1 for the first try. It exists so a transport can tell the receiver which try
    /// this is — the whole point of the header being there is that a receiver can recognise a
    /// repeat, and a transport that does not know cannot say.
    async fn deliver(&self, delivery: &Delivery, attempt: u32) -> Result<(), DeliveryFailure>;

    /// Prove that whoever named a callback URL controls it, before the VTN will ever post to it.
    ///
    /// `[Def §Security > Webhooks]` requires this when a subscription is created: without it, a client could
    /// point a subscription at a third party and have the VTN deliver to it — an amplifier with the
    /// VTN's own network position behind it.
    ///
    /// The default accepts, because a transport that never posts to a callback has nothing to
    /// prove; [`WebhookNotifier`] overrides it with the echo challenge.
    async fn verify_callback(&self, _callback_url: &str) -> Result<(), DeliveryFailure> {
        Ok(())
    }

    /// The clients whose WebSocket *this process* holds, or `None` if that does not matter here.
    ///
    /// Several VTN instances share one queue and each holds its own sockets, so an instance takes
    /// only the frames it can put on a wire. `None`, the default, takes any.
    fn sockets(&self) -> Option<Vec<ClientId>> {
        None
    }

    /// A human-readable name, for logs.
    fn name(&self) -> &'static str;
}

/// Drops everything. The default, so a VTN with no push configured still runs.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullNotifier;

#[async_trait]
impl Notifier for NullNotifier {
    // Claims everything, because dropping everything is the whole contract. A VTN with no push
    // configured queues nothing in the first place; one that queues and installs this has said so.
    fn handles(&self, _channel: Channel) -> bool {
        true
    }
    async fn deliver(&self, _delivery: &Delivery, _attempt: u32) -> Result<(), DeliveryFailure> {
        Ok(())
    }
    fn name(&self) -> &'static str {
        "null"
    }
}

/// Records deliveries in memory. For tests and for `openadr vtn --dry-run`.
#[derive(Debug, Default)]
pub struct RecordingNotifier {
    delivered: Mutex<Vec<Delivery>>,
}

impl RecordingNotifier {
    /// An empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// A shared recorder.
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::new())
    }

    /// Everything delivered so far.
    pub fn delivered(&self) -> Vec<Delivery> {
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Forget everything.
    pub fn clear(&self) {
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

#[async_trait]
impl Notifier for RecordingNotifier {
    fn handles(&self, _channel: Channel) -> bool {
        true
    }

    async fn deliver(&self, delivery: &Delivery, _attempt: u32) -> Result<(), DeliveryFailure> {
        tracing::debug!(
            object = %delivery.notification.object.object_type(),
            operation = %delivery.notification.operation,
            "notification recorded"
        );
        self.delivered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(delivery.clone());
        Ok(())
    }

    fn name(&self) -> &'static str {
        "recording"
    }
}

/// Several transports behind one [`Notifier`], routed by [`Channel`].
///
/// A VTN that offers webhooks *and* a broker has two transports and one outbox. Something has to
/// decide which entry belongs to which, and the answer has to be exhaustive: an entry nothing
/// claims must be reported as undeliverable, never returned as sent. That is the whole reason this
/// type exists rather than a `Vec` the dispatcher iterates hopefully.
#[derive(Default)]
pub struct Notifiers {
    transports: Vec<Arc<dyn Notifier>>,
}

impl std::fmt::Debug for Notifiers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifiers")
            .field(
                "transports",
                &self.transports.iter().map(|t| t.name()).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Notifiers {
    /// No transports. Every delivery is undeliverable, which is what an empty set means.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a transport. The first one that claims a channel gets its deliveries.
    pub fn with(mut self, notifier: Arc<dyn Notifier>) -> Self {
        self.transports.push(notifier);
        self
    }

    /// Wrap in an `Arc`, ready for [`VtnBuilder::notifier`](crate::vtn::VtnBuilder::notifier).
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// Whether anything has been added.
    pub fn is_empty(&self) -> bool {
        self.transports.is_empty()
    }

    fn transport_for(&self, channel: Channel) -> Option<&Arc<dyn Notifier>> {
        self.transports.iter().find(|t| t.handles(channel))
    }
}

#[async_trait]
impl Notifier for Notifiers {
    fn handles(&self, channel: Channel) -> bool {
        self.transport_for(channel).is_some()
    }

    async fn deliver(&self, delivery: &Delivery, attempt: u32) -> Result<(), DeliveryFailure> {
        let channel = delivery.channel();
        match self.transport_for(channel) {
            Some(transport) => transport.deliver(delivery, attempt).await,
            // Permanent, not retriable: no number of attempts installs a transport. The entry
            // lands in the dead count, which is where an operator sees the misconfiguration.
            None => Err(DeliveryFailure::permanent(format!(
                "no transport is configured for {channel} notifications"
            ))),
        }
    }

    async fn verify_callback(&self, callback_url: &str) -> Result<(), DeliveryFailure> {
        match self.transport_for(Channel::Webhook) {
            Some(transport) => transport.verify_callback(callback_url).await,
            // No webhook transport means no subscription will ever be delivered by one, so there is
            // nothing to prove control of.
            None => Ok(()),
        }
    }

    fn sockets(&self) -> Option<Vec<ClientId>> {
        self.transport_for(Channel::WebSocket)?.sockets()
    }

    fn name(&self) -> &'static str {
        "notifiers"
    }
}

/// Bounds on what one subscriber can cost the VTN.
///
/// [`RetryPolicy`](crate::vtn::store::RetryPolicy) bounds one notification and
/// [`BreakerPolicy`](crate::vtn::store::BreakerPolicy) one dead endpoint. These bound the client
/// itself: without them one credential can make every write in the VTN queue thousands of rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubscriberLimits {
    /// Subscriptions one `clientID` may hold. A `POST /subscriptions` past it is refused.
    pub subscriptions_per_client: usize,
    /// Undelivered notifications one subscription may have queued. Past it new ones are dropped,
    /// logged, and counted in [`SubscriberHealth::dropped`](crate::vtn::store::SubscriberHealth).
    pub undelivered_per_subscription: usize,
}

impl Default for SubscriberLimits {
    fn default() -> Self {
        Self {
            subscriptions_per_client: 100,
            undelivered_per_subscription: 1000,
        }
    }
}

impl SubscriberLimits {
    /// No bounds.
    pub const NONE: Self = Self {
        subscriptions_per_client: usize::MAX,
        undelivered_per_subscription: usize::MAX,
    };
}

/// How a write announces itself: whether at all, on which topics, and within which bounds.
///
/// Every mutating [`Storage`](crate::vtn::store::Storage) method takes one. It names no recipients:
/// the backend reads those inside the write's own transaction, so a client whose subscription was
/// confirmed before a write commits is told about that write, and a failed read refuses the write
/// instead of silencing it.
#[derive(Debug, Clone)]
pub struct Fanout {
    enabled: bool,
    topics: Option<Topics>,
    limits: SubscriberLimits,
    now: crate::model::Timestamp,
}

impl Fanout {
    /// Announce a write made at `now` to its subscribers, and on `topics` if there is a broker.
    pub fn new(
        now: crate::model::Timestamp,
        topics: Option<Topics>,
        limits: SubscriberLimits,
    ) -> Self {
        Self {
            enabled: true,
            topics,
            limits,
            now,
        }
    }

    /// Announce nothing: for an embedder seeding data, and for tests of storage itself.
    pub fn none() -> Self {
        Self {
            enabled: false,
            topics: None,
            limits: SubscriberLimits::NONE,
            now: crate::model::Timestamp::UNIX_EPOCH,
        }
    }

    /// Whether anybody is to be told.
    pub fn is_none(&self) -> bool {
        !self.enabled
    }

    /// When the change is being made: the queue entry's enqueue time.
    pub fn now(&self) -> crate::model::Timestamp {
        self.now
    }

    /// The broker topics to publish on, if there is a broker.
    pub fn topics(&self) -> Option<&Topics> {
        self.topics.as_ref()
    }

    /// The bounds that apply.
    pub fn limits(&self) -> SubscriberLimits {
        self.limits
    }
}

/// Whose grants a backend has to read to know who may hear about a write.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Audience<'a> {
    /// A targeted object, or a cascade over several owners: any VEN may be entitled.
    Everyone,
    /// An owned object: its owner's VEN and no other `[Def §Object Privacy]`. `POST /reports` is
    /// the highest-rate write there is, and this keeps its cost independent of the fleet (D-124).
    Owner(&'a ClientId),
    /// A resource, whose owner is its VEN's.
    OwnerOf(&'a ObjectId),
}

/// The VENs that exist, whose they are, and what each is granted.
pub(crate) type Grants = Vec<(ObjectId, ClientId, crate::core::Grant)>;

/// Everybody who could hear about a write, read inside its transaction.
///
/// Reading is the backend's part; deciding is this type's, so the rule is written once.
#[derive(Debug, Clone)]
pub(crate) struct Recipients {
    subscribers: Vec<(Subscription, Role)>,
    grants: Grants,
    topics: Option<Topics>,
    /// The programme of each event a report in this write is about.
    programs: std::collections::BTreeMap<ObjectId, ObjectId>,
    /// Undelivered notifications each subscription may have, where that is not `limit`.
    probing: std::collections::BTreeSet<ObjectId>,
    limit: usize,
}

/// What [`Recipients::admit`] decided about a write's deliveries.
#[derive(Debug, Default)]
pub(crate) struct Admitted {
    /// To queue, in order.
    pub(crate) queue: Vec<Delivery>,
    /// How many were dropped, per subscription whose queue is full.
    pub(crate) dropped: std::collections::BTreeMap<ObjectId, u64>,
}

impl Recipients {
    /// Nobody.
    pub(crate) fn none() -> Self {
        Self {
            subscribers: Vec::new(),
            grants: Vec::new(),
            topics: None,
            programs: std::collections::BTreeMap::new(),
            probing: std::collections::BTreeSet::new(),
            limit: usize::MAX,
        }
    }

    /// Combine what the backend read. Subscribers the breaker has cut off are left out: a dead
    /// endpoint would otherwise cost a full retry schedule per write for ever (D-096).
    pub(crate) fn new(
        fanout: &Fanout,
        subscribers: Vec<Subscriber>,
        health: &[SubscriberHealth],
        grants: Grants,
    ) -> Self {
        let by_client: std::collections::BTreeMap<&ClientId, &crate::core::Grant> = grants
            .iter()
            .map(|(_, client_id, grant)| (client_id, grant))
            .collect();
        let state = |id: &ObjectId| health.iter().find(|h| &h.subscription_id == id);
        let mut probing = std::collections::BTreeSet::new();
        let mut kept = Vec::with_capacity(subscribers.len());
        for Subscriber {
            subscription,
            owner,
        } in subscribers
        {
            if let Some(health) = state(&subscription.id) {
                if health.is_cut_off(fanout.now) {
                    tracing::debug!(subscription = %subscription.id, "cut off; not queueing");
                    continue;
                }
                if health.retry_at.is_some() {
                    probing.insert(subscription.id.clone());
                }
            }
            let role = if owner.is_business_logic() {
                Role::BusinessLogic
            } else {
                Role::Ven {
                    client_id: subscription.client_id.clone(),
                    grant: by_client
                        .get(&subscription.client_id)
                        .map(|grant| (*grant).clone())
                        .unwrap_or_default(),
                }
            };
            kept.push((subscription, role));
        }
        Self {
            subscribers: kept,
            grants,
            topics: fanout.topics.clone(),
            programs: std::collections::BTreeMap::new(),
            probing,
            limit: fanout.limits.undelivered_per_subscription,
        }
    }

    /// Whether nobody can hear about anything.
    pub(crate) fn is_empty(&self) -> bool {
        self.subscribers.is_empty() && self.topics.is_none()
    }

    /// The events whose programme has to be looked up and [`place`](Self::place)d before
    /// [`deliveries`](Self::deliveries): a report names its event only, and a subscription may be
    /// for one programme. Nothing to look up when no subscription is. Events that are part of the
    /// write, such as a cascade that deletes them, are placed here.
    pub(crate) fn unplaced(&mut self, changes: &[(AnyObject, Operation)]) -> Vec<String> {
        let scoped = |(s, _): &(Subscription, Role)| s.content.program_id.is_some();
        if !self.subscribers.iter().any(scoped) {
            return Vec::new();
        }
        let mut named = std::collections::BTreeSet::new();
        for (object, _) in changes {
            match object {
                AnyObject::Event(e) => self.place(e.id.clone(), e.content.program_id.clone()),
                AnyObject::Report(r) => {
                    named.insert(&r.content.event_id);
                }
                _ => {}
            }
        }
        named.retain(|event| !self.programs.contains_key(*event));
        named.into_iter().map(ToString::to_string).collect()
    }

    /// Say which programme an event belongs to.
    pub(crate) fn place(&mut self, event: ObjectId, program: ObjectId) {
        self.programs.insert(event, program);
    }

    /// Who hears about this change, and what each of them is allowed to see.
    pub(crate) fn deliveries(&self, object: AnyObject, operation: Operation) -> Vec<Delivery> {
        if self.is_empty() {
            return Vec::new();
        }
        let object = without_credentials(object);
        let owner = self.owner_of(&object);
        let program = match &object {
            AnyObject::Report(r) => self.programs.get(&r.content.event_id),
            other => other.program_id(),
        };
        let mut out = deliveries_for(&object, operation, owner, program, &self.subscribers);
        if let Some(topics) = &self.topics {
            out.extend(mqtt_deliveries(
                &object,
                operation,
                owner,
                topics,
                &self.grants,
            ));
        }
        out
    }

    /// Hold each subscription to its bound, given how many undelivered entries it has.
    ///
    /// A subscription past its breaker's cooldown gets exactly one entry at a time: that one is the
    /// probe, and until it is settled the endpoint is still presumed dead.
    pub(crate) fn admit(
        &self,
        deliveries: Vec<Delivery>,
        pending: &std::collections::BTreeMap<ObjectId, u64>,
    ) -> Admitted {
        let mut pending = pending.clone();
        let mut out = Admitted::default();
        for delivery in deliveries {
            if let Some(id) = &delivery.subscription_id {
                let probing = self.probing.contains(id);
                let limit = if probing { 1 } else { self.limit as u64 };
                let queued = pending.entry(id.clone()).or_default();
                if *queued >= limit {
                    if !probing {
                        *out.dropped.entry(id.clone()).or_default() += 1;
                    }
                    continue;
                }
                *queued += 1;
            }
            out.queue.push(delivery);
        }
        out
    }

    /// Which client an owned object belongs to.
    ///
    /// A `resource` is owned through its VEN, and the grants are the `ven → client` map. Getting it
    /// wrong is not a small mistake: an owned object with no resolvable owner reaches either nobody
    /// or everybody, depending on which way the comparison falls.
    fn owner_of<'a>(&'a self, object: &'a AnyObject) -> Option<&'a ClientId> {
        match object {
            AnyObject::Ven(v) => Some(&v.client_id),
            AnyObject::Report(r) => Some(&r.client_id),
            AnyObject::Subscription(s) => Some(&s.client_id),
            AnyObject::Resource(r) => self
                .grants
                .iter()
                .find(|(ven_id, _, _)| *ven_id == r.ven_id)
                .map(|(_, client_id, _)| client_id),
            _ => None,
        }
    }
}

/// The object as a notification may carry it: a subscription without its `bearerToken`s.
///
/// The token is the subscriber's credential for its own endpoint, described as something "callback
/// endpoints should accept … to authenticate VTN requests" `[API objectOperation]`. The callback
/// request carries it in `Authorization`; no reader of a notification body needs it, and the body
/// goes to every business-logic subscriber, the broker, and the queue on disk.
fn without_credentials(object: AnyObject) -> AnyObject {
    let AnyObject::Subscription(mut subscription) = object else {
        return object;
    };
    for entry in &mut subscription.content.object_operations {
        entry.bearer_token = None;
    }
    AnyObject::Subscription(subscription)
}

/// Which subscriptions want a change, and what each of them is allowed to see.
///
/// `[Def §Notifications > Webhooks]`: the VTN makes a request to the callback URL when the subscription's
/// conditions are met. This decides *which* callbacks those are; the request itself is the
/// dispatcher's, one transaction later (D-038).
///
/// Stage 3 is the notification half of `[Def §Targeted Objects]`. The clause
/// evaluates the rule against the `clientID` behind the subscription, which is why a subscription
/// carries its owner and its owner's *kind* (D-095) — the dispatcher has no credential to ask
/// later.
///
/// Filtering happens in three stages, all of which must pass:
///
/// 1. the subscription's `objectOperations` must name this object type and this operation;
/// 2. the subscription's `programID`, if set, must be `program`: the object's own, or for a report
///    that of its event;
/// 3. object privacy must admit the subscriber, using the grant behind its `clientID`.
///
/// Stage 3 also decides which targets appear on the notification, so a subscriber never learns of a
/// target group it was not granted.
pub(crate) fn deliveries_for(
    object: &AnyObject,
    operation: Operation,
    owner: Option<&ClientId>,
    program: Option<&ObjectId>,
    subscriptions: &[(Subscription, Role)],
) -> Vec<Delivery> {
    let object_type = object.object_type();
    let mut out = Vec::new();

    for (subscription, role) in subscriptions {
        // (2) programme scoping.
        if let Some(wanted) = &subscription.content.program_id
            && program != Some(wanted)
        {
            continue;
        }

        let access = Access::push(role.clone(), subscription.content.targets.clone());

        // (3) object privacy. `ven`, `resource`, `report` and `subscription` are gated by
        // ownership; `program` and `event` by targeting.
        let delivered = if is_owned_type(object_type) {
            if !access.owns(owner) {
                continue;
            }
            // No target hiding on owned objects `[Def §Object Privacy]`: they are readable only by
            // the one VEN that owns them, so there is nothing to conceal from it.
            object.clone()
        } else {
            match for_recipient(object, &access) {
                Some(trimmed) => trimmed,
                None => continue,
            }
        };
        // (1) object and operation. A `WEBHOOK` entry is posted to its URL; a `WEBSOCKET` entry
        // carries none and goes to the subscribing client's own connection `[CL API-11]`.
        let mut routes = std::collections::HashSet::new();
        for op in &subscription.content.object_operations {
            if !op.matches(object_type, operation) {
                continue;
            }
            let route = match op.mechanism {
                Mechanism::WebSocket => Route::Socket {
                    client_id: subscription.client_id.clone(),
                },
                Mechanism::Webhook => {
                    let Some(callback_url) = &op.callback_url else {
                        continue;
                    };
                    Route::Webhook {
                        callback_url: callback_url.clone(),
                        bearer_token: op.bearer_token.clone(),
                    }
                }
            };
            // One notification per destination, however many entries name it: forty identical
            // entries are one subscriber, not forty.
            if !routes.insert(route.clone()) {
                continue;
            }
            out.push(Delivery {
                subscription_id: Some(subscription.id.clone()),
                route,
                notification: Notification::new(operation, delivered.clone()),
            });
        }
    }

    out
}

/// The copy of a targeted object (`program`, `event`) that a recipient may see, or `None` if it may
/// see none of it.
///
/// The one place a delivered object is trimmed, so that every push path embeds what a read would
/// return: "representations of targeted objects embodied in notifications must also be subject to
/// target hiding" `[Def §Targeted Objects]`. Trimming only the notification's own `targets` while
/// embedding the stored object is how a VEN came to see every other target group (D-150).
fn for_recipient(object: &AnyObject, access: &Access) -> Option<AnyObject> {
    access
        .visible(object.targeting())
        .map(|v| object.clone().with_targeting(v.targets, v.nested))
}

/// Whether visibility of this object type is decided by ownership rather than targeting.
fn is_owned_type(object_type: ObjectType) -> bool {
    matches!(
        object_type,
        ObjectType::Ven | ObjectType::Resource | ObjectType::Report | ObjectType::Subscription
    )
}

/// MQTT topic names, as published by the `/notifiers/mqtt/topics/...` endpoints.
///
/// The VEN-scoped forms are what keep object privacy intact on a shared broker: the VTN resolves an
/// object's targets to a set of VENs and publishes a copy to each one's private topic, and the
/// broker's access control stops a VEN subscribing to anyone else's.
#[derive(Debug, Clone)]
pub struct Topics {
    prefix: String,
}

impl Topics {
    /// Topics under a prefix (which may be empty).
    pub fn new(prefix: impl Into<String>) -> Self {
        let mut prefix = prefix.into();
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        Self { prefix }
    }

    fn join(&self, rest: &str) -> String {
        format!("{}{rest}", self.prefix)
    }

    /// `programs`, `events`, … for every object of a type.
    pub fn collection(&self, object_type: ObjectType) -> String {
        self.join(object_type.collection())
    }

    /// Topic root for one object.
    pub fn object(&self, object_type: ObjectType, id: &ObjectId) -> String {
        self.join(&format!("{}/{id}", object_type.collection()))
    }

    /// Topic root for the events of one programme.
    pub fn program_events(&self, program_id: &ObjectId) -> String {
        self.join(&format!("events/programs/{program_id}"))
    }

    /// Topic root for a VEN's private copy of an object type.
    ///
    /// The one function both sides use: the `/notifiers/mqtt/topics/vens/{venID}/…` endpoints
    /// render it, and the fan-out publishes to it. They were computed separately once, and the VEN
    /// object's own topic came out as `vens/{venID}` from the endpoint and `vens/vens/{venID}` from
    /// the fan-out — so every VEN subscribed to a topic the VTN never published to, and nothing
    /// anywhere reported an error.
    pub fn ven_scoped(&self, object_type: ObjectType, ven_id: &ObjectId) -> String {
        // A VEN's copy of *itself* is addressed by id, not by "the VEN objects belonging to this
        // VEN", which is why it is the one type whose path has no `vens/` segment of its own.
        if object_type == ObjectType::Ven {
            return self.object(ObjectType::Ven, ven_id);
        }
        self.join(&format!("{}/vens/{ven_id}", object_type.collection()))
    }

    /// The topic one VEN publishes its uploads on `[Def §MQTT Upstream]`.
    ///
    /// Keyed by `venID`, not `clientID`: a `clientID` may contain `/`, `+` or `#`, which in a topic
    /// split a level or form a wildcard, while an `ObjectId` is `[A-Za-z0-9_-]`. The `upload/` root
    /// keeps it clear of both shapes [`Topics::ven_scoped`] produces, so no subscribe rule for
    /// notification topics can ever admit an upload topic.
    pub fn upload_report(&self, ven_id: &ObjectId) -> String {
        self.join(&format!("upload/reports/{ven_id}"))
    }

    /// The filter covering every VEN's upload topic: the VTN's ingest subscription.
    pub fn upload_reports_filter(&self) -> String {
        self.join("upload/reports/+")
    }

    /// Whether a topic, or a subscription filter, could reach an upload topic.
    ///
    /// Asked of filters, not just names: `{prefix}/#` and `+/upload/reports/+` cover every VEN's
    /// uploads without containing the word, and a rule that looked for the literal path would hand
    /// a wildcard subscriber the whole fleet's meter data.
    pub fn is_upload(&self, filter: &str) -> bool {
        let upload = self.upload_report(&ObjectId::new("v").expect("a valid id"));
        let mut template = upload.split('/');
        // The last level is the `venID`, which may be anything: any literal there matches some VEN.
        let last = template.clone().count() - 1;
        let mut filter_levels = filter.split('/');
        let mut index = 0;
        loop {
            match (filter_levels.next(), template.next()) {
                (Some("#"), _) => return true,
                (Some(f), Some(t)) => {
                    if f != "+" && index != last && f != t {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
            index += 1;
        }
    }

    /// The `venID` an upload topic belongs to, if `topic` is exactly one of
    /// [`Topics::upload_report`]'s.
    pub fn upload_report_ven(&self, topic: &str) -> Option<ObjectId> {
        let id = topic
            .strip_prefix(&self.prefix)?
            .strip_prefix("upload/reports/")?;
        ObjectId::new(id).ok()
    }

    /// The full topic for one operation.
    pub fn operation(&self, root: &str, operation: Operation) -> String {
        format!("{root}/{}", operation.topic_segment())
    }
}

/// Build the per-VEN topic fan-out for a targeted object.
pub fn mqtt_deliveries(
    object: &AnyObject,
    operation: Operation,
    owner: Option<&ClientId>,
    topics: &Topics,
    grants: &[(ObjectId, ClientId, crate::core::Grant)],
) -> Vec<Delivery> {
    let object_type = object.object_type();

    let publish = |topic: String, delivered: AnyObject| Delivery {
        subscription_id: None,
        route: Route::Topic { topic },
        notification: Notification::new(operation, delivered),
    };

    // The collection-wide topic, which only business logic may subscribe to (`read_bl` on the
    // endpoint that names it, and a broker ACL that enforces the same).
    let mut out = vec![publish(
        topics.operation(&topics.collection(object_type), operation),
        object.clone(),
    )];

    // The per-programme topic for events.
    if object_type == ObjectType::Event
        && let Some(program_id) = object.program_id()
    {
        out.push(publish(
            topics.operation(&topics.program_events(program_id), operation),
            object.clone(),
        ));
    }

    // A private copy for every entitled VEN.
    for (ven_id, client_id, grant) in grants {
        let topic = topics.operation(&topics.ven_scoped(object_type, ven_id), operation);
        if is_owned_type(object_type) {
            // Ownership, not targeting. A `report` carries no targets at all, so evaluating the
            // targeting rule here would admit every VEN — which is how one VEN's private topic
            // would come to carry every other VEN's meter data.
            if owner.is_some() && owner == Some(client_id) {
                out.push(publish(topic, object.clone()));
            }
            continue;
        }
        let access = Access::push(
            Role::Ven {
                client_id: client_id.clone(),
                grant: grant.clone(),
            },
            Vec::new(),
        );
        // Carrying only that VEN's own targets, never the object's full set — in the object
        // itself, not just beside it.
        if let Some(trimmed) = for_recipient(object, &access) {
            out.push(publish(topic, trimmed));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::Grant;
    use crate::model::Target;
    use crate::model::{
        ClientName, Event, EventRequest, ObjectOperation, Program, ProgramName, ProgramRequest,
        SubscriptionRequest, Timestamp,
    };
    use crate::std_shim::Vec;

    fn now() -> Timestamp {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    fn event(targets: &[&str]) -> AnyObject {
        let mut content = EventRequest::new("prg-1".parse().unwrap());
        content.targets = targets.iter().map(|t| Target::new(*t).unwrap()).collect();
        AnyObject::Event(Event {
            id: "evt-1".parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Event,
            content,
        })
    }

    fn subscription(client: &str, targets: &[&str], objects: &[ObjectType]) -> Subscription {
        Subscription {
            id: format!("sub-{client}").parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Subscription,
            client_id: ClientId::new(client).unwrap(),
            content: SubscriptionRequest {
                client_name: ClientName::new(client).unwrap(),
                program_id: None,
                object_operations: vec![
                    ObjectOperation::webhook(
                        objects.to_vec(),
                        vec![Operation::Create, Operation::Update],
                        format!("https://{client}.example.com/hook"),
                    )
                    .with_bearer_token("tok"),
                ],
                targets: targets.iter().map(|t| Target::new(*t).unwrap()).collect(),
                nested_targets: Vec::new(),
            },
        }
    }

    fn ven_role(client: &str, grants: &[&str]) -> Role {
        Role::Ven {
            client_id: ClientId::new(client).unwrap(),
            grant: Grant::from_targets(grants.iter().map(|t| Target::new(*t).unwrap())),
        }
    }

    /// A transport that claims one channel and records what it was given.
    #[derive(Debug)]
    struct Claiming {
        channel: Channel,
        seen: Mutex<Vec<String>>,
    }

    impl Claiming {
        fn new(channel: Channel) -> Arc<Self> {
            Arc::new(Self {
                channel,
                seen: Mutex::new(Vec::new()),
            })
        }
        fn seen(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl Notifier for Claiming {
        fn handles(&self, channel: Channel) -> bool {
            channel == self.channel
        }
        async fn deliver(&self, delivery: &Delivery, _attempt: u32) -> Result<(), DeliveryFailure> {
            self.seen
                .lock()
                .unwrap()
                .push(format!("{:?}", delivery.route));
            Ok(())
        }
        fn name(&self) -> &'static str {
            "claiming"
        }
    }

    fn program_object() -> AnyObject {
        AnyObject::Program(Program {
            id: "prg-1".parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Program,
            content: ProgramRequest::new(ProgramName::new("tou").unwrap()),
        })
    }

    fn webhook_delivery() -> Delivery {
        Delivery {
            subscription_id: None,
            route: Route::Webhook {
                callback_url: "https://ven.example.com/hook".into(),
                bearer_token: None,
            },
            notification: Notification::new(Operation::Create, program_object()),
        }
    }

    fn topic_delivery() -> Delivery {
        Delivery {
            subscription_id: None,
            route: Route::Topic {
                topic: "programs/create".into(),
            },
            notification: Notification::new(Operation::Create, program_object()),
        }
    }

    #[tokio::test]
    async fn each_transport_gets_only_the_channel_it_claims() {
        let webhook = Claiming::new(Channel::Webhook);
        let broker = Claiming::new(Channel::Mqtt);
        let notifiers = Notifiers::new().with(webhook.clone()).with(broker.clone());

        notifiers.deliver(&webhook_delivery(), 1).await.unwrap();
        notifiers.deliver(&topic_delivery(), 1).await.unwrap();

        assert_eq!(webhook.seen().len(), 1);
        assert_eq!(broker.seen().len(), 1);
        assert!(webhook.seen()[0].contains("Webhook"));
        assert!(broker.seen()[0].contains("Topic"));
    }

    #[tokio::test]
    async fn a_delivery_no_transport_claims_is_refused_rather_than_completed() {
        // A VTN may advertise an MQTT binding with no publisher behind it. The entry is abandoned,
        // which `GET /health` counts, rather than completed by a transport that did not send it.
        let notifiers = Notifiers::new().with(Claiming::new(Channel::Webhook));
        assert!(!notifiers.handles(Channel::Mqtt));

        let failure = notifiers
            .deliver(&topic_delivery(), 1)
            .await
            .expect_err("an unroutable delivery must not be reported as delivered");
        assert!(
            !failure.retriable,
            "no number of attempts configures a transport"
        );
        assert!(failure.message.contains("mqtt"), "{failure}");
    }

    #[test]
    fn a_targeted_event_reaches_only_entitled_subscribers() {
        let subs = vec![
            (
                subscription("ven-a", &[], &[ObjectType::Event]),
                ven_role("ven-a", &["group1"]),
            ),
            (
                subscription("ven-b", &[], &[ObjectType::Event]),
                ven_role("ven-b", &["group2"]),
            ),
        ];
        let out = deliveries_for(&event(&["group1"]), Operation::Create, None, None, &subs);
        assert_eq!(out.len(), 1);
        assert!(out[0].route.callback_url().unwrap().contains("ven-a"));
    }

    #[test]
    fn a_websocket_entry_goes_to_its_subscribers_connection_with_the_same_privacy() {
        // `[CL API-11]`: no URL, so the route is the subscribing client's socket — and the same
        // stage-3 trimming applies, because the frame is just another notification body.
        let mut sub = subscription("ven-a", &[], &[ObjectType::Event]);
        sub.content.object_operations = vec![ObjectOperation::websocket(
            vec![ObjectType::Event],
            vec![Operation::Create],
        )];
        let mut other = subscription("ven-b", &[], &[ObjectType::Event]);
        other.content.object_operations = sub.content.object_operations.clone();
        let subs = vec![
            (sub, ven_role("ven-a", &["group1"])),
            (other, ven_role("ven-b", &["group3"])),
        ];
        let out = deliveries_for(
            &event(&["group1", "group2"]),
            Operation::Create,
            None,
            None,
            &subs,
        );
        assert_eq!(out.len(), 1, "ven-b is granted nothing this event targets");
        assert_eq!(
            out[0].route.socket_client(),
            Some(&ClientId::new("ven-a").unwrap())
        );
        assert_eq!(out[0].route.channel(), Channel::WebSocket);
        assert!(!body(&out[0]).contains("group2"));
        // An operation the entry does not name is not delivered at all.
        assert!(
            deliveries_for(&event(&["group1"]), Operation::Delete, None, None, &subs).is_empty()
        );
    }

    /// The wire body, which is what a VEN actually reads.
    fn body(delivery: &Delivery) -> String {
        serde_json::to_string(&delivery.notification).unwrap()
    }

    #[test]
    fn notifications_carry_only_the_subscribers_own_targets() {
        // D-150: asserted on the serialised body, because the embedded object can leak as well.
        let subs = vec![(
            subscription("ven-a", &[], &[ObjectType::Event]),
            ven_role("ven-a", &["group1"]),
        )];
        let out = deliveries_for(
            &event(&["group1", "group2"]),
            Operation::Update,
            None,
            None,
            &subs,
        );
        assert_eq!(out.len(), 1);
        let json = body(&out[0]);
        assert!(json.contains("group1"), "{json}");
        assert!(
            !json.contains("group2"),
            "group2 must not be revealed: {json}"
        );
        assert_eq!(
            out[0].notification.object.targeting().targets,
            [Target::new("group1").unwrap()]
        );
    }

    #[test]
    fn business_logic_subscribers_see_every_target() {
        let subs = vec![(
            subscription("bl", &[], &[ObjectType::Event]),
            Role::BusinessLogic,
        )];
        let out = deliveries_for(
            &event(&["group1", "group2"]),
            Operation::Update,
            None,
            None,
            &subs,
        );
        let json = body(&out[0]);
        assert!(json.contains("group1") && json.contains("group2"), "{json}");
    }

    #[test]
    fn an_owned_object_reaches_its_owner_with_its_targets_intact() {
        // `[Def §Object Privacy]`: no target hiding on ven objects; ownership is the gate (D-055).
        let ven = AnyObject::Ven(crate::model::Ven {
            id: "ven-a".parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Ven,
            client_id: ClientId::new("ven-a").unwrap(),
            ven_name: crate::model::VenName::new("a").unwrap(),
            attributes: None,
            targets: vec![
                Target::new("group1").unwrap(),
                Target::new("group2").unwrap(),
            ],
        });
        let subs = vec![(
            subscription("ven-a", &[], &[ObjectType::Ven]),
            ven_role("ven-a", &["group1"]),
        )];
        let owner = ClientId::new("ven-a").unwrap();
        let out = deliveries_for(&ven, Operation::Update, Some(&owner), None, &subs);
        assert_eq!(out.len(), 1);
        assert!(body(&out[0]).contains("group2"));
    }

    #[test]
    fn a_private_mqtt_copy_carries_only_that_vens_targets() {
        let topics = Topics::new("openadr3/1.1.0");
        let grants = vec![(
            ObjectId::new("ven-a").unwrap(),
            ClientId::new("client-a").unwrap(),
            Grant::from_targets([Target::new("group1").unwrap()]),
        )];
        let out = mqtt_deliveries(
            &event(&["group1", "group2"]),
            Operation::Create,
            None,
            &topics,
            &grants,
        );
        let private = out
            .iter()
            .find(|d| d.route.topic() == Some("openadr3/1.1.0/events/vens/ven-a/create"))
            .expect("ven-a is entitled to a copy");
        let json = body(private);
        assert!(json.contains("group1"), "{json}");
        assert!(
            !json.contains("group2"),
            "the private copy leaked group2: {json}"
        );
        // The collection-wide topic is business logic's alone (D-058) and keeps the full list.
        let shared = out
            .iter()
            .find(|d| d.route.topic() == Some("openadr3/1.1.0/events/create"))
            .unwrap();
        assert!(body(shared).contains("group2"));
    }

    #[test]
    fn a_subscription_for_another_object_type_is_not_woken() {
        let subs = vec![(
            subscription("ven-a", &[], &[ObjectType::Report]),
            ven_role("ven-a", &["group1"]),
        )];
        assert!(
            deliveries_for(&event(&["group1"]), Operation::Create, None, None, &subs).is_empty()
        );
    }

    #[test]
    fn an_operation_the_subscription_did_not_ask_for_is_not_delivered() {
        let subs = vec![(
            subscription("ven-a", &[], &[ObjectType::Event]),
            ven_role("ven-a", &["group1"]),
        )];
        assert!(
            deliveries_for(&event(&["group1"]), Operation::Delete, None, None, &subs).is_empty()
        );
    }

    #[test]
    fn programme_scoping_is_honoured() {
        let mut sub = subscription("ven-a", &[], &[ObjectType::Event]);
        sub.content.program_id = Some("other-program".parse().unwrap());
        let subs = vec![(sub, ven_role("ven-a", &["group1"]))];
        let program = "p".parse().unwrap();
        assert!(
            deliveries_for(
                &event(&["group1"]),
                Operation::Create,
                None,
                Some(&program),
                &subs
            )
            .is_empty()
        );
    }

    #[test]
    fn business_logic_receives_everything() {
        let subs = vec![(
            subscription("bl", &[], &[ObjectType::Event]),
            Role::BusinessLogic,
        )];
        assert_eq!(
            deliveries_for(&event(&["group1"]), Operation::Create, None, None, &subs).len(),
            1
        );
    }

    #[test]
    fn untargeted_objects_reach_every_subscriber() {
        let program = AnyObject::Program(Program {
            id: "prg-1".parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Program,
            content: ProgramRequest::new(ProgramName::new("public-tariff").unwrap()),
        });
        let subs = vec![
            (
                subscription("ven-a", &[], &[ObjectType::Program]),
                ven_role("ven-a", &[]),
            ),
            (
                subscription("ven-b", &[], &[ObjectType::Program]),
                ven_role("ven-b", &["group2"]),
            ),
        ];
        assert_eq!(
            deliveries_for(&program, Operation::Update, None, None, &subs).len(),
            2
        );
    }

    fn report(client: &str) -> AnyObject {
        use crate::model::{Report, ReportRequest};
        AnyObject::Report(Report {
            id: "rpt-1".parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Report,
            client_id: ClientId::new(client).unwrap(),
            content: ReportRequest::new(
                "evt-1".parse().unwrap(),
                ClientName::new(client).unwrap(),
                Vec::new(),
            ),
        })
    }

    fn resource(ven_id: &str) -> AnyObject {
        AnyObject::Resource(crate::model::Resource {
            id: "res-1".parse().unwrap(),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Resource,
            resource_name: "meter".parse().unwrap(),
            ven_id: ven_id.parse().unwrap(),
            client_id: crate::model::ClientId::new("c1").unwrap(),
            targets: Vec::new(),
            attributes: None,
        })
    }

    fn two_vens() -> Vec<(ObjectId, ClientId, Grant)> {
        vec![
            (
                ObjectId::new("ven-a").unwrap(),
                ClientId::new("client-a").unwrap(),
                Grant::from_targets([Target::new("group1").unwrap()]),
            ),
            (
                ObjectId::new("ven-b").unwrap(),
                ClientId::new("client-b").unwrap(),
                Grant::from_targets([Target::new("group2").unwrap()]),
            ),
        ]
    }

    /// What a backend that read `subscriptions`, all VENs', would hand over.
    fn recipients(
        subscriptions: &[Subscription],
        grants: Grants,
        prefix: Option<&str>,
    ) -> Recipients {
        Recipients::new(
            &Fanout::new(now(), prefix.map(Topics::new), SubscriberLimits::default()),
            subscriptions
                .iter()
                .map(|subscription| Subscriber {
                    subscription: subscription.clone(),
                    owner: crate::vtn::store::OwnerKind::Ven,
                })
                .collect(),
            &[],
            grants,
        )
    }

    #[test]
    fn a_notification_about_a_subscription_never_carries_its_token() {
        // On every path: the subscriber's own webhook, and the broker's collection-wide topic.
        let sub = subscription("client-a", &[], &[ObjectType::Subscription]);
        assert!(serde_json::to_string(&sub).unwrap().contains("tok"));
        let out = recipients(std::slice::from_ref(&sub), two_vens(), Some("p"))
            .deliveries(AnyObject::Subscription(sub), Operation::Update);
        assert_eq!(out.len(), 3, "webhook, collection topic, private topic");
        for delivery in &out {
            assert!(!body(delivery).contains("tok"), "{}", body(delivery));
        }
        // The request that delivers it still authenticates.
        assert_eq!(out[0].route.bearer_token(), Some("tok"));
    }

    #[test]
    fn identical_entries_are_one_destination() {
        let mut sub = subscription("ven-a", &[], &[ObjectType::Event]);
        let entry = sub.content.object_operations[0].clone();
        sub.content.object_operations = vec![entry.clone(); 40];
        sub.content.object_operations.push(ObjectOperation {
            callback_url: Some("https://elsewhere.example.com/hook".into()),
            ..entry
        });
        let out = recipients(&[sub], Vec::new(), None).deliveries(event(&[]), Operation::Create);
        assert_eq!(out.len(), 2, "one per distinct destination");
    }

    #[test]
    fn a_subscription_is_held_to_its_bound_and_a_probe_to_one() {
        let sub = subscription("ven-a", &[], &[ObjectType::Event]);
        let mut r = recipients(std::slice::from_ref(&sub), Vec::new(), None);
        r.limit = 3;
        let write = || -> Vec<Delivery> {
            (0..5)
                .flat_map(|_| r.deliveries(event(&[]), Operation::Create))
                .collect()
        };
        let queued = std::collections::BTreeMap::from([(sub.id.clone(), 1)]);
        let admitted = r.admit(write(), &queued);
        assert_eq!(admitted.queue.len(), 2, "one was already waiting");
        assert_eq!(admitted.dropped.get(&sub.id), Some(&3));

        let deliveries = write();
        r.probing.insert(sub.id.clone());
        let admitted = r.admit(deliveries, &std::collections::BTreeMap::new());
        assert_eq!(admitted.queue.len(), 1, "a probe is one notification");
        assert!(admitted.dropped.is_empty(), "suppression is not overflow");
    }

    #[test]
    fn an_owned_object_reaches_only_its_owners_private_topic() {
        // A report carries no targets, so evaluating the *targeting* rule here admits every VEN —
        // which put one VEN's meter data on every other VEN's private topic.
        let fanout = recipients(&[], two_vens(), Some("openadr3"));
        let published: Vec<String> = fanout
            .deliveries(report("client-a"), Operation::Create)
            .into_iter()
            .filter_map(|d| d.route.topic().map(str::to_string))
            .collect();
        assert!(published.contains(&"openadr3/reports/vens/ven-a/create".to_string()));
        assert!(
            !published.contains(&"openadr3/reports/vens/ven-b/create".to_string()),
            "client-b must not receive client-a's report: {published:?}"
        );
    }

    #[test]
    fn an_owned_object_with_no_resolvable_owner_reaches_no_private_topic() {
        // Fail closed: a report whose client has no VEN here belongs on nobody's topic.
        let orphan = report("client-without-a-ven");
        let fanout = recipients(&[], two_vens(), Some("openadr3"));
        let published: Vec<String> = fanout
            .deliveries(orphan, Operation::Create)
            .into_iter()
            .filter_map(|d| d.route.topic().map(str::to_string))
            .collect();
        assert_eq!(published, vec!["openadr3/reports/create".to_string()]);
    }

    #[test]
    fn a_ven_is_told_about_its_own_resource() {
        // A resource names its VEN, not its client; the grant snapshot is the map between them.
        // Without it every resource notification was dropped, so a VEN was never told that
        // business logic had changed one of its own.
        let subs = [
            subscription("client-a", &[], &[ObjectType::Resource]),
            subscription("client-b", &[], &[ObjectType::Resource]),
        ];
        let fanout = recipients(&subs, two_vens(), None);
        let out = fanout.deliveries(resource("ven-a"), Operation::Update);
        assert_eq!(out.len(), 1);
        assert!(out[0].route.callback_url().unwrap().contains("client-a"));
    }

    #[test]
    fn mqtt_fan_out_gives_each_ven_a_private_topic() {
        let topics = Topics::new("openadr3/1.1.0");
        let grants = vec![
            (
                ObjectId::new("ven-a").unwrap(),
                ClientId::new("client-a").unwrap(),
                Grant::from_targets([Target::new("group1").unwrap()]),
            ),
            (
                ObjectId::new("ven-b").unwrap(),
                ClientId::new("client-b").unwrap(),
                Grant::from_targets([Target::new("group2").unwrap()]),
            ),
        ];
        let out = mqtt_deliveries(
            &event(&["group1"]),
            Operation::Create,
            None,
            &topics,
            &grants,
        );
        let published: Vec<&str> = out.iter().filter_map(|d| d.route.topic()).collect();

        assert!(published.contains(&"openadr3/1.1.0/events/create"));
        assert!(published.contains(&"openadr3/1.1.0/events/programs/prg-1/create"));
        assert!(published.contains(&"openadr3/1.1.0/events/vens/ven-a/create"));
        assert!(
            !published.contains(&"openadr3/1.1.0/events/vens/ven-b/create"),
            "ven-b is not in group1 and must not receive a copy"
        );
    }
}
