//! Draining the outbox.
//!
//! The write path enqueues; this takes entries off the queue and hands them to a
//! [`Notifier`]. Keeping the two apart is what moves the network off
//! the request path, and it is what lets a notification survive a crash.
//!
//! Nobody waits for somebody else's endpoint. Each channel has its own slots and each client a
//! share of them, and a slot is refilled when it frees, not when a batch does: a receiver that
//! answers in fifteen seconds has its own notifications late and no others.
//!
//! A dispatcher claims entries under a lease, so running more than one is safe: two dispatchers
//! never take the same entry, and one that dies mid-delivery only costs the lease's worth of delay
//! before another picks the entry up.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use tokio::task::{Id, JoinSet};

use crate::core::Clock;
use crate::model::Timestamp;
use crate::vtn::notify::{Channel, Notifier};
use crate::vtn::store::{
    BreakerPolicy, Claim, FailureOutcome, OutboxStats, Queued, RetryPolicy, SharedStorage,
};

/// How the dispatcher runs.
#[derive(Debug, Clone)]
pub struct DispatchConfig {
    /// How long to wait when nothing is due before looking again.
    ///
    /// On a backend that can announce a write — PostgreSQL, through `LISTEN`/`NOTIFY` — this is an
    /// upper bound rather than the actual wait, so it can be generous without costing latency.
    pub idle_interval: StdDuration,
    /// How many deliveries may be in flight at once **on each channel**.
    pub concurrency: usize,
    /// How many of those may be for one client, counting every dispatcher on the same database.
    ///
    /// Not applied to the broker, which is one endpoint however many subscribers are behind it.
    pub per_client: usize,
    /// How long one delivery attempt may take before it is given up on as a retriable failure.
    ///
    /// Enforced here rather than left to the transport, because it is the number the **lease** is
    /// derived from and a transport cannot be trusted to have the same one. A transport's own
    /// timeout is still the first to fire when it is shorter; this is the backstop that makes
    /// [`DispatchConfig::lease`] a bound rather than a hope.
    pub attempt_timeout: StdDuration,
    /// How long a WebSocket frame waits for its client to have a connection.
    ///
    /// Long enough for a reconnect to pick up what was sent meanwhile, and no replay buffer: a
    /// client away for longer re-reads over REST.
    pub socket_ttl: StdDuration,
    /// When to retry and when to give up on one notification.
    pub retry: RetryPolicy,
    /// When to give up on a *subscriber*.
    ///
    /// [`RetryPolicy`] bounds what one notification costs. Without this, a permanently dead
    /// endpoint costs `retry.max_attempts` HTTP round trips on every write in the VTN, for ever:
    /// abandonment is per-notification and cannot see the pattern.
    pub breaker: BreakerPolicy,
}

impl Default for DispatchConfig {
    fn default() -> Self {
        Self {
            idle_interval: StdDuration::from_millis(250),
            concurrency: 64,
            per_client: 4,
            attempt_timeout: StdDuration::from_secs(15),
            socket_ttl: StdDuration::from_secs(10),
            retry: RetryPolicy::default(),
            breaker: BreakerPolicy::default(),
        }
    }
}

impl DispatchConfig {
    /// How long a claim is held before another dispatcher may take the entry.
    ///
    /// **Derived, not configured.** An entry is claimed when a slot is free and attempted at once,
    /// so it is held for one attempt and the recording of it: twice the attempt's own bound is the
    /// worst case with room to spare. Two settings for one quantity would eventually disagree, and
    /// a second dispatcher would deliver what the first is still delivering.
    pub fn lease(&self) -> StdDuration {
        self.attempt_timeout.saturating_mul(2)
    }
}

/// Drains queued deliveries.
#[derive(Clone)]
pub struct Dispatcher {
    storage: SharedStorage,
    notifier: Arc<dyn Notifier>,
    clock: Arc<dyn Clock>,
    config: DispatchConfig,
    owner: String,
    metrics: crate::vtn::Metrics,
}

impl std::fmt::Debug for Dispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dispatcher")
            .field("owner", &self.owner)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Dispatcher {
    /// Build a dispatcher.
    pub fn new(
        storage: SharedStorage,
        notifier: Arc<dyn Notifier>,
        clock: Arc<dyn Clock>,
        config: DispatchConfig,
    ) -> Self {
        // The owner identifies which dispatcher holds a lease, which is what makes a stuck lease
        // traceable to a process rather than merely visible.
        let owner = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        );
        Self {
            storage,
            notifier,
            clock,
            config,
            owner,
            metrics: crate::vtn::Metrics::new(),
        }
    }

    /// Report delivery outcomes into a registry.
    ///
    /// [`Vtn::build`](crate::vtn::VtnBuilder::build) wires this to the one `GET /metrics` serves.
    /// A dispatcher built by hand counts into its own, which is nobody's but its.
    pub fn with_metrics(mut self, metrics: crate::vtn::Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// Take up to `free` entries of one channel.
    async fn claim(&self, channel: Channel, free: usize) -> Vec<Queued> {
        let sockets = match channel {
            Channel::WebSocket => self.notifier.sockets(),
            _ => None,
        };
        if sockets.as_ref().is_some_and(Vec::is_empty) {
            return Vec::new();
        }
        let claim = Claim {
            channel,
            now: self.clock.now(),
            lease: self.config.lease(),
            owner: &self.owner,
            limit: free,
            per_client: match channel {
                Channel::Mqtt => self.config.concurrency.max(1),
                _ => self.config.per_client.max(1),
            },
            sockets: sockets.as_deref(),
        };
        self.storage.claim_due(&claim).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, %channel, "could not claim outbox entries");
            Vec::new()
        })
    }

    /// One entry: deliver it, then record what happened.
    async fn attempt(&self, entry: Queued) {
        // The attempt the transport announces is the durable count plus this try, so a receiver
        // reading `X-OpenADR-Attempt` sees 1 on the first delivery and 2 on the first retry.
        let attempt = entry.attempts + 1;
        let channel = entry.delivery.channel();
        // Bounded here, not only in the transport. `lease()` is computed from this number, so a
        // transport whose own timeout is longer — or absent — would otherwise make the lease a
        // statement about a case that does not hold.
        let outcome = match tokio::time::timeout(
            self.config.attempt_timeout,
            self.notifier.deliver(&entry.delivery, attempt),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => Err(crate::vtn::notify::DeliveryFailure::retriable(format!(
                "the transport did not finish within {:?}",
                self.config.attempt_timeout
            ))),
        };
        let now = self.clock.now();
        match outcome {
            Ok(()) => {
                self.metrics.record_delivery(&channel, "delivered");
                match self.storage.complete(entry.id, &self.owner).await {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::debug!(entry = %entry.id, "delivered after its lease had passed on");
                    }
                    // The delivery happened; only the record of it failed. The entry will be
                    // redelivered when its lease expires, which is why delivery is at-least-once.
                    Err(e) => {
                        tracing::error!(entry = %entry.id, error = %e, "delivered but not recorded");
                    }
                }
                // A subscriber that answers is a subscriber that works: this is what closes a
                // half-open breaker, and it is why a merely flaky endpoint is never cut off.
                self.note(&entry, false, now, None).await;
            }
            Err(failure) => {
                match self
                    .storage
                    .record_failure(entry.id, &self.owner, &failure, now, &self.config.retry)
                    .await
                {
                    Ok(FailureOutcome::Abandoned) => {
                        self.metrics.record_delivery(&channel, "abandoned");
                        tracing::warn!(
                        entry = %entry.id,
                        subscription = ?entry.delivery.subscription_id,
                        error = %failure,
                        retriable = failure.retriable,
                            "giving up on a notification"
                        );
                        // Only an *abandoned* notification counts against the subscriber. A retry
                        // is still in flight, and one that eventually succeeds proves nothing was
                        // wrong with the endpoint.
                        self.note(&entry, true, now, Some(failure.message.as_str()))
                            .await;
                    }
                    Ok(FailureOutcome::LeaseLost) => {
                        tracing::debug!(entry = %entry.id, "failed after its lease had passed on");
                    }
                    Ok(FailureOutcome::Retrying) => {
                        self.metrics.record_delivery(&channel, "retrying");
                        tracing::debug!(
                        entry = %entry.id,
                        attempts = attempt,
                        error = %failure,
                            "delivery failed; will retry"
                        )
                    }
                    Err(e) => {
                        tracing::error!(entry = %entry.id, error = %e, "could not record failure")
                    }
                }
            }
        }
    }

    /// Move the subscriber's circuit breaker, if this delivery belongs to a subscription.
    ///
    /// Broker deliveries have no subscription — a topic is not a subscriber the VTN can cut off,
    /// and a broker that is down is one endpoint rather than a thousand — so they are exempt.
    async fn note(&self, entry: &Queued, abandoned: bool, now: Timestamp, error: Option<&str>) {
        let Some(subscription) = entry.delivery.subscription_id.as_ref() else {
            return;
        };
        match self
            .storage
            .note_delivery(subscription, abandoned, now, &self.config.breaker, error)
            .await
        {
            Ok(true) => tracing::warn!(
                %subscription,
                threshold = self.config.breaker.threshold,
                cooldown = ?self.config.breaker.cooldown,
                error = error.unwrap_or("-"),
                "cutting a subscriber off: it has abandoned this many notifications in a row. \
                 New notifications for it are suppressed until one probe is let through; \
                 GET /admin/subscribers lists it, and POST /admin/outbox/retry closes it early."
            ),
            Ok(false) => {}
            Err(e) => {
                tracing::error!(%subscription, error = %e, "could not record delivery health")
            }
        }
    }

    /// Drain until nothing is due, returning how many entries were attempted.
    ///
    /// For tests and for a shutdown that wants to flush. [`Dispatcher::run`] does the same work
    /// and then waits for more.
    pub async fn drain(&self) -> usize {
        let mut pump = Pump::new(self);
        loop {
            pump.fill().await;
            if !pump.settle().await {
                return pump.attempted;
            }
        }
    }

    /// Run until the process ends.
    pub async fn run(self) {
        tracing::info!(
            notifier = self.notifier.name(),
            owner = %self.owner,
            "outbox dispatcher started"
        );
        let mut pump = Pump::new(&self);
        // Kept across deliveries that finish meanwhile: a wait restarted on each of them would, on
        // a busy VTN, never come to its end.
        let mut wake = self.storage.await_outbox(self.config.idle_interval);
        loop {
            pump.fill().await;
            tokio::select! {
                true = pump.settle() => {}
                () = &mut wake => {
                    pump.wake();
                    wake = self.storage.await_outbox(self.config.idle_interval);
                }
            }
        }
    }

    /// Spawn [`Dispatcher::run`] on the current runtime.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run())
    }

    /// What the queue looks like right now.
    pub async fn stats(&self) -> OutboxStats {
        self.storage
            .outbox_stats(self.clock.now())
            .await
            .unwrap_or_default()
    }
}

/// What is in flight, and where there may be more to take.
struct Pump<'a> {
    dispatcher: &'a Dispatcher,
    /// Tasks rather than futures polled here: a claim waits for a database connection that a
    /// finished delivery may be holding, so the deliveries have to run while it waits.
    running: JoinSet<()>,
    /// Which channel each task is on.
    slots: HashMap<Id, Channel>,
    /// Channels whose last claim found nothing.
    dry: Vec<Channel>,
    /// When frames for absent clients were last dropped.
    expired_at: Option<Timestamp>,
    attempted: usize,
}

impl<'a> Pump<'a> {
    fn new(dispatcher: &'a Dispatcher) -> Self {
        Self {
            dispatcher,
            running: JoinSet::new(),
            slots: HashMap::new(),
            dry: Vec::new(),
            expired_at: None,
            attempted: 0,
        }
    }

    /// Something may have been queued, or come due.
    fn wake(&mut self) {
        self.dry.clear();
    }

    /// Claim until every channel is full or has nothing to give.
    async fn fill(&mut self) {
        self.expire_frames().await;
        for channel in Channel::ALL {
            while !self.dry.contains(&channel) {
                let busy = self.slots.values().filter(|c| **c == channel).count();
                let free = self
                    .dispatcher
                    .config
                    .concurrency
                    .max(1)
                    .saturating_sub(busy);
                if free == 0 {
                    break;
                }
                let claimed = self.dispatcher.claim(channel, free).await;
                if claimed.is_empty() {
                    self.dry.push(channel);
                }
                for entry in claimed {
                    self.attempted += 1;
                    let dispatcher = self.dispatcher.clone();
                    let task = self
                        .running
                        .spawn(async move { dispatcher.attempt(entry).await });
                    self.slots.insert(task.id(), channel);
                }
            }
        }
    }

    /// Wait for a delivery to finish and free its slot, and those of any others that have. `false`
    /// if none is in flight.
    async fn settle(&mut self) -> bool {
        let Some(mut finished) = self.running.join_next_with_id().await else {
            return false;
        };
        loop {
            let id = match finished {
                Ok((id, ())) => id,
                Err(e) => {
                    // Its lease brings the entry back.
                    tracing::error!(error = %e, "a delivery panicked");
                    e.id()
                }
            };
            // A finished delivery frees more than its slot: its client's share, and the next entry
            // for the same object.
            if let Some(channel) = self.slots.remove(&id) {
                self.dry.retain(|c| *c != channel);
            }
            match self.running.try_join_next_with_id() {
                Some(next) => finished = next,
                None => return true,
            }
        }
    }

    async fn expire_frames(&mut self) {
        let dispatcher = self.dispatcher;
        // `None`: this transport can put any frame on a wire, so none is waiting for a client.
        if dispatcher.notifier.sockets().is_none() {
            return;
        }
        let ttl = dispatcher.config.socket_ttl;
        let now = dispatcher.clock.now();
        let recently = self
            .expired_at
            .is_some_and(|at| at.checked_add(ttl / 2).is_ok_and(|next| now < next));
        let Ok(before) = now.checked_sub(StdDuration::from_secs(ttl.as_secs())) else {
            return;
        };
        if recently {
            return;
        }
        self.expired_at = Some(now);
        match dispatcher.storage.expire_frames(before).await {
            Ok(0) => {}
            Ok(frames) => tracing::debug!(frames, "dropped frames for clients not connected"),
            Err(e) => tracing::error!(error = %e, "could not drop frames for absent clients"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::FixedClock;
    use crate::model::{
        ClientId, Operation, Program, ProgramRequest,
        notification::{AnyObject, Notification},
    };
    use crate::vtn::notify::{Delivery, DeliveryFailure, Route};
    use crate::vtn::store::MemoryStorage;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn now() -> Timestamp {
        "2026-01-01T00:00:00Z".parse().unwrap()
    }

    fn delivery() -> Delivery {
        delivery_to("https://example.com/hook", 1)
    }

    fn delivery_to(callback_url: &str, object: usize) -> Delivery {
        Delivery {
            subscription_id: None,
            route: Route::Webhook {
                callback_url: callback_url.into(),
                bearer_token: None,
            },
            notification: Notification::new(
                Operation::Create,
                AnyObject::Program(Program {
                    id: format!("prg-{object}").parse().unwrap(),
                    created_date_time: now(),
                    modification_date_time: now(),
                    object_type: crate::model::ObjectType::Program,
                    content: ProgramRequest::new("p".parse().unwrap()),
                }),
            ),
        }
    }

    #[tokio::test]
    async fn a_transport_that_never_answers_is_bounded_by_the_attempt_budget() {
        // A transport with no timeout of its own — or one longer than the dispatcher's — must not
        // be able to hold an entry past its lease. The bound lives in the dispatcher, because that
        // is where the lease is computed.
        struct NeverAnswers;

        #[async_trait::async_trait]
        impl Notifier for NeverAnswers {
            fn handles(&self, _channel: Channel) -> bool {
                true
            }
            async fn deliver(
                &self,
                _delivery: &Delivery,
                _attempt: u32,
            ) -> Result<(), DeliveryFailure> {
                std::future::pending().await
            }
            fn name(&self) -> &'static str {
                "never"
            }
        }

        let storage = MemoryStorage::shared();
        let config = DispatchConfig {
            concurrency: 1,
            attempt_timeout: StdDuration::from_millis(200),
            ..DispatchConfig::default()
        };
        let dispatcher = Dispatcher::new(
            storage.clone(),
            Arc::new(NeverAnswers),
            Arc::new(FixedClock::new(now())),
            config.clone(),
        );
        storage.enqueue(vec![delivery()], now()).await.unwrap();

        let started = std::time::Instant::now();
        // The ceiling is the assertion: without a bound in the dispatcher this never returns.
        let attempted = tokio::time::timeout(StdDuration::from_secs(5), dispatcher.drain())
            .await
            .expect("the dispatcher never gave up on a transport that never answers");
        assert_eq!(attempted, 1);
        assert!(
            started.elapsed() >= config.attempt_timeout,
            "the attempt was cut short of its own budget"
        );
        assert!(
            config.lease() > config.attempt_timeout,
            "the claim must outlast the attempt"
        );

        // Recorded as a retriable failure, not as a delivery.
        let stats = dispatcher.stats().await;
        assert_eq!(stats.pending, 1, "the entry was lost rather than retried");
        assert_eq!(stats.dead, 0);
    }

    /// Fails the first `fail_first` attempts, then succeeds. Records the attempt numbers it saw.
    struct Flaky {
        attempts: AtomicUsize,
        fail_first: usize,
        retriable: bool,
        seen: std::sync::Mutex<Vec<u32>>,
    }

    impl Flaky {
        fn new(fail_first: usize, retriable: bool) -> Self {
            Self {
                attempts: AtomicUsize::new(0),
                fail_first,
                retriable,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl Notifier for Flaky {
        fn handles(&self, _channel: Channel) -> bool {
            true
        }

        async fn deliver(&self, _delivery: &Delivery, attempt: u32) -> Result<(), DeliveryFailure> {
            self.seen.lock().unwrap().push(attempt);
            let n = self.attempts.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_first {
                Err(if self.retriable {
                    DeliveryFailure::retriable("nope")
                } else {
                    DeliveryFailure::permanent("nope")
                })
            } else {
                Ok(())
            }
        }
        fn name(&self) -> &'static str {
            "flaky"
        }
    }

    /// A dispatcher over a fixed clock, with retries due immediately so `drain` is deterministic.
    fn dispatcher(notifier: Arc<dyn Notifier>, max_attempts: u32) -> (Dispatcher, SharedStorage) {
        let storage = MemoryStorage::shared();
        let d = Dispatcher::new(
            storage.clone(),
            notifier,
            Arc::new(FixedClock::new(now())),
            DispatchConfig {
                retry: RetryPolicy {
                    max_attempts,
                    base_delay: StdDuration::ZERO,
                    max_delay: StdDuration::ZERO,
                    seed: 0,
                },
                ..Default::default()
            },
        );
        (d, storage)
    }

    #[tokio::test]
    async fn a_queued_delivery_is_handed_to_the_notifier_and_then_gone() {
        let notifier = Arc::new(Flaky::new(0, true));
        let (d, storage) = dispatcher(notifier.clone(), 8);
        storage.enqueue(vec![delivery()], now()).await.unwrap();

        assert_eq!(d.drain().await, 1);
        assert_eq!(notifier.attempts.load(Ordering::SeqCst), 1);
        assert!(
            d.stats().await.is_idle(),
            "a delivered entry must not linger"
        );
    }

    #[tokio::test]
    async fn a_transient_failure_is_retried_until_it_succeeds() {
        let notifier = Arc::new(Flaky::new(2, true));
        let (d, storage) = dispatcher(notifier.clone(), 8);
        storage.enqueue(vec![delivery()], now()).await.unwrap();

        assert_eq!(d.drain().await, 3, "two failures then a success");
        assert!(d.stats().await.is_idle());
        // The transport is told which try this is, so `X-OpenADR-Attempt` means something.
        assert_eq!(*notifier.seen.lock().unwrap(), vec![1, 2, 3]);
    }

    #[tokio::test]
    async fn attempts_are_bounded_and_the_remains_are_visible() {
        let notifier = Arc::new(Flaky::new(usize::MAX, true));
        let (d, storage) = dispatcher(notifier.clone(), 3);
        storage.enqueue(vec![delivery()], now()).await.unwrap();

        assert_eq!(d.drain().await, 3);
        // Abandoned rather than retried for ever, and counted rather than silently dropped.
        let stats = d.stats().await;
        assert_eq!((stats.pending, stats.dead), (0, 1));
        assert_eq!(d.drain().await, 0);
    }

    #[tokio::test]
    async fn a_permanent_failure_costs_exactly_one_attempt() {
        let notifier = Arc::new(Flaky::new(usize::MAX, false));
        let (d, storage) = dispatcher(notifier.clone(), 8);
        storage.enqueue(vec![delivery()], now()).await.unwrap();

        assert_eq!(
            d.drain().await,
            1,
            "a permanent failure must not be retried"
        );
        assert_eq!(d.stats().await.dead, 1);
    }

    /// Holds deliveries to one URL until told otherwise, and says how many it has at once.
    struct Gate {
        slow: &'static str,
        open: tokio::sync::Semaphore,
        held: AtomicUsize,
        most_held: AtomicUsize,
        delivered: AtomicUsize,
        progress: tokio::sync::Notify,
    }

    impl Gate {
        fn closed(slow: &'static str) -> Arc<Self> {
            Arc::new(Self {
                slow,
                open: tokio::sync::Semaphore::new(0),
                held: AtomicUsize::new(0),
                most_held: AtomicUsize::new(0),
                delivered: AtomicUsize::new(0),
                progress: tokio::sync::Notify::new(),
            })
        }
    }

    #[async_trait::async_trait]
    impl Notifier for Gate {
        fn handles(&self, _channel: Channel) -> bool {
            true
        }
        async fn deliver(&self, delivery: &Delivery, _: u32) -> Result<(), DeliveryFailure> {
            if delivery.route.callback_url() == Some(self.slow) {
                let held = self.held.fetch_add(1, Ordering::SeqCst) + 1;
                self.most_held.fetch_max(held, Ordering::SeqCst);
                self.open.acquire().await.expect("never closed").forget();
                self.held.fetch_sub(1, Ordering::SeqCst);
            } else {
                self.delivered.fetch_add(1, Ordering::SeqCst);
                self.progress.notify_one();
            }
            Ok(())
        }
        fn name(&self) -> &'static str {
            "gate"
        }
    }

    #[tokio::test]
    async fn a_receiver_that_hangs_holds_up_nobody_else() {
        const SLOW: &str = "https://slow.example/hook";
        let notifier = Gate::closed(SLOW);
        let (d, storage) = dispatcher(notifier.clone(), 8);
        // Its backlog is first in the queue and larger than every slot there is.
        let slow = (0..200).map(|n| delivery_to(SLOW, n));
        let quick = (0..100).map(|n| delivery_to(&format!("https://{n}.example/hook"), n));
        storage
            .enqueue(slow.chain(quick).collect(), now())
            .await
            .unwrap();

        let running = d.clone().spawn();
        // A hang is the failure, so the ceiling is the assertion.
        tokio::time::timeout(StdDuration::from_secs(20), async {
            while notifier.delivered.load(Ordering::SeqCst) < 100 {
                notifier.progress.notified().await;
            }
        })
        .await
        .expect("a slow receiver stalled the others");
        assert_eq!(
            notifier.most_held.load(Ordering::SeqCst),
            DispatchConfig::default().per_client,
            "one client has its share of the slots and no more"
        );
        running.abort();
    }

    #[tokio::test]
    async fn frames_are_left_for_the_instance_that_holds_the_socket() {
        /// An instance with these clients connected.
        struct Sockets(Vec<ClientId>, AtomicUsize);

        #[async_trait::async_trait]
        impl Notifier for Sockets {
            fn handles(&self, _channel: Channel) -> bool {
                true
            }
            async fn deliver(&self, d: &Delivery, _: u32) -> Result<(), DeliveryFailure> {
                assert!(self.0.contains(d.route.socket_client().unwrap()));
                self.1.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn sockets(&self) -> Option<Vec<ClientId>> {
                Some(self.0.clone())
            }
            fn name(&self) -> &'static str {
                "sockets"
            }
        }

        let frame = |client: &str| Delivery {
            route: Route::Socket {
                client_id: client.parse().unwrap(),
            },
            ..delivery()
        };
        let here = Arc::new(Sockets(vec!["a".parse().unwrap()], AtomicUsize::new(0)));
        let (d, storage) = dispatcher(here.clone(), 8);
        let frames = vec![frame("a"), frame("b")];
        storage.enqueue(frames, now()).await.unwrap();
        assert_eq!(d.drain().await, 1);
        assert_eq!(
            d.stats().await.pending,
            1,
            "b's frame waits for b's instance"
        );

        // Nobody came: it is dropped, not kept for replay and not counted as a failure.
        let later = now().checked_add(StdDuration::from_secs(60)).unwrap();
        let there = Dispatcher::new(
            storage,
            Arc::new(Sockets(Vec::new(), AtomicUsize::new(0))),
            Arc::new(FixedClock::new(later)),
            DispatchConfig::default(),
        );
        assert_eq!(there.drain().await, 0);
        assert!(there.stats().await.is_idle());
    }
}
