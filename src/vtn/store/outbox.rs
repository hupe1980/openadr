//! The transactional outbox.
//!
//! A write records the object **and** the deliveries it causes in one transaction, then returns; a
//! dispatcher drains the queue afterwards.
//!
//! The atomicity is the whole point, and it is why this is a table rather than a background task
//! with a channel: an OpenADR notification is a dispatch instruction, and **nothing in the protocol
//! can say afterwards that one was never sent**. A crash between writing the event and queueing its
//! notification would be silent at both ends.
//!
//! The recipients are read inside that transaction too, before the change is made. So a client whose
//! `POST /subscriptions` was answered before a write commits is told about that write, and a write
//! whose recipients cannot be read is refused rather than made in silence.
//!
//! ## Order
//!
//! Two changes to one object reach one destination in the order they happened: an entry is not
//! handed out while an earlier one for the same object and destination is still waiting. A
//! cancelled event whose UPDATE arrived after its DELETE would come back to life, and the receiver
//! could not tell — a DELETE carries the last UPDATE's `modificationDateTime`. Everything else is
//! independent: one stuck destination holds up only itself.
//!
//! Delivery is consequently **at least once** — a dispatcher can deliver and then die before
//! recording that it did. Every notification carries the object's identity and
//! `modificationDateTime`, and `X-OpenADR-Attempt` names the try, so a receiver can be idempotent.
//!
//! <https://hupe1980.github.io/openadr/docs/notifications/> has the long form.

use crate::model::{ClientId, Timestamp};
use crate::vtn::notify::{Channel, Delivery};

/// Identifier of a queued delivery.
///
/// Monotonic, so draining in id order drains in enqueue order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutboxId(pub i64);

impl core::fmt::Display for OutboxId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// What a dispatcher is ready to take, for [`Storage::claim_due`](super::Storage::claim_due).
#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    /// Which transport has free slots.
    pub channel: Channel,
    /// Entries due by this instant.
    pub now: Timestamp,
    /// How long the claim holds, on the backend's own clock.
    pub lease: core::time::Duration,
    /// Who is claiming. Only this owner can settle the entry afterwards.
    pub owner: &'a str,
    /// At most this many.
    pub limit: usize,
    /// At most this many in flight for one client, counting every dispatcher's.
    pub per_client: usize,
    /// For [`Channel::WebSocket`]: only frames for these clients. `None` is any client.
    pub sockets: Option<&'a [ClientId]>,
}

/// What became of an entry whose delivery failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Another attempt is scheduled.
    Retrying,
    /// Given up on: attempts exhausted, or the failure was permanent.
    Abandoned,
    /// The lease had passed to another dispatcher, or the entry was gone. Nothing was recorded.
    LeaseLost,
}

/// A delivery waiting to be attempted.
#[derive(Debug, Clone, PartialEq)]
pub struct Queued {
    /// Queue position.
    pub id: OutboxId,
    /// How many attempts have already been made.
    pub attempts: u32,
    /// The delivery itself.
    pub delivery: Delivery,
}

/// Where the counts in [`OutboxStats`] and [`ReportStats`](super::ReportStats) stop.
///
/// `GET /health` is probed every few seconds, by anybody. A full count of a table that grows by
/// millions a year would make the probe the load; past this many the exact number tells an operator
/// nothing the ceiling does not.
pub const COUNT_CEILING: u64 = 10_000;

/// What the queue looks like right now.
///
/// The numbers an operator actually needs: is anything stuck, how far behind is it, and has anything
/// been given up on.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
// `camelCase` like every other body this VTN serves, `DeadLetter` and `SubscriberHealth` included.
// `GET /health` embeds this next to `subscribersCutOff`, and one object answering in two naming
// conventions is a body nobody can write a parser for without looking twice.
#[serde(rename_all = "camelCase")]
pub struct OutboxStats {
    /// Entries still to be delivered, including ones waiting for a retry. Counted up to
    /// [`COUNT_CEILING`].
    pub pending: u64,
    /// Entries that exhausted their attempts and were abandoned. Counted up to [`COUNT_CEILING`].
    pub dead: u64,
    /// Age in seconds of the oldest pending entry.
    ///
    /// The single most useful number here: a queue that is long but young is busy, and a queue that
    /// is short but old is stuck.
    pub oldest_pending_seconds: Option<i64>,
}

impl OutboxStats {
    /// Whether anything is waiting or has been abandoned.
    pub fn is_idle(&self) -> bool {
        self.pending == 0 && self.dead == 0
    }
}

/// One abandoned entry, as an operator needs to see it.
///
/// `GET /health` says `dead: 4`. That is enough to alert on and not enough to act on: *which*
/// subscriber, *which* object, and *what* went wrong are all in the row already, and reading them
/// out of the database by hand is not an operational procedure.
///
/// Deliberately without the notification body and without `bearerToken`. The body is large and
/// already reconstructible from the object it names; the token is the subscriber's secret and has
/// no business in a diagnostic listing.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeadLetter {
    /// Queue position, and the handle for retrying or discarding it.
    pub id: i64,
    /// When the change that caused it was written.
    pub enqueued_at: Timestamp,
    /// How many attempts were made before it was given up on.
    pub attempts: u32,
    /// What the last attempt reported.
    pub last_error: Option<crate::std_shim::String>,
    /// The subscription that asked for it, if it came from the REST mechanism.
    pub subscription_id: Option<crate::model::ObjectId>,
    /// What kind of object the notification is about.
    pub object_type: crate::model::ObjectType,
    /// Which object.
    pub object_id: crate::model::ObjectId,
    /// Where it was going: a callback URL, a broker topic, or `websocket:` and a `clientID`.
    pub destination: crate::std_shim::String,
}

/// How a dispatcher decides when to try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Attempts before an entry is abandoned.
    pub max_attempts: u32,
    /// Delay before the first retry.
    pub base_delay: core::time::Duration,
    /// Ceiling on the delay, so a long-dead endpoint is still retried occasionally.
    pub max_delay: core::time::Duration,
    /// Seeds the jitter. The same seed gives the same schedule.
    pub seed: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            // About four hours: long enough for a receiver's bad deploy or a broker's restart to be
            // noticed and fixed without anything being given up on.
            max_attempts: 16,
            base_delay: core::time::Duration::from_secs(5),
            max_delay: core::time::Duration::from_secs(30 * 60),
            seed: 0,
        }
    }
}

/// When a subscriber that has stopped answering is cut off, and for how long.
///
/// [`RetryPolicy`] bounds what *one* notification costs; this bounds what a *subscriber* costs.
/// Without it a permanently dead endpoint costs `max_attempts` HTTP round trips on every write in
/// the VTN, for ever — the queue drains, `GET /admin/outbox` fills up, and nothing stops the
/// spending. Abandonment is per-notification by construction and cannot see the pattern.
///
/// The breaker is deliberately **not** a way to lose notifications quietly. A cut-off subscription
/// is a row an operator can see, a gauge they can alert on, and a state the subscriber recovers
/// from by itself after `cooldown` — because OpenADR has no way to tell a subscriber it was cut
/// off, and one that polls learns the truth from the VTN regardless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerPolicy {
    /// Consecutive abandoned notifications before the subscription is cut off.
    ///
    /// Consecutive: one delivered notification resets the count, so a subscriber that is merely
    /// flaky is never cut off.
    pub threshold: u32,
    /// How long a cut-off subscription stays cut off before one probe is let through.
    ///
    /// Half-open, not closed: the probe is an ordinary notification, and it either succeeds — which
    /// closes the breaker — or is abandoned, which opens it for another `cooldown`.
    pub cooldown: core::time::Duration,
}

impl Default for BreakerPolicy {
    fn default() -> Self {
        Self {
            // Three notifications, each already retried for hours.
            threshold: 3,
            cooldown: core::time::Duration::from_secs(15 * 60),
        }
    }
}

impl BreakerPolicy {
    /// A breaker that never opens, for a deployment that would rather keep spending.
    pub fn disabled() -> Self {
        Self {
            threshold: u32::MAX,
            cooldown: core::time::Duration::ZERO,
        }
    }

    /// Whether this many consecutive abandonments cuts a subscriber off.
    pub fn trips(&self, consecutive_failures: u32) -> bool {
        consecutive_failures >= self.threshold
    }

    /// When a breaker that opens at `now` lets its probe through.
    pub(crate) fn retry_at(&self, now: Timestamp) -> Option<Timestamp> {
        now.checked_add(core::time::Duration::from_secs(self.cooldown.as_secs()))
            .ok()
    }
}

/// What the VTN knows about one subscription's delivery health.
///
/// Only the unhealthy are recorded: a subscriber that has never failed has no row, so the common
/// case costs nothing and the table's size is the size of the problem.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriberHealth {
    /// The subscription.
    pub subscription_id: crate::model::ObjectId,
    /// Notifications abandoned in a row, reset by any delivery that succeeds.
    pub consecutive_failures: u32,
    /// When the breaker last opened, if it is open.
    pub cut_off_since: Option<Timestamp>,
    /// When one probe will be let through. `None` when the breaker is closed.
    pub retry_at: Option<Timestamp>,
    /// What the last abandoned notification reported.
    pub last_error: Option<crate::std_shim::String>,
    /// Notifications not queued because
    /// [`SubscriberLimits::undelivered_per_subscription`](crate::vtn::notify::SubscriberLimits)
    /// were already waiting. The subscriber missed these and must re-read. A later success does not
    /// reset it; `POST /admin/outbox/retry` does.
    pub dropped: u64,
}

impl SubscriberHealth {
    /// Whether new notifications for this subscription are being suppressed at `now`.
    pub fn is_cut_off(&self, now: Timestamp) -> bool {
        self.retry_at.is_some_and(|at| now < at)
    }
}

impl RetryPolicy {
    /// How long entry `id` waits after its `attempts`-th failure (1 is the first).
    ///
    /// Exponential and capped, then spread over the upper half of that: everything queued behind a
    /// broker that comes back would otherwise arrive in the same second, attempt after attempt. The
    /// draw depends only on the seed, the entry and the attempt, so a schedule can be replayed.
    pub fn delay_after(&self, id: OutboxId, attempts: u32) -> core::time::Duration {
        let shift = attempts.saturating_sub(1).min(16);
        let full = self
            .base_delay
            .saturating_mul(1u32 << shift)
            .min(self.max_delay);
        let half = full / 2;
        let span = u64::try_from(half.as_millis()).unwrap_or(u64::MAX - 1) + 1;
        // SplitMix64: neighbouring ids must not get neighbouring delays.
        let mut z = self
            .seed
            .wrapping_add((id.0 as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .wrapping_add(u64::from(attempts) << 32);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        full - core::time::Duration::from_millis(z % span)
    }

    /// Whether another attempt is allowed.
    pub fn may_retry(&self, attempts: u32) -> bool {
        attempts < self.max_attempts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use core::time::Duration;

    #[test]
    fn the_delay_grows_and_then_stops_growing() {
        let policy = RetryPolicy {
            max_attempts: 8,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(300),
            seed: 7,
        };
        for (attempts, secs) in [(1, 2), (2, 4), (4, 16), (20, 300)] {
            for id in 0..200 {
                let delay = policy.delay_after(OutboxId(id), attempts);
                let full = Duration::from_secs(secs);
                assert!(
                    delay <= full && delay >= full / 2,
                    "attempt {attempts}: {delay:?} is outside {:?}..={full:?}",
                    full / 2
                );
            }
        }
    }

    #[test]
    fn a_backlog_does_not_come_back_all_at_once_and_a_seed_repeats_its_schedule() {
        let policy = RetryPolicy::default();
        let schedule = |policy: &RetryPolicy| -> Vec<Duration> {
            (0..1000)
                .map(|id| policy.delay_after(OutboxId(id), 8))
                .collect()
        };
        let delays = schedule(&policy);
        // 640 s, so the draws cover 320 one-second buckets; ~3 each if they are spread at all.
        let mut buckets = std::collections::BTreeMap::<u64, usize>::new();
        for delay in &delays {
            *buckets.entry(delay.as_secs()).or_default() += 1;
        }
        let worst = buckets.values().max().copied().unwrap_or(0);
        assert!(worst <= 15, "{worst} of 1000 retries in one second");

        assert_eq!(delays, schedule(&policy));
        assert_ne!(delays, schedule(&RetryPolicy { seed: 1, ..policy }));
    }

    #[test]
    fn the_default_window_is_hours_not_minutes() {
        let policy = RetryPolicy::default();
        let window: Duration = (1..policy.max_attempts)
            .map(|n| policy.delay_after(OutboxId(1), n))
            .sum();
        assert!(window > Duration::from_secs(2 * 3600), "{window:?}");
        assert!(window < Duration::from_secs(8 * 3600), "{window:?}");
    }

    #[test]
    fn attempts_are_bounded() {
        let policy = RetryPolicy::default();
        assert!(policy.may_retry(0));
        assert!(policy.may_retry(policy.max_attempts - 1));
        assert!(!policy.may_retry(policy.max_attempts));
        assert!(!policy.may_retry(u32::MAX));
    }

    #[test]
    fn an_empty_queue_is_idle() {
        assert!(OutboxStats::default().is_idle());
        assert!(
            !OutboxStats {
                pending: 1,
                ..Default::default()
            }
            .is_idle()
        );
        assert!(
            !OutboxStats {
                dead: 1,
                ..Default::default()
            }
            .is_idle()
        );
    }
}

/// Helpers shared by the backends.
pub(crate) mod support {
    use super::*;

    /// When entry `id`, which has now failed `attempts` times, is due again. `None` gives up.
    pub(crate) fn next_attempt(
        id: OutboxId,
        failure: &crate::vtn::notify::DeliveryFailure,
        now: Timestamp,
        attempts: u32,
        policy: &RetryPolicy,
    ) -> Option<Timestamp> {
        if !failure.retriable || !policy.may_retry(attempts) {
            return None;
        }
        let delay = policy.delay_after(id, attempts);
        now.checked_add(core::time::Duration::from_secs(delay.as_secs()))
            .ok()
    }

    /// Age in seconds of the oldest entry, for [`OutboxStats`].
    pub(crate) fn age_seconds(now: Timestamp, oldest: Option<Timestamp>) -> Option<i64> {
        oldest.map(|t| (now.as_second() - t.as_second()).max(0))
    }
}
