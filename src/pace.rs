//! Retry pacing and per-client spreading, shared by the MQTT, WebSocket and VEN loops.
//!
//! Clients that lose one server together must not return together. The spread is derived from a
//! seed, never drawn, so a test can state what it is.

use core::time::Duration;

/// How long to leave a server alone that asked for `retry_after`: an hour at most. A `Retry-After`
/// of a year, by mistake or not, would otherwise end a VEN for good.
#[cfg(feature = "ven")]
pub(crate) fn pause(retry_after: Option<Duration>) -> Duration {
    retry_after
        .unwrap_or_default()
        .min(Duration::from_secs(60 * 60))
}

/// A seed that differs between names. FNV-1a, then an avalanche so that `ven-1` and `ven-2` differ
/// in every bit.
pub(crate) fn seed_from(name: &str) -> u64 {
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    mix(hash)
}

fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// A reproducible sequence of delays (SplitMix64).
#[derive(Debug, Clone)]
pub(crate) struct Spread(u64);

impl Spread {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// The next delay in `0..=max`.
    pub(crate) fn up_to(&mut self, max: Duration) -> Duration {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let nanos = u64::try_from(max.as_nanos()).unwrap_or(u64::MAX);
        match nanos.checked_add(1) {
            Some(span) => Duration::from_nanos(mix(self.0) % span),
            None => Duration::from_nanos(mix(self.0)),
        }
    }
}

/// Exponential backoff with jitter: each wait is between half of and the whole of a limit that
/// doubles from `base` to `max`.
#[derive(Debug, Clone)]
pub(crate) struct Backoff {
    base: Duration,
    max: Duration,
    limit: Duration,
    spread: Spread,
}

impl Backoff {
    pub(crate) fn new(base: Duration, max: Duration, seed: u64) -> Self {
        Self {
            base,
            max,
            limit: base.min(max),
            spread: Spread::new(seed),
        }
    }

    /// How long to wait before the next attempt.
    pub(crate) fn next(&mut self) -> Duration {
        let half = self.limit / 2;
        let wait = half + self.spread.up_to(self.limit - half);
        self.limit = self.limit.saturating_mul(2).min(self.max);
        wait
    }

    /// Start over.
    pub(crate) fn reset(&mut self) {
        self.limit = self.base.min(self.max);
    }

    /// Start over if the last attempt held for as long as the longest wait. A server that accepts
    /// and drops at once keeps being backed off from.
    #[cfg(any(feature = "mqtt", feature = "websocket", test))]
    pub(crate) fn after(&mut self, held: Duration) {
        if held >= self.max {
            self.reset();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_grow_to_the_ceiling_and_stay_within_half_of_it() {
        let ceiling = Duration::from_secs(30);
        let mut backoff = Backoff::new(Duration::from_millis(250), ceiling, 7);
        let mut limit = Duration::from_millis(250);
        for _ in 0..20 {
            let wait = backoff.next();
            assert!(wait >= limit / 2 && wait <= limit, "{wait:?} of {limit:?}");
            limit = (limit * 2).min(ceiling);
        }
    }

    #[cfg(feature = "ven")]
    #[test]
    fn a_server_is_left_alone_for_as_long_as_it_asked_within_reason() {
        for (asked, seconds) in [(None, 0), (Some(90), 90), (Some(u64::MAX), 3_600)] {
            let wait = pause(asked.map(Duration::from_secs));
            assert_eq!(wait, Duration::from_secs(seconds));
        }
    }

    #[test]
    fn only_a_session_that_held_starts_the_backoff_over() {
        let mut backoff = Backoff::new(Duration::from_millis(250), Duration::from_secs(30), 7);
        for _ in 0..10 {
            backoff.next();
        }
        backoff.after(Duration::from_secs(1));
        assert!(backoff.next() >= Duration::from_secs(15));
        backoff.after(Duration::from_secs(30));
        assert!(backoff.next() <= Duration::from_millis(250));
    }

    #[test]
    fn a_fleet_spreads_over_the_window() {
        let window = Duration::from_secs(10);
        let mut buckets = [0_u32; 10];
        for n in 0..1_000 {
            let wait = Spread::new(seed_from(&format!("ven-{n}"))).up_to(window);
            buckets[(wait.as_millis() / 1_000).min(9) as usize] += 1;
        }
        assert!(
            buckets.iter().all(|n| (50..=150).contains(n)),
            "{buckets:?}"
        );
    }
}
