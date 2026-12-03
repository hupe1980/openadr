//! Turning an event's declared intervals into absolute time windows.
//!
//! This is where most of the specification's subtlety lives. An event may state its timing once and
//! let every interval inherit it; an interval may override any field; a missing start means "right
//! after the previous one"; `0001-01-01` means "now"; `P9999Y` means "no end"; a scalar payload
//! carrying several values silently subdivides its interval; and `event.duration` can loop or
//! truncate the whole sequence.
//!
//! All of it is resolved here, once, against an injected [`Clock`](super::Clock) — so the rest of
//! the crate, and every test, works with plain absolute windows.

use crate::std_shim::{BTreeMap, ToString, Vec, vec};

use crate::model::{
    Duration, EventPayloadDescriptor, EventRequest, Interval, IntervalPeriod, ReportResource,
    StartTime, Timestamp, resolve_payload_type,
};
use crate::schema;

/// An interval resolved to absolute time.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpandedInterval {
    /// The `id` the event gave this interval. Reports quote it to correlate their data.
    pub id: i32,
    /// Position in the event's interval list.
    pub index: usize,
    /// Which repetition of the interval sequence this is (`event.duration` looping).
    pub occurrence: u32,
    /// Which sub-interval of a multi-value payload this is.
    pub subinterval: u32,
    /// Absolute start.
    pub start: Timestamp,
    /// Absolute end, or `None` for an open-ended interval.
    pub end: Option<Timestamp>,
    /// Maximum offset a client may apply to `start`, in either direction.
    pub randomize_start: Option<Duration>,
    /// The payloads in force during this window.
    pub payloads: Vec<crate::model::ValuesMap>,
}

impl ExpandedInterval {
    /// Whether an instant falls inside this window (half-open: start inclusive, end exclusive).
    pub fn contains(&self, at: Timestamp) -> bool {
        at >= self.start && self.end.is_none_or(|e| at < e)
    }

    /// Whether the window has already closed at `at`.
    pub fn has_ended(&self, at: Timestamp) -> bool {
        self.end.is_some_and(|e| e <= at)
    }

    /// The payload of a type in force during this window, if any.
    pub fn payload(&self, payload_type: impl AsRef<str>) -> Option<&crate::model::ValuesMap> {
        crate::model::objects::find_payload(&self.payloads, payload_type.as_ref())
    }
}

/// A window moved by `offset` seconds, or left where it was if moving it leaves the timestamp
/// range: a hostile `randomizeStart` must not stop a VEN acting on the event at all.
fn shifted(
    start: Timestamp,
    end: Option<Timestamp>,
    offset: i64,
) -> (Timestamp, Option<Timestamp>) {
    if offset == 0 {
        return (start, end);
    }
    let Ok(moved) = start.checked_add_seconds(offset) else {
        return (start, end);
    };
    match end.map(|e| e.checked_add_seconds(offset)) {
        None => (moved, None),
        Some(Ok(e)) => (moved, Some(e)),
        Some(Err(_)) => (start, end),
    }
}

/// Why an event or report could not be expanded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExpandError {
    /// An interval had neither its own start nor an inherited one.
    #[error("interval {index} has no start time and none can be inherited")]
    NoStart {
        /// Position of the offending interval.
        index: usize,
    },
    /// An interval had no duration and none could be inherited, so the next start is unknown.
    #[error("interval {index} has no duration, so the following interval's start is undefined")]
    NoDuration {
        /// Position of the offending interval.
        index: usize,
    },
    /// Arithmetic left the representable range.
    #[error("interval {index} overflows the representable time range: {detail}")]
    OutOfRange {
        /// Position of the offending interval.
        index: usize,
        /// The underlying message.
        detail: crate::std_shim::String,
    },
    /// A report interval has no timing of its own and no event was given to correlate it with.
    #[error(
        "report interval {index} (id {id}) has no timing of its own; expand it with the event it answers"
    )]
    Uncorrelated {
        /// Position of the interval in the resource.
        index: usize,
        /// The interval's `id`.
        id: i32,
    },
    /// A report interval names an `id` the event does not declare.
    #[error(
        "report interval {index} names event interval id {id}, which the event does not declare"
    )]
    UnknownIntervalId {
        /// Position of the interval in the resource.
        index: usize,
        /// The interval's `id`.
        id: i32,
    },
    /// A report interval names an `id` of a repeating event, which has one window per repetition.
    #[error(
        "report interval {index} (id {id}) answers a repeating event, so its id names many windows; \
         the report must carry its own intervalPeriod"
    )]
    AmbiguousOccurrence {
        /// Position of the interval in the resource.
        index: usize,
        /// The interval's `id`.
        id: i32,
    },
    /// The expansion hit its safety limit.
    #[error("expansion exceeded the limit of {limit} intervals")]
    TooManyIntervals {
        /// The configured limit.
        limit: usize,
    },
}

/// One reader's draw for `randomizeStart` `[UG §intervalPeriod.randomizeStart]`.
///
/// Derived from a seed and the event version, never drawn at random: a VEN that restarted
/// mid-event and drew again would jump, switching twice or not at all, which is worse for the grid
/// than not randomizing. A new version of the event (a later `modificationDateTime`) draws afresh.
/// FNV-1a because it is four lines, integer-only for `no_std`, and the requirement is "spread out",
/// not "unpredictable": guessing when one charger switches teaches nothing the feeder does not show.
///
/// ```
/// use openadr::core::StartJitter;
/// use openadr::model::Timestamp;
///
/// let version: Timestamp = "2026-02-11T17:00:00Z".parse()?;
/// let jitter = StartJitter::new(7, "evt-1", version);
/// let offset = jitter.offset(0, 600);
/// assert!((-600..=600).contains(&offset));
/// assert_eq!(offset, StartJitter::new(7, "evt-1", version).offset(0, 600));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartJitter {
    key: u64,
}

impl StartJitter {
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    /// The draw of the VEN seeded `seed` for one version of one event.
    pub fn new(seed: u64, event_id: &str, version: Timestamp) -> Self {
        let mut key = 0xcbf2_9ce4_8422_2325 ^ seed;
        let version = version.as_nanosecond().to_le_bytes();
        for byte in event_id.as_bytes().iter().chain(&version) {
            key = (key ^ u64::from(*byte)).wrapping_mul(Self::PRIME);
        }
        Self { key }
    }

    /// The offset in whole seconds, in `[-window, +window]`, for the interval at `index` that
    /// declared a window of `window` seconds. A window of zero or less is no offset.
    pub fn offset(&self, index: usize, window: i64) -> i64 {
        if window <= 0 {
            return 0;
        }
        let mut hash = self.key;
        for byte in (index as u64).to_le_bytes() {
            hash = (hash ^ u64::from(byte)).wrapping_mul(Self::PRIME);
        }
        // A final avalanche, so neighbouring seeds do not give neighbouring offsets.
        hash ^= hash >> 33;
        hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
        hash ^= hash >> 33;
        // Bounded so `2 * window + 1` and the cast below cannot overflow; no clock spans it anyway.
        let window = window.min(i64::MAX / 4);
        let span = window as u64 * 2 + 1;
        (hash % span) as i64 - window
    }
}

/// Expands events into absolute intervals.
#[derive(Debug, Clone)]
pub struct IntervalExpander {
    now: Timestamp,
    limit: usize,
    jitter: Option<StartJitter>,
}

impl IntervalExpander {
    /// Default ceiling on how many intervals one expansion may produce.
    ///
    /// A looping event (`duration: P9999Y`) is unbounded by construction, so every expansion is
    /// bounded either by a window or by this limit.
    pub const DEFAULT_LIMIT: usize = 10_000;

    /// An expander that resolves "now" to `now`.
    pub fn at(now: Timestamp) -> Self {
        Self {
            now,
            limit: Self::DEFAULT_LIMIT,
            jitter: None,
        }
    }

    /// An expander reading the current time from a clock.
    pub fn new(clock: &dyn super::Clock) -> Self {
        Self::at(clock.now())
    }

    /// Change the safety limit.
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// Apply `randomizeStart` as this reader `[UG §intervalPeriod.randomizeStart]`.
    ///
    /// Without a jitter nothing shifts, which is what a VTN, a report or a conformance check wants:
    /// the event as written. With one, every interval's start *and* end move, before anything
    /// resolves overlaps or asks what is in force — so the instant a VEN acts is the shifted one.
    ///
    /// The first interval's own window, or else the event's, gives the first offset; every later
    /// interval moves by the same amount, so contiguous intervals stay contiguous, unless it
    /// declares a window of its own, which draws a new offset for it and the intervals after it.
    /// An interval that starts "now" is never moved earlier: the draw's magnitude is used, since a
    /// negative shift of "now" is "now" and would collapse half a fleet onto one instant.
    pub fn with_jitter(mut self, jitter: StartJitter) -> Self {
        self.jitter = Some(jitter);
        self
    }

    /// The instant "now" resolves to.
    pub fn now(&self) -> Timestamp {
        self.now
    }

    /// Expand one pass of the event's interval list, ignoring `event.duration` looping.
    pub fn expand(&self, event: &EventRequest) -> Result<Vec<ExpandedInterval>, ExpandError> {
        self.expand_pass(event)
    }

    /// The event's interval sequence, addressable past the end of its declared list.
    ///
    /// See [`IntervalSequence`]. This is the one place the repetition arithmetic lives; both
    /// [`IntervalExpander::expand_window`] and report scheduling read it, so a looping tariff
    /// cannot mean one thing to a timeline and another to a report.
    pub fn sequence(&self, event: &EventRequest) -> Result<IntervalSequence, ExpandError> {
        let base = self.expand_pass(event)?;

        // No declared intervals, but an `intervalPeriod` with both a start and a duration: the
        // interval structure is *implied* — one interval of that duration, repeating from that
        // start `[UG §7.3 'report-only' event with implied intervals, §8.7, §8.8]`. The count is
        // not in the event at all; a report descriptor's `numIntervals` supplies it.
        if base.is_empty() {
            let Some(period) = event.interval_period.as_ref() else {
                return Ok(IntervalSequence::empty());
            };
            let (Some(start), Some(duration)) = (period.start.as_ref(), period.duration.as_ref())
            else {
                return Ok(IntervalSequence::empty());
            };
            let start = start.resolve(self.now);
            let end = duration
                .checked_add_to(start)
                .map_err(|e| ExpandError::OutOfRange {
                    index: 0,
                    detail: e.to_string(),
                })?;
            // `P9999Y` as the tick would make every repetition nine thousand years long, which is
            // not an interval structure. Treat it as no structure at all.
            let Some(end) = end.filter(|e| *e > start) else {
                return Ok(IntervalSequence::empty());
            };
            let implied = ExpandedInterval {
                id: 0,
                index: 0,
                occurrence: 0,
                subinterval: 0,
                start,
                end: Some(end),
                randomize_start: period.randomize_start.clone(),
                payloads: Vec::new(),
            };
            return Ok(IntervalSequence {
                period: Some(end.as_nanosecond() - start.as_nanosecond()),
                start,
                lifespan_end: self.lifespan_end(event, start)?,
                implied: true,
                base: vec![implied],
            });
        }

        // Intervals may declare their own starts, so the list order is not the time order. The
        // sequence spans from the earliest start to the latest end.
        let start = base
            .iter()
            .map(|i| i.start)
            .min()
            .expect("base is not empty");
        // One open-ended interval cannot be followed by anything: there is no "after", so nothing
        // repeats however long `event.duration` is.
        let sequence_end = if base.iter().any(|i| i.end.is_none()) {
            None
        } else {
            base.iter().filter_map(|i| i.end).max()
        };
        let period = sequence_end
            .map(|e| e.as_nanosecond() - start.as_nanosecond())
            .filter(|p| *p > 0)
            .filter(|p| {
                event
                    .duration
                    .as_ref()
                    .is_some_and(|d| d.is_forever() || self.duration_exceeds(d, *p, start))
            });

        Ok(IntervalSequence {
            base,
            period,
            start,
            lifespan_end: self.lifespan_end(event, start)?,
            implied: false,
        })
    }

    /// Expand the event across a time window, applying `event.duration` looping and truncation.
    ///
    /// The window bounds the *result*, not the intervals: an interval that straddles `to` is
    /// returned whole. What does shorten an interval is the event's own `duration`, which truncates
    /// the sequence `[UG §7.3]` — that is a property of the event, not of who is looking at it.
    ///
    /// A repeating event is not walked repetition by repetition from wherever the sequence began.
    /// An event that has repeated every second since 2020 has two hundred million repetitions
    /// before today, and counting them is arithmetic rather than a search.
    pub fn expand_window(
        &self,
        event: &EventRequest,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<ExpandedInterval>, ExpandError> {
        let sequence = self.sequence(event)?;
        if sequence.is_empty() {
            return Ok(Vec::new());
        }
        let Some(range) = sequence.indices_overlapping(from, to) else {
            return Ok(Vec::new());
        };
        let count = range.end.saturating_sub(range.start);
        if count > self.limit as u64 {
            return Err(ExpandError::TooManyIntervals { limit: self.limit });
        }

        let mut out = Vec::with_capacity(count as usize);
        for index in range {
            match sequence.get(index) {
                Ok(Some(iv)) => out.push(iv),
                // Past the event's own end. Intervals may declare their own starts, so the list
                // order is not the time order and a later index may still be inside — skip rather
                // than stop.
                Ok(None) => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(select(out, from, to))
    }

    /// When the event stops, per `event.duration` (User Guide §7.3).
    ///
    /// `None` means it never stops.
    pub fn lifespan_end(
        &self,
        event: &EventRequest,
        sequence_start: Timestamp,
    ) -> Result<Option<Timestamp>, ExpandError> {
        match &event.duration {
            None => Ok(None),
            Some(d) if d.is_forever() => Ok(None),
            Some(d) => d
                .checked_add_to(sequence_start)
                .map_err(|e| ExpandError::OutOfRange {
                    index: 0,
                    detail: e.to_string(),
                }),
        }
    }

    fn duration_exceeds(&self, d: &Duration, period_nanos: i128, anchor: Timestamp) -> bool {
        match d.checked_add_to(anchor) {
            Ok(Some(end)) => (end.as_nanosecond() - anchor.as_nanosecond()) > period_nanos,
            _ => false,
        }
    }

    fn expand_pass(&self, event: &EventRequest) -> Result<Vec<ExpandedInterval>, ExpandError> {
        let intervals = event.intervals.as_deref().unwrap_or_default();
        if is_cancellation(event) {
            return Ok(Vec::new());
        }
        self.expand_list(
            event.interval_period.as_ref(),
            intervals,
            &Untimed::Refuse,
            event.payload_descriptors.as_deref().unwrap_or_default(),
        )
    }

    /// Resolve a report resource's intervals to absolute windows.
    ///
    /// The rules are the event's — the resource's `intervalPeriod` is the default, an interval's own
    /// period overrides it, a missing start follows the previous interval, sentinels resolve against
    /// [`now`](Self::now) — so a report reads exactly as the event it answers.
    ///
    /// A report may also carry no timing at all and name the event's intervals by `id` instead
    /// `[UG §7.6 interval id]`. Such an interval takes the window of the event interval with that
    /// `id` — the whole interval, however the event subdivided it — so pass the event. An `id`
    /// names one window only while the event does not repeat; for a looping event this refuses
    /// rather than guess the occurrence ([`ExpandError::AmbiguousOccurrence`]).
    ///
    /// ```
    /// use openadr::core::IntervalExpander;
    /// use openadr::model::{ReportResource, Timestamp};
    ///
    /// let usage: ReportResource = serde_json::from_str(r#"{
    ///     "resourceName": "meter-1",
    ///     "intervalPeriod": {"start": "2026-03-14T00:00:00Z", "duration": "PT1H"},
    ///     "intervals": [{"id": 0, "payloads": [{"type": "USAGE", "values": [0.012]}]},
    ///                   {"id": 1, "payloads": [{"type": "USAGE", "values": [0.017]}]}]
    /// }"#)?;
    /// let now: Timestamp = "2026-03-15T00:00:00Z".parse()?;
    /// let windows = IntervalExpander::at(now).expand_report(&usage, None)?;
    /// assert_eq!(windows[1].start.to_string(), "2026-03-14T01:00:00Z");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn expand_report(
        &self,
        resource: &ReportResource,
        event: Option<&EventRequest>,
    ) -> Result<Vec<ExpandedInterval>, ExpandError> {
        let sequence = event.map(|e| self.sequence(e)).transpose()?;
        let untimed = match &sequence {
            None => Untimed::NoEvent,
            Some(s) if s.repeats() => Untimed::Ambiguous,
            Some(s) => {
                let mut windows: BTreeMap<i32, (Timestamp, Option<Timestamp>)> = BTreeMap::new();
                for iv in s.declared() {
                    windows
                        .entry(iv.id)
                        .and_modify(|(start, end)| {
                            *start = (*start).min(iv.start);
                            *end = end.zip(iv.end).map(|(a, b)| a.max(b));
                        })
                        .or_insert((iv.start, iv.end));
                }
                Untimed::Event(windows)
            }
        };
        self.expand_list(
            resource.interval_period.as_ref(),
            &resource.intervals,
            &untimed,
            // Report payloads never subdivide, labelled or not.
            &[],
        )
    }

    fn expand_list(
        &self,
        default: Option<&IntervalPeriod>,
        intervals: &[Interval],
        untimed: &Untimed,
        labels: &[EventPayloadDescriptor],
    ) -> Result<Vec<ExpandedInterval>, ExpandError> {
        let mut out: Vec<ExpandedInterval> = Vec::new();
        // The start the next interval inherits if it declares none.
        let mut cursor: Option<Timestamp> = default
            .and_then(|p| p.start.as_ref())
            .map(|s| s.resolve(self.now));

        // The `randomizeStart` offset in force, in seconds (see `with_jitter`).
        let mut offset = 0_i64;

        for (index, interval) in intervals.iter().enumerate() {
            let own = interval.interval_period.as_ref();
            if let Some(jitter) = self.jitter {
                let declared = own.and_then(|p| p.randomize_start.as_ref());
                let window = match (index, declared) {
                    (_, Some(w)) => Some(w),
                    (0, None) => default.and_then(|p| p.randomize_start.as_ref()),
                    _ => None,
                };
                if let Some(window) = window {
                    let starts_now = match own.and_then(|p| p.start.as_ref()) {
                        Some(start) => start.is_now(),
                        None => {
                            index == 0
                                && default
                                    .and_then(|p| p.start.as_ref())
                                    .is_some_and(StartTime::is_now)
                        }
                    };
                    // A window with years or months, or past the `i64` range, has no length in
                    // seconds; such an event is not shifted rather than shifted by a guess.
                    offset = jitter.offset(index, window.as_secs().unwrap_or(0));
                    if starts_now {
                        offset = offset.abs();
                    }
                }
            }
            // Where an event would have no start at all, a report may still have its event's.
            let mut correlated_end = None;
            let start = match (own.and_then(|p| p.start.as_ref()), cursor) {
                (Some(s), _) => s.resolve(self.now),
                (None, Some(c)) => c,
                (None, None) => {
                    let (start, end) = untimed.window(index, interval.id)?;
                    correlated_end = Some(end);
                    start
                }
            };
            let duration = own
                .and_then(|p| p.duration.clone())
                .or_else(|| default.and_then(|p| p.duration.clone()));
            let randomize = own
                .and_then(|p| p.randomize_start.clone())
                .or_else(|| default.and_then(|p| p.randomize_start.clone()));

            let end = match (&duration, correlated_end) {
                (Some(d), _) => d
                    .checked_add_to(start)
                    .map_err(|e| ExpandError::OutOfRange {
                        index,
                        detail: e.to_string(),
                    })?,
                (None, Some(end)) => end,
                // No duration anywhere. The interval runs until the next one starts, so the next
                // one has to say when that is. Nothing following means it simply runs on.
                (None, None) => match intervals.get(index + 1) {
                    None => None,
                    Some(next) => Some(
                        next.interval_period
                            .as_ref()
                            .and_then(|p| p.start.as_ref())
                            .ok_or(ExpandError::NoDuration { index })?
                            .resolve(self.now),
                    ),
                },
            };

            // A correlated interval anchors nothing: the next untimed one names its own `id`, and
            // ids need not be contiguous or ordered.
            cursor = if correlated_end.is_some() { None } else { end };

            let (start, end) = shifted(start, end, offset);
            let pieces = self.split(interval, index, start, end, randomize, labels)?;
            out.extend(pieces);

            if out.len() > self.limit {
                return Err(ExpandError::TooManyIntervals { limit: self.limit });
            }
        }

        Ok(out)
    }

    /// Split an interval into equal sub-intervals when a scalar payload carries several values.
    fn split(
        &self,
        interval: &Interval,
        index: usize,
        start: Timestamp,
        end: Option<Timestamp>,
        randomize: Option<Duration>,
        labels: &[EventPayloadDescriptor],
    ) -> Result<Vec<ExpandedInterval>, ExpandError> {
        // A payload typed with a `payloadLabel` subdivides as the type its descriptor names: a
        // labelled `PRICE` with three values is three sub-intervals, a labelled `CURVE` is one.
        let count_of = |p: &crate::model::ValuesMap| {
            schema::subinterval_count_as(p, resolve_payload_type(&p.value_type, labels))
        };
        // Subdivision is not optional. `[UG §7.3]` makes a scalar payload carrying several values
        // *mean* that many sub-intervals, so an expander that skipped it would produce windows the
        // specification does not describe — and the switch that used to offer that had no caller
        // and no test (D-044).
        let count = interval.payloads.iter().map(count_of).max().unwrap_or(1);

        let one = |payloads: Vec<crate::model::ValuesMap>,
                   subinterval: u32,
                   start: Timestamp,
                   end: Option<Timestamp>| ExpandedInterval {
            id: interval.id,
            index,
            occurrence: 0,
            subinterval,
            start,
            end,
            randomize_start: randomize.clone(),
            payloads,
        };

        if count <= 1 {
            return Ok(vec![one(interval.payloads.clone(), 0, start, end)]);
        }
        // Refuse before allocating. One payload in an 8 MB body can name a million values, and
        // checking the length of the result afterwards is a check that runs after the damage.
        if count > self.limit {
            return Err(ExpandError::TooManyIntervals { limit: self.limit });
        }

        // Sub-intervals need a bounded parent: without an end there is nothing to divide.
        let Some(parent_end) = end else {
            return Ok(vec![one(interval.payloads.clone(), 0, start, end)]);
        };
        let total = parent_end.as_nanosecond() - start.as_nanosecond();
        let n = count as i128;

        let mut out = Vec::with_capacity(count);
        for k in 0..count {
            // Compute boundaries from the parent so rounding never accumulates.
            let s = shift(start, total * k as i128 / n)
                .map_err(|detail| ExpandError::OutOfRange { index, detail })?;
            let e = shift(start, total * (k as i128 + 1) / n)
                .map_err(|detail| ExpandError::OutOfRange { index, detail })?;
            let payloads = interval
                .payloads
                .iter()
                .map(|p| {
                    let mut p = p.clone();
                    if count_of(&p) == count {
                        p.values = vec![p.values[k].clone()];
                    }
                    p
                })
                .collect();
            out.push(one(payloads, k as u32, s, Some(e)));
        }
        Ok(out)
    }
}

/// Where an interval with no start of its own and nothing to follow finds its window.
enum Untimed {
    /// An event: such an interval is malformed.
    Refuse,
    /// A report expanded without its event.
    NoEvent,
    /// A report answering a repeating event: an `id` names many windows.
    Ambiguous,
    /// A report answering a plain event: each declared `id`'s whole window.
    Event(BTreeMap<i32, (Timestamp, Option<Timestamp>)>),
}

impl Untimed {
    fn window(&self, index: usize, id: i32) -> Result<(Timestamp, Option<Timestamp>), ExpandError> {
        match self {
            Self::Refuse => Err(ExpandError::NoStart { index }),
            Self::NoEvent => Err(ExpandError::Uncorrelated { index, id }),
            Self::Ambiguous => Err(ExpandError::AmbiguousOccurrence { index, id }),
            Self::Event(windows) => windows
                .get(&id)
                .copied()
                .ok_or(ExpandError::UnknownIntervalId { index, id }),
        }
    }
}

/// An event's interval sequence, addressable past the end of its declared list.
///
/// Three shapes of event share one representation:
///
/// * **A plain event.** The declared intervals, once. Index `n` past the last one does not exist.
/// * **A looping event.** `event.duration` longer than the interval sequence repeats it
///   `[UG §7.3 Looping intervals]`. Index `n` is position `n % len` of repetition `n / len`,
///   shifted by that many periods.
/// * **An implied event.** No `intervals` at all, an `intervalPeriod` carrying a start and a
///   duration, and report descriptors that count intervals the event never lists
///   `[UG §7.3, §8.7, §8.8]`. The sequence is one interval of that duration, repeating.
///
/// Addressing it arithmetically rather than materialising it is what lets a `repeat = -1`
/// descriptor sit on a tariff that has looped hourly since 2020: report number fifty thousand is
/// two multiplications away, not fifty thousand clones.
#[derive(Debug, Clone, PartialEq)]
pub struct IntervalSequence {
    base: Vec<ExpandedInterval>,
    /// Nanoseconds from one repetition to the next, when the sequence repeats at all.
    period: Option<i128>,
    start: Timestamp,
    lifespan_end: Option<Timestamp>,
    implied: bool,
}

impl IntervalSequence {
    fn empty() -> Self {
        Self {
            base: Vec::new(),
            period: None,
            start: Timestamp::UNIX_EPOCH,
            lifespan_end: None,
            implied: false,
        }
    }

    /// Whether the event places nothing in time at all — a report-only event whose intervals the
    /// VEN chooses `[UG §7.3 'report-only' event with VEN-determined intervals]`.
    pub fn is_empty(&self) -> bool {
        self.base.is_empty()
    }

    /// The declared intervals, once, before any repetition.
    ///
    /// This is what a descriptor's `numIntervals = -1` ("all intervals") counts.
    pub fn declared(&self) -> &[ExpandedInterval] {
        &self.base
    }

    /// How many intervals one repetition holds.
    pub fn declared_len(&self) -> usize {
        self.base.len()
    }

    /// Whether the sequence continues past its declared list.
    pub fn repeats(&self) -> bool {
        self.period.is_some()
    }

    /// Whether the interval structure was implied by the event's `intervalPeriod` rather than
    /// listed. Such intervals carry no payloads: they exist to anchor reports.
    pub fn is_implied(&self) -> bool {
        self.implied
    }

    /// Nanoseconds from one repetition to the next, if it repeats.
    pub fn period(&self) -> Option<i128> {
        self.period
    }

    /// The earliest start in the sequence.
    pub fn start(&self) -> Timestamp {
        self.start
    }

    /// When the event stops, per its own `duration`. `None` means it never does.
    pub fn lifespan_end(&self) -> Option<Timestamp> {
        self.lifespan_end
    }

    /// The interval at an absolute index, or `None` if it is past the event's end.
    ///
    /// Truncation by `event.duration` happens here, so every caller — timeline, report schedule,
    /// conformance check — sees the same shortened last interval.
    pub fn get(&self, index: u64) -> Result<Option<ExpandedInterval>, ExpandError> {
        let len = self.base.len() as u64;
        if len == 0 {
            return Ok(None);
        }
        let (occurrence, position) = match self.period {
            Some(_) => (index / len, (index % len) as usize),
            None if index < len => (0, index as usize),
            None => return Ok(None),
        };

        let mut interval = self.base[position].clone();
        interval.occurrence = u32::try_from(occurrence).unwrap_or(u32::MAX);

        let offset = self.period.unwrap_or(0) * occurrence as i128;
        if offset != 0 {
            let index = interval.index;
            interval.start = shift(interval.start, offset)
                .map_err(|detail| ExpandError::OutOfRange { index, detail })?;
            interval.end = match interval.end {
                Some(end) => Some(
                    shift(end, offset)
                        .map_err(|detail| ExpandError::OutOfRange { index, detail })?,
                ),
                None => None,
            };
        }

        if let Some(end) = self.lifespan_end {
            if interval.start >= end {
                return Ok(None);
            }
            if interval.end.is_none_or(|e| e > end) {
                interval.end = Some(end);
            }
        }
        Ok(Some(interval))
    }

    /// The indices whose intervals can overlap `[from, to)`.
    ///
    /// A conservative bound rather than an exact set: within one repetition the declared intervals
    /// need not be in time order, so the range covers whole repetitions and the caller filters.
    pub fn indices_overlapping(
        &self,
        from: Timestamp,
        to: Timestamp,
    ) -> Option<core::ops::Range<u64>> {
        let len = self.base.len() as u64;
        if len == 0 {
            return None;
        }
        let Some(period) = self.period else {
            return Some(0..len);
        };

        // The last instant any repetition may start at.
        let stop = match self.lifespan_end {
            Some(end) => end.min(to),
            None => to,
        };
        if stop <= self.start {
            return None;
        }
        let sequence_end = self.start.as_nanosecond().checked_add(period)?;

        // First repetition that can still be in the window: the smallest k with
        // `sequence_end + k·period > from`.
        let first = if sequence_end > from.as_nanosecond() {
            0
        } else {
            (from.as_nanosecond() - sequence_end) / period + 1
        };
        // One past the last: the smallest k with `start + k·period >= stop`.
        let span = stop.as_nanosecond() - self.start.as_nanosecond();
        let last = span / period + i128::from(span % period != 0);
        if first >= last {
            return None;
        }
        let first = u64::try_from(first).ok()?;
        let last = u64::try_from(last).ok()?;
        Some(first.saturating_mul(len)..last.saturating_mul(len))
    }
}

fn shift(t: Timestamp, nanos: i128) -> Result<Timestamp, crate::std_shim::String> {
    let target = t
        .as_nanosecond()
        .checked_add(nanos)
        .ok_or_else(|| "timestamp overflow".to_string())?;
    Timestamp::from_nanosecond(target).map_err(|e| e.to_string())
}

/// Keep the intervals that overlap `[from, to)`.
///
/// The window changes only which intervals are worth returning — an interval that runs past `to`
/// comes back with its real end, because reporting a shortened one would be a lie about the
/// schedule. Truncation by the event's own `duration` is a different thing and happens where the
/// interval is produced, in [`IntervalSequence::get`].
fn select(
    intervals: Vec<ExpandedInterval>,
    from: Timestamp,
    to: Timestamp,
) -> Vec<ExpandedInterval> {
    intervals
        .into_iter()
        .filter(|i| {
            let ends_after_window_start = i.end.is_none_or(|e| e > from);
            let starts_before_window_end = i.start < to;
            ends_after_window_start && starts_before_window_end
        })
        .collect()
}

/// The window over which an event is live, resolved once at write time.
///
/// `[UG §7.3]`: an event whose intervals have all elapsed is inactive. Computing that on every read
/// would mean expanding every event on every request; computing it once, when the event is written,
/// turns `?active=true` into a comparison of two timestamps — which is also exactly the pair of
/// columns a SQL backend needs.
///
/// Returns `None` when the event places nothing in time — a report-only event whose intervals the
/// VEN chooses, which is always live. The end is `None` for an event that never ends: one that
/// loops, one whose structure is implied, or one carrying an open-ended interval.
pub fn active_window(
    event: &EventRequest,
    now: Timestamp,
) -> Result<Option<(Timestamp, Option<Timestamp>)>, ExpandError> {
    let sequence = IntervalExpander::at(now).sequence(event)?;
    if sequence.is_empty() {
        return Ok(None);
    }
    let start = sequence.start();
    let end = if event.duration.is_some() || sequence.repeats() {
        // The event's own duration wins: it truncates the intervals, or extends them by looping.
        // A sequence that repeats and is never cut off runs for ever.
        sequence.lifespan_end()
    } else if sequence.declared().iter().any(|i| i.end.is_none()) {
        // One open-ended interval makes the whole event open-ended.
        None
    } else {
        sequence.declared().iter().filter_map(|i| i.end).max()
    };
    Ok(Some((start, end)))
}

/// An event that says "cancelled" in 1.1.0's words: an event-level start of "now" with no
/// duration anywhere `[CL API-07]`.
///
/// Read literally, such an event starts now and never ends (an absent duration does not truncate
/// `[CL API-06]`), which is the opposite of what the Changelog says it means. The User Guide spells
/// the same cancellation `PT0S`, which needs no rule: a zero-length window is never in force. Both
/// readings are reported to the Alliance; until one is chosen, both cancel.
fn is_cancellation(event: &EventRequest) -> bool {
    let Some(period) = event.interval_period.as_ref() else {
        return false;
    };
    matches!(period.start, Some(StartTime::Now))
        && period.duration.is_none()
        && event.duration.is_none()
        && event.intervals.iter().flatten().all(|i| {
            i.interval_period
                .as_ref()
                .is_none_or(|p| p.duration.is_none())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{IntervalPeriod, ObjectId, StartTime, Value, ValuesMap};
    use rust_decimal::Decimal;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn price(v: i64) -> ValuesMap {
        ValuesMap::single("PRICE".parse().unwrap(), Value::Number(Decimal::from(v)))
    }

    fn event(period: Option<IntervalPeriod>, intervals: Vec<Interval>) -> EventRequest {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = period;
        e.intervals = Some(intervals);
        e
    }

    fn expander() -> IntervalExpander {
        IntervalExpander::at(ts("2026-02-11T06:00:00Z"))
    }

    #[test]
    fn contiguous_intervals_inherit_the_event_period() {
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-02-11T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![
                Interval::new(0, vec![price(1)]),
                Interval::new(1, vec![price(2)]),
                Interval::new(2, vec![price(3)]),
            ],
        );
        let out = expander().expand(&e).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].start, ts("2026-02-11T00:00:00Z"));
        assert_eq!(out[0].end, Some(ts("2026-02-11T01:00:00Z")));
        assert_eq!(out[1].start, ts("2026-02-11T01:00:00Z"));
        assert_eq!(out[2].end, Some(ts("2026-02-11T03:00:00Z")));
    }

    #[test]
    fn an_interval_overrides_only_the_fields_it_states() {
        // User Guide example 7.4-1: the second interval overrides duration but not start.
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2023-02-10T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![
                Interval::new(0, vec![price(1)]),
                Interval::new(1, vec![price(2)]).with_period(IntervalPeriod {
                    start: None,
                    duration: Some("PT2H".parse().unwrap()),
                    randomize_start: None,
                }),
                Interval::new(2, vec![price(3)]),
            ],
        );
        let out = expander().expand(&e).unwrap();
        assert_eq!(out[1].start, ts("2023-02-10T01:00:00Z"));
        assert_eq!(out[1].end, Some(ts("2023-02-10T03:00:00Z")));
        // The third interval follows the lengthened second one.
        assert_eq!(out[2].start, ts("2023-02-10T03:00:00Z"));
    }

    #[test]
    fn the_now_sentinel_resolves_against_the_clock() {
        let e = event(
            Some(IntervalPeriod::new(StartTime::Now, "PT1H".parse().unwrap())),
            vec![Interval::new(0, vec![price(1)])],
        );
        let out = expander().expand(&e).unwrap();
        assert_eq!(out[0].start, ts("2026-02-11T06:00:00Z"));
        assert_eq!(out[0].end, Some(ts("2026-02-11T07:00:00Z")));
    }

    #[test]
    fn forever_yields_an_open_ended_interval() {
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::Now,
                "P9999Y".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![price(1)])],
        );
        let out = expander().expand(&e).unwrap();
        assert_eq!(out[0].end, None);
        assert!(out[0].contains(ts("2099-01-01T00:00:00Z")));
    }

    #[test]
    fn multi_value_payloads_split_into_equal_sub_intervals() {
        // User Guide example 7.3-1: three prices in a PT3H interval.
        let payload = ValuesMap::new(
            "PRICE".parse().unwrap(),
            vec![
                Value::Number(Decimal::from(17)),
                Value::Number(Decimal::from(3)),
                Value::Number(Decimal::from(11)),
            ],
        );
        let e = event(
            None,
            vec![
                Interval::new(0, vec![payload]).with_period(IntervalPeriod::new(
                    StartTime::At(ts("2025-06-25T00:00:00Z")),
                    "PT3H".parse().unwrap(),
                )),
            ],
        );
        let out = expander().expand(&e).unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].start, ts("2025-06-25T00:00:00Z"));
        assert_eq!(out[0].end, Some(ts("2025-06-25T01:00:00Z")));
        assert_eq!(out[2].start, ts("2025-06-25T02:00:00Z"));
        assert_eq!(out[2].end, Some(ts("2025-06-25T03:00:00Z")));
        // Each sub-interval carries exactly its own value.
        assert_eq!(
            out[1].payloads[0].values,
            vec![Value::Number(Decimal::from(3))]
        );
        // And they all keep the parent interval's id, so reports can correlate.
        assert!(out.iter().all(|i| i.id == 0));
    }

    #[test]
    fn sub_interval_boundaries_do_not_drift() {
        // An hour split three ways must still end exactly on the hour.
        let payload = ValuesMap::new(
            "PRICE".parse().unwrap(),
            (1..=3).map(|v| Value::Number(Decimal::from(v))).collect(),
        );
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![payload])],
        );
        let out = expander().expand(&e).unwrap();
        assert_eq!(out.last().unwrap().end, Some(ts("2026-01-01T01:00:00Z")));
    }

    /// `[UG §payloadLabel]`: a labelled payload subdivides as the type its descriptor names
    /// (spec-v110-optional/SR-009).
    #[test]
    fn a_labelled_payload_subdivides_as_its_type() {
        let three = |label: &str| {
            ValuesMap::new(
                label.parse().unwrap(),
                (1..=3).map(|v| Value::Number(Decimal::from(v))).collect(),
            )
        };
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT3H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![three("import-price")])],
        );
        e.payload_descriptors = Some(vec![
            crate::model::EventPayloadDescriptor::new("PRICE".parse().unwrap())
                .with_payload_label("import-price"),
        ]);
        let out = expander().expand(&e).unwrap();
        assert_eq!(
            out.len(),
            3,
            "a labelled PRICE with three values is three sub-intervals"
        );
        assert_eq!(out[1].start, ts("2026-01-01T01:00:00Z"));

        // The same values labelled as a curve stay one interval.
        e.payload_descriptors = Some(vec![
            crate::model::EventPayloadDescriptor::new("CURVE".parse().unwrap())
                .with_payload_label("import-price"),
        ]);
        assert_eq!(expander().expand(&e).unwrap().len(), 1);
    }

    #[test]
    fn curves_are_not_subdivided() {
        let curve = ValuesMap::new(
            "CURVE".parse().unwrap(),
            vec![
                Value::Point(crate::model::Point::new(Decimal::from(1), Decimal::from(2))),
                Value::Point(crate::model::Point::new(Decimal::from(3), Decimal::from(4))),
            ],
        );
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![curve])],
        );
        assert_eq!(expander().expand(&e).unwrap().len(), 1);
    }

    #[test]
    fn a_payload_with_more_values_than_the_limit_is_refused_not_allocated() {
        // Regression: the sub-interval split used to build the whole vector and check the limit
        // afterwards, so one payload in an 8 MB body could ask for millions of allocations.
        let payload = ValuesMap::new(
            "PRICE".parse().unwrap(),
            (0..5_000)
                .map(|v| Value::Number(Decimal::from(v)))
                .collect(),
        );
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![payload])],
        );
        assert!(matches!(
            expander().with_limit(100).expand(&e),
            Err(ExpandError::TooManyIntervals { limit: 100 })
        ));
    }

    #[test]
    fn event_duration_loops_the_interval_sequence() {
        // 24 hourly prices with duration P7D repeat for a week (User Guide §7.3).
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT12H".parse().unwrap(),
            )),
            vec![
                Interval::new(0, vec![price(1)]),
                Interval::new(1, vec![price(2)]),
            ],
        );
        e.duration = Some("P3D".parse().unwrap());
        let out = expander()
            .expand_window(&e, ts("2026-01-01T00:00:00Z"), ts("2026-01-05T00:00:00Z"))
            .unwrap();
        // One day per pass, three passes.
        assert_eq!(out.len(), 6);
        assert_eq!(out[0].occurrence, 0);
        assert_eq!(out[2].occurrence, 1);
        assert_eq!(out[2].start, ts("2026-01-02T00:00:00Z"));
        // Nothing past the event's own end.
        assert!(out.iter().all(|i| i.start < ts("2026-01-04T00:00:00Z")));
    }

    #[test]
    fn event_duration_truncates_a_longer_sequence() {
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            (0..24)
                .map(|i| Interval::new(i, vec![price(i as i64)]))
                .collect(),
        );
        e.duration = Some("PT12H".parse().unwrap());
        let out = expander()
            .expand_window(&e, ts("2026-01-01T00:00:00Z"), ts("2026-01-02T00:00:00Z"))
            .unwrap();
        assert_eq!(
            out.len(),
            12,
            "the last 12 intervals fall outside the event"
        );
        assert_eq!(out.last().unwrap().end, Some(ts("2026-01-01T12:00:00Z")));
    }

    #[test]
    fn an_infinite_event_is_bounded_by_the_window_not_by_memory() {
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![price(1)])],
        );
        e.duration = Some("P9999Y".parse().unwrap());
        let out = expander()
            .expand_window(&e, ts("2026-01-01T00:00:00Z"), ts("2026-01-01T06:00:00Z"))
            .unwrap();
        assert_eq!(out.len(), 6);
    }

    #[test]
    fn a_long_running_repetition_is_reached_by_arithmetic_not_by_walking() {
        // Regression: this used to iterate once per second since 2020 — about two hundred million
        // times — before producing sixty intervals.
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2020-01-01T00:00:00Z")),
                "PT1S".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![price(1)])],
        );
        e.duration = Some("P9999Y".parse().unwrap());
        let out = expander()
            .expand_window(&e, ts("2026-01-01T00:00:00Z"), ts("2026-01-01T00:01:00Z"))
            .unwrap();
        assert_eq!(out.len(), 60);
        assert_eq!(out[0].start, ts("2026-01-01T00:00:00Z"));
        assert_eq!(out[59].end, Some(ts("2026-01-01T00:01:00Z")));
    }

    #[test]
    fn a_repeating_sequence_spans_from_its_earliest_start_to_its_latest_end() {
        // Intervals may carry their own starts, so the declaration order is not the time order.
        // Taking the first and last of the list as the sequence bounds gets the period wrong, and
        // every repetition after the first lands in the wrong place.
        let mut e = event(
            None,
            vec![
                Interval::new(0, vec![price(2)]).with_period(IntervalPeriod::new(
                    StartTime::At(ts("2026-01-01T01:00:00Z")),
                    "PT1H".parse().unwrap(),
                )),
                Interval::new(1, vec![price(1)]).with_period(IntervalPeriod::new(
                    StartTime::At(ts("2026-01-01T00:00:00Z")),
                    "PT1H".parse().unwrap(),
                )),
            ],
        );
        e.duration = Some("PT6H".parse().unwrap());
        let out = expander()
            .expand_window(&e, ts("2026-01-01T00:00:00Z"), ts("2026-01-02T00:00:00Z"))
            .unwrap();

        // Two hours per repetition, three repetitions inside PT6H — not one hour and six.
        assert_eq!(out.len(), 6);
        let mut starts: Vec<_> = out.iter().map(|i| i.start).collect();
        starts.sort();
        assert_eq!(starts.first(), Some(&ts("2026-01-01T00:00:00Z")));
        assert_eq!(starts.last(), Some(&ts("2026-01-01T05:00:00Z")));
    }

    #[test]
    fn a_window_selects_intervals_without_shortening_them() {
        // The window says which intervals are worth returning; it does not rewrite their ends.
        // Only `event.duration` does that.
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT6H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![price(1)])],
        );
        let out = expander()
            .expand_window(&e, ts("2026-01-01T00:00:00Z"), ts("2026-01-01T01:00:00Z"))
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].end, Some(ts("2026-01-01T06:00:00Z")));
    }

    #[test]
    fn a_missing_start_with_no_inheritance_is_an_error() {
        let e = event(None, vec![Interval::new(0, vec![price(1)])]);
        assert!(matches!(
            expander().expand(&e),
            Err(ExpandError::NoStart { index: 0 })
        ));
    }

    #[test]
    fn a_now_start_with_no_duration_anywhere_is_a_cancellation() {
        // `[CL API-07]`: "0001-01-01T00:00:00Z" "with no duration to cancel an event".
        let cancelled = event(
            Some(IntervalPeriod {
                start: Some(StartTime::Now),
                duration: None,
                randomize_start: None,
            }),
            vec![Interval::new(0, vec![price(1)])],
        );
        assert!(expander().expand(&cancelled).unwrap().is_empty());

        // A duration anywhere makes it a schedule that starts now, not a cancellation.
        let running = event(
            Some(IntervalPeriod::new(StartTime::Now, "PT1H".parse().unwrap())),
            vec![Interval::new(0, vec![price(1)])],
        );
        assert_eq!(expander().expand(&running).unwrap().len(), 1);
    }

    #[test]
    fn an_interval_that_cannot_be_closed_before_the_next_one_is_an_error() {
        // Two intervals, neither with a duration and neither with a start of its own: the second
        // has nowhere to begin, and silently stacking them at the same instant would be worse than
        // saying so.
        let e = event(
            Some(IntervalPeriod {
                start: Some(StartTime::At(ts("2026-01-01T00:00:00Z"))),
                duration: None,
                randomize_start: None,
            }),
            vec![
                Interval::new(0, vec![price(1)]),
                Interval::new(1, vec![price(2)]),
            ],
        );
        assert!(matches!(
            expander().expand(&e),
            Err(ExpandError::NoDuration { index: 0 })
        ));
    }

    #[test]
    fn a_report_only_event_expands_to_nothing() {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.intervals = None;
        assert!(expander().expand(&e).unwrap().is_empty());
    }

    // -- the interval sequence ---------------------------------------------

    #[test]
    fn an_event_with_no_intervals_implies_them_from_its_interval_period() {
        // `[UG §7.3 'report-only' event with implied intervals]`: no `intervals`, but an
        // `intervalPeriod` carrying a start and a tick. The structure is one interval of that
        // length, repeating, and it carries no payloads because there is nothing to dispatch.
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2026-02-11T00:00:00Z")),
            "PT1H".parse().unwrap(),
        ));
        let seq = expander().sequence(&e).unwrap();
        assert!(seq.is_implied());
        assert!(seq.repeats());
        assert_eq!(seq.declared_len(), 1);
        assert_eq!(seq.lifespan_end(), None);

        let fifth = seq.get(5).unwrap().unwrap();
        assert_eq!(fifth.start, ts("2026-02-11T05:00:00Z"));
        assert_eq!(fifth.end, Some(ts("2026-02-11T06:00:00Z")));
        assert!(fifth.payloads.is_empty());
    }

    #[test]
    fn an_implied_sequence_needs_both_a_start_and_a_tick() {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = Some(IntervalPeriod {
            start: Some(StartTime::At(ts("2026-02-11T00:00:00Z"))),
            duration: None,
            randomize_start: None,
        });
        assert!(expander().sequence(&e).unwrap().is_empty());

        // `P9999Y` as the tick is "no end", not a nine-thousand-year interval structure.
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2026-02-11T00:00:00Z")),
            "P9999Y".parse().unwrap(),
        ));
        assert!(expander().sequence(&e).unwrap().is_empty());
    }

    #[test]
    fn a_declared_sequence_repeats_only_when_the_event_duration_says_so() {
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-02-11T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![
                Interval::new(0, vec![price(1)]),
                Interval::new(1, vec![price(2)]),
            ],
        );
        assert!(!expander().sequence(&e).unwrap().repeats());

        e.duration = Some("PT2H".parse().unwrap());
        assert!(!expander().sequence(&e).unwrap().repeats());

        e.duration = Some("PT6H".parse().unwrap());
        let seq = expander().sequence(&e).unwrap();
        assert!(seq.repeats());
        assert_eq!(seq.period(), Some(2 * 3_600 * 1_000_000_000));
        // Index 4 is position 0 of the third repetition.
        let third = seq.get(4).unwrap().unwrap();
        assert_eq!(third.start, ts("2026-02-11T04:00:00Z"));
        assert_eq!(third.occurrence, 2);
        assert_eq!(third.id, 0);
        // The event's own duration cuts the sequence off; nothing exists past six hours.
        assert!(seq.get(6).unwrap().is_none());
    }

    #[test]
    fn the_last_interval_is_truncated_by_the_events_own_duration() {
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-02-11T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![
                Interval::new(0, vec![price(1)]),
                Interval::new(1, vec![price(2)]),
            ],
        );
        e.duration = Some("PT90M".parse().unwrap());
        let seq = expander().sequence(&e).unwrap();
        assert_eq!(
            seq.get(1).unwrap().unwrap().end,
            Some(ts("2026-02-11T01:30:00Z"))
        );
    }

    #[test]
    fn an_implied_event_is_active_from_its_start_and_never_ends() {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2026-02-11T00:00:00Z")),
            "PT1H".parse().unwrap(),
        ));
        let window = active_window(&e, ts("2026-02-11T06:00:00Z")).unwrap();
        assert_eq!(window, Some((ts("2026-02-11T00:00:00Z"), None)));

        // An event with nothing to place in time is always live, which is what `None` says.
        let bare = EventRequest::new(ObjectId::new("p1").unwrap());
        assert_eq!(
            active_window(&bare, ts("2026-02-11T06:00:00Z")).unwrap(),
            None
        );
    }

    #[test]
    fn a_window_far_from_the_first_repetition_costs_no_more_than_the_first() {
        // A tariff looping hourly since 2020 has forty thousand repetitions behind it. Asking for
        // one hour of it must not walk them.
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2020-01-01T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![price(1)])],
        );
        e.duration = Some("P9999Y".parse().unwrap());
        let out = expander()
            .expand_window(&e, ts("2026-02-11T06:00:00Z"), ts("2026-02-11T08:00:00Z"))
            .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].start, ts("2026-02-11T06:00:00Z"));
        assert_eq!(out[1].start, ts("2026-02-11T07:00:00Z"));
    }

    // -- randomizeStart (D-151) -------------------------------------------

    mod jitter {
        use super::*;
        use alloc::collections::BTreeSet;

        const VERSION: &str = "2026-02-11T05:00:00Z";

        fn three_hours(window: &str) -> EventRequest {
            event(
                Some(
                    IntervalPeriod::new(
                        StartTime::At(ts("2026-02-11T18:00:00Z")),
                        "PT1H".parse().unwrap(),
                    )
                    .with_randomize_start(window.parse().unwrap()),
                ),
                vec![
                    Interval::new(0, vec![price(1)]),
                    Interval::new(1, vec![price(2)]),
                    Interval::new(2, vec![price(3)]),
                ],
            )
        }

        fn expand(e: &EventRequest, seed: u64) -> Vec<ExpandedInterval> {
            expander()
                .with_jitter(StartJitter::new(seed, "evt-1", ts(VERSION)))
                .expand(e)
                .unwrap()
        }

        #[test]
        fn contiguous_intervals_shift_together_and_keep_their_length() {
            let e = three_hours("PT10M");
            let mut moved = 0;
            for seed in 0..32 {
                let out = expand(&e, seed);
                let offset = out[0].start.as_second() - ts("2026-02-11T18:00:00Z").as_second();
                assert!((-600..=600).contains(&offset), "seed {seed}: {offset}");
                moved += usize::from(offset != 0);
                for pair in out.windows(2) {
                    assert_eq!(
                        pair[0].end,
                        Some(pair[1].start),
                        "seed {seed}: a gap or overlap"
                    );
                }
                for iv in &out {
                    let len = iv.end.unwrap().as_second() - iv.start.as_second();
                    assert_eq!(len, 3600, "seed {seed}: interval {} resized", iv.id);
                }
            }
            assert!(moved >= 30, "only {moved} of 32 seeds moved the event");
        }

        #[test]
        fn a_fleet_spreads_over_the_window() {
            let e = three_hours("PT10M");
            let nominal = ts("2026-02-11T18:00:00Z");
            let starts: Vec<Timestamp> = (0..1000).map(|seed| expand(&e, seed)[0].start).collect();
            let at_nominal = starts.iter().filter(|s| **s == nominal).count();
            assert!(
                at_nominal < 10,
                "{at_nominal} of 1000 switched at the nominal instant"
            );
            let distinct: BTreeSet<_> = starts.iter().collect();
            assert!(
                distinct.len() > 500,
                "only {} distinct instants",
                distinct.len()
            );
            // Both halves of the window are used.
            assert!(starts.iter().any(|s| *s < nominal) && starts.iter().any(|s| *s > nominal));
        }

        #[test]
        fn the_draw_is_stable_and_changes_with_the_version() {
            let e = three_hours("PT10M");
            assert_eq!(expand(&e, 3), expand(&e, 3), "a rebuild moved the event");
            let changed = (0..16).filter(|seed| {
                let later = StartJitter::new(*seed, "evt-1", ts("2026-02-11T05:00:01Z"));
                let out = expander().with_jitter(later).expand(&e).unwrap();
                out[0].start != expand(&e, *seed)[0].start
            });
            assert!(changed.count() >= 14, "a new version did not redraw");
        }

        #[test]
        fn without_a_jitter_nothing_moves() {
            let out = expander().expand(&three_hours("PT10M")).unwrap();
            assert_eq!(out[0].start, ts("2026-02-11T18:00:00Z"));
        }

        #[test]
        fn an_interval_with_its_own_window_redraws_for_itself_and_what_follows() {
            let mut e = three_hours("PT10M");
            let own = IntervalPeriod {
                start: None,
                duration: None,
                randomize_start: Some("PT10M".parse().unwrap()),
            };
            e.intervals.as_mut().unwrap()[1].interval_period = Some(own);
            let differs = (0..32).filter(|seed| {
                let out = expand(&e, *seed);
                let first = out[0].start.as_second() - ts("2026-02-11T18:00:00Z").as_second();
                let second = out[1].start.as_second() - ts("2026-02-11T19:00:00Z").as_second();
                let third = out[2].start.as_second() - ts("2026-02-11T20:00:00Z").as_second();
                assert_eq!(
                    second, third,
                    "seed {seed}: interval 2 did not follow interval 1"
                );
                first != second
            });
            assert!(differs.count() >= 30, "interval 1 did not redraw");
        }

        #[test]
        fn an_event_that_starts_now_is_never_moved_earlier() {
            let now = expander().now();
            let e = event(
                Some(
                    IntervalPeriod::new(StartTime::Now, "PT1H".parse().unwrap())
                        .with_randomize_start("PT10M".parse().unwrap()),
                ),
                vec![Interval::new(0, vec![price(1)])],
            );
            let mut later = 0;
            for seed in 0..64 {
                let start = expand(&e, seed)[0].start;
                assert!(start >= now, "seed {seed}: {start} is before now");
                later += usize::from(start > now);
            }
            assert!(
                later >= 60,
                "the fleet collapsed onto now: only {later} of 64 moved"
            );
        }

        #[test]
        fn a_hostile_window_neither_panics_nor_drops_the_event() {
            for window in ["P9999Y", "P7000000D", "PT0S"] {
                let out = expand(&three_hours(window), 1);
                assert_eq!(out.len(), 3, "{window}");
            }
            // The largest window `offset` accepts stays inside its bounds.
            let jitter = StartJitter::new(1, "evt-1", ts(VERSION));
            for index in 0..64 {
                let o = jitter.offset(index, i64::MAX);
                assert!((-(i64::MAX / 4)..=i64::MAX / 4).contains(&o));
                assert_eq!(jitter.offset(index, -5), 0);
            }
        }
    }
}

#[cfg(test)]
mod report {
    use super::*;
    use crate::model::{
        IntervalPeriod, ObjectId, ReportResource, ResourceName, StartTime, Value, ValuesMap,
    };
    use crate::std_shim::String;
    use rust_decimal::Decimal;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn usage(values: &[i64]) -> ValuesMap {
        ValuesMap::new(
            "USAGE".parse().unwrap(),
            values
                .iter()
                .map(|v| Value::Number(Decimal::from(*v)))
                .collect(),
        )
    }

    fn hourly(start: &str) -> IntervalPeriod {
        IntervalPeriod::new(StartTime::At(ts(start)), "PT1H".parse().unwrap())
    }

    fn resource(period: Option<IntervalPeriod>, intervals: Vec<Interval>) -> ReportResource {
        ReportResource {
            resource_name: ResourceName::new(ResourceName::AGGREGATED).unwrap(),
            interval_period: period,
            intervals,
        }
    }

    /// 24 hourly prices from midnight, ids 0..24, `PRICE` 0 subdividing hour 5 into quarters.
    fn day_of_prices() -> EventRequest {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = Some(hourly("2026-03-14T00:00:00Z"));
        e.intervals = Some(
            (0..24)
                .map(|id| {
                    let values: &[i64] = if id == 5 { &[1, 2, 3, 4] } else { &[1] };
                    let mut p = usage(values);
                    p.value_type = "PRICE".parse().unwrap();
                    Interval::new(id, vec![p])
                })
                .collect(),
        );
        e
    }

    fn expander() -> IntervalExpander {
        IntervalExpander::at(ts("2026-03-15T00:00:00Z"))
    }

    fn windows(out: &[ExpandedInterval]) -> Vec<(i32, String, String)> {
        out.iter()
            .map(|i| (i.id, i.start.to_string(), i.end.unwrap().to_string()))
            .collect()
    }

    #[test]
    fn a_self_timed_resource_follows_the_event_rules() {
        // UG Example 7.8: the resource carries its own intervalPeriod.
        let r = resource(
            Some(hourly("2026-03-14T00:00:00Z")),
            vec![
                Interval::new(0, vec![usage(&[12])]),
                Interval::new(1, vec![usage(&[17])]),
            ],
        );
        let out = expander().expand_report(&r, None).unwrap();
        assert_eq!(
            windows(&out),
            [
                (
                    0,
                    "2026-03-14T00:00:00Z".into(),
                    "2026-03-14T01:00:00Z".into()
                ),
                (
                    1,
                    "2026-03-14T01:00:00Z".into(),
                    "2026-03-14T02:00:00Z".into()
                ),
            ]
        );
        assert_eq!(
            out[1].payload("USAGE").unwrap().values,
            [Value::Integer(17)]
        );
    }

    #[test]
    fn untimed_intervals_take_the_event_window_of_their_id() {
        // UG Example 7.7-2: only ids. Sparse and out of order, which ids are allowed to be.
        let r = resource(
            None,
            vec![
                Interval::new(7, vec![usage(&[3])]),
                Interval::new(2, vec![usage(&[1])]),
                Interval::new(5, vec![usage(&[9])]),
            ],
        );
        let out = expander()
            .expand_report(&r, Some(&day_of_prices()))
            .unwrap();
        assert_eq!(
            windows(&out),
            [
                (
                    7,
                    "2026-03-14T07:00:00Z".into(),
                    "2026-03-14T08:00:00Z".into()
                ),
                (
                    2,
                    "2026-03-14T02:00:00Z".into(),
                    "2026-03-14T03:00:00Z".into()
                ),
                // Hour 5 was subdivided in the event; the reading covers all of it.
                (
                    5,
                    "2026-03-14T05:00:00Z".into(),
                    "2026-03-14T06:00:00Z".into()
                ),
            ]
        );
    }

    #[test]
    fn an_intervals_own_timing_wins_over_its_id() {
        let r = resource(
            None,
            vec![
                Interval::new(3, vec![usage(&[1])]).with_period(hourly("2026-03-14T10:00:00Z")),
                // Follows the timed interval before it, as in an event.
                Interval::new(3, vec![usage(&[2])]),
            ],
        );
        let out = expander()
            .expand_report(&r, Some(&day_of_prices()))
            .unwrap();
        assert_eq!(out[0].start, ts("2026-03-14T10:00:00Z"));
        assert_eq!(out[1].start, ts("2026-03-14T11:00:00Z"));
    }

    #[test]
    fn an_untimed_interval_that_cannot_be_placed_is_refused_by_name() {
        let r = resource(
            None,
            vec![
                Interval::new(0, vec![usage(&[1])]),
                Interval::new(99, vec![]),
            ],
        );
        assert_eq!(
            expander().expand_report(&r, Some(&day_of_prices())),
            Err(ExpandError::UnknownIntervalId { index: 1, id: 99 })
        );
        assert_eq!(
            expander().expand_report(&r, None),
            Err(ExpandError::Uncorrelated { index: 0, id: 0 })
        );

        let mut looping = day_of_prices();
        looping.duration = Some("P7D".parse().unwrap());
        assert_eq!(
            expander().expand_report(&r, Some(&looping)),
            Err(ExpandError::AmbiguousOccurrence { index: 0, id: 0 })
        );
    }

    #[test]
    fn report_expansion_is_bounded_by_the_limit() {
        let r = resource(
            Some(hourly("2026-03-14T00:00:00Z")),
            (0..11)
                .map(|id| Interval::new(id, vec![usage(&[1])]))
                .collect(),
        );
        assert_eq!(
            expander().with_limit(10).expand_report(&r, None),
            Err(ExpandError::TooManyIntervals { limit: 10 })
        );
    }

    #[test]
    fn the_now_sentinel_resolves_against_the_expander() {
        let r = resource(
            Some(IntervalPeriod::new(StartTime::Now, "PT1H".parse().unwrap())),
            vec![Interval::new(0, vec![usage(&[1])])],
        );
        assert_eq!(
            expander().expand_report(&r, None).unwrap()[0].start,
            expander().now()
        );
    }
}
