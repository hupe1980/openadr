//! Turning an event's declared intervals into absolute windows with the values in force.
//!
//! An interval inherits what it does not state; a missing start means "after the previous one";
//! `0001-01-01T00:00:00Z` means "now"; `P9999Y` means "no end"; a scalar payload with several values
//! divides its interval; and `event.duration` repeats or cuts the whole list. All of it is resolved
//! here, against a "now" the caller gives.

use alloc::sync::Arc;

use crate::model::{
    EventPayloadDescriptor, EventRequest, Interval, IntervalPeriod, PayloadType, ReportResource,
    StartTime, Timestamp, ValuesMap, objects::find_payload,
};
use crate::schema;
use crate::std_shim::{BTreeMap, Vec, vec};

use super::layout::{Placed, Window, layout};
use super::sequence::IntervalSequence;

/// An interval resolved to absolute time.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpandedInterval {
    /// The `id` the event gave this interval. Reports quote it to correlate their data.
    pub id: i32,
    /// Position in the event's interval list.
    pub index: usize,
    /// Which repetition of the interval list this is (`event.duration` looping).
    pub occurrence: u64,
    /// Which part of the interval this is, when a multi-valued payload divides it.
    pub subinterval: u32,
    /// Absolute start.
    pub start: Timestamp,
    /// Absolute end, or `None` for an open-ended interval.
    pub end: Option<Timestamp>,
    /// The payloads in force during this window, each with the values in force.
    pub payloads: Vec<Arc<ValuesMap>>,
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
    pub fn payload(&self, payload_type: impl AsRef<str>) -> Option<&ValuesMap> {
        find_payload(self.payloads.iter().map(Arc::as_ref), payload_type.as_ref())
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
    /// An interval has no duration, and the next one does not say when it ends.
    #[error("interval {index} has no duration, and the next interval states no later start")]
    NoDuration {
        /// Position of the offending interval.
        index: usize,
    },
    /// An interval's duration runs backwards.
    #[error("interval {index} has a negative duration")]
    NegativeDuration {
        /// Position of the offending interval.
        index: usize,
    },
    /// Arithmetic left the representable range.
    #[error("interval {index} leaves the representable time range")]
    OutOfRange {
        /// Position of the offending interval.
        index: usize,
    },
    /// The event's own `duration` runs backwards or leaves the representable range.
    #[error("the event's duration is negative or leaves the representable time range")]
    Lifespan,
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
/// Derived from a seed and the event version, not drawn at random, so a VEN that restarts mid-event
/// does not switch twice. A new version of the event (a later `modificationDateTime`) draws afresh.
///
/// Give every VEN its own seed, such as a hash of its name: a fleet that shares one moves together,
/// which is what `randomizeStart` exists to prevent. The draw is spread out, not unpredictable.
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
    /// declared a window of `window` seconds. Only the window's magnitude counts.
    pub fn offset(&self, index: usize, window: i64) -> i64 {
        if window == 0 {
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
        let window = window.saturating_abs().min(i64::MAX / 4);
        let span = window as u64 * 2 + 1;
        (hash % span) as i64 - window
    }
}

/// Expands events and reports into absolute intervals.
#[derive(Debug, Clone)]
pub struct IntervalExpander {
    now: Timestamp,
    limit: usize,
    jitter: Option<StartJitter>,
    descriptors: Arc<[EventPayloadDescriptor]>,
}

impl IntervalExpander {
    /// Default ceiling on how many intervals one expansion may produce.
    pub const DEFAULT_LIMIT: usize = 10_000;

    /// An expander that resolves "now" to `now`.
    pub fn at(now: Timestamp) -> Self {
        Self {
            now,
            limit: Self::DEFAULT_LIMIT,
            jitter: None,
            descriptors: Arc::from([]),
        }
    }

    /// Change the safety limit.
    #[must_use]
    pub fn with_limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }

    /// Apply `randomizeStart` as this reader `[UG §intervalPeriod.randomizeStart]`.
    ///
    /// Without a jitter nothing shifts, which is what a VTN or a report wants: the event as
    /// written. With one, an interval's start *and* end move, in every repetition by the same
    /// amount. [`sequence`](Self::sequence), and so a report schedule, is never moved.
    ///
    /// The first interval's own window, or else the event's, gives the first offset; every later
    /// interval moves by the same amount, so contiguous intervals stay contiguous, unless it
    /// declares a window of its own, which draws a new offset for it and the intervals after it.
    /// An interval that starts "now" is never moved earlier: it moves by the draw's magnitude.
    #[must_use]
    pub fn with_jitter(mut self, jitter: StartJitter) -> Self {
        self.jitter = Some(jitter);
        self
    }

    /// Resolve payload labels the event does not describe through its programme's
    /// `eventPayloadDescriptors` `[UG §7.6]`.
    #[must_use]
    pub fn with_descriptors(
        mut self,
        descriptors: impl Into<Arc<[EventPayloadDescriptor]>>,
    ) -> Self {
        self.descriptors = descriptors.into();
        self
    }

    /// The instant "now" resolves to.
    pub fn now(&self) -> Timestamp {
        self.now
    }

    /// The event's own intervals, as a sequence that repeats if the event does.
    pub fn sequence(&self, event: &EventRequest) -> Result<IntervalSequence, ExpandError> {
        if is_cancellation(event) {
            return Ok(IntervalSequence::cancelled());
        }
        let placed = self.place(event)?;
        if !placed.is_empty() {
            return IntervalSequence::new(placed, event.duration.as_ref(), false);
        }
        // No intervals, but a start and a duration: one interval is implied, and repeats.
        let Some(period) = event
            .interval_period
            .as_ref()
            .filter(|p| implies_intervals(p))
        else {
            return Ok(IntervalSequence::unplaced());
        };
        let implied = [Interval::new(0, Vec::new())];
        let placed = layout(self.now, Some(period), &implied, no_start)?;
        IntervalSequence::new(placed, event.duration.as_ref(), true)
    }

    /// One pass through the event's interval list, in list order, whatever `event.duration` says.
    pub fn expand(&self, event: &EventRequest) -> Result<Vec<ExpandedInterval>, ExpandError> {
        if is_cancellation(event) {
            return Ok(Vec::new());
        }
        let intervals = event.intervals.as_deref().unwrap_or_default();
        let labels = self.labels(event);
        let offsets = self.offsets(event);
        let mut out = Vec::with_capacity(intervals.len());
        for (placed, interval) in self.place(event)?.iter().zip(intervals) {
            let pieces = Pieces::of(interval, &labels, self.limit)?;
            for (subinterval, window, payloads) in pieces.within(placed.starts, placed.ends) {
                self.has_room(out.len())?;
                let (start, end) = shifted(window, offsets[placed.index]);
                out.push(ExpandedInterval {
                    id: placed.id,
                    index: placed.index,
                    occurrence: 0,
                    subinterval,
                    start,
                    end,
                    payloads,
                });
            }
        }
        Ok(out)
    }

    /// The intervals that overlap `[from, to)`, with `event.duration` applied.
    ///
    /// An interval that straddles an edge is returned whole. Repetitions before `from` cost
    /// nothing, however many there are.
    pub fn expand_window(
        &self,
        event: &EventRequest,
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<ExpandedInterval>, ExpandError> {
        let sequence = self.sequence(event)?;
        let implied = [Interval::new(0, Vec::new())];
        let intervals = match event.intervals.as_deref() {
            Some(intervals) if !intervals.is_empty() => intervals,
            _ => &implied,
        };
        let labels = self.labels(event);
        let offsets = self.offsets(event);
        let positions = self.positions(&sequence, &offsets, from, to)?;

        let mut pieces: Vec<Option<Pieces>> = vec![None; intervals.len()];
        let mut out = Vec::new();
        for position in positions {
            let Some(interval) = sequence.unclipped(position) else {
                // Past the representable range.
                continue;
            };
            let index = interval.index;
            let offset = offsets.get(index).copied().unwrap_or(0);
            let whole = (interval.start, interval.end);
            if !overlaps(shifted(whole, offset), from, to) {
                continue;
            }
            let pieces = match &mut pieces[index] {
                Some(pieces) => pieces,
                empty => empty.insert(Pieces::of(&intervals[index], &labels, self.limit)?),
            };
            for (subinterval, window, payloads) in pieces.within(interval.start, interval.end) {
                let Some(window) = sequence.clip(window).map(|w| shifted(w, offset)) else {
                    break;
                };
                if !overlaps(window, from, to) {
                    continue;
                }
                self.has_room(out.len())?;
                out.push(ExpandedInterval {
                    id: interval.id,
                    index,
                    occurrence: interval.occurrence,
                    subinterval,
                    start: window.0,
                    end: window.1,
                    payloads,
                });
            }
        }
        Ok(out)
    }

    /// The positions whose intervals can overlap `[from, to)` once moved, in time order.
    ///
    /// Looked for separately for each offset: an offset may be years, and what lies between here
    /// and there is nobody's concern.
    fn positions(
        &self,
        sequence: &IntervalSequence,
        offsets: &[i64],
        from: Timestamp,
        to: Timestamp,
    ) -> Result<Vec<u64>, ExpandError> {
        let mut found = BTreeMap::new();
        let mut positions = Vec::new();
        let mut inside = 0_u64;
        let len = sequence.declared_len() as u64;
        for (slot, index) in (0..).zip(sequence.indices()) {
            let offset = offsets.get(index).copied().unwrap_or(0);
            let repetitions = found.entry(offset).or_insert_with(|| {
                let back = offset.saturating_neg();
                sequence.repetitions(
                    from.checked_add_seconds(back).unwrap_or(from),
                    to.checked_add_seconds(back).unwrap_or(to),
                )
            });
            // All but the three outermost on either side are wholly inside, and each is at least one
            // interval found. The exact count is taken as they are.
            inside += (repetitions.end - repetitions.start).saturating_sub(6);
            if inside > self.limit as u64 {
                return Err(ExpandError::TooManyIntervals { limit: self.limit });
            }
            positions.extend(repetitions.clone().map(|k| k * len + slot));
        }
        positions.sort_unstable();
        Ok(positions)
    }

    /// Resolve a report resource's intervals to absolute windows.
    ///
    /// The rules are the event's: the resource's `intervalPeriod` is the default, an interval's own
    /// period overrides it, a missing start follows the previous interval.
    ///
    /// A report may also carry no timing and name the event's intervals by `id`
    /// `[UG §7.6 interval id]`; pass the event to place those. An `id` of a repeating event names
    /// many windows, so it is refused ([`ExpandError::AmbiguousOccurrence`]).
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
        self.has_room_for(resource.intervals.len())?;
        let named = event.map(|e| self.windows_by_id(e)).transpose()?;
        let by_id = |index, id| match &named {
            None => Err(ExpandError::Uncorrelated { index, id }),
            Some(None) => Err(ExpandError::AmbiguousOccurrence { index, id }),
            Some(Some(windows)) => windows
                .get(&id)
                .copied()
                .ok_or(ExpandError::UnknownIntervalId { index, id }),
        };
        let period = resource.interval_period.as_ref();
        let placed = layout(self.now, period, &resource.intervals, by_id)?;
        Ok(placed
            .iter()
            .zip(&resource.intervals)
            .map(|(placed, interval)| ExpandedInterval {
                id: placed.id,
                index: placed.index,
                occurrence: 0,
                subinterval: 0,
                start: placed.starts,
                end: placed.ends,
                payloads: interval.payloads.iter().cloned().map(Arc::new).collect(),
            })
            .collect())
    }

    /// The window of each interval id, or `None` if the event repeats.
    fn windows_by_id(
        &self,
        event: &EventRequest,
    ) -> Result<Option<BTreeMap<i32, Window>>, ExpandError> {
        let sequence = self.sequence(event)?;
        if sequence.repeats() {
            return Ok(None);
        }
        let mut windows: BTreeMap<i32, Window> = BTreeMap::new();
        if is_cancellation(event) {
            return Ok(Some(windows));
        }
        for placed in self.place(event)? {
            windows
                .entry(placed.id)
                .and_modify(|(start, end)| {
                    *start = (*start).min(placed.starts);
                    *end = end.zip(placed.ends).map(|(a, b)| a.max(b));
                })
                .or_insert((placed.starts, placed.ends));
        }
        Ok(Some(windows))
    }

    /// The payload types behind the labels an event may use: its own, then its programme's.
    pub(super) fn labels<'a>(&'a self, event: &'a EventRequest) -> Labels<'a> {
        let own = event.payload_descriptors.as_deref().unwrap_or_default();
        let mut labels = BTreeMap::new();
        for descriptor in own.iter().chain(self.descriptors.iter()) {
            if let Some(label) = &descriptor.payload_label {
                labels
                    .entry(label.as_str())
                    .or_insert(&descriptor.payload_type);
            }
        }
        Labels(labels)
    }

    fn place(&self, event: &EventRequest) -> Result<Vec<Placed>, ExpandError> {
        let intervals = event.intervals.as_deref().unwrap_or_default();
        self.has_room_for(intervals.len())?;
        layout(
            self.now,
            event.interval_period.as_ref(),
            intervals,
            no_start,
        )
    }

    /// Each interval's `randomizeStart` offset in seconds (see [`with_jitter`](Self::with_jitter)).
    fn offsets(&self, event: &EventRequest) -> Vec<i64> {
        let intervals = event.intervals.as_deref().unwrap_or_default();
        let Some(jitter) = self.jitter else {
            return vec![0; intervals.len()];
        };
        let default = event.interval_period.as_ref();
        let mut offset = 0;
        let mut offsets = Vec::with_capacity(intervals.len());
        for (index, interval) in intervals.iter().enumerate() {
            let own = interval.interval_period.as_ref();
            let window = own
                .and_then(|p| p.randomize_start.as_ref())
                .or_else(|| default.filter(|_| index == 0)?.randomize_start.as_ref());
            if let Some(window) = window {
                // A window in months has no length in seconds, and shifts nothing.
                offset = jitter.offset(index, window.as_secs().unwrap_or(0));
                let start = own
                    .and_then(|p| p.start.as_ref())
                    .or_else(|| default?.start.as_ref());
                if index == 0 && start.is_some_and(StartTime::is_now) {
                    offset = offset.abs();
                }
            }
            offsets.push(offset);
        }
        offsets
    }

    fn has_room(&self, len: usize) -> Result<(), ExpandError> {
        self.has_room_for(len + 1)
    }

    fn has_room_for(&self, len: usize) -> Result<(), ExpandError> {
        if len > self.limit {
            return Err(ExpandError::TooManyIntervals { limit: self.limit });
        }
        Ok(())
    }
}

fn no_start(index: usize, _id: i32) -> Result<Window, ExpandError> {
    Err(ExpandError::NoStart { index })
}

fn overlaps((start, end): Window, from: Timestamp, to: Timestamp) -> bool {
    start < to && end.is_none_or(|end| end > from)
}

/// A window moved by `offset` seconds, or left where it was if that leaves the representable range.
fn shifted((start, end): Window, offset: i64) -> Window {
    let moved = || -> Option<Window> {
        let end = match end {
            Some(end) => Some(end.checked_add_seconds(offset).ok()?),
            None => None,
        };
        Some((start.checked_add_seconds(offset).ok()?, end))
    };
    moved().unwrap_or((start, end))
}

/// Payload types by the label a descriptor gives them `[UG §payloadLabel]`.
pub(super) struct Labels<'a>(BTreeMap<&'a str, &'a PayloadType>);

impl<'a> Labels<'a> {
    pub(super) fn resolve<'b>(&self, wire: &'b PayloadType) -> &'b PayloadType
    where
        'a: 'b,
    {
        self.0.get(wire.as_str()).copied().unwrap_or(wire)
    }
}

/// An interval divided by its multi-valued payloads `[UG §7.3 Multi-Valued Payloads]`.
///
/// Each scalar payload divides the interval by its own number of values, so the pieces begin where
/// any payload changes.
#[derive(Clone)]
struct Pieces {
    whole: Vec<Arc<ValuesMap>>,
    /// Where each piece begins, as a fraction of the interval, and what is in force in it.
    parts: Vec<(Fraction, Vec<Arc<ValuesMap>>)>,
}

/// `.0 / .1`, at least zero and less than one.
type Fraction = (usize, usize);

impl Pieces {
    fn of(interval: &Interval, labels: &Labels<'_>, limit: usize) -> Result<Self, ExpandError> {
        let payloads = &interval.payloads;
        let whole = payloads.iter().cloned().map(Arc::new).collect();
        let counts: Vec<usize> = payloads
            .iter()
            .map(|p| schema::subinterval_count_as(p, labels.resolve(&p.value_type)))
            .collect();
        let cuts = cuts(&counts, limit)?;
        // One small message must not become many large ones.
        if cuts.len().saturating_mul(payloads.len()) > limit.saturating_mul(10) {
            return Err(ExpandError::TooManyIntervals { limit });
        }
        let mut pieces = Self {
            whole,
            parts: Vec::with_capacity(cuts.len()),
        };
        let single: Vec<Vec<Arc<ValuesMap>>> = payloads
            .iter()
            .zip(&counts)
            .map(|(p, count)| {
                if *count > 1 {
                    each_value(p)
                } else {
                    Vec::new()
                }
            })
            .collect();
        for (k, of) in cuts {
            let in_force = pieces
                .whole
                .iter()
                .zip(&single)
                .map(|(whole, single)| single.get(k * single.len() / of).unwrap_or(whole).clone())
                .collect();
            pieces.parts.push(((k, of), in_force));
        }
        Ok(pieces)
    }

    /// The pieces of a window. One without an end, or without length, is not divided.
    fn within(
        &self,
        start: Timestamp,
        end: Option<Timestamp>,
    ) -> impl Iterator<Item = (u32, Window, Vec<Arc<ValuesMap>>)> + '_ {
        let length = end.map_or(0, |end| end.as_nanosecond() - start.as_nanosecond());
        let parts = if length > 0 { &self.parts[..] } else { &[] };
        // Always from the start, so rounding never accumulates; never past the end.
        let begin = move |(k, of): Fraction| {
            Timestamp::from_nanosecond(start.as_nanosecond() + length * k as i128 / of as i128)
                .unwrap_or(start)
        };
        let whole = parts
            .is_empty()
            .then(|| (0, (start, end), self.whole.clone()));
        let divided = parts.iter().enumerate().map(move |(n, (at, payloads))| {
            let next = parts.get(n + 1).map(|(next, _)| begin(*next)).or(end);
            (n as u32, (begin(*at), next), payloads.clone())
        });
        whole.into_iter().chain(divided)
    }
}

/// Where the pieces begin, in order, or nothing if no payload divides the interval.
fn cuts(counts: &[usize], limit: usize) -> Result<Vec<Fraction>, ExpandError> {
    let mut counts: Vec<usize> = counts.iter().copied().filter(|n| *n > 1).collect();
    counts.sort_unstable();
    counts.dedup();
    // Checked before anything is allocated: one payload can hold a million values.
    let total = counts
        .iter()
        .fold(1_usize, |sum, n| sum.saturating_add(n - 1));
    if total > limit {
        return Err(ExpandError::TooManyIntervals { limit });
    }
    let mut cuts: Vec<Fraction> = counts
        .iter()
        .flat_map(|of| (0..*of).map(move |k| (k, *of)))
        .collect();
    let cross = |a: &Fraction, b: &Fraction| (a.0 as u128 * b.1 as u128, b.0 as u128 * a.1 as u128);
    cuts.sort_by(|a, b| {
        let (a, b) = cross(a, b);
        a.cmp(&b)
    });
    cuts.dedup_by(|a, b| {
        let (a, b) = cross(a, b);
        a == b
    });
    Ok(cuts)
}

/// One payload per value.
fn each_value(payload: &ValuesMap) -> Vec<Arc<ValuesMap>> {
    payload
        .values
        .iter()
        .map(|value| Arc::new(ValuesMap::single(payload.value_type.clone(), value.clone())))
        .collect()
}

/// Whether a period gives an event without intervals a structure: a start and a length to repeat.
fn implies_intervals(period: &IntervalPeriod) -> bool {
    period.start.is_some()
        && period
            .duration
            .as_ref()
            .is_some_and(|d| !d.is_forever() && !d.is_zero())
}

/// An event that says "cancelled" in 1.1.0's words: a start of "now" "with no duration"
/// `[CL API-07]`.
///
/// Read literally it starts now and never ends, the opposite of what the Changelog means. The User
/// Guide spells a cancellation `PT0S` `[UG §7.9]`, which needs no rule: a window without length is
/// never in force. Both cancel. An interval with an absolute start of its own is a schedule.
fn is_cancellation(event: &EventRequest) -> bool {
    let Some(period) = event.interval_period.as_ref() else {
        return false;
    };
    let is_open =
        |p: &IntervalPeriod| p.duration.is_none() && p.start.as_ref().is_none_or(StartTime::is_now);
    period.start.is_some()
        && is_open(period)
        && event.duration.is_none()
        && event
            .intervals
            .iter()
            .flatten()
            .all(|i| i.interval_period.as_ref().is_none_or(is_open))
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
        // One payload in an 8 MB body can ask for millions of sub-intervals: the limit comes first.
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
        // Walking there would take about two hundred million steps, for sixty intervals.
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

    /// Two intervals of a month, started on two absolute days, for ever.
    fn two_monthly(first: &str, second: &str) -> EventRequest {
        let monthly = [first, second].into_iter().zip(0..).map(|(start, id)| {
            Interval::new(id, vec![price(1)]).with_period(IntervalPeriod::new(
                StartTime::At(ts(start)),
                "P1M".parse().unwrap(),
            ))
        });
        let mut e = event(None, monthly.collect());
        e.duration = Some("P9999Y".parse().unwrap());
        e
    }

    #[test]
    fn a_short_window_at_the_end_of_a_month_misses_nothing() {
        // On 28 February the 31st at midnight comes before the 30th at noon.
        let starts = [
            ("2026-01-30T12:00:00Z", "2026-01-31T00:00:00Z"),
            ("2026-01-28T12:00:00Z", "2026-01-29T00:00:00Z"),
        ];
        for (first, second) in starts {
            let e = two_monthly(first, second);
            let sequence = expander().sequence(&e).unwrap();
            for hour in 0..24 * 100 {
                let from = ts("2026-02-01T00:00:00Z")
                    .checked_add_seconds(hour * 3600)
                    .unwrap();
                let to = from.checked_add_seconds(3600).unwrap();
                let mut walked: Vec<_> = (0..20)
                    .map(|n| sequence.window(n).unwrap())
                    .filter(|w| overlaps((w.start, w.end), from, to))
                    .map(|w| (w.occurrence, w.id))
                    .collect();
                let found = expander().expand_window(&e, from, to).unwrap();
                let mut found: Vec<_> = found.iter().map(|i| (i.occurrence, i.id)).collect();
                walked.sort_unstable();
                found.sort_unstable();
                assert_eq!(found, walked, "{from}");
            }
        }
    }

    #[test]
    fn the_limit_admits_exactly_that_many_with_intervals_of_no_length() {
        // An hour and an instant after it: the instant at the window's end is outside.
        let intervals = ["PT1H", "PT0S"].iter().zip(0..).map(|(length, id)| {
            let mut period = IntervalPeriod::new(StartTime::Now, length.parse().unwrap());
            period.start = (id == 0).then(|| StartTime::At(ts("2026-02-11T00:00:00Z")));
            Interval::new(id, vec![price(1)]).with_period(period)
        });
        let mut e = event(None, intervals.collect());
        e.duration = Some("P9999Y".parse().unwrap());
        let (from, to) = (ts("2026-02-11T00:00:00Z"), ts("2026-02-11T09:00:00Z"));
        let all = expander().expand_window(&e, from, to).unwrap().len();
        let within = |limit| expander().with_limit(limit).expand_window(&e, from, to);
        assert_eq!(within(all).unwrap().len(), all);
        assert!(within(all - 1).is_err());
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

    #[test]
    fn each_payload_divides_an_interval_by_its_own_values() {
        // Four prices and two GHG values over four hours.
        let many = |kind: &str, n: i64| {
            ValuesMap::new(kind.parse().unwrap(), (0..n).map(Value::Integer).collect())
        };
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT4H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![many("PRICE", 4), many("GHG", 2)])],
        );
        let of = |kind: &str| -> Vec<i64> {
            let out = expander().expand(&e).unwrap();
            assert_eq!(out.len(), 4);
            out.iter()
                .map(|i| match i.payload(kind).unwrap().values[..] {
                    [Value::Integer(n)] => n,
                    ref other => panic!("{other:?}"),
                })
                .collect()
        };
        assert_eq!(of("PRICE"), [0, 1, 2, 3]);
        assert_eq!(of("GHG"), [0, 0, 1, 1]);
    }

    #[test]
    fn value_counts_that_do_not_divide_each_other_cut_at_every_change() {
        let cuts = cuts(&[2, 3, 1, 3], 10).unwrap();
        assert_eq!(cuts, [(0, 2), (1, 3), (1, 2), (2, 3)]);
        assert_eq!(super::cuts(&[1, 1], 10).unwrap(), []);
    }

    #[test]
    fn now_on_a_later_interval_means_after_the_previous_one() {
        let hour = |id| {
            Interval::new(id, vec![price(1)])
                .with_period(IntervalPeriod::new(StartTime::Now, "PT1H".parse().unwrap()))
        };
        let out = expander()
            .expand(&event(None, vec![hour(0), hour(1)]))
            .unwrap();
        assert_eq!(out[0].start, ts("2026-02-11T06:00:00Z"));
        assert_eq!(out[1].start, ts("2026-02-11T07:00:00Z"));
    }

    #[test]
    fn months_accumulate_from_the_first_start() {
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-31T00:00:00Z")),
                "P1M".parse().unwrap(),
            )),
            (0..3).map(|i| Interval::new(i, vec![price(1)])).collect(),
        );
        let ends: Vec<_> = expander()
            .expand(&e)
            .unwrap()
            .iter()
            .map(|i| i.end)
            .collect();
        assert_eq!(
            ends,
            [
                Some(ts("2026-02-28T00:00:00Z")),
                Some(ts("2026-03-31T00:00:00Z")),
                Some(ts("2026-04-30T00:00:00Z")),
            ]
        );
    }

    #[test]
    fn a_duration_that_runs_backwards_is_refused() {
        let mut e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "-PT1H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![price(1)])],
        );
        let refused = Err(ExpandError::NegativeDuration { index: 0 });
        assert_eq!(expander().expand(&e), refused);
        e.interval_period.as_mut().unwrap().duration = Some("PT1H".parse().unwrap());
        e.duration = Some("-PT1H".parse().unwrap());
        assert_eq!(expander().sequence(&e), Err(ExpandError::Lifespan));
    }

    #[test]
    fn an_interval_with_an_absolute_start_is_not_a_cancellation() {
        let mut e = event(
            Some(IntervalPeriod {
                start: Some(StartTime::Now),
                duration: None,
                randomize_start: None,
            }),
            vec![
                Interval::new(0, vec![price(1)]).with_period(IntervalPeriod {
                    start: Some(StartTime::At(ts("2026-03-01T00:00:00Z"))),
                    duration: None,
                    randomize_start: None,
                }),
            ],
        );
        assert_eq!(expander().expand(&e).unwrap().len(), 1);
        e.intervals.as_mut().unwrap()[0].interval_period = None;
        assert!(expander().sequence(&e).unwrap().is_cancelled());
    }

    /// `[UG §7.6]`: a programme's descriptors hold for its events.
    #[test]
    fn a_label_the_programme_declares_divides_as_its_type() {
        let labelled = ValuesMap::new(
            "import-price".parse().unwrap(),
            vec![Value::Integer(1), Value::Integer(2)],
        );
        let e = event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-01-01T00:00:00Z")),
                "PT2H".parse().unwrap(),
            )),
            vec![Interval::new(0, vec![labelled])],
        );
        let programme = vec![
            EventPayloadDescriptor::new("PRICE".parse().unwrap())
                .with_payload_label("import-price"),
        ];
        assert_eq!(expander().expand(&e).unwrap().len(), 1);
        let knowing = expander().with_descriptors(programme);
        assert_eq!(knowing.expand(&e).unwrap().len(), 2);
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
        fn a_loop_does_not_drift_when_an_interval_has_its_own_window() {
            let mut e = three_hours("PT10M");
            e.intervals.as_mut().unwrap()[1].interval_period = Some(IntervalPeriod {
                start: None,
                duration: None,
                randomize_start: Some("PT10M".parse().unwrap()),
            });
            e.duration = Some("P9999Y".parse().unwrap());
            let later = ts("2027-02-11T18:00:00Z");
            for seed in 0..32 {
                let out = expander()
                    .with_jitter(StartJitter::new(seed, "evt-1", ts(VERSION)))
                    .expand_window(&e, later, later.checked_add_seconds(86_400).unwrap())
                    .unwrap();
                for iv in out {
                    let since = iv.start.as_second() - later.as_second();
                    let drift = (since + 1_800).rem_euclid(3_600) - 1_800;
                    assert!(drift.abs() <= 600, "seed {seed}: {} moved {drift}s", iv.id);
                }
            }
        }

        #[test]
        fn a_window_finds_an_interval_that_moved_into_it() {
            let mut e = three_hours("PT10M");
            e.intervals.as_mut().unwrap().truncate(1);
            for seed in 0..32 {
                let start = expand(&e, seed)[0].start;
                let after = start.checked_add_seconds(1).unwrap();
                let found = expander()
                    .with_jitter(StartJitter::new(seed, "evt-1", ts(VERSION)))
                    .expand_window(&e, start, after)
                    .unwrap();
                assert_eq!(found.len(), 1, "seed {seed}");
            }
        }

        /// Ten years of `randomizeStart` over a two-second loop: the ten years are not walked.
        #[test]
        fn a_window_of_years_costs_no_more_than_one_of_seconds() {
            let mut e = three_hours("P3650D");
            e.interval_period.as_mut().unwrap().duration = Some("PT1S".parse().unwrap());
            e.duration = Some("P9999Y".parse().unwrap());
            let from = ts("2046-02-11T18:00:00Z");
            let to = from.checked_add_seconds(60).unwrap();
            let started = std::time::Instant::now();
            for seed in 0..64 {
                let out = expander()
                    .with_jitter(StartJitter::new(seed, "evt-1", ts(VERSION)))
                    .expand_window(&e, from, to)
                    .unwrap();
                assert_eq!(out.len(), 60, "seed {seed}");
            }
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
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
                assert_eq!(jitter.offset(index, -5), jitter.offset(index, 5));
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
