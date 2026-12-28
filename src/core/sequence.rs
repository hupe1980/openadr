//! An event's intervals as a sequence that may go on for ever.
//!
//! A plain event, one that loops `[UG §7.3 Looping intervals]` and one whose intervals are only
//! implied by its `intervalPeriod` `[UG §7.3, §8.7, §8.8]` read alike: number `n` is a few
//! multiplications away, however long ago the event began.

use alloc::sync::Arc;

use crate::model::{Duration, EventRequest, Timestamp};
use crate::std_shim::{Vec, vec};

use super::interval::{ExpandError, IntervalExpander};
use super::layout::{Offset, Placed, Window};

/// One interval of an event at one repetition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntervalWindow {
    /// The `id` the event gave the interval.
    pub id: i32,
    /// Position in the event's interval list.
    pub index: usize,
    /// Which repetition of the list this is.
    pub occurrence: u64,
    /// Start.
    pub start: Timestamp,
    /// End, or `None` for an open-ended interval.
    pub end: Option<Timestamp>,
}

/// When an event is in force `[UG §7.3]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    /// It places nothing in time: a report-only event whose intervals the VEN chooses.
    Always,
    /// It is cancelled: no instant is inside it.
    Never,
    /// From one instant to another, or without end.
    Window {
        /// The earliest start.
        from: Timestamp,
        /// The latest end.
        to: Option<Timestamp>,
    },
}

impl Activity {
    /// The activity of an event first read at `now`.
    ///
    /// # Errors
    ///
    /// Whatever [`IntervalExpander::sequence`] refuses.
    pub fn of(event: &EventRequest, now: Timestamp) -> Result<Self, ExpandError> {
        Ok(IntervalExpander::at(now).sequence(event)?.activity())
    }

    /// Whether the event is in force at an instant.
    pub fn contains(self, at: Timestamp) -> bool {
        match self {
            Self::Window { from, .. } => from <= at && !self.is_over(at),
            Self::Always => true,
            Self::Never => false,
        }
    }

    /// Whether nothing of the event is left at an instant: its intervals "have all transpired".
    pub fn is_over(self, at: Timestamp) -> bool {
        match self {
            Self::Window { to, .. } => to.is_some_and(|to| to <= at),
            Self::Always => false,
            Self::Never => true,
        }
    }
}

/// An event's intervals in time order, addressable past the end of the declared list.
///
/// They are the event's own: neither divided by multi-valued payloads nor moved by
/// `randomizeStart`. `event.duration` repeats them or cuts them short.
#[derive(Debug, Clone, PartialEq)]
pub struct IntervalSequence {
    base: Vec<Placed>,
    ids: Arc<[i32]>,
    /// From one repetition to the next, if there is a next.
    step: Option<Offset>,
    lifespan_end: Option<Timestamp>,
    latest: LatestEnd,
    kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Unplaced,
    Cancelled,
    Implied,
    Declared,
}

impl IntervalSequence {
    /// An event that places nothing in time.
    pub(super) fn unplaced() -> Self {
        Self::bare(Kind::Unplaced)
    }

    pub(super) fn cancelled() -> Self {
        Self::bare(Kind::Cancelled)
    }

    fn bare(kind: Kind) -> Self {
        Self {
            base: Vec::new(),
            ids: Arc::from([]),
            step: None,
            lifespan_end: None,
            latest: LatestEnd::default(),
            kind,
        }
    }

    /// `base` must not be empty.
    pub(super) fn new(
        mut base: Vec<Placed>,
        duration: Option<&Duration>,
        implied: bool,
    ) -> Result<Self, ExpandError> {
        base.sort_by_key(|p| p.starts);
        if base.iter().all(|p| p.ends == Some(p.starts)) {
            return Ok(Self::cancelled());
        }
        let start = base[0].starts;
        let lifespan_end = match duration {
            None => None,
            Some(d) if d.is_negative() => return Err(ExpandError::Lifespan),
            Some(d) => d.checked_add_to(start).map_err(|_| ExpandError::Lifespan)?,
        };
        let step = step(&base).filter(|_| {
            implied
                || duration.is_some_and(Duration::is_forever)
                || lifespan_end > base.iter().filter_map(|p| p.ends).max()
        });
        if step.is_none()
            && let Some(end) = lifespan_end
        {
            base.retain(|p| p.starts < end);
            if base.is_empty() {
                return Ok(Self::cancelled());
            }
        }
        Ok(Self {
            ids: base.iter().map(|p| p.id).collect(),
            latest: LatestEnd::new(&base),
            base,
            step,
            lifespan_end,
            kind: if implied {
                Kind::Implied
            } else {
                Kind::Declared
            },
        })
    }

    /// Whether the event places nothing in time and is not cancelled: its reports cover intervals
    /// the VEN chooses `[UG §7.3 'report-only' event with VEN-determined intervals]`.
    pub fn is_unplaced(&self) -> bool {
        self.kind == Kind::Unplaced
    }

    /// Whether the event is cancelled.
    pub fn is_cancelled(&self) -> bool {
        self.kind == Kind::Cancelled
    }

    /// Whether the intervals follow from the event's `intervalPeriod` rather than being listed.
    pub(super) fn is_implied(&self) -> bool {
        self.kind == Kind::Implied
    }

    /// How many intervals one repetition holds. A descriptor's `numIntervals = -1` counts these.
    pub fn declared_len(&self) -> usize {
        self.base.len()
    }

    /// Whether the sequence goes on after its declared list.
    pub fn repeats(&self) -> bool {
        self.step.is_some()
    }

    /// The ids of one repetition, in time order.
    pub(super) fn ids(&self) -> &Arc<[i32]> {
        &self.ids
    }

    /// When the event is in force.
    pub fn activity(&self) -> Activity {
        let Some(first) = self.base.first() else {
            return if self.is_cancelled() {
                Activity::Never
            } else {
                Activity::Always
            };
        };
        let to = if self.repeats() {
            self.lifespan_end
        } else {
            self.latest_end(0, self.base.len() as u64 - 1)
        };
        Activity::Window {
            from: first.starts,
            to,
        }
    }

    /// The interval at a position, counted in time order through every repetition. `None` past the
    /// event's end or the representable range.
    pub fn window(&self, position: u64) -> Option<IntervalWindow> {
        let mut window = self.unclipped(position)?;
        (window.start, window.end) = self.clip((window.start, window.end))?;
        Some(window)
    }

    /// The same before `event.duration` cuts it.
    pub(super) fn unclipped(&self, position: u64) -> Option<IntervalWindow> {
        let len = self.base.len() as u64;
        let occurrence = position.checked_div(len)?;
        let placed = self.base.get((position % len) as usize)?;
        let (start, end) = if occurrence == 0 {
            (placed.starts, placed.ends)
        } else {
            let by = self.step?.checked_mul(occurrence)?;
            let start = placed.start.after(by)?.instant()?;
            let end = match placed.end {
                // Two absolute starts in months of different length can change places.
                Some(end) => Some(end.after(by)?.instant()?.max(start)),
                None => None,
            };
            (start, end)
        };
        Some(IntervalWindow {
            id: placed.id,
            index: placed.index,
            occurrence,
            start,
            end,
        })
    }

    /// The part of a window inside the event's own duration.
    pub(super) fn clip(&self, (start, end): Window) -> Option<Window> {
        match self.lifespan_end {
            Some(limit) if start >= limit => None,
            Some(limit) => Some((start, Some(end.map_or(limit, |end| end.min(limit))))),
            None => Some((start, end)),
        }
    }

    /// The last position, or `None` if the event never ends.
    pub(super) fn last_position(&self) -> Option<u64> {
        let len = self.base.len() as u64;
        if self.step.is_none() {
            return len.checked_sub(1);
        }
        let limit = self.lifespan_end?;
        let repetitions = self.starting_while(|start| start < limit) + self.month_end_slack();
        (0..repetitions * len)
            .rev()
            .take(self.base.len() * 2)
            .find(|&position| self.unclipped(position).is_some_and(|w| w.start < limit))
    }

    /// How many repetitions further to look when they are months apart. The 30th and the 31st are
    /// both the 28th in February, so what starts or ends last in one repetition can come after
    /// what is first in the next, or change places within its own.
    fn month_end_slack(&self) -> u64 {
        u64::from(self.step.is_some_and(|step| step.months != 0))
    }

    /// The positions whose intervals can overlap `[from, to]`: whole repetitions, so a caller
    /// filters.
    pub(super) fn reaching(&self, from: Timestamp, to: Timestamp) -> core::ops::Range<u64> {
        let len = self.base.len() as u64;
        if len == 0 {
            return 0..0;
        }
        let last = len - 1;
        let first = self.repetitions_while(|k| {
            self.unclipped(k * len + self.latest.among(0, last as usize) as u64)
                .and_then(|w| w.end)
                .is_some_and(|end| end < from)
        });
        let end = self.starting_while(|start| start <= to);
        let slack = self.month_end_slack();
        first.saturating_sub(slack) * len..(end + slack) * len
    }

    /// The repetitions that can have something in `[from, to)` before the event's end.
    pub(super) fn repetitions(&self, from: Timestamp, to: Timestamp) -> core::ops::Range<u64> {
        let to = self.lifespan_end.map_or(to, |end| end.min(to));
        let positions = self.reaching(from, to);
        let len = self.base.len().max(1) as u64;
        // Nothing, rather than less than nothing, for a window past the end.
        let end = positions.end / len;
        (positions.start / len).min(end)..end
    }

    /// Where each interval of one repetition stands in the declared list, in time order.
    pub(super) fn indices(&self) -> impl Iterator<Item = usize> {
        self.base.iter().map(|placed| placed.index)
    }

    /// The latest end among positions `first..=last`, clipped.
    pub(super) fn latest_end(&self, first: u64, last: u64) -> Option<Timestamp> {
        let len = self.base.len() as u64;
        // A repetition ends no later than the next one starts, or nearly so.
        let repetition = last / len;
        let from = first.max(repetition * len) % len;
        let latest = self.latest_end_within(repetition, from, last % len);
        if self.month_end_slack() == 0 || first >= repetition * len {
            return latest;
        }
        let from = first.saturating_sub((repetition - 1) * len);
        latest.max(self.latest_end_within(repetition - 1, from, len - 1))
    }

    /// The latest end among the intervals `first..=last` of one repetition, clipped.
    fn latest_end_within(&self, repetition: u64, first: u64, last: u64) -> Option<Timestamp> {
        const MONTH_END: i64 = 4 * 86_400;
        let start = repetition * self.base.len() as u64;
        let (first, last) = (first as usize, last as usize);
        let latest = self.latest.among(first, last);
        if repetition == 0 || self.month_end_slack() == 0 {
            return self.window(start + latest as u64)?.end;
        }
        // Only ends this close can have changed places, and one of them may start past the event.
        let near = self.base[latest].ends?.checked_add_seconds(-MONTH_END).ok();
        (first..=last)
            .filter(|&i| self.base[i].ends >= near)
            .filter_map(|i| self.window(start + i as u64)?.end)
            .max()
    }

    fn starting_while(&self, holds: impl Fn(Timestamp) -> bool) -> u64 {
        let len = self.base.len() as u64;
        self.repetitions_while(|k| self.unclipped(k * len).is_some_and(|w| holds(w.start)))
    }

    /// How many repetitions satisfy a condition that holds for the first ones only.
    fn repetitions_while(&self, holds: impl Fn(u64) -> bool) -> u64 {
        let (mut low, mut high) = match self.step {
            None => (0, 1),
            Some(_) => (0, i64::MAX as u64 / self.base.len() as u64),
        };
        while low < high {
            let middle = low + (high - low) / 2;
            if holds(middle) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        low
    }
}

/// How far one repetition is from the next: from the earliest start to the latest end. In months
/// if the durations are, so a monthly tariff starts on the same day every month.
fn step(base: &[Placed]) -> Option<Offset> {
    let first = base.first()?;
    if base.iter().any(|p| p.end.is_none()) {
        return None;
    }
    let last = base.iter().max_by_key(|p| p.ends)?;
    let (start, end) = (first.starts, last.ends?);
    if end <= start {
        return None;
    }
    if let Some(offset) = last.end?.since(first.start) {
        return Some(offset);
    }
    let nanos = end.as_nanosecond() - start.as_nanosecond();
    let elapsed = Offset { months: 0, nanos };
    let is_calendar = base.iter().any(|p| {
        p.end
            .and_then(|end| end.since(p.start))
            .is_some_and(|length| length.months != 0)
    });
    Some(
        is_calendar
            .then(|| whole_months(start, end))
            .flatten()
            .map_or(elapsed, |months| Offset { months, nanos: 0 }),
    )
}

/// The number of whole months from one instant to another, if it is whole.
fn whole_months(start: Timestamp, end: Timestamp) -> Option<i64> {
    const SHORTEST_MONTH_NANOS: i128 = 28 * 86_400 * 1_000_000_000;
    const LONGEST_MONTH_NANOS: i128 = 31 * 86_400 * 1_000_000_000;
    let nanos = end.as_nanosecond() - start.as_nanosecond();
    let (mut low, mut high) = (
        i64::try_from(nanos / LONGEST_MONTH_NANOS).ok()?,
        i64::try_from(nanos / SHORTEST_MONTH_NANOS).ok()? + 1,
    );
    while low < high {
        let middle = low + (high - low) / 2;
        match start.checked_add_calendar(middle, 0) {
            Ok(at) if at < end => low = middle + 1,
            _ => high = middle,
        }
    }
    (start.checked_add_calendar(low, 0).ok()? == end).then_some(low)
}

/// Which of a range of intervals ends last. A sparse table, and empty when they end in order.
#[derive(Debug, Clone, PartialEq, Default)]
struct LatestEnd {
    /// `rows[r][i]` is the answer for the `2^r` intervals from `i`.
    rows: Vec<Vec<u32>>,
    ends: Vec<Timestamp>,
}

impl LatestEnd {
    fn new(base: &[Placed]) -> Self {
        let ends: Vec<Timestamp> = base
            .iter()
            .map(|p| p.ends.unwrap_or(Timestamp::MAX))
            .collect();
        if ends.is_sorted() {
            return Self::default();
        }
        let mut table = Self {
            rows: vec![(0..ends.len() as u32).collect()],
            ends,
        };
        let mut half = 1;
        while half * 2 <= table.ends.len() {
            let below = &table.rows[table.rows.len() - 1];
            let row = (0..=table.ends.len() - half * 2)
                .map(|i| table.later(below[i], below[i + half]))
                .collect();
            table.rows.push(row);
            half *= 2;
        }
        table
    }

    fn later(&self, a: u32, b: u32) -> u32 {
        if self.ends[a as usize] > self.ends[b as usize] {
            a
        } else {
            b
        }
    }

    fn among(&self, first: usize, last: usize) -> usize {
        if self.rows.is_empty() {
            return last;
        }
        let row = (last - first + 1).ilog2() as usize;
        let row_len = 1 << row;
        let cells = &self.rows[row];
        self.later(cells[first], cells[last + 1 - row_len]) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Interval, IntervalPeriod, ObjectId, StartTime, ValuesMap};

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn price(v: i64) -> ValuesMap {
        ValuesMap::single("PRICE".parse().unwrap(), v)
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

        let fifth = seq.window(5).unwrap();
        assert_eq!(fifth.start, ts("2026-02-11T05:00:00Z"));
        assert_eq!(fifth.end, Some(ts("2026-02-11T06:00:00Z")));
    }

    #[test]
    fn an_implied_sequence_needs_both_a_start_and_a_tick() {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = Some(IntervalPeriod {
            start: Some(StartTime::At(ts("2026-02-11T00:00:00Z"))),
            duration: None,
            randomize_start: None,
        });
        assert!(expander().sequence(&e).unwrap().is_unplaced());

        // `P9999Y` as the tick is "no end", not a nine-thousand-year interval structure.
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2026-02-11T00:00:00Z")),
            "P9999Y".parse().unwrap(),
        ));
        assert!(expander().sequence(&e).unwrap().is_unplaced());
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
        // Index 4 is position 0 of the third repetition.
        let third = seq.window(4).unwrap();
        assert_eq!(third.start, ts("2026-02-11T04:00:00Z"));
        assert_eq!(third.occurrence, 2);
        assert_eq!(third.id, 0);
        // The event's own duration cuts the sequence off; nothing exists past six hours.
        assert!(seq.window(6).is_none());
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
        assert_eq!(seq.window(1).unwrap().end, Some(ts("2026-02-11T01:30:00Z")));
    }

    #[test]
    fn an_implied_event_is_active_from_its_start_and_never_ends() {
        let mut e = EventRequest::new(ObjectId::new("p1").unwrap());
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2026-02-11T00:00:00Z")),
            "PT1H".parse().unwrap(),
        ));
        let read_at = ts("2026-02-11T06:00:00Z");
        assert_eq!(
            Activity::of(&e, read_at),
            Ok(Activity::Window {
                from: ts("2026-02-11T00:00:00Z"),
                to: None
            })
        );

        // An event with nothing to place in time is always live.
        let bare = EventRequest::new(ObjectId::new("p1").unwrap());
        assert_eq!(Activity::of(&bare, read_at), Ok(Activity::Always));
    }

    fn hourly(count: i32) -> EventRequest {
        event(
            Some(IntervalPeriod::new(
                StartTime::At(ts("2026-02-11T00:00:00Z")),
                "PT1H".parse().unwrap(),
            )),
            (0..count)
                .map(|i| Interval::new(i, vec![price(1)]))
                .collect(),
        )
    }

    #[test]
    fn a_monthly_loop_starts_on_the_same_day_every_month() {
        let mut e = hourly(1);
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2026-11-08T00:00:00Z")),
            "P1M".parse().unwrap(),
        ));
        e.duration = Some("P9999Y".parse().unwrap());
        let seq = expander().sequence(&e).unwrap();
        for (position, start) in [
            (1, "2026-12-08T00:00:00Z"),
            (2, "2027-01-08T00:00:00Z"),
            (4, "2027-03-08T00:00:00Z"),
            (1200, "2126-11-08T00:00:00Z"),
        ] {
            assert_eq!(seq.window(position).unwrap().start, ts(start));
            assert_eq!(seq.window(position - 1).unwrap().end, Some(ts(start)));
        }
    }

    #[test]
    fn months_between_absolute_starts_repeat_in_months() {
        let mut e = event(
            None,
            ["2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z"]
                .iter()
                .zip(0..)
                .map(|(start, id)| {
                    Interval::new(id, vec![price(1)]).with_period(IntervalPeriod::new(
                        StartTime::At(ts(start)),
                        "P1M".parse().unwrap(),
                    ))
                })
                .collect(),
        );
        e.duration = Some("P9999Y".parse().unwrap());
        let seq = expander().sequence(&e).unwrap();
        assert_eq!(seq.window(2).unwrap().start, ts("2026-03-01T00:00:00Z"));
        assert_eq!(seq.window(13).unwrap().start, ts("2027-02-01T00:00:00Z"));
    }

    #[test]
    fn the_last_interval_and_the_latest_end_are_right_at_the_end_of_a_month() {
        let monthly = ["2026-01-30T12:00:00Z", "2026-01-31T00:00:00Z"];
        let monthly = monthly.iter().zip(0..).map(|(start, id)| {
            Interval::new(id, vec![price(1)]).with_period(IntervalPeriod::new(
                StartTime::At(ts(start)),
                "P1M".parse().unwrap(),
            ))
        });
        let mut e = event(None, monthly.collect());
        for hours in (24 * 28..24 * 130).step_by(6) {
            e.duration = Some(Duration::from_secs(hours * 3600).unwrap());
            let seq = expander().sequence(&e).unwrap();
            if !seq.repeats() {
                continue;
            }
            let last = (0..20).rev().find(|&n| seq.window(n).is_some());
            assert_eq!(seq.last_position(), last, "{hours} h");
            let windows: Vec<_> = (0..=last.unwrap()).map(|n| seq.window(n)).collect();
            for (first, from) in windows.iter().enumerate() {
                for (n, to) in windows.iter().enumerate().skip(first) {
                    if from.is_none() || to.is_none() {
                        continue;
                    }
                    let slow = windows[first..=n].iter().flatten().filter_map(|w| w.end);
                    let found = seq.latest_end(first as u64, n as u64);
                    assert_eq!(found, slow.max(), "{hours} h, {first}..={n}");
                }
            }
        }
    }

    #[test]
    fn a_loop_ends_with_representable_time() {
        let mut e = hourly(1);
        e.duration = Some("P9999Y".parse().unwrap());
        let seq = expander().sequence(&e).unwrap();
        assert!(seq.window(60_000_000).is_some());
        assert!(seq.window(80_000_000).is_none());
        assert!(seq.window(u64::MAX).is_none());
        assert_eq!(seq.last_position(), None);
    }

    #[test]
    fn either_spelling_of_a_cancellation_is_never_active() {
        for duration in [None, Some("PT0S".parse().unwrap())] {
            let mut e = hourly(2);
            e.interval_period = Some(IntervalPeriod {
                start: Some(StartTime::Now),
                duration,
                randomize_start: None,
            });
            let activity = Activity::of(&e, ts("2026-02-11T06:00:00Z")).unwrap();
            assert_eq!(activity, Activity::Never);
            assert!(activity.is_over(ts("2020-01-01T00:00:00Z")));
            assert!(!activity.contains(ts("2026-02-11T06:00:00Z")));
        }
    }

    #[test]
    fn the_latest_end_is_found_in_a_list_that_overlaps() {
        // Hours 0-10, 1-2, 2-3, 3-9.
        let spans = [(0, 10), (1, 2), (2, 3), (3, 9)];
        let base = ts("2026-02-11T00:00:00Z");
        let hour = |h: i64| base.checked_add_seconds(h * 3600).unwrap();
        let intervals = spans.iter().zip(0..).map(|((from, to), id)| {
            Interval::new(id, vec![price(1)]).with_period(IntervalPeriod::new(
                StartTime::At(hour(*from)),
                Duration::from_secs((to - from) * 3600).unwrap(),
            ))
        });
        let seq = expander()
            .sequence(&event(None, intervals.collect()))
            .unwrap();
        for first in 0..4 {
            for last in first..4 {
                let slow = spans[first..=last].iter().map(|s| s.1).max().unwrap();
                let found = seq.latest_end(first as u64, last as u64);
                assert_eq!(found, Some(hour(slow)), "{first}..={last}");
            }
        }
    }
}
