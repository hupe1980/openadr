//! Placing a list of intervals in time: the rules events and reports share `[UG §7.3, §7.4]`.
//!
//! Offsets accumulate from the last absolute start and are applied to the calendar once: "the start
//! time of the first interval plus the sum of all interval durations". Three `P1M` from 31 January
//! end on 30 April, not on the 28th.

use crate::model::{Duration, FiniteDuration, Interval, IntervalPeriod, StartTime, Timestamp};
use crate::std_shim::Vec;

use super::interval::ExpandError;

/// Whole months, then an elapsed length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Offset {
    pub(super) months: i64,
    pub(super) nanos: i128,
}

impl Offset {
    fn of(duration: &FiniteDuration) -> Self {
        let (months, nanos) = duration.parts();
        Self { months, nanos }
    }

    pub(super) fn checked_mul(self, times: u64) -> Option<Self> {
        Some(Self {
            months: self.months.checked_mul(i64::try_from(times).ok()?)?,
            nanos: self.nanos.checked_mul(i128::from(times))?,
        })
    }
}

/// A point of a schedule: an offset from an absolute start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    anchor: Timestamp,
    offset: Offset,
}

impl Place {
    fn at(anchor: Timestamp) -> Self {
        Self {
            anchor,
            offset: Offset::default(),
        }
    }

    pub(super) fn after(self, by: Offset) -> Option<Self> {
        Some(Self {
            anchor: self.anchor,
            offset: Offset {
                months: self.offset.months.checked_add(by.months)?,
                nanos: self.offset.nanos.checked_add(by.nanos)?,
            },
        })
    }

    /// `None` outside the representable range.
    pub(super) fn instant(self) -> Option<Timestamp> {
        self.anchor
            .checked_add_calendar(self.offset.months, self.offset.nanos)
            .ok()
    }

    /// The offset from an earlier place, if both count from one absolute start.
    pub(super) fn since(self, earlier: Self) -> Option<Offset> {
        (self.anchor == earlier.anchor).then(|| Offset {
            months: self.offset.months - earlier.offset.months,
            nanos: self.offset.nanos - earlier.offset.nanos,
        })
    }
}

/// An interval with its place in time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct Placed {
    pub(super) id: i32,
    /// Position in the declared list.
    pub(super) index: usize,
    pub(super) start: Place,
    pub(super) end: Option<Place>,
    pub(super) starts: Timestamp,
    pub(super) ends: Option<Timestamp>,
    /// Starts at the reader's "now".
    pub(super) starts_now: bool,
}

/// A start and an end, `None` being open.
pub(super) type Window = (Timestamp, Option<Timestamp>);

/// Where one interval begins, before its duration is known.
struct Start {
    place: Place,
    is_now: bool,
    /// The end of the window the interval's `id` named.
    named_end: Option<Option<Timestamp>>,
}

/// Place every interval. `by_id` finds the window of one with no start and nothing to follow.
pub(super) fn layout(
    now: Timestamp,
    default: Option<&IntervalPeriod>,
    intervals: &[Interval],
    by_id: impl Fn(usize, i32) -> Result<Window, ExpandError>,
) -> Result<Vec<Placed>, ExpandError> {
    let default_start = default.and_then(|p| p.start.as_ref());
    let mut follows = default_start.map(|s| Place::at(s.resolve(now)));
    let mut placed = Vec::with_capacity(intervals.len());
    for (index, interval) in intervals.iter().enumerate() {
        let own = interval.interval_period.as_ref();
        let start = match (own.and_then(|p| p.start.as_ref()), follows) {
            (Some(StartTime::At(at)), _) => Start::at(Place::at(*at), false),
            // On a later interval "now" is "after the previous one" `[UG §7.3]`.
            (None, Some(place)) => Start::at(
                place,
                index == 0 && default_start.is_some_and(StartTime::is_now),
            ),
            (Some(StartTime::Now), Some(place)) if index > 0 => Start::at(place, false),
            (Some(StartTime::Now), _) => Start::at(Place::at(now), true),
            (None, None) => Start::named(by_id(index, interval.id)?),
        };
        let duration = own
            .and_then(|p| p.duration.as_ref())
            .or_else(|| default.and_then(|p| p.duration.as_ref()));
        let end = end_of(index, &start, duration, intervals.get(index + 1))?;
        // An interval placed by its id anchors nothing: ids need not be contiguous or ordered.
        follows = if start.named_end.is_some() { None } else { end };

        let out_of_range = || ExpandError::OutOfRange { index };
        placed.push(Placed {
            id: interval.id,
            index,
            start: start.place,
            end,
            starts: start.place.instant().ok_or_else(out_of_range)?,
            ends: match end {
                Some(end) => Some(end.instant().ok_or_else(out_of_range)?),
                None => None,
            },
            starts_now: start.is_now,
        });
    }
    Ok(placed)
}

impl Start {
    fn at(place: Place, is_now: bool) -> Self {
        Self {
            place,
            is_now,
            named_end: None,
        }
    }

    fn named((start, end): Window) -> Self {
        Self {
            place: Place::at(start),
            is_now: false,
            named_end: Some(end),
        }
    }
}

fn end_of(
    index: usize,
    start: &Start,
    duration: Option<&Duration>,
    next: Option<&Interval>,
) -> Result<Option<Place>, ExpandError> {
    match (duration, start.named_end) {
        (Some(Duration::Forever), _) => Ok(None),
        (Some(d), _) if d.is_negative() => Err(ExpandError::NegativeDuration { index }),
        (Some(Duration::Finite(d)), _) => start
            .place
            .after(Offset::of(d))
            .map(Some)
            .ok_or(ExpandError::OutOfRange { index }),
        (None, Some(end)) => Ok(end.map(Place::at)),
        // No duration anywhere: it runs until the next one's own start, or on if it is the last.
        (None, None) => next.map_or(Ok(None), |next| {
            next.interval_period
                .as_ref()
                .and_then(|p| p.start.as_ref())
                .and_then(StartTime::absolute)
                .filter(|at| start.place.instant().is_some_and(|start| *at > start))
                .map(|at| Some(Place::at(at)))
                .ok_or(ExpandError::NoDuration { index })
        }),
    }
}
