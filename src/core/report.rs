//! When a VEN must produce a report, and which intervals it must cover.
//!
//! Turns a `reportDescriptor`'s integers and `-1` sentinels into a list of due reports
//! `[UG §7.5]`. It counts the event's intervals in time order, through every repetition, not the
//! parts a multi-valued payload divides them into.
//!
//! Two readings of ambiguous examples:
//!
//! - `startInterval` is the *generation point*, with `numIntervals` counted backwards from it when
//!   `historical` is true. This fits every fully specified §7.5 example; "Report on a subset of
//!   intervals" alone reads it as the first covered interval.
//! - A report is due at the boundary of what it covers: the end when reporting backwards, the start
//!   when reporting forwards, so a forecast arrives before the window it forecasts (§7.5, §8.7,
//!   §8.8).

use alloc::sync::Arc;

use crate::model::{ReportDescriptor, ReportIntervals, Timestamp};
use crate::std_shim::Vec;

use super::sequence::IntervalSequence;

/// One report the VEN owes, with the window it must cover.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportDue {
    /// Which report of the descriptor this is, counted from the event's first.
    pub sequence: u64,
    /// When the report becomes due. `None` when what it covers has no end; the VEN then reports at
    /// its discretion.
    pub due_at: Option<Timestamp>,
    /// Start of the covered range.
    pub covers_from: Timestamp,
    /// End of the covered range, if bounded.
    pub covers_to: Option<Timestamp>,
    covered: Covered,
}

/// Intervals by number, so that a report over thousands of them is as small as any other.
#[derive(Debug, Clone, PartialEq)]
struct Covered {
    ids: Arc<[i32]>,
    first: u64,
    count: usize,
}

impl ReportDue {
    /// The interval ids to quote, in time order. Empty for `OPEN_INTERVALS` and for implied
    /// intervals, where the VEN chooses the ids.
    pub fn interval_ids(&self) -> impl ExactSizeIterator<Item = i32> + '_ {
        let Covered { ids, first, count } = &self.covered;
        let first = first.checked_rem(ids.len() as u64).unwrap_or(0) as usize;
        (0..*count).map(move |n| ids[(first + n) % ids.len()])
    }
}

/// Resource limits for schedule computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduleOptions {
    /// Ceiling on how many reports one computation may return. The newest are kept.
    pub max_reports: u32,
    /// Ceiling on how many intervals one report may cover.
    pub max_intervals: usize,
}

impl Default for ScheduleOptions {
    fn default() -> Self {
        Self {
            max_reports: 10_000,
            max_intervals: super::IntervalExpander::DEFAULT_LIMIT,
        }
    }
}

/// The reports one descriptor asks for over a window.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ReportSchedule {
    due: Vec<ReportDue>,
    is_ad_hoc: bool,
    ven_chooses_intervals: bool,
    is_truncated: bool,
}

impl ReportSchedule {
    /// Compute the reports due in `[from, to]` for one descriptor.
    ///
    /// The window selects reports. It changes neither their numbers nor what they cover.
    pub fn compute(
        descriptor: &ReportDescriptor,
        sequence: &IntervalSequence,
        from: Timestamp,
        to: Timestamp,
    ) -> Self {
        Self::compute_with(descriptor, sequence, from, to, ScheduleOptions::default())
    }

    /// The same, with explicit limits.
    pub fn compute_with(
        descriptor: &ReportDescriptor,
        sequence: &IntervalSequence,
        from: Timestamp,
        to: Timestamp,
        options: ScheduleOptions,
    ) -> Self {
        if sequence.is_cancelled() {
            return Self::default();
        }
        let ven_chooses_intervals = descriptor.report_intervals == ReportIntervals::OpenIntervals
            || sequence.is_implied()
            || sequence.is_unplaced();
        if descriptor.is_ad_hoc() || sequence.is_unplaced() {
            return Self {
                is_ad_hoc: true,
                ven_chooses_intervals,
                ..Self::default()
            };
        }

        let plan = Plan::new(descriptor, sequence, options);
        let reports = plan
            .numbers(from, to)
            .rev()
            .filter_map(|k| plan.report(k))
            .filter(|report| report.due_at.is_none_or(|at| from <= at && at <= to));
        let mut due = Vec::new();
        let mut is_truncated = false;
        for mut report in reports {
            if due.len() >= options.max_reports as usize {
                is_truncated = true;
                break;
            }
            if ven_chooses_intervals {
                report.covered.count = 0;
            }
            due.push(report);
        }
        due.reverse();
        Self {
            due,
            is_ad_hoc: false,
            ven_chooses_intervals,
            is_truncated,
        }
    }

    /// The scheduled reports, in sequence order.
    pub fn due(&self) -> &[ReportDue] {
        &self.due
    }

    /// Whether the VEN decides when to report.
    pub fn is_ad_hoc(&self) -> bool {
        self.is_ad_hoc
    }

    /// Whether the VEN supplies its own intervals rather than the event's.
    pub fn ven_chooses_intervals(&self) -> bool {
        self.ven_chooses_intervals
    }

    /// Whether older reports were left out because of [`ScheduleOptions::max_reports`].
    pub fn is_truncated(&self) -> bool {
        self.is_truncated
    }

    /// Reports that became due at or before an instant, for catching up after downtime.
    pub fn overdue(&self, at: Timestamp) -> impl Iterator<Item = &ReportDue> {
        self.due
            .iter()
            .filter(move |d| d.due_at.is_some_and(|t| t <= at))
    }
}

/// A descriptor with its sentinels resolved against a sequence. Report `k` is anchored on interval
/// `anchor + k * step`.
struct Plan<'a> {
    sequence: &'a IntervalSequence,
    /// The last interval, if there is one.
    last: Option<u64>,
    historical: bool,
    anchor: u64,
    step: u64,
    /// How many intervals a report covers.
    span: u64,
    /// How many reports there are.
    count: u64,
}

impl<'a> Plan<'a> {
    fn new(
        descriptor: &ReportDescriptor,
        sequence: &'a IntervalSequence,
        options: ScheduleOptions,
    ) -> Self {
        let declared = sequence.declared_len() as u64;
        let last = sequence.last_position();
        // `-1` is all the event declares: one repetition.
        let span = u64::try_from(descriptor.num_intervals)
            .unwrap_or(declared)
            .clamp(1, options.max_intervals.max(1) as u64);
        // `-1` is the far end in the report's direction.
        let far_end = if descriptor.historical {
            declared - 1
        } else {
            0
        };
        let anchor = u64::try_from(descriptor.start_interval)
            .unwrap_or(far_end)
            .min(last.unwrap_or(u64::MAX));
        // `-1` is "the same as numIntervals", giving back-to-back batches.
        let step = u64::try_from(descriptor.frequency).unwrap_or(span).max(1);
        let repeat = if descriptor.repeats_forever() {
            u64::MAX
        } else {
            u64::try_from(descriptor.repeat).unwrap_or(0)
        };
        let mut plan = Self {
            sequence,
            last,
            historical: descriptor.historical,
            anchor,
            step,
            span,
            count: repeat,
        };
        plan.count = plan.until_the_end().min(repeat);
        plan
    }

    /// How many reports the event has room for. What is left after the last full batch of a
    /// historical report is one more, short, and due when the event ends.
    fn until_the_end(&self) -> u64 {
        let Some(last) = self.last else {
            return u64::MAX;
        };
        let full = self.anchored_before(last + 1);
        let left_over = (last - self.anchor) % self.step;
        let has_short = self.historical && left_over > 0 && self.step - left_over < self.span;
        full + u64::from(has_short)
    }

    /// How many reports are anchored before a position.
    fn anchored_before(&self, position: u64) -> u64 {
        position.saturating_sub(self.anchor).div_ceil(self.step)
    }

    /// The reports that can be due in `[from, to]`, and a few more.
    fn numbers(&self, from: Timestamp, to: Timestamp) -> core::ops::Range<u64> {
        let positions = self.sequence.reaching(from, to);
        let first = self.anchored_before(positions.start);
        let end = self.anchored_before(positions.end);
        // The short last report is anchored past the end.
        let end = if self.last.is_some_and(|last| positions.end > last) {
            end.max(self.count)
        } else {
            end
        };
        first.min(self.count.saturating_sub(1))..end.min(self.count)
    }

    fn report(&self, k: u64) -> Option<ReportDue> {
        let anchor = self.anchor.checked_add(k.checked_mul(self.step)?)?;
        let (first, last) = if self.historical {
            ((anchor + 1).saturating_sub(self.span), anchor)
        } else {
            (anchor, anchor.checked_add(self.span - 1)?)
        };
        let last = last.min(self.last.unwrap_or(u64::MAX));
        let covers_from = self.sequence.window(first)?.start;
        // An unbounded sequence can still run out of representable time.
        self.sequence.window(last)?;
        let covers_to = self.sequence.latest_end(first, last);
        Some(ReportDue {
            sequence: k,
            due_at: if self.historical {
                covers_to
            } else {
                Some(covers_from)
            },
            covers_from,
            covers_to,
            covered: Covered {
                ids: self.sequence.ids().clone(),
                first,
                count: (last - first + 1) as usize,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::interval::IntervalExpander;
    use crate::model::{
        Duration, EventRequest, Interval, IntervalPeriod, PayloadType, StartTime, ValuesMap,
    };
    use crate::std_shim::vec;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn ids(due: &ReportDue) -> Vec<i32> {
        due.interval_ids().collect()
    }

    const MIDNIGHT: &str = "2026-01-01T00:00:00Z";

    /// An event of `count` hourly intervals starting at midnight, ids 0..count.
    fn hourly_event(count: i32) -> EventRequest {
        let mut event = EventRequest::new("prg-1".parse().unwrap());
        event.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts(MIDNIGHT)),
            "PT1H".parse::<Duration>().unwrap(),
        ));
        event.intervals = Some(
            (0..count)
                .map(|i| {
                    Interval::new(
                        i,
                        vec![ValuesMap::new(
                            PayloadType::new("USAGE").unwrap(),
                            Vec::new(),
                        )],
                    )
                })
                .collect(),
        );
        event
    }

    /// The sequence for `count` hourly intervals.
    fn hourly(count: i32) -> IntervalSequence {
        IntervalExpander::at(ts(MIDNIGHT))
            .sequence(&hourly_event(count))
            .unwrap()
    }

    /// A window wide enough that nothing is cut off by it.
    fn everything() -> (Timestamp, Timestamp) {
        (ts("2000-01-01T00:00:00Z"), ts("2100-01-01T00:00:00Z"))
    }

    fn schedule(rd: &ReportDescriptor, sequence: &IntervalSequence) -> ReportSchedule {
        let (from, to) = everything();
        ReportSchedule::compute(rd, sequence, from, to)
    }

    fn descriptor() -> ReportDescriptor {
        ReportDescriptor::new(PayloadType::new("USAGE").unwrap())
    }

    #[test]
    fn defaults_produce_one_report_over_every_interval() {
        // User Guide §7.5 "Report on all intervals": all defaults, 4 intervals.
        let s = schedule(&descriptor(), &hourly(4));
        assert_eq!(s.due().len(), 1);
        let d = &s.due()[0];
        assert_eq!(ids(d), vec![0, 1, 2, 3]);
        assert_eq!(d.due_at, Some(ts("2026-01-01T04:00:00Z")));
    }

    #[test]
    fn a_forecast_with_defaults_covers_every_interval_and_is_due_before_them() {
        // §7.5 "Forecast reporting": defaults with `historical = false`; due at the start of the
        // first interval, covering all four.
        let mut rd = descriptor();
        rd.historical = false;
        let s = schedule(&rd, &hourly(4));
        assert_eq!(s.due().len(), 1);
        let d = &s.due()[0];
        assert_eq!(ids(d), vec![0, 1, 2, 3]);
        assert_eq!(d.covers_from, ts(MIDNIGHT));
        assert_eq!(d.due_at, Some(ts(MIDNIGHT)));
    }

    #[test]
    fn a_forecast_reports_before_the_intervals_it_covers() {
        let mut rd = descriptor();
        rd.historical = false;
        rd.start_interval = 0;
        rd.num_intervals = 4;
        let s = schedule(&rd, &hourly(4));
        let d = &s.due()[0];
        assert_eq!(d.covers_from, ts(MIDNIGHT));
        assert_eq!(d.due_at, Some(ts(MIDNIGHT)));
        assert_eq!(ids(d), vec![0, 1, 2, 3]);
    }

    #[test]
    fn periodic_batches_match_the_user_guide_example() {
        // §7.5 "Report on a subset of intervals at a regular period":
        // startInterval=1, numIntervals=2, frequency=2, repeat=3.
        let mut rd = descriptor();
        rd.start_interval = 1;
        rd.num_intervals = 2;
        rd.frequency = 2;
        rd.repeat = 3;
        let s = schedule(&rd, &hourly(6));
        assert_eq!(s.due().len(), 3);
        assert_eq!(ids(&s.due()[0]), vec![0, 1]);
        assert_eq!(s.due()[0].due_at, Some(ts("2026-01-01T02:00:00Z")));
        assert_eq!(ids(&s.due()[1]), vec![2, 3]);
        assert_eq!(ids(&s.due()[2]), vec![4, 5]);
    }

    #[test]
    fn rolling_forecasts_match_the_user_guide_example() {
        // §7.5 "Rolling reports": start=0, num=3, frequency=1, repeat=3, historical=false.
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 3;
        rd.frequency = 1;
        rd.repeat = 3;
        rd.historical = false;
        let s = schedule(&rd, &hourly(5));
        assert_eq!(s.due().len(), 3);
        assert_eq!(ids(&s.due()[0]), vec![0, 1, 2]);
        assert_eq!(ids(&s.due()[1]), vec![1, 2, 3]);
        assert_eq!(ids(&s.due()[2]), vec![2, 3, 4]);
        // Each forecast is due when the first interval it covers begins.
        assert_eq!(s.due()[0].due_at, Some(ts(MIDNIGHT)));
        assert_eq!(s.due()[1].due_at, Some(ts("2026-01-01T01:00:00Z")));
    }

    #[test]
    fn the_subset_example_is_the_one_that_disagrees_with_the_reading_kept() {
        // §7.5 "Report on a subset of intervals" draws intervals 1-3. As a generation point (see
        // the module docs), `startInterval = 1` counting three backwards gives 0-1 instead.
        let mut rd = descriptor();
        rd.start_interval = 1;
        rd.num_intervals = 3;
        let s = schedule(&rd, &hourly(5));
        assert!(rd.historical, "the default descriptor reports backwards");
        assert_eq!(ids(&s.due()[0]), vec![0, 1]);
    }

    #[test]
    fn frequency_zero_means_the_ven_decides() {
        let mut rd = descriptor();
        rd.frequency = 0;
        let s = schedule(&rd, &hourly(4));
        assert!(s.is_ad_hoc());
        assert!(s.due().is_empty());
    }

    #[test]
    fn a_report_only_event_leaves_timing_to_the_ven() {
        // No intervals and no `intervalPeriod`: the VEN supplies timing and intervals `[UG §7.3]`.
        let event = EventRequest::new("prg-1".parse().unwrap());
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        assert!(sequence.is_unplaced());
        let s = schedule(&descriptor(), &sequence);
        assert!(s.is_ad_hoc());
        assert!(s.ven_chooses_intervals());
    }

    #[test]
    fn indefinite_repetition_is_bounded_by_the_event() {
        let mut rd = descriptor();
        rd.repeat = -1;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.start_interval = 0;
        let s = schedule(&rd, &hourly(6));
        // It stops at the end of the event, not at the 1000-report ceiling.
        assert_eq!(s.due().len(), 6);
    }

    #[test]
    fn open_intervals_leave_the_ids_to_the_ven() {
        let mut rd = descriptor();
        rd.report_intervals = ReportIntervals::OpenIntervals;
        let s = schedule(&rd, &hourly(4));
        assert!(s.ven_chooses_intervals());
        assert!((s.due()[0].interval_ids().len() == 0));
    }

    #[test]
    fn catching_up_after_downtime_finds_every_report_missed() {
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.repeat = 6;
        let s = schedule(&rd, &hourly(6));
        let missed: Vec<u64> = s
            .overdue(ts("2026-01-01T04:30:00Z"))
            .map(|d| d.sequence)
            .collect();
        assert_eq!(missed, [0, 1, 2, 3]);
    }

    #[test]
    fn a_schedule_never_runs_past_the_last_interval() {
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 2;
        rd.frequency = 2;
        rd.repeat = 100;
        let s = schedule(&rd, &hourly(5));
        assert!(s.due().len() <= 3);
        for d in s.due() {
            assert!(d.interval_ids().all(|id| id < 5));
        }
    }

    // -- intervals the event never lists ------------------------------------

    #[test]
    fn a_looping_event_reports_once_per_repetition() {
        // §7.5 "Looping intervals": 24 hourly intervals, `event.duration = P9999Y`. Sequence
        // numbers count from the first interval regardless of window.
        let mut event = hourly_event(24);
        event.duration = Some("P9999Y".parse().unwrap());
        let mut rd = descriptor();
        rd.repeat = -1;
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        assert!(sequence.repeats());

        let s = ReportSchedule::compute(
            &rd,
            &sequence,
            ts("2026-01-03T00:00:00Z"),
            ts("2026-01-04T00:00:00Z"),
        );
        assert_eq!(s.due().len(), 2);
        assert_eq!(s.due()[0].sequence, 1);
        assert_eq!(s.due()[0].due_at, Some(ts("2026-01-03T00:00:00Z")));
        assert_eq!(s.due()[0].covers_from, ts("2026-01-02T00:00:00Z"));
        assert_eq!(s.due()[1].sequence, 2);
        assert_eq!(s.due()[1].due_at, Some(ts("2026-01-04T00:00:00Z")));
    }

    #[test]
    fn a_repetition_far_from_the_first_is_reached_by_arithmetic() {
        // The same tariff, a year in.
        let mut event = hourly_event(24);
        event.duration = Some("P9999Y".parse().unwrap());
        let mut rd = descriptor();
        rd.repeat = -1;
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();

        let s = ReportSchedule::compute(
            &rd,
            &sequence,
            ts("2027-01-01T00:00:00Z"),
            ts("2027-01-02T00:00:00Z"),
        );
        // Report `k` is due at the end of repetition `k`; 2026 has 365 days.
        assert_eq!(s.due().len(), 2);
        assert_eq!(s.due()[0].sequence, 364);
        assert_eq!(s.due()[0].due_at, Some(ts("2027-01-01T00:00:00Z")));
        assert_eq!(s.due()[1].sequence, 365);
    }

    #[test]
    fn implied_intervals_carry_a_capability_forecast() {
        // §8.7: an `intervalPeriod` and no `intervals`; the descriptor counts 48 implied ones.
        let mut event = EventRequest::new("prg-1".parse().unwrap());
        event.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts("2023-02-10T00:00:00Z")),
            "PT1H".parse::<Duration>().unwrap(),
        ));
        let mut rd = ReportDescriptor::new(PayloadType::new("LOAD_SHED_DELTA_AVAILABLE").unwrap());
        rd.start_interval = 0;
        rd.num_intervals = 48;
        rd.historical = false;
        rd.frequency = 1;
        rd.repeat = -1;

        let sequence = IntervalExpander::at(ts("2023-02-10T00:00:00Z"))
            .sequence(&event)
            .unwrap();
        assert!(sequence.is_implied());
        assert_eq!(sequence.declared_len(), 1);

        let s = ReportSchedule::compute(
            &rd,
            &sequence,
            ts("2023-02-10T00:00:00Z"),
            ts("2023-02-10T03:00:00Z"),
        );
        // Hourly, one per hour, each covering the following 48 hours.
        assert_eq!(s.due().len(), 4);
        assert_eq!(s.due()[0].due_at, Some(ts("2023-02-10T00:00:00Z")));
        assert_eq!(s.due()[0].covers_from, ts("2023-02-10T00:00:00Z"));
        assert_eq!(s.due()[0].covers_to, Some(ts("2023-02-12T00:00:00Z")));
        assert_eq!(s.due()[3].sequence, 3);
        assert_eq!(s.due()[3].due_at, Some(ts("2023-02-10T03:00:00Z")));
        // The specification leaves the ids of implied intervals to the VEN.
        assert!(s.ven_chooses_intervals());
        assert!((s.due()[0].interval_ids().len() == 0));
    }

    #[test]
    fn an_implied_sequence_stops_when_the_event_does() {
        let mut event = EventRequest::new("prg-1".parse().unwrap());
        event.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts(MIDNIGHT)),
            "PT1H".parse::<Duration>().unwrap(),
        ));
        event.duration = Some("PT3H".parse().unwrap());
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.repeat = -1;
        rd.historical = false;

        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        assert!(sequence.activity().is_over(ts("2026-01-01T03:00:00Z")));
        let s = schedule(&rd, &sequence);
        assert_eq!(s.due().len(), 3);
    }

    #[test]
    fn a_hostile_num_intervals_is_clamped_rather_than_walked() {
        // A repeating sequence has no last interval to clamp `numIntervals` against.
        let mut event = hourly_event(24);
        event.duration = Some("P9999Y".parse().unwrap());
        let mut rd = descriptor();
        rd.num_intervals = i32::MAX;
        rd.start_interval = 0;
        rd.historical = false;
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();

        let (from, to) = everything();
        let s = ReportSchedule::compute_with(
            &rd,
            &sequence,
            from,
            to,
            ScheduleOptions {
                max_intervals: 100,
                ..Default::default()
            },
        );
        assert_eq!(s.due()[0].interval_ids().len(), 100);
    }

    #[test]
    fn max_reports_bounds_an_unbounded_descriptor() {
        let mut event = EventRequest::new("prg-1".parse().unwrap());
        event.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts(MIDNIGHT)),
            "PT1S".parse::<Duration>().unwrap(),
        ));
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.repeat = -1;
        rd.historical = false;
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();

        let (from, to) = everything();
        let s = ReportSchedule::compute_with(
            &rd,
            &sequence,
            from,
            to,
            ScheduleOptions {
                max_reports: 10,
                ..Default::default()
            },
        );
        assert_eq!(s.due().len(), 10);
    }

    #[test]
    fn a_descriptor_that_repeats_for_ever_asks_a_bounded_event_once() {
        // The default anchor is the last interval, so there is nothing left to repeat over.
        let mut rd = descriptor();
        rd.frequency = 1;
        rd.repeat = -1;
        let s = schedule(&rd, &hourly(24));
        assert_eq!(s.due().len(), 1);
        assert_eq!(s.due()[0].due_at, Some(ts("2026-01-02T00:00:00Z")));
    }

    #[test]
    fn a_schedule_counts_intervals_not_their_parts() {
        let mut event = hourly_event(2);
        event.interval_period.as_mut().unwrap().duration = Some("PT3H".parse().unwrap());
        for interval in event.intervals.iter_mut().flatten() {
            let prices = (0..3).map(crate::model::Value::Integer).collect();
            interval.payloads = vec![ValuesMap::new("PRICE".parse().unwrap(), prices)];
        }
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.repeat = -1;
        let s = schedule(&rd, &sequence);
        let due: Vec<_> = s
            .due()
            .iter()
            .map(|d| (d.due_at.unwrap(), ids(d)))
            .collect();
        assert_eq!(
            due,
            [
                (ts("2026-01-01T03:00:00Z"), vec![0]),
                (ts("2026-01-01T06:00:00Z"), vec![1]),
            ]
        );
    }

    #[test]
    fn what_is_left_after_the_last_full_batch_is_reported_when_the_event_ends() {
        let mut event = hourly_event(24);
        event.duration = Some("PT60H".parse().unwrap());
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        let mut rd = descriptor();
        rd.repeat = -1;
        let s = schedule(&rd, &sequence);
        assert_eq!(s.due().len(), 3);
        let last = &s.due()[2];
        assert_eq!(last.due_at, Some(ts("2026-01-03T12:00:00Z")));
        assert_eq!(last.covers_from, ts("2026-01-03T00:00:00Z"));
        assert_eq!(ids(last), (0..12).collect::<Vec<_>>());
    }

    #[test]
    fn a_schedule_cut_to_its_limit_keeps_the_newest_and_says_so() {
        let mut event = hourly_event(1);
        event.interval_period.as_mut().unwrap().duration = Some("PT1M".parse().unwrap());
        event.duration = Some("P9999Y".parse().unwrap());
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        let mut rd = descriptor();
        rd.repeat = -1;
        let (from, to) = (ts("2026-01-05T00:00:00Z"), ts("2026-01-06T00:00:00Z"));
        let options = ScheduleOptions {
            max_reports: 1000,
            ..Default::default()
        };
        let s = ReportSchedule::compute_with(&rd, &sequence, from, to, options);
        assert!(s.is_truncated());
        assert_eq!(s.due().len(), 1000);
        assert_eq!(s.due()[999].due_at, Some(to));

        let from = ts("2026-01-05T23:00:00Z");
        let hour = ReportSchedule::compute(&rd, &sequence, from, to);
        assert!(!hour.is_truncated());
        assert_eq!(hour.due().len(), 61);
        assert_eq!(hour.due(), &s.due()[939..]);
    }

    #[test]
    fn intervals_listed_out_of_order_are_counted_in_time_order() {
        let mut event = hourly_event(0);
        event.interval_period = None;
        event.intervals = Some(
            [(0, 1), (1, 0), (2, 2)]
                .iter()
                .map(|(id, hour)| {
                    let start = ts(MIDNIGHT).checked_add_seconds(hour * 3600).unwrap();
                    Interval::new(*id, Vec::new()).with_period(IntervalPeriod::new(
                        StartTime::At(start),
                        "PT1H".parse().unwrap(),
                    ))
                })
                .collect(),
        );
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        let mut rd = descriptor();
        rd.historical = false;
        rd.start_interval = 0;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.repeat = -1;
        let s = ReportSchedule::compute(&rd, &sequence, ts(MIDNIGHT), ts(MIDNIGHT));
        assert_eq!(s.due().len(), 1);
        assert_eq!(ids(&s.due()[0]), [1]);
    }

    #[test]
    fn a_cancelled_event_asks_for_no_report() {
        let mut event = hourly_event(2);
        event.interval_period.as_mut().unwrap().start = Some(StartTime::Now);
        event.interval_period.as_mut().unwrap().duration = None;
        let sequence = IntervalExpander::at(ts(MIDNIGHT)).sequence(&event).unwrap();
        for frequency in [-1, 0] {
            let mut rd = descriptor();
            rd.frequency = frequency;
            let s = schedule(&rd, &sequence);
            assert!(s.due().is_empty() && !s.is_ad_hoc());
        }
    }
}
