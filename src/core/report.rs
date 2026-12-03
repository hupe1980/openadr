//! When a VEN must produce a report, and which intervals it must cover.
//!
//! Turns a `reportDescriptor`'s integers and `-1` sentinels into a list of due reports
//! (User Guide §7.5). Works on an [`IntervalSequence`] so looping events
//! `[UG §7.3 Looping intervals]` and implied intervals `[UG §8.7, §8.8]` index like declared ones.
//!
//! Two readings of ambiguous spec examples:
//!
//! - `startInterval` is the *generation point*, with `numIntervals` counted backwards from it when
//!   `historical` is true. This fits every fully specified §7.5 example; "Report on a subset of
//!   intervals" alone reads it as the first covered interval.
//! - A report is due at its anchor interval's boundary: the end when reporting backwards, the start
//!   when reporting forwards, so a forecast arrives before the window it forecasts (§7.5, §8.7,
//!   §8.8).

use crate::std_shim::Vec;

use crate::model::{ReportDescriptor, ReportIntervals, Timestamp};

use super::interval::IntervalSequence;

/// One report the VEN owes, with the window it must cover.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportDue {
    /// Which repetition of the schedule this is, counted from the event's first interval. Stable
    /// across windows and restarts, so it can key what has already been filed.
    pub sequence: u64,
    /// When the report becomes due: the boundary of the interval `startInterval` anchors on.
    /// `None` when that interval is open-ended; the VEN then reports at its discretion.
    pub due_at: Option<Timestamp>,
    /// Start of the covered range.
    pub covers_from: Timestamp,
    /// End of the covered range, if bounded.
    pub covers_to: Option<Timestamp>,
    /// The interval ids to quote, in order. Empty for `OPEN_INTERVALS` and for implied intervals,
    /// where the VEN chooses the ids.
    pub interval_ids: Vec<i32>,
}

/// Resource limits for schedule computation.
#[derive(Debug, Clone, Copy)]
pub struct ScheduleOptions {
    /// Ceiling on how many reports one computation may return; a backstop for `repeat = -1` with
    /// a very short period.
    pub max_reports: u32,
    /// Ceiling on how many intervals one report may cover, since a repeating sequence has no last
    /// interval to clamp `numIntervals` to. Defaults to
    /// [`IntervalExpander::DEFAULT_LIMIT`](super::IntervalExpander::DEFAULT_LIMIT).
    pub max_intervals: usize,
}

impl Default for ScheduleOptions {
    fn default() -> Self {
        Self {
            max_reports: 1_000,
            max_intervals: super::IntervalExpander::DEFAULT_LIMIT,
        }
    }
}

/// The reports one descriptor asks for over a window.
#[derive(Debug, Clone, PartialEq)]
pub struct ReportSchedule {
    due: Vec<ReportDue>,
    ad_hoc: bool,
    ven_chooses_intervals: bool,
}

impl ReportSchedule {
    /// Compute the reports due in `[from, to]` for one descriptor.
    ///
    /// The window bounds the result only; sequence numbers still count from the event's first
    /// interval.
    pub fn compute(
        descriptor: &ReportDescriptor,
        sequence: &IntervalSequence,
        from: Timestamp,
        to: Timestamp,
    ) -> Self {
        Self::compute_with(descriptor, sequence, from, to, ScheduleOptions::default())
    }

    /// The same, with explicit options.
    ///
    /// Infallible: every sentinel and out-of-range integer has a defined reading, and
    /// `repeat = -1` is bounded by the window and [`ScheduleOptions::max_reports`].
    pub fn compute_with(
        descriptor: &ReportDescriptor,
        sequence: &IntervalSequence,
        from: Timestamp,
        to: Timestamp,
        options: ScheduleOptions,
    ) -> Self {
        let ven_chooses =
            descriptor.report_intervals == ReportIntervals::OpenIntervals || sequence.is_implied();

        // Ad hoc (`frequency == 0`), or an event placing nothing in time: the VEN decides
        // `[UG §7.3 'report-only' event with VEN-determined intervals]`.
        if descriptor.is_ad_hoc() || sequence.is_empty() {
            return Self {
                due: Vec::new(),
                ad_hoc: true,
                ven_chooses_intervals: ven_chooses || sequence.is_empty(),
            };
        }

        let declared = sequence.declared_len() as i64;
        let bounded = !sequence.repeats();

        // `-1` means "include all intervals" — all the event *declares*, which is one repetition.
        let mut num = if descriptor.num_intervals < 0 {
            declared
        } else {
            i64::from(descriptor.num_intervals)
        };
        num = if bounded {
            num.min(declared)
        } else {
            num.min(options.max_intervals as i64)
        };
        let num = num.max(1);

        // `-1` anchors at the far end in the report's direction: last interval if historical,
        // first for a forecast.
        let anchor0 = if descriptor.start_interval < 0 {
            if descriptor.historical {
                declared - 1
            } else {
                0
            }
        } else {
            let requested = i64::from(descriptor.start_interval);
            if bounded {
                requested.min(declared - 1)
            } else {
                requested
            }
        }
        .max(0);

        // `-1` means "the same as numIntervals", giving back-to-back batches.
        let step = if descriptor.frequency < 0 {
            num
        } else {
            i64::from(descriptor.frequency)
        }
        .max(1);

        // `repeat = -1` repeats until the event ends; the window and `max_reports` bound it.
        let repeat = if descriptor.repeats_forever() {
            u64::MAX
        } else {
            descriptor.repeat.max(0) as u64
        };

        // Jump to the first repetition that can reach the window instead of walking there.
        let first_k = Self::first_k_reaching(sequence, anchor0, step, from);

        let mut due = Vec::new();
        let mut k = first_k;
        while k < repeat && due.len() < options.max_reports as usize {
            let anchor = anchor0.saturating_add((k as i64).saturating_mul(step));

            let (first, last) = if descriptor.historical {
                (anchor.saturating_sub(num).saturating_add(1), anchor)
            } else {
                (anchor, anchor.saturating_add(num).saturating_sub(1))
            };
            let first = first.max(0);
            if bounded && first >= declared {
                break;
            }
            let last = if bounded {
                last.min(declared - 1)
            } else {
                last
            };
            if last < first {
                k += 1;
                continue;
            }

            let Some(covered) = Self::collect(sequence, first, last) else {
                // The anchor is past the event's end, and later anchors (almost always) are too.
                break;
            };
            let (covers_from, covers_to, ids) = covered;

            // Due at the anchor's end when historical, its start when forecasting.
            let due_at = if descriptor.historical {
                covers_to
            } else {
                Some(covers_from)
            };

            if due_at.is_some_and(|t| t > to) {
                break;
            }
            if due_at.is_none_or(|t| t >= from) {
                due.push(ReportDue {
                    sequence: k,
                    due_at,
                    covers_from,
                    covers_to,
                    interval_ids: if ven_chooses { Vec::new() } else { ids },
                });
            }
            k += 1;
        }

        Self {
            due,
            ad_hoc: false,
            ven_chooses_intervals: ven_chooses,
        }
    }

    /// The covered range: its start, its end, and the interval ids in order.
    ///
    /// `None` once an index is past the event's own end.
    fn collect(
        sequence: &IntervalSequence,
        first: i64,
        last: i64,
    ) -> Option<(Timestamp, Option<Timestamp>, Vec<i32>)> {
        let start = sequence.get(u64::try_from(first).ok()?).ok()??;
        let mut ids = Vec::with_capacity((last - first + 1).max(1) as usize);
        ids.push(start.id);
        let mut end = start.end;
        for index in (first + 1)..=last {
            let Some(interval) = sequence.get(u64::try_from(index).ok()?).ok()? else {
                // The event ended mid-range; cover what exists.
                break;
            };
            ids.push(interval.id);
            end = interval.end;
        }
        Some((start.start, end, ids))
    }

    /// The first `k` whose anchor can fall at or after `from`.
    ///
    /// Computed arithmetically from the repetition reaching `from`, with one repetition of slack
    /// because declared intervals need not be in time order.
    fn first_k_reaching(
        sequence: &IntervalSequence,
        anchor0: i64,
        step: i64,
        from: Timestamp,
    ) -> u64 {
        let (Some(period), len) = (sequence.period(), sequence.declared_len() as i64) else {
            return 0;
        };
        if period <= 0 || len <= 0 {
            return 0;
        }
        let delta = from.as_nanosecond() - sequence.start().as_nanosecond();
        if delta <= 0 {
            return 0;
        }
        let occurrence = (delta / period).saturating_sub(1).max(0);
        let Ok(occurrence) = i64::try_from(occurrence) else {
            return 0;
        };
        let index = occurrence.saturating_mul(len);
        let ahead = index.saturating_sub(anchor0);
        if ahead <= 0 {
            return 0;
        }
        // Round up: the first k whose anchor is at or past `index`.
        (ahead as u64).div_ceil(step as u64)
    }

    /// The scheduled reports, in sequence order.
    pub fn due(&self) -> &[ReportDue] {
        &self.due
    }

    /// Whether the VEN decides when to report.
    pub fn is_ad_hoc(&self) -> bool {
        self.ad_hoc
    }

    /// Whether the VEN supplies its own intervals rather than the event's.
    pub fn ven_chooses_intervals(&self) -> bool {
        self.ven_chooses_intervals
    }

    /// The next report due strictly after an instant.
    pub fn next_after(&self, at: Timestamp) -> Option<&ReportDue> {
        self.due
            .iter()
            .filter(|d| d.due_at.is_some_and(|t| t > at))
            .min_by_key(|d| d.due_at)
    }

    /// Reports that became due at or before an instant, for catching up after downtime.
    /// `skip_stale` keeps only the most recent.
    pub fn overdue(&self, at: Timestamp, skip_stale: bool) -> Vec<&ReportDue> {
        let mut overdue: Vec<&ReportDue> = self
            .due
            .iter()
            .filter(|d| d.due_at.is_some_and(|t| t <= at))
            .collect();
        if skip_stale {
            overdue = overdue.into_iter().next_back().into_iter().collect();
        }
        overdue
    }
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

/// Why a set of per-resource series could not be summed into one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AggregateError {
    /// A non-numeric payload (e.g. `DATA_QUALITY` `[UG §7.8]`) whose resources reported different
    /// values, so there is no consistent aggregate.
    #[error(
        "an aggregate report cannot combine {payload_type}: it carries values addition is not \
         defined on [UG §7.7], and the resources do not all report the same ones. Aggregate this \
         payload in the meter and return a single AGGREGATED_REPORT series"
    )]
    NotSummable {
        /// The payload type that could not be combined.
        payload_type: crate::std_shim::String,
    },
    /// Two resources reported a different number of values for one payload type.
    #[error(
        "an aggregate report cannot sum {payload_type}: one resource reported {expected} value(s) \
         for interval {interval} and another {found}, so there is no correspondence to sum along"
    )]
    Ragged {
        /// The payload type whose series disagree.
        payload_type: crate::std_shim::String,
        /// The interval the disagreement is in.
        interval: i32,
        /// How many values the first resource gave.
        expected: usize,
        /// How many the next one gave.
        found: usize,
    },
}

/// Sum per-resource series into the single series an aggregate report carries.
///
/// The result is one series named `AGGREGATED_REPORT`, even for a single resource `[UG §7.7]`.
/// Values are summed exactly, position-wise per `(interval id, payload type)`; intervals are matched
/// by id and take their timing from the first resource reporting them. Non-numeric payloads pass
/// through when every resource agrees. A single series already named `AGGREGATED_REPORT` is
/// returned unchanged.
///
/// # Errors
///
/// [`AggregateError::NotSummable`] when non-numeric values disagree, [`AggregateError::Ragged`]
/// when resources report different value counts for one payload.
pub fn aggregate(
    resources: Vec<crate::model::ReportResource>,
) -> Result<Vec<crate::model::ReportResource>, AggregateError> {
    use crate::model::{Interval, ResourceName, Value, ValuesMap};
    use crate::std_shim::{BTreeMap, Vec, vec};

    if resources.len() <= 1
        && resources
            .first()
            .is_none_or(|r| r.resource_name.is_aggregated())
    {
        return Ok(resources);
    }

    // Interval id → payload type → each resource's values, in first-seen order. Combined only once
    // all are collected, since summability depends on every resource's values.
    type Series = Vec<(crate::model::PayloadType, Vec<Vec<Value>>)>;
    let mut collected: BTreeMap<i32, Series> = BTreeMap::new();
    let mut periods: BTreeMap<i32, Option<crate::model::IntervalPeriod>> = BTreeMap::new();
    let mut outer_period = None;

    for resource in &resources {
        if outer_period.is_none() {
            outer_period = resource.interval_period.clone();
        }
        for interval in &resource.intervals {
            periods
                .entry(interval.id)
                .or_insert_with(|| interval.interval_period.clone());
            let series = collected.entry(interval.id).or_default();
            for payload in &interval.payloads {
                match series.iter_mut().find(|(t, _)| *t == payload.value_type) {
                    Some((_, reported)) => reported.push(payload.values.clone()),
                    None => series.push((payload.value_type.clone(), vec![payload.values.clone()])),
                }
            }
        }
    }

    let mut intervals: Vec<Interval> = Vec::with_capacity(collected.len());
    for (id, series) in collected {
        let mut payloads = Vec::with_capacity(series.len());
        for (value_type, reported) in series {
            payloads.push(ValuesMap {
                values: combine(&value_type, id, &reported)?,
                value_type,
            });
        }
        intervals.push(Interval {
            id,
            interval_period: periods.get(&id).cloned().flatten(),
            payloads,
        });
    }

    Ok(vec![crate::model::ReportResource {
        resource_name: ResourceName::new(ResourceName::AGGREGATED)
            .expect("the reserved aggregate name is a legal resource name"),
        interval_period: outer_period,
        intervals,
    }])
}

/// Combine what every resource reported for one payload type in one interval.
///
/// Summed when every value is a number `[UG §7.7]`; otherwise carried through if all resources
/// agree (e.g. `DATA_QUALITY` `[UG §7.8]`), and refused if not.
fn combine(
    payload_type: &crate::model::PayloadType,
    interval: i32,
    reported: &[crate::std_shim::Vec<crate::model::Value>],
) -> Result<crate::std_shim::Vec<crate::model::Value>, AggregateError> {
    use crate::model::Value;
    use crate::std_shim::{ToString, Vec};

    let Some(first) = reported.first() else {
        return Ok(Vec::new());
    };
    let summable = reported
        .iter()
        .all(|values| values.iter().all(|v| v.as_decimal().is_some()));

    if !summable {
        return if reported.iter().all(|values| values == first) {
            Ok(first.clone())
        } else {
            Err(AggregateError::NotSummable {
                payload_type: payload_type.as_str().to_string(),
            })
        };
    }

    let mut total: Vec<Value> = first
        .iter()
        .map(|v| Value::Number(v.as_decimal().expect("checked summable")))
        .collect();
    for values in &reported[1..] {
        if values.len() != total.len() {
            return Err(AggregateError::Ragged {
                payload_type: payload_type.as_str().to_string(),
                interval,
                expected: total.len(),
                found: values.len(),
            });
        }
        for (slot, addend) in total.iter_mut().zip(values) {
            let (Value::Number(a), Some(b)) = (&slot, addend.as_decimal()) else {
                unreachable!("every value was checked to be a number");
            };
            *slot = Value::Number(a + b);
        }
    }
    Ok(total)
}

// ---------------------------------------------------------------------------
// Reporting by exception
// ---------------------------------------------------------------------------

/// When a conditioned descriptor wants a report: on a large enough change, and, when its
/// `frequency` is above zero, at the latest every `frequency` intervals `[CL API-13]`.
///
/// Pure: the VEN keeps one [`ExceptionState`] per resource and calls [`Exceptions::decide`] with
/// each new reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exceptions {
    /// The triggers.
    pub conditions: crate::model::Conditions,
    /// The longest gap between reports, in seconds: `frequency × interval period`. `None` when the
    /// descriptor is purely by exception (`frequency` 0) or the period is unknown.
    pub heartbeat_secs: Option<i64>,
}

/// What a resource last reported, which every condition is measured from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptionState {
    /// The reported value.
    pub value: rust_decimal::Decimal,
    /// When it was reported.
    pub at: Timestamp,
}

/// Why a report is due.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Nothing has been reported yet, so there is no baseline to measure a change from.
    First,
    /// A condition was exceeded.
    Condition,
    /// The heartbeat came round with no condition met.
    Heartbeat,
}

/// What [`Exceptions::decide`] says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// File a report.
    Report(Reason),
    /// Nothing to report.
    Hold,
}

impl Exceptions {
    /// The rule for a descriptor, or `None` when it has no conditions. `period_secs` is the
    /// event's interval period, used for the heartbeat when `frequency > 0`.
    ///
    /// # Errors
    ///
    /// Whatever [`ReportDescriptor::conditions`] refuses.
    pub fn for_descriptor(
        descriptor: &ReportDescriptor,
        period_secs: Option<i64>,
    ) -> Result<Option<Self>, crate::model::ConditionError> {
        let Some(conditions) = descriptor.conditions()? else {
            return Ok(None);
        };
        let heartbeat_secs = (descriptor.frequency > 0)
            .then_some(period_secs)
            .flatten()
            .filter(|secs| *secs > 0)
            .and_then(|secs| secs.checked_mul(i64::from(descriptor.frequency)));
        Ok(Some(Self {
            conditions,
            heartbeat_secs,
        }))
    }

    /// Whether `reading`, taken at `at`, is to be reported, given what was `last` reported.
    ///
    /// - With nothing reported yet: report, as the baseline.
    /// - `DELTA_ABSOLUTE`: report when `|reading − last|` strictly exceeds the threshold.
    /// - `DELTA_RELATIVE`: report when `|reading − last| / |last|` exceeds it; from zero, any
    ///   change reports.
    /// - Otherwise, report when the heartbeat has elapsed since `last`.
    pub fn decide(
        &self,
        last: Option<&ExceptionState>,
        reading: rust_decimal::Decimal,
        at: Timestamp,
    ) -> Decision {
        let Some(last) = last else {
            return Decision::Report(Reason::First);
        };
        let change = (reading - last.value).abs();
        let absolute = self.conditions.absolute.is_some_and(|t| change > t);
        let relative = self.conditions.relative.is_some_and(|t| {
            if last.value.is_zero() {
                !change.is_zero()
            } else {
                change / last.value.abs() > t
            }
        });
        if absolute || relative {
            return Decision::Report(Reason::Condition);
        }
        let heartbeat = self
            .heartbeat_secs
            .is_some_and(|secs| at.as_second() - last.at.as_second() >= secs);
        if heartbeat {
            Decision::Report(Reason::Heartbeat)
        } else {
            Decision::Hold
        }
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

    // -- aggregation -------------------------------------------------------

    fn series(name: &str, readings: &[(i32, &str, &[&str])]) -> crate::model::ReportResource {
        use crate::model::{Interval, ReportResource, Value, ValuesMap};
        ReportResource {
            resource_name: name.parse().unwrap(),
            interval_period: None,
            intervals: readings
                .iter()
                .map(|(id, payload, values)| Interval {
                    id: *id,
                    interval_period: None,
                    payloads: vec![ValuesMap::new(
                        payload.parse().unwrap(),
                        values
                            .iter()
                            .map(|v| Value::Number(v.parse().unwrap()))
                            .collect(),
                    )],
                })
                .collect(),
        }
    }

    fn summed(resource: &crate::model::ReportResource, id: i32) -> Vec<String> {
        resource
            .intervals
            .iter()
            .find(|i| i.id == id)
            .expect("interval")
            .payloads[0]
            .values
            .iter()
            .map(|v| v.as_decimal().expect("a number").to_string())
            .collect()
    }

    #[test]
    fn aggregation_sums_the_resources_interval_by_interval() {
        // `[UG §7.7]`: summed, matched by interval id.
        let out = aggregate(vec![
            series("meter-a", &[(0, "USAGE", &["1.5"]), (1, "USAGE", &["2.0"])]),
            series(
                "meter-b",
                &[(0, "USAGE", &["0.25"]), (1, "USAGE", &["4.0"])],
            ),
        ])
        .expect("two well-formed series sum");

        assert_eq!(out.len(), 1, "an aggregate report carries one series");
        assert!(
            out[0].resource_name.is_aggregated(),
            "the reserved name is the only thing that tells a VTN this is an aggregate, and it \
             came back as {:?}",
            out[0].resource_name
        );
        assert_eq!(summed(&out[0], 0), ["1.75"]);
        assert_eq!(summed(&out[0], 1), ["6.0"]);
    }

    #[test]
    fn aggregation_is_exact() {
        // Decimal arithmetic: 1000 × 0.1 is exactly 100.
        let out = aggregate(
            (0..1_000)
                .map(|n| series(&format!("m{n}"), &[(0, "USAGE", &["0.1"])]))
                .collect(),
        )
        .expect("a thousand series sum");
        assert_eq!(summed(&out[0], 0), ["100.0"]);
    }

    #[test]
    fn a_multi_value_payload_sums_position_by_position() {
        let out = aggregate(vec![
            series("a", &[(0, "USAGE", &["1", "2", "3"])]),
            series("b", &[(0, "USAGE", &["10", "20", "30"])]),
        ])
        .expect("equal-length series sum");
        assert_eq!(summed(&out[0], 0), ["11", "22", "33"]);
    }

    #[test]
    fn a_meter_that_has_already_aggregated_is_left_alone() {
        let mine = vec![series("AGGREGATED_REPORT", &[(0, "USAGE", &["7"])])];
        assert_eq!(aggregate(mine.clone()).unwrap(), mine);
    }

    #[test]
    fn one_ordinary_resource_is_still_named_as_an_aggregate() {
        // Otherwise a VTN cannot tell an aggregate from a lone resource.
        let out = aggregate(vec![series("only-meter", &[(0, "USAGE", &["3"])])]).unwrap();
        assert!(out[0].resource_name.is_aggregated());
        assert_eq!(summed(&out[0], 0), ["3"]);
    }

    #[test]
    fn a_payload_with_no_sum_is_carried_through_when_every_resource_agrees() {
        // `[UG §7.8]`: `DATA_QUALITY` sits beside the quantity it characterises.
        use crate::model::{Interval, ReportResource, Value, ValuesMap};
        let with_quality = |name: &str, usage: &str, quality: &str| ReportResource {
            resource_name: name.parse().unwrap(),
            interval_period: None,
            intervals: vec![Interval::new(
                0,
                vec![
                    ValuesMap::single(
                        "USAGE".parse().unwrap(),
                        Value::Number(usage.parse().unwrap()),
                    ),
                    ValuesMap::single(
                        "DATA_QUALITY".parse().unwrap(),
                        Value::String(quality.into()),
                    ),
                ],
            )],
        };

        let out = aggregate(vec![
            with_quality("a", "0.012", "MISSING"),
            with_quality("b", "0.008", "MISSING"),
        ])
        .expect("a quantity and a characterisation aggregate together");
        let payloads = &out[0].intervals[0].payloads;
        assert_eq!(payloads[0].value_type.as_str(), "USAGE");
        assert_eq!(
            payloads[0].values[0].as_decimal().unwrap().to_string(),
            "0.020"
        );
        assert_eq!(payloads[1].value_type.as_str(), "DATA_QUALITY");
        assert_eq!(payloads[1].values, vec![Value::String("MISSING".into())]);

        // Disagreement is refused.
        assert!(matches!(
            aggregate(vec![
                with_quality("a", "0.012", "MISSING"),
                with_quality("b", "0.008", "OK"),
            ]),
            Err(AggregateError::NotSummable { .. })
        ));
    }

    #[test]
    fn what_cannot_be_summed_is_refused_rather_than_guessed_at() {
        use crate::model::{Interval, ReportResource, Value, ValuesMap};
        let text = |name: &str, state: &str| ReportResource {
            resource_name: name.parse().unwrap(),
            interval_period: None,
            intervals: vec![Interval::new(
                0,
                vec![ValuesMap::new(
                    "OPERATING_STATE".parse().unwrap(),
                    vec![Value::String(state.into())],
                )],
            )],
        };
        assert!(matches!(
            aggregate(vec![text("a", "NORMAL"), text("b", "CURTAILED")]),
            Err(AggregateError::NotSummable { .. })
        ));

        // Series of different lengths cannot be summed.
        let ragged = aggregate(vec![
            series("a", &[(0, "USAGE", &["1", "2"])]),
            series("b", &[(0, "USAGE", &["1"])]),
        ]);
        assert!(matches!(ragged, Err(AggregateError::Ragged { .. })));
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
        assert_eq!(d.interval_ids, vec![0, 1, 2, 3]);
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
        assert_eq!(d.interval_ids, vec![0, 1, 2, 3]);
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
        assert_eq!(d.interval_ids, vec![0, 1, 2, 3]);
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
        assert_eq!(s.due()[0].interval_ids, vec![0, 1]);
        assert_eq!(s.due()[0].due_at, Some(ts("2026-01-01T02:00:00Z")));
        assert_eq!(s.due()[1].interval_ids, vec![2, 3]);
        assert_eq!(s.due()[2].interval_ids, vec![4, 5]);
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
        assert_eq!(s.due()[0].interval_ids, vec![0, 1, 2]);
        assert_eq!(s.due()[1].interval_ids, vec![1, 2, 3]);
        assert_eq!(s.due()[2].interval_ids, vec![2, 3, 4]);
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
        assert_eq!(s.due()[0].interval_ids, vec![0, 1]);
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
        assert!(sequence.is_empty());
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
        assert!(s.due()[0].interval_ids.is_empty());
    }

    #[test]
    fn catch_up_after_downtime_can_skip_stale_windows() {
        let mut rd = descriptor();
        rd.start_interval = 0;
        rd.num_intervals = 1;
        rd.frequency = 1;
        rd.repeat = 6;
        let s = schedule(&rd, &hourly(6));
        let now = ts("2026-01-01T04:30:00Z");
        assert_eq!(s.overdue(now, false).len(), 4);
        let latest = s.overdue(now, true);
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0].interval_ids, vec![3]);
        assert_eq!(
            s.next_after(now).unwrap().due_at,
            Some(ts("2026-01-01T05:00:00Z"))
        );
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
            assert!(d.interval_ids.iter().all(|id| *id < 5));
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
        assert!(s.due()[0].interval_ids.is_empty());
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
        assert_eq!(sequence.lifespan_end(), Some(ts("2026-01-01T03:00:00Z")));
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
        assert_eq!(s.due()[0].interval_ids.len(), 100);
    }

    fn exceptions(conditions: &str, frequency: i32) -> Exceptions {
        let descriptor: ReportDescriptor = serde_json::from_str(&format!(
            r#"{{"payloadType":"USAGE","readingType":"DIRECT_READ","frequency":{frequency},
                "conditions":{conditions}}}"#
        ))
        .unwrap();
        Exceptions::for_descriptor(&descriptor, Some(15 * 60))
            .unwrap()
            .unwrap()
    }

    fn dec(s: &str) -> rust_decimal::Decimal {
        s.parse().unwrap()
    }

    #[test]
    fn a_relative_threshold_is_measured_from_the_last_reported_value() {
        // 5 %: 4 % holds and 6 % reports.
        let rule = exceptions(r#"[{"type":"DELTA_RELATIVE","values":[0.05]}]"#, 0);
        let t0 = ts("2026-02-11T00:00:00Z");
        assert_eq!(
            rule.decide(None, dec("100"), t0),
            Decision::Report(Reason::First)
        );
        let last = ExceptionState {
            value: dec("100"),
            at: t0,
        };
        assert_eq!(rule.decide(Some(&last), dec("104"), t0), Decision::Hold);
        assert_eq!(rule.decide(Some(&last), dec("96"), t0), Decision::Hold);
        assert_eq!(
            rule.decide(Some(&last), dec("106"), t0),
            Decision::Report(Reason::Condition)
        );
        // "Exceeds" is strict.
        assert_eq!(rule.decide(Some(&last), dec("105"), t0), Decision::Hold);
        // From zero, any change is a change.
        let zero = ExceptionState {
            value: dec("0"),
            at: t0,
        };
        assert_eq!(
            rule.decide(Some(&zero), dec("0.001"), t0),
            Decision::Report(Reason::Condition)
        );
        assert_eq!(rule.decide(Some(&zero), dec("0"), t0), Decision::Hold);
        // No heartbeat with frequency 0, however long it has been.
        assert_eq!(
            rule.decide(Some(&last), dec("100"), ts("2027-02-11T00:00:00Z")),
            Decision::Hold
        );
    }

    #[test]
    fn with_a_frequency_the_heartbeat_comes_after_that_many_intervals() {
        // Frequency 4 over PT15M is an hour.
        let rule = exceptions(
            r#"[{"type":"DELTA_ABSOLUTE","values":[10]},{"type":"DELTA_RELATIVE","values":[0.05]}]"#,
            4,
        );
        assert_eq!(rule.heartbeat_secs, Some(3600));
        let last = ExceptionState {
            value: dec("100"),
            at: ts("2026-02-11T00:00:00Z"),
        };
        assert_eq!(
            rule.decide(Some(&last), dec("101"), ts("2026-02-11T00:45:00Z")),
            Decision::Hold
        );
        assert_eq!(
            rule.decide(Some(&last), dec("101"), ts("2026-02-11T01:00:00Z")),
            Decision::Report(Reason::Heartbeat)
        );
        // The absolute threshold alone can trigger.
        let big = ExceptionState {
            value: dec("1000"),
            at: last.at,
        };
        assert_eq!(
            rule.decide(Some(&big), dec("1011"), last.at),
            Decision::Report(Reason::Condition)
        );
    }

    /// A seeded week of 15-minute readings files exactly the reports an independent count implies,
    /// deterministically.
    #[test]
    fn a_simulated_week_reports_exactly_what_the_thresholds_imply() {
        fn walk(seed: u64) -> Vec<rust_decimal::Decimal> {
            // xorshift: deterministic and dependency-free.
            let mut x = seed;
            let mut value = rust_decimal::Decimal::from(1000);
            (0..7 * 96)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    // A step of −40..=+40 in tenths.
                    let step = i64::try_from(x % 801).unwrap() - 400;
                    value += rust_decimal::Decimal::new(step, 1);
                    value
                })
                .collect()
        }
        fn run(seed: u64) -> Vec<(usize, Reason)> {
            let rule = exceptions(r#"[{"type":"DELTA_RELATIVE","values":[0.05]}]"#, 8);
            let start = ts("2026-02-09T00:00:00Z");
            let mut last: Option<ExceptionState> = None;
            let mut filed = Vec::new();
            for (i, reading) in walk(seed).into_iter().enumerate() {
                let at = start
                    .checked_add_seconds(i64::try_from(i).unwrap() * 900)
                    .unwrap();
                if let Decision::Report(why) = rule.decide(last.as_ref(), reading, at) {
                    filed.push((i, why));
                    last = Some(ExceptionState { value: reading, at });
                }
            }
            filed
        }
        let filed = run(0x5eed);
        assert_eq!(
            filed,
            run(0x5eed),
            "the same seed must give the same reports"
        );

        // Independent count with the rule written out by hand.
        let readings = walk(0x5eed);
        let (mut expected, mut base, mut since) = (vec![(0, Reason::First)], readings[0], 0usize);
        for (i, r) in readings.iter().enumerate().skip(1) {
            let changed = (*r - base).abs() / base.abs() > dec("0.05");
            if changed || i - since >= 8 {
                expected.push((
                    i,
                    if changed {
                        Reason::Condition
                    } else {
                        Reason::Heartbeat
                    },
                ));
                base = *r;
                since = i;
            }
        }
        assert_eq!(filed, expected);
        assert!(
            filed.iter().any(|(_, r)| *r == Reason::Condition),
            "the walk should trigger"
        );
        assert!(
            filed.len() < readings.len() / 4,
            "by exception, not every interval"
        );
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
}
