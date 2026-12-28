//! Summing per-resource series into the one an aggregate report carries `[UG §7.7]`.

use crate::model::{
    Duration, Interval, IntervalPeriod, PayloadType, ReportResource, ResourceName, StartTime,
    Timestamp, Value, ValuesMap,
};
use crate::std_shim::{BTreeMap, String, ToString, Vec, vec};

use super::interval::ExpandError;
use super::layout::{Window, layout};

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
        payload_type: String,
    },
    /// Two resources reported a different number of values for one payload type.
    #[error(
        "an aggregate report cannot sum {payload_type}: one resource reported {expected} value(s) \
         for interval {interval} and another {found}, so there is no correspondence to sum along"
    )]
    Ragged {
        /// The payload type whose series disagree.
        payload_type: String,
        /// The interval the disagreement is in.
        interval: i32,
        /// How many values the first resource gave.
        expected: usize,
        /// How many the next one gave.
        found: usize,
    },
    /// A sum left the range of a decimal.
    #[error("the sum of {payload_type} for interval {interval} is too large for a decimal")]
    Overflow {
        /// The payload type.
        payload_type: String,
        /// The interval.
        interval: i32,
    },
    /// Two resources give one interval different times.
    #[error("the resources disagree about when interval {interval} is")]
    Timing {
        /// The interval.
        interval: i32,
    },
    /// The resources report different intervals, and this one's time cannot be written on its own:
    /// it counts from "now", or no resource states it while others state theirs.
    #[error(
        "the resources report different intervals, and the time of interval {interval} is not absolute"
    )]
    Unplaced {
        /// The interval.
        interval: i32,
    },
    /// A resource's own timing cannot be resolved.
    #[error("resource {resource}: {error}")]
    Placement {
        /// The resource's name.
        resource: String,
        /// What is wrong with it.
        error: ExpandError,
    },
}

/// Sum per-resource series into the single series an aggregate report carries.
///
/// The result is one series named `AGGREGATED_REPORT`, even for a single resource `[UG §7.7]`.
/// Values are summed exactly and position by position. Intervals correspond by id, and by order
/// where a resource repeats an id; they keep the order in which they were first given. Payloads
/// that are not numbers pass through when every resource agrees. A series already named
/// `AGGREGATED_REPORT` is returned unchanged when it is the only one.
///
/// # Errors
///
/// Whatever cannot be combined without a guess: see [`AggregateError`].
pub fn aggregate(
    mut resources: Vec<ReportResource>,
) -> Result<Vec<ReportResource>, AggregateError> {
    if let [only] = resources.as_mut_slice() {
        only.resource_name = aggregated();
        return Ok(resources);
    }
    if resources.is_empty() {
        return Ok(resources);
    }
    let mut sums = Sums::default();
    for resource in &resources {
        sums.add(resource)?;
    }
    let base = resources
        .iter()
        .find(|r| states_time(r))
        .unwrap_or(&resources[0]);
    Ok(vec![sums.into_resource(base)?])
}

fn aggregated() -> ResourceName {
    ResourceName::new(ResourceName::AGGREGATED)
        .expect("the reserved aggregate name is a legal resource name")
}

fn states_time(resource: &ReportResource) -> bool {
    resource.interval_period.is_some()
        || resource
            .intervals
            .iter()
            .any(|i| i.interval_period.is_some())
}

/// What the resources report, interval by interval.
#[derive(Default)]
struct Sums<'a> {
    slots: Vec<Slot<'a>>,
    /// Position in `slots` of the n-th interval with an id.
    by_id: BTreeMap<(i32, usize), usize>,
}

struct Slot<'a> {
    id: i32,
    /// When it is, if a resource says so.
    window: Option<Window>,
    /// By payload type, and by order where an interval repeats a type.
    series: Vec<(&'a PayloadType, usize, Vec<&'a [Value]>)>,
}

impl<'a> Sums<'a> {
    fn add(&mut self, resource: &'a ReportResource) -> Result<(), AggregateError> {
        let mut seen: BTreeMap<i32, usize> = BTreeMap::new();
        for (interval, window) in resource.intervals.iter().zip(windows(resource)?) {
            let nth = seen.entry(interval.id).or_default();
            let slots = &mut self.slots;
            let position = *self.by_id.entry((interval.id, *nth)).or_insert_with(|| {
                slots.push(Slot {
                    id: interval.id,
                    window: None,
                    series: Vec::new(),
                });
                slots.len() - 1
            });
            *nth += 1;
            self.slots[position].add(interval, window)?;
        }
        Ok(())
    }

    /// `base` lends its own way of stating time, if it lists the same intervals.
    fn into_resource(self, base: &ReportResource) -> Result<ReportResource, AggregateError> {
        let ids = self.slots.iter().map(|s| s.id);
        let is_base = ids.eq(base.intervals.iter().map(|i| i.id));
        let is_untimed = self.slots.iter().all(|s| s.window.is_none());
        let mut intervals = Vec::with_capacity(self.slots.len());
        for (index, slot) in self.slots.iter().enumerate() {
            let interval_period = if is_base {
                base.intervals[index].interval_period.clone()
            } else if is_untimed {
                None
            } else {
                Some(slot.period()?)
            };
            intervals.push(Interval {
                id: slot.id,
                interval_period,
                payloads: slot.sum()?,
            });
        }
        Ok(ReportResource {
            resource_name: aggregated(),
            interval_period: base.interval_period.clone().filter(|_| is_base),
            intervals,
        })
    }
}

/// When each interval is, "now" being `Timestamp::MIN` so that it equals only itself.
fn windows(resource: &ReportResource) -> Result<Vec<Option<Window>>, AggregateError> {
    if !states_time(resource) {
        return Ok(vec![None; resource.intervals.len()]);
    }
    let period = resource.interval_period.as_ref();
    let placed = layout(NOW, period, &resource.intervals, |_, _| Ok(UNSTATED));
    let placed = placed.map_err(|error| AggregateError::Placement {
        resource: resource.resource_name.to_string(),
        error,
    })?;
    Ok(placed
        .iter()
        .map(|p| Some((p.starts, p.ends)).filter(|w| w.0 != UNSTATED.0))
        .collect())
}

const NOW: Timestamp = Timestamp::MIN;
/// The place of an interval with an id and no time.
const UNSTATED: Window = (Timestamp::MAX, None);

impl<'a> Slot<'a> {
    fn add(
        &mut self,
        interval: &'a Interval,
        window: Option<Window>,
    ) -> Result<(), AggregateError> {
        if let (Some(known), Some(stated)) = (self.window, window)
            && known != stated
        {
            return Err(AggregateError::Timing { interval: self.id });
        }
        self.window = self.window.or(window);
        for (position, payload) in interval.payloads.iter().enumerate() {
            let same = |p: &&ValuesMap| p.value_type == payload.value_type;
            let nth = interval.payloads[..position].iter().filter(same).count();
            let known = self
                .series
                .iter_mut()
                .find(|(t, n, _)| **t == payload.value_type && *n == nth);
            match known {
                Some((_, _, reported)) => reported.push(&payload.values),
                None => {
                    let reported = vec![payload.values.as_slice()];
                    self.series.push((&payload.value_type, nth, reported));
                }
            }
        }
        Ok(())
    }

    fn sum(&self) -> Result<Vec<ValuesMap>, AggregateError> {
        self.series
            .iter()
            .map(|(payload_type, _, reported)| {
                Ok(ValuesMap {
                    value_type: (*payload_type).clone(),
                    values: combine(payload_type, self.id, reported)?,
                })
            })
            .collect()
    }

    /// The slot's time on its own terms.
    fn period(&self) -> Result<IntervalPeriod, AggregateError> {
        let unplaced = || AggregateError::Unplaced { interval: self.id };
        let (start, end) = self.window.ok_or_else(unplaced)?;
        // What counts from "now" lies before any instant a report can state.
        let start = StartTime::At(start);
        let duration = match (&start, end) {
            (StartTime::At(at), _) if !at.has_wire_year() => return Err(unplaced()),
            (_, None) => Duration::Forever,
            (StartTime::At(at), Some(end)) => {
                Duration::from_nanos(end.as_nanosecond() - at.as_nanosecond())
                    .map_err(|_| unplaced())?
            }
            (StartTime::Now, _) => return Err(unplaced()),
        };
        Ok(IntervalPeriod::new(start, duration))
    }
}

/// Combine what every resource reported for one payload type in one interval.
///
/// Summed when every value is a number `[UG §7.7]`; otherwise carried through if all resources
/// agree (e.g. `DATA_QUALITY` `[UG §7.8]`), and refused if not.
fn combine(
    payload_type: &PayloadType,
    interval: i32,
    reported: &[&[Value]],
) -> Result<Vec<Value>, AggregateError> {
    let name = || payload_type.as_str().to_string();
    let Some((first, rest)) = reported.split_first() else {
        return Ok(Vec::new());
    };
    let numbers = |values: &[Value]| values.iter().map(Value::as_decimal).collect();
    let Some(mut total): Option<Vec<_>> = numbers(first) else {
        return agreed(first, rest).ok_or_else(|| AggregateError::NotSummable {
            payload_type: name(),
        });
    };
    for values in rest {
        let Some(addends): Option<Vec<_>> = numbers(values) else {
            return Err(AggregateError::NotSummable {
                payload_type: name(),
            });
        };
        if addends.len() != total.len() {
            return Err(AggregateError::Ragged {
                payload_type: name(),
                interval,
                expected: total.len(),
                found: addends.len(),
            });
        }
        for (sum, addend) in total.iter_mut().zip(addends) {
            *sum = sum
                .checked_add(addend)
                .ok_or_else(|| AggregateError::Overflow {
                    payload_type: name(),
                    interval,
                })?;
        }
    }
    Ok(total.into_iter().map(Value::Number).collect())
}

fn agreed(first: &[Value], rest: &[&[Value]]) -> Option<Vec<Value>> {
    rest.iter().all(|v| *v == first).then(|| first.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::std_shim::format;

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

    fn timed(name: &str, start: &str, ids: &[i32]) -> ReportResource {
        let readings: Vec<_> = ids.iter().map(|id| (*id, "USAGE", &["1"][..])).collect();
        let mut resource = series(name, &readings);
        resource.interval_period = Some(IntervalPeriod::new(
            start.parse().unwrap(),
            "PT15M".parse().unwrap(),
        ));
        resource
    }

    const MIDNIGHT: &str = "2026-03-14T00:00:00Z";

    #[test]
    fn what_a_resource_reads_twice_under_one_id_stays_two_readings_in_order() {
        let read = |name| {
            series(
                name,
                &[
                    (7, "USAGE", &["1"]),
                    (7, "USAGE", &["2"]),
                    (3, "USAGE", &["4"]),
                ],
            )
        };
        let out = aggregate(vec![read("a"), read("b")]).unwrap();
        let rows: Vec<_> = out[0]
            .intervals
            .iter()
            .map(|i| (i.id, i.payloads[0].values[0].to_string()))
            .collect();
        let expected = [(7, "2"), (7, "4"), (3, "8")].map(|(id, v)| (id, v.to_string()));
        assert_eq!(rows, expected);
    }

    #[test]
    fn resources_that_disagree_about_time_are_refused() {
        let out = aggregate(vec![
            timed("a", MIDNIGHT, &[0, 1]),
            timed("b", "2026-03-14T01:00:00Z", &[0, 1]),
        ]);
        assert_eq!(out, Err(AggregateError::Timing { interval: 0 }));

        // Said differently, but the same time.
        let mut spelled = timed("b", MIDNIGHT, &[0, 1]);
        spelled.interval_period.as_mut().unwrap().duration = Some("PT900S".parse().unwrap());
        let out = aggregate(vec![timed("a", MIDNIGHT, &[0, 1]), spelled]).unwrap();
        assert_eq!(
            out[0].interval_period,
            timed("a", MIDNIGHT, &[]).interval_period
        );
    }

    #[test]
    fn different_intervals_each_get_a_time_of_their_own() {
        let late = timed("b", "2026-03-14T00:15:00Z", &[1, 2]);
        let out = aggregate(vec![timed("a", MIDNIGHT, &[0, 1]), late]).unwrap();
        assert_eq!(out[0].interval_period, None);
        let rows: Vec<_> = out[0]
            .intervals
            .iter()
            .map(|i| {
                let period = i.interval_period.clone().unwrap();
                let value = i.payloads[0].values[0].to_string();
                (i.id, period.start.unwrap().to_string(), value)
            })
            .collect();
        let expected = [
            (0, "2026-03-14T00:00:00Z", "1"),
            (1, "2026-03-14T00:15:00Z", "2"),
            (2, "2026-03-14T00:30:00Z", "1"),
        ]
        .map(|(id, start, value)| (id, start.to_string(), value.to_string()));
        assert_eq!(rows, expected);

        let now = "0001-01-01T00:00:00Z";
        let out = aggregate(vec![timed("a", now, &[0]), timed("b", now, &[0, 1])]);
        assert_eq!(out, Err(AggregateError::Unplaced { interval: 0 }));
    }

    #[test]
    fn a_sum_out_of_range_is_refused() {
        let max = rust_decimal::Decimal::MAX.to_string();
        let read = |name| series(name, &[(0, "USAGE", &[max.as_str()])]);
        assert!(matches!(
            aggregate(vec![read("a"), read("b")]),
            Err(AggregateError::Overflow { interval: 0, .. })
        ));
    }
}
