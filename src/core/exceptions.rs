//! Reporting by exception `[CL API-13]`.

use rust_decimal::Decimal;

use crate::model::{ConditionError, Conditions, ReportDescriptor, Timestamp};

/// When a conditioned descriptor wants a report: on a large enough change, and, when its
/// `frequency` is above zero, at the latest every `frequency` intervals `[CL API-13]`.
///
/// Pure: the VEN keeps one [`ExceptionState`] per resource and calls [`Exceptions::decide`] with
/// each new reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exceptions {
    /// The triggers.
    pub conditions: Conditions,
    /// The longest gap between reports, in seconds: `frequency × interval period`. `None` when the
    /// descriptor is purely by exception (`frequency` 0) or the period is unknown.
    pub heartbeat_secs: Option<i64>,
}

/// What a resource last reported, which every condition is measured from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExceptionState {
    /// The reported value.
    pub value: Decimal,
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
    ) -> Result<Option<Self>, ConditionError> {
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
        reading: Decimal,
        at: Timestamp,
    ) -> Decision {
        let Some(last) = last else {
            return Decision::Report(Reason::First);
        };
        // A change or a ratio too large for a decimal exceeds every threshold.
        let change = reading.checked_sub(last.value).map(|c| c.abs());
        let absolute = self
            .conditions
            .absolute
            .is_some_and(|t| change.is_none_or(|c| c > t));
        let relative = self.conditions.relative.is_some_and(|t| {
            if last.value.is_zero() {
                return change.is_none_or(|c| !c.is_zero());
            }
            change
                .and_then(|c| c.checked_div(last.value.abs()))
                .is_none_or(|ratio| ratio > t)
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
    use crate::std_shim::{Vec, format, vec};

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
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

    fn dec(s: &str) -> Decimal {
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
        fn walk(seed: u64) -> Vec<Decimal> {
            // xorshift: deterministic and dependency-free.
            let mut x = seed;
            let mut value = Decimal::from(1000);
            (0..7 * 96)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    // A step of −40..=+40 in tenths.
                    let step = i64::try_from(x % 801).unwrap() - 400;
                    value += Decimal::new(step, 1);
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
    fn a_change_too_large_for_a_decimal_exceeds_every_threshold() {
        let rule = exceptions(
            r#"[{"type":"DELTA_ABSOLUTE","values":[10]},{"type":"DELTA_RELATIVE","values":[0.05]}]"#,
            0,
        );
        let at = ts("2026-02-11T00:00:00Z");
        let tiny = Decimal::new(1, 28);
        for (last, reading) in [
            (Decimal::MIN, Decimal::MAX),
            (tiny, Decimal::MAX),
            (tiny, dec("5")),
        ] {
            let last = ExceptionState { value: last, at };
            let decision = rule.decide(Some(&last), reading, at);
            assert_eq!(decision, Decision::Report(Reason::Condition));
        }
    }
}
