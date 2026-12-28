//! What a VEN computes from an event a VTN sent: expansion, merge, report schedule, aggregation.
#![no_main]

use libfuzzer_sys::fuzz_target;
use openadr::{
    core::{Activity, IntervalExpander, ReportSchedule, StartJitter, Timeline, aggregate},
    model::{EventRequest, ObjectId, ReportResource, ResourceName, Timestamp},
};

const LIMIT: usize = 1_000;

fuzz_target!(|event: &[u8]| {
    let Ok(event) = serde_json::from_slice::<EventRequest>(event) else {
        return;
    };
    let json = serde_json::to_string(&event).expect("what was read can be written");
    assert_eq!(serde_json::from_str::<EventRequest>(&json).unwrap(), event);

    let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let horizon: Timestamp = "2026-01-03T00:00:00Z".parse().unwrap();
    let id: ObjectId = "evt-1".parse().unwrap();
    let expander = IntervalExpander::at(now)
        .with_limit(LIMIT)
        .with_jitter(StartJitter::new(7, "evt-1", now));

    if let Ok(intervals) = expander.expand(&event) {
        assert!(intervals.len() <= LIMIT);
        for interval in &intervals {
            assert!(interval.end.is_none_or(|end| end >= interval.start));
        }
    }

    let timeline = Timeline::build([(&id, &event)], &expander, now, horizon);
    let segments: Vec<_> = timeline.segments().collect();
    for pair in segments.windows(2) {
        assert!(pair[0].end.is_some_and(|end| end <= pair[1].start));
    }

    let _ = Activity::of(&event, now);
    if let Ok(sequence) = expander.sequence(&event) {
        for position in [0, 1, u64::MAX] {
            let _ = sequence.window(position);
        }
        for descriptor in event.report_descriptors.iter().flatten() {
            let schedule = ReportSchedule::compute(descriptor, &sequence, now, horizon);
            for pair in schedule.due().windows(2) {
                assert!(pair[0].sequence < pair[1].sequence);
            }
        }
    }

    // The event's own intervals, read by two meters.
    let resource = |name: &str| ReportResource {
        resource_name: ResourceName::new(name).unwrap(),
        interval_period: event.interval_period.clone(),
        intervals: event.intervals.clone().unwrap_or_default(),
    };
    if let Ok(sum) = aggregate(vec![resource("a"), resource("b")]) {
        assert_eq!(sum[0].intervals.len(), resource("a").intervals.len());
    }
});
