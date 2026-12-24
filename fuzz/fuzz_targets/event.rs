//! What a VEN computes from an event a VTN sent: expansion, window and sequence.
#![no_main]

use libfuzzer_sys::fuzz_target;
use openadr::{
    core::{IntervalExpander, active_window},
    model::{EventRequest, Timestamp},
};

fuzz_target!(|event: &[u8]| {
    let Ok(event) = serde_json::from_slice::<EventRequest>(event) else {
        return;
    };
    let now: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
    let expander = IntervalExpander::at(now).with_limit(1_000);
    if let Ok(intervals) = expander.expand(&event) {
        for interval in &intervals {
            assert!(interval.end.is_none_or(|end| end >= interval.start));
        }
    }
    if let Ok(sequence) = expander.sequence(&event) {
        for index in [0, 1, u64::MAX] {
            let _ = sequence.get(index);
        }
    }
    let _ = active_window(&event, now);
});
