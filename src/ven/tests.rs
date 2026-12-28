use super::*;
use crate::model::Interval;

/// The runtime's futures must be `Send`: a real VEN spawns its loop.
///
/// A `std::sync::RwLock` guard held across an `await` would break this.
#[allow(dead_code)]
fn futures_are_send() {
    fn assert_send<T: Send>(_: T) {}
    fn check(runtime: VenRuntime) {
        assert_send(runtime.sync());
        assert_send(runtime.register());
        assert_send(runtime.submit_due_reports());
        assert_send(runtime.run(|_| {}));
        assert_send(runtime.check_clock());
    }
    let _ = check;
}

#[test]
fn timelines_are_built_per_programme() {
    use crate::model::{EventRequest, IntervalPeriod, ObjectType, StartTime, Value, ValuesMap};
    let now: Timestamp = "2026-02-11T06:00:00Z".parse().unwrap();
    let make = |id: &str, program: &str| {
        let mut content = EventRequest::new(program.parse().unwrap());
        content.interval_period = Some(IntervalPeriod::new(
            StartTime::At(now),
            "PT1H".parse().unwrap(),
        ));
        content.intervals = Some(crate::std_shim::vec![Interval::new(
            0,
            crate::std_shim::vec![ValuesMap::single(
                "PRICE".parse().unwrap(),
                Value::Integer(1)
            )],
        )]);
        Event {
            id: id.parse().unwrap(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Event,
            content,
        }
    };
    let events: BTreeMap<ObjectId, Event> = [make("evt-1", "prg-1"), make("evt-2", "prg-2")]
        .into_iter()
        .map(|e| (e.id.clone(), e))
        .collect();

    let timelines = build_timelines(
        events.values(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        now,
        StdDuration::from_secs(60),
        0,
    );
    assert_eq!(timelines.len(), 2, "one timeline per programme");
    for timeline in timelines.values() {
        assert_eq!(timeline.segments().count(), 1);
    }
}

// -- the wake-up ------------------------------------------------------

fn runtime() -> VenRuntime {
    let client = Client::<VirtualEndNode>::builder("http://vtn.test/openadr3/1.1.0")
        .unwrap()
        .bearer_token("t")
        .build()
        .unwrap();
    VenRuntime::new(client, VenConfig::new("ven-1".parse().unwrap()))
}

#[test]
fn the_next_change_is_known_to_the_nanosecond() {
    use crate::core::FixedClock;
    use crate::model::{EventRequest, IntervalPeriod, ObjectType, StartTime, Value, ValuesMap};

    // A transition at :01 seen at :00.100 is 900 ms away.
    let now: Timestamp = "2026-02-11T06:00:00Z"
        .parse::<Timestamp>()
        .unwrap()
        .checked_add(core::time::Duration::from_millis(100))
        .unwrap();
    let starts_at: Timestamp = "2026-02-11T06:00:01Z".parse().unwrap();

    let mut content = EventRequest::new("prg-1".parse().unwrap());
    content.interval_period = Some(IntervalPeriod::new(
        StartTime::At(starts_at),
        "PT1H".parse().unwrap(),
    ));
    content.intervals = Some(crate::std_shim::vec![Interval::new(
        0,
        crate::std_shim::vec![ValuesMap::single(
            "PRICE".parse().unwrap(),
            Value::Integer(1)
        )],
    )]);
    let event = Event {
        id: "evt-1".parse().unwrap(),
        created_date_time: now,
        modification_date_time: now,
        object_type: ObjectType::Event,
        content,
    };

    let ven = runtime().with_clock(Arc::new(FixedClock::new(now)));
    {
        let mut inner = ven.write();
        inner.events.insert(event.id.clone(), event);
        inner.rebuild_timelines(now, &ven.config);
    }

    assert_eq!(
        ven.next_change(now),
        Some(starts_at),
        "the transition should be the interval's start"
    );
}

/// `randomizeStart` moves the instant the VEN acts, not only the `start` it reports.
///
/// For every seed, `next_change` must agree with `active_at`, and across seeds the instants
/// must spread over the window.
#[test]
fn randomize_start_moves_the_switch_instant() {
    use crate::core::FixedClock;
    use crate::model::{EventRequest, IntervalPeriod, ObjectType, StartTime, Value, ValuesMap};

    let nominal: Timestamp = "2026-02-11T18:00:00Z".parse().unwrap();
    let now: Timestamp = "2026-02-11T17:45:00Z".parse().unwrap();
    let window = 600_i64;

    let mut content = EventRequest::new("prg-1".parse().unwrap());
    content.interval_period = Some(
        IntervalPeriod::new(StartTime::At(nominal), "PT1H".parse().unwrap())
            .with_randomize_start("PT10M".parse().unwrap()),
    );
    content.intervals = Some(crate::std_shim::vec![Interval::new(
        0,
        crate::std_shim::vec![ValuesMap::single(
            "PRICE".parse().unwrap(),
            Value::Integer(1)
        )],
    )]);
    let event = Event {
        id: "evt-1".parse().unwrap(),
        created_date_time: now,
        modification_date_time: now,
        object_type: ObjectType::Event,
        content,
    };

    let mut instants = BTreeSet::new();
    for seed in 0..64 {
        let mut config = VenConfig::new("ven-1".parse().unwrap()).with_randomization_seed(seed);
        config.poll_interval = StdDuration::from_secs(60);
        let client = Client::<VirtualEndNode>::builder("http://vtn.test/openadr3/1.1.0")
            .unwrap()
            .bearer_token("t")
            .build()
            .unwrap();
        let ven = VenRuntime::new(client, config).with_clock(Arc::new(FixedClock::new(now)));
        {
            let mut inner = ven.write();
            inner.events.insert(event.id.clone(), event.clone());
            inner.rebuild_timelines(now, &ven.config);
        }
        let switch = ven.next_change(now).expect("the event starts");
        let offset = switch.as_second() - nominal.as_second();
        assert!(
            (-window..=window).contains(&offset),
            "seed {seed}: switch {switch} is outside the window"
        );
        let before = switch.checked_sub(StdDuration::from_secs(1)).unwrap();
        assert!(
            ven.active_at(before).is_none(),
            "seed {seed}: the event is in force before its own switch instant"
        );
        let segment = ven.active_at(switch).expect("in force at the switch");
        assert_eq!(
            segment.start, switch,
            "seed {seed}: reported start ≠ switch"
        );
        assert_eq!(
            segment.end.map(|e| e.as_second() - switch.as_second()),
            Some(3600),
            "seed {seed}: the shift shortened or stretched the interval"
        );
        instants.insert(switch);
    }
    assert!(
        instants.len() > 48,
        "64 seeds switched at only {} distinct instants",
        instants.len()
    );
}

#[tokio::test]
async fn several_hints_count_as_one_and_none_is_lost() {
    let waker = runtime().waker();
    for _ in 0..5 {
        waker.wake();
    }
    let soon = StdDuration::from_millis(50);
    tokio::time::timeout(soon, waker.woken())
        .await
        .expect("the hint came before the wait");
    assert!(
        tokio::time::timeout(soon, waker.woken()).await.is_err(),
        "five hints woke it twice"
    );
}

#[test]
fn two_vens_randomize_differently_without_being_told_to() {
    let seed = |name: &str| VenConfig::new(name.parse().unwrap()).randomization_seed;
    assert_ne!(seed("ven-1"), seed("ven-2"));
    assert_eq!(
        seed("ven-1"),
        seed("ven-1"),
        "a restart must not move the start"
    );
}

#[test]
fn a_state_file_is_absent_or_whole_or_an_error() {
    let dir = std::env::temp_dir().join(format!("openadr-ven-state-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = StateFile::new(dir.join("state.json"));
    assert!(file.load().unwrap().is_none());

    let mut state = VenState::default();
    state.ven_id = Some("ven-1".parse().unwrap());
    file.save(&state).unwrap();
    assert_eq!(file.load().unwrap(), Some(state));

    // Truncated, and the shape 0.15 wrote: neither may pass for "nothing was saved".
    for damaged in [
        "{\"format\":2,\"venId\":",
        r#"{"venId":"v","reported":["e:0:1"]}"#,
    ] {
        std::fs::write(file.path(), damaged).unwrap();
        assert!(file.load().is_err(), "{damaged}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

// -- what the core decides ---------------------------------------------

use crate::model::{Duration, EventRequest, IntervalPeriod, ObjectType, Value, ValuesMap};

/// An hour from `start` that carries one payload.
fn an_hour(id: &str, start: &str, payload: ValuesMap) -> Event {
    let at: Timestamp = "2026-02-11T00:00:00Z".parse().unwrap();
    let mut content = EventRequest::new("prg-1".parse().unwrap());
    content.interval_period = Some(IntervalPeriod::new(
        start.parse().unwrap(),
        "PT1H".parse::<Duration>().unwrap(),
    ));
    content.intervals = Some(vec![Interval::new(0, vec![payload])]);
    Event {
        id: id.parse().unwrap(),
        created_date_time: at,
        modification_date_time: at,
        object_type: ObjectType::Event,
        content,
    }
}

#[test]
fn a_label_only_the_programme_explains_competes_as_its_payload_type() {
    let now: Timestamp = "2026-02-11T00:30:00Z".parse().unwrap();
    let mut meaning = EventPayloadDescriptor::new("PRICE".parse().unwrap());
    meaning.payload_label = Some("tariff".parse().unwrap());
    let mut program = crate::model::ProgramRequest::new("p".parse().unwrap());
    program.event_payload_descriptors = Some(vec![meaning]);
    let program = Program {
        id: "prg-1".parse().unwrap(),
        created_date_time: now,
        modification_date_time: now,
        object_type: ObjectType::Program,
        content: program,
    };

    let single =
        |label: &str, value| ValuesMap::single(label.parse().unwrap(), Value::Integer(value));
    let start = "2026-02-11T00:00:00Z";
    let mut urgent = an_hour("evt-2", start, single("tariff", 9));
    urgent.content.priority = crate::model::Priority::new(0);
    let events = [an_hour("evt-1", start, single("PRICE", 1)), urgent];

    let timelines = build_timelines(
        events.iter(),
        &BTreeMap::from([(program.id.clone(), program)]),
        &BTreeMap::new(),
        now,
        StdDuration::from_secs(60),
        0,
    );
    let segment = timelines.values().next().unwrap().at(now).unwrap();
    assert_eq!(segment.payloads.len(), 1, "{segment:?}");
    assert_eq!(
        segment.payload("PRICE").unwrap().values,
        [Value::Integer(9)]
    );
}
