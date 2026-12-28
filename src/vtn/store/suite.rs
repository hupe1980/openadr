//! The conformance suite every storage backend must pass.
//!
//! A second backend is where a rule quietly diverges: the in-memory one filters with an iterator,
//! SQLite filters with a `WHERE` clause, and nothing forces the two to mean the same thing. So the
//! behaviour is stated once, here, and both backends run it.
//!
//! Each function takes `&dyn Storage` and asserts one behaviour. The backends' own test modules
//! call every one.

use crate::core::{Access, Grant, Role};
use crate::model::{
    ClientId, ClientName, EventRequest, Interval, IntervalPeriod, ObjectId, ObjectOperation,
    ObjectType, ProgramName, ProgramRequest, ReportRequest, ResourceName, StartTime,
    SubscriptionRequest, Target, Timestamp, Value, ValuesMap, Ven, VenName,
};

use super::{
    BreakerPolicy, Claim, EventQuery, FailureOutcome, OwnerKind, Page, Positioned, ProgramQuery,
    Queued, ReportQuery, ResourceQuery, ResourceUpdate, RetryPolicy, Storage, StorageError,
    SubscriptionQuery, VenQuery, VenUpdate,
};
use crate::model::{
    Operation,
    notification::{AnyObject, Notification},
};
use crate::vtn::notify::{
    Channel, Delivery, DeliveryFailure, Fanout, Route, SubscriberLimits, Topics,
};

pub fn now() -> Timestamp {
    "2026-01-01T00:00:00Z".parse().unwrap()
}

fn later() -> Timestamp {
    "2026-06-01T00:00:00Z".parse().unwrap()
}

fn oid(s: &str) -> ObjectId {
    ObjectId::new(s).unwrap()
}

fn target(s: &str) -> Target {
    Target::new(s).unwrap()
}

fn program(name: &str) -> ProgramRequest {
    ProgramRequest::new(ProgramName::new(name).unwrap())
}

fn ven(client: &str, name: &str, targets: &[&str]) -> Ven {
    Ven {
        id: oid("pending"),
        created_date_time: now(),
        modification_date_time: now(),
        object_type: ObjectType::Ven,
        client_id: ClientId::new(client).unwrap(),
        ven_name: VenName::new(name).unwrap(),
        targets: targets.iter().map(|t| target(t)).collect(),
        attributes: None,
    }
}

fn resource(ven_id: &ObjectId, name: &str, targets: &[&str]) -> crate::model::Resource {
    crate::model::Resource {
        id: oid("pending"),
        created_date_time: now(),
        modification_date_time: now(),
        object_type: ObjectType::Resource,
        resource_name: ResourceName::new(name).unwrap(),
        ven_id: ven_id.clone(),
        client_id: ClientId::new("c1").unwrap(),
        targets: targets.iter().map(|t| target(t)).collect(),
        attributes: None,
    }
}

fn watching(client: &str, object_type: ObjectType, callback_url: &str) -> SubscriptionRequest {
    SubscriptionRequest {
        client_name: ClientName::new(client).unwrap(),
        program_id: None,
        object_operations: vec![ObjectOperation::webhook(
            vec![object_type],
            vec![Operation::Create],
            callback_url,
        )],
        targets: Vec::new(),
        nested_targets: Vec::new(),
    }
}

fn ven_role(client: &str, grants: &[&str]) -> Role {
    Role::Ven {
        client_id: ClientId::new(client).unwrap(),
        grant: Grant::from_targets(grants.iter().map(|t| target(t))),
    }
}

fn bl() -> Access {
    Access::unrestricted()
}

fn page() -> Page {
    Page::default()
}

fn programs(access: Access) -> ProgramQuery {
    ProgramQuery {
        program_name: None,
        access,
        page: page(),
    }
}

fn events(access: Access) -> EventQuery {
    EventQuery {
        program_id: None,
        active_at: None,
        access,
        page: page(),
    }
}

/// An event with `count` hourly intervals starting at `start`.
fn hourly(program_id: &ObjectId, start: Timestamp, count: i32) -> EventRequest {
    EventRequest::new(program_id.clone())
        .with_interval_period(IntervalPeriod::new(
            StartTime::At(start),
            "PT1H".parse().unwrap(),
        ))
        .with_intervals(
            (0..count)
                .map(|i| {
                    Interval::new(
                        i,
                        vec![ValuesMap::single(
                            "PRICE".parse().unwrap(),
                            Value::Integer(i as i64),
                        )],
                    )
                })
                .collect(),
        )
}

// ---------------------------------------------------------------------------
// Integrity
// ---------------------------------------------------------------------------

pub async fn programme_names_are_unique(s: &dyn Storage) {
    s.create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let err = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Conflict {
                field: "programName",
                ..
            }
        ),
        "{err:?}"
    );
    // And the conflict names the *value*, not the database's own message. Both SQL backends put
    // the raw constraint text here — `programName "unique constraint failed: program.program_name"
    // already exists` — which reaches the client in a `problem` body: useless to it, and a
    // disclosure of the schema on a path anyone who can write can reach.
    let StorageError::Conflict { value, .. } = &err else {
        unreachable!()
    };
    assert_eq!(
        value, "tou",
        "the conflict quotes the database rather than the value the client sent: {value:?}"
    );
}

pub async fn an_event_needs_an_existing_programme(s: &dyn Storage) {
    let err = s
        .create_event(EventRequest::new(oid("nope")), now(), &Fanout::none())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::DanglingReference {
                field: "programID",
                ..
            }
        ),
        "{err:?}"
    );
}

/// `[Def §Object Deletion]`: a deleted parent takes its children.
pub async fn deleting_a_programme_takes_its_events_and_reports(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let e = s
        .create_event(EventRequest::new(p.id.clone()), now(), &Fanout::none())
        .await
        .unwrap();
    let r = s
        .create_report(
            ReportRequest::new(e.id.clone(), ClientName::new("ven-1").unwrap(), Vec::new()),
            ClientId::new("c1").unwrap(),
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();

    s.delete_program(&p.id, &Fanout::none()).await.unwrap();
    assert!(
        s.get_event(&e.id).await.is_err(),
        "event outlived programme"
    );
    assert!(s.get_report(&r.id).await.is_err(), "report outlived event");
}

pub async fn deleting_a_ven_takes_its_resources(s: &dyn Storage) {
    let v = s
        .create_ven(ven("c1", "ven-1", &[]), &Fanout::none())
        .await
        .unwrap();
    let r = s
        .create_resource(
            crate::model::Resource {
                id: oid("pending"),
                created_date_time: now(),
                modification_date_time: now(),
                object_type: ObjectType::Resource,
                resource_name: ResourceName::new("battery").unwrap(),
                ven_id: v.id.clone(),
                client_id: ClientId::new("c1").unwrap(),
                targets: Vec::new(),
                attributes: None,
            },
            &Fanout::none(),
        )
        .await
        .unwrap();

    s.delete_ven(&v.id, &Fanout::none()).await.unwrap();
    assert!(s.get_resource(&r.id).await.is_err());
}

pub async fn one_ven_object_per_client(s: &dyn Storage) {
    s.create_ven(ven("client-a", "ven-1", &[]), &Fanout::none())
        .await
        .unwrap();
    let err = s
        .create_ven(ven("client-a", "ven-2", &[]), &Fanout::none())
        .await
        .unwrap_err();
    if let StorageError::Conflict { value, .. } = &err {
        // The clientID, not the database's message, and not the venName either: two unique columns
        // on one table, and the field the backend reports has to be the one the value belongs to.
        assert_eq!(value, "client-a", "{err:?}");
    }
    assert!(
        matches!(
            err,
            StorageError::Conflict {
                field: "clientID",
                ..
            }
        ),
        "{err:?}"
    );
}

pub async fn ven_names_are_unique(s: &dyn Storage) {
    s.create_ven(ven("client-a", "shared", &[]), &Fanout::none())
        .await
        .unwrap();
    let err = s
        .create_ven(ven("client-b", "shared", &[]), &Fanout::none())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Conflict {
                field: "venName",
                ..
            }
        ),
        "{err:?}"
    );
}

pub async fn resource_names_are_unique_within_a_ven(s: &dyn Storage) {
    let a = s
        .create_ven(ven("c1", "ven-a", &[]), &Fanout::none())
        .await
        .unwrap();
    let b = s
        .create_ven(ven("c2", "ven-b", &[]), &Fanout::none())
        .await
        .unwrap();
    let make = |ven_id: &ObjectId| crate::model::Resource {
        id: oid("pending"),
        created_date_time: now(),
        modification_date_time: now(),
        object_type: ObjectType::Resource,
        resource_name: ResourceName::new("meter").unwrap(),
        ven_id: ven_id.clone(),
        client_id: ClientId::new("c1").unwrap(),
        targets: Vec::new(),
        attributes: None,
    };
    s.create_resource(make(&a.id), &Fanout::none())
        .await
        .unwrap();
    // The same name under a different VEN is fine.
    s.create_resource(make(&b.id), &Fanout::none())
        .await
        .unwrap();
    // Under the same VEN it is not.
    let err = s
        .create_resource(make(&a.id), &Fanout::none())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::Conflict {
                field: "resourceName",
                ..
            }
        ),
        "{err:?}"
    );
}

pub async fn a_no_op_update_does_not_bump_the_modification_time(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();

    let same = s
        .update_program(&p.id, program("tou"), later(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(
        same.modification_date_time, p.modification_date_time,
        "an unchanged PUT must not wake every subscriber"
    );

    let changed = s
        .update_program(&p.id, program("tou-2"), later(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(changed.modification_date_time, later());
    assert_eq!(
        changed.created_date_time, p.created_date_time,
        "an update must not rewrite the creation time"
    );
}

pub async fn identifiers_are_sequenced_per_kind(s: &dyn Storage) {
    // Identifiers are opaque to the protocol, so this is not a conformance rule — it is a
    // *divergence* rule. The in-memory backend had its own copy of the prefix table and one counter
    // shared across every object type, so the same three writes produced different ids there than
    // on SQL and a fixture written against one did not read against the other. One implementation,
    // and a behaviour that says so.
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(p.id.as_str(), "prg-00000001");

    let second = s
        .create_program(program("critical-peak"), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(second.id.as_str(), "prg-00000002");

    // A different kind counts separately, and starts at one.
    let e = s
        .create_event(hourly(&p.id, now(), 1), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(e.id.as_str(), "evt-00000001");
}

pub async fn a_missing_object_is_reported_not_invented(s: &dyn Storage) {
    assert!(matches!(
        s.get_program(&oid("absent")).await,
        Err(StorageError::NotFound { .. })
    ));
    assert!(matches!(
        s.delete_event(&oid("absent"), &Fanout::none()).await,
        Err(StorageError::NotFound { .. })
    ));
    assert!(matches!(
        s.update_program(&oid("absent"), program("x"), now(), &Fanout::none())
            .await,
        Err(StorageError::NotFound { .. })
    ));
}

// ---------------------------------------------------------------------------
// Filtering, ordering, pagination
// ---------------------------------------------------------------------------

pub async fn pagination_is_ordered_and_complete(s: &dyn Storage) {
    for i in 0..60 {
        s.create_program(program(&format!("p{i:03}")), now(), &Fanout::none())
            .await
            .unwrap();
    }
    let query = |skip| ProgramQuery {
        page: Page {
            after: None,
            skip,
            limit: 50,
        },
        ..programs(bl())
    };

    let first = s.list_programs(&query(0)).await.unwrap();
    let second = s.list_programs(&query(50)).await.unwrap();
    assert_eq!(first.len(), 50);
    assert_eq!(second.len(), 10);

    // Every record appears exactly once across the pages.
    let mut ids: Vec<String> = first
        .iter()
        .chain(second.iter())
        .map(|p| p.id.to_string())
        .collect();
    assert_eq!(ids.len(), 60);
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 60, "pagination returned duplicates");

    // And the order is stable across identical requests.
    let again = s.list_programs(&query(0)).await.unwrap();
    assert_eq!(
        first.iter().map(|p| &p.id).collect::<Vec<_>>(),
        again.iter().map(|p| &p.id).collect::<Vec<_>>(),
    );
}

/// Filtering must narrow the set *before* the page is cut, or a page comes back short.
pub async fn a_change_always_moves_the_modification_stamp(s: &dyn Storage) {
    // Whole-second stamps `[CL API-04]`: an update in the same second as the create, and another in
    // the same second again, must each still move `modificationDateTime`, or a poller misses them.
    let at = now();
    let p = s
        .create_program(program("tou"), at, &Fanout::none())
        .await
        .unwrap();
    let mut changed = program("tou");
    changed.targets = vec![target("a")];
    let first = s
        .update_program(&p.id, changed.clone(), at, &Fanout::none())
        .await
        .unwrap();
    assert!(first.modification_date_time > p.modification_date_time);
    assert_eq!(first.created_date_time, p.created_date_time);

    changed.targets = vec![target("b")];
    let second = s
        .update_program(&p.id, changed.clone(), at, &Fanout::none())
        .await
        .unwrap();
    assert!(second.modification_date_time > first.modification_date_time);

    // A `PUT` that changes nothing leaves it alone.
    let same = s
        .update_program(&p.id, changed, at, &Fanout::none())
        .await
        .unwrap();
    assert_eq!(same.modification_date_time, second.modification_date_time);
    let read = s.get_program(&p.id).await.unwrap();
    assert_eq!(read.modification_date_time, second.modification_date_time);
}

pub async fn creation_order_survives_same_second_stamps(s: &dyn Storage) {
    // The VTN stamps whole seconds `[CL API-04]`, so a burst of writes shares one stamp. Pages must
    // still come back in creation order, or a client walking a collection sees an object move
    // between pages. Ties are broken by id, which is allocated in creation order.
    let stamps = [
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:01Z",
        "2026-01-01T00:00:01Z",
        "2026-01-01T00:00:01Z",
        "2026-01-01T00:00:02Z",
    ];
    let mut want = Vec::new();
    for (i, at) in stamps.iter().enumerate() {
        let at: Timestamp = at.parse().unwrap();
        let name = format!("p{i}");
        s.create_program(program(&name), at, &Fanout::none())
            .await
            .unwrap();
        want.push(name);
    }

    let listed = s.list_programs(&programs(bl())).await.unwrap();
    let got: Vec<String> = listed
        .iter()
        .map(|p| p.content.program_name.to_string())
        .collect();
    assert_eq!(got, want, "collections are not in creation order");
}

pub async fn privacy_filtering_happens_before_pagination(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    s.create_ven(ven("client-a", "ven-a", &["group1"]), &Fanout::none())
        .await
        .unwrap();

    // Sixty events this VEN may not see, then four it may.
    for _ in 0..60 {
        let mut e = hourly(&p.id, now(), 1);
        e.targets = vec![target("group2")];
        s.create_event(e, now(), &Fanout::none()).await.unwrap();
    }
    for _ in 0..4 {
        let mut e = hourly(&p.id, now(), 1);
        e.targets = vec![target("group1")];
        s.create_event(e, now(), &Fanout::none()).await.unwrap();
    }

    // It asks for both targets; it is entitled to one.
    let access = Access::list(
        ven_role("client-a", &["group1"]),
        vec![target("group1"), target("group2")],
    );
    let page = s.list_events(&events(access)).await.unwrap();
    assert_eq!(
        page.len(),
        4,
        "all four visible events belong on the first page"
    );
}

pub async fn the_active_filter_narrows_before_pagination(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let past: Timestamp = "2025-01-01T00:00:00Z".parse().unwrap();

    for _ in 0..60 {
        s.create_event(hourly(&p.id, past, 1), now(), &Fanout::none())
            .await
            .unwrap();
    }
    for _ in 0..3 {
        s.create_event(hourly(&p.id, later(), 1), now(), &Fanout::none())
            .await
            .unwrap();
    }

    let query = EventQuery {
        active_at: Some(now()),
        ..events(bl())
    };
    assert_eq!(s.list_events(&query).await.unwrap().len(), 3);
}

pub async fn an_event_with_no_intervals_is_always_active(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    // A report-only event has nothing to elapse.
    s.create_event(EventRequest::new(p.id.clone()), now(), &Fanout::none())
        .await
        .unwrap();
    let query = EventQuery {
        active_at: Some("2099-01-01T00:00:00Z".parse().unwrap()),
        ..events(bl())
    };
    assert_eq!(s.list_events(&query).await.unwrap().len(), 1);
}

pub async fn a_cancelled_event_is_never_active(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    // "no duration" `[CL API-07]`, and "PT0S" `[UG §7.9]`.
    for duration in [None, Some("PT0S".parse().unwrap())] {
        let mut cancelled = hourly(&p.id, later(), 1);
        cancelled.interval_period = Some(crate::model::IntervalPeriod {
            start: Some(crate::model::StartTime::Now),
            duration,
            randomize_start: None,
        });
        s.create_event(cancelled, now(), &Fanout::none())
            .await
            .unwrap();
    }
    for at in [now(), "2020-01-01T00:00:00Z".parse().unwrap()] {
        let query = EventQuery {
            active_at: Some(at),
            ..events(bl())
        };
        assert_eq!(s.list_events(&query).await.unwrap().len(), 0, "at {at}");
    }
}

pub async fn an_updated_event_gets_a_fresh_active_window(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let past: Timestamp = "2025-01-01T00:00:00Z".parse().unwrap();
    let e = s
        .create_event(hourly(&p.id, past, 1), now(), &Fanout::none())
        .await
        .unwrap();

    let active = EventQuery {
        active_at: Some(now()),
        ..events(bl())
    };
    assert_eq!(s.list_events(&active).await.unwrap().len(), 0);

    // Move it into the future; the stored window must follow.
    s.update_event(&e.id, hourly(&p.id, later(), 1), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(s.list_events(&active).await.unwrap().len(), 1);
}

pub async fn untargeted_objects_are_visible_to_everyone(s: &dyn Storage) {
    s.create_program(program("public"), now(), &Fanout::none())
        .await
        .unwrap();
    for access in [
        bl(),
        Access::list(ven_role("c", &[]), vec![]),
        Access::list(Role::Anonymous, vec![]),
    ] {
        assert_eq!(s.list_programs(&programs(access)).await.unwrap().len(), 1);
    }
}

pub async fn a_ven_sees_what_it_is_granted_without_asking(s: &dyn Storage) {
    // 1.1.0: matching is against the grant; `?targets=` only narrows `[Def §Targeted Objects]`.
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let mut e = hourly(&p.id, now(), 1);
    e.targets = vec![target("group1")];
    s.create_event(e, now(), &Fanout::none()).await.unwrap();

    let access = Access::list(ven_role("c", &["group1"]), vec![]);
    assert_eq!(s.list_events(&events(access)).await.unwrap().len(), 1);

    let access = Access::list(ven_role("c", &["group2"]), vec![]);
    assert!(s.list_events(&events(access)).await.unwrap().is_empty());

    // Asking for a target it holds but the object does not carry narrows to nothing.
    let access = Access::list(ven_role("c", &["group1", "group2"]), vec![target("group2")]);
    assert!(s.list_events(&events(access)).await.unwrap().is_empty());
}

/// Every optional field 1.1.0 added comes back as it was written, whether or not this VTN acts on
/// it — "a VTN stores and returns the property" `[CL API-13, API-17, API-18, API-20]`. Built from
/// the wire form, so a field the model drops on the way in fails here too.
pub async fn every_1_1_0_optional_field_survives_storage(s: &dyn Storage) {
    let programme: ProgramRequest = serde_json::from_value(serde_json::json!({
        "programName": "round-trip",
        "nestedTargets": [["region-a", "residential"], ["b"]],
        "attributes": [{ "type": "LOCATION", "values": ["north"] }],
        "eventPayloadDescriptors": [{
            "payloadType": "PRICE", "payloadLabel": "day-ahead", "units": "KWH",
            "curveUnits": { "xUnits": "KW", "yUnits": "EUR" }, "currency": "EUR"
        }],
        "reportPayloadDescriptors": [{
            "payloadType": "USAGE", "payloadLabel": "metered", "units": "KWH"
        }]
    }))
    .unwrap();
    let p = s
        .create_program(programme.clone(), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(s.get_program(&p.id).await.unwrap().content, programme);

    let mut event: EventRequest = serde_json::from_value(serde_json::json!({
        "programID": p.id,
        "nestedTargets": [["region-a", "residential"]],
        "attributes": [{ "type": "LOCATION", "values": ["north"] }],
        "payloadDescriptors": [{
            "payloadType": "PRICE", "payloadLabel": "spot",
            "curveUnits": { "xUnits": "KW", "yUnits": "EUR" }
        }],
        "reportDescriptors": [{
            "payloadType": "USAGE", "payloadLabel": "metered",
            "nestedTargets": [["meter-1"]],
            "conditions": [{ "type": "THRESHOLD", "values": [5] }]
        }]
    }))
    .unwrap();
    event.interval_period = hourly(&p.id, now(), 1).interval_period;
    let e = s
        .create_event(event.clone(), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(s.get_event(&e.id).await.unwrap().content, event);

    let subscription: SubscriptionRequest = serde_json::from_value(serde_json::json!({
        "clientName": "c1",
        "programID": p.id,
        "nestedTargets": [["region-a", "residential"]],
        "objectOperations": [{
            "objects": ["EVENT"], "operations": ["CREATE"],
            "mechanism": "WEBHOOK", "callbackUrl": "https://example.com/hook"
        }]
    }))
    .unwrap();
    let sub = s
        .create_subscription(
            subscription.clone(),
            ClientId::new("c1").unwrap(),
            OwnerKind::Ven,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    assert_eq!(
        s.get_subscription(&sub.id).await.unwrap().content,
        subscription
    );
}

/// Every backend's query answers exactly what [`TargetFilter::admits`] answers, over a matrix of
/// targeting shapes and callers — the Definition's nested example included. This is the property
/// that keeps the SQL rendering and the in-memory rule one rule.
pub async fn the_target_query_is_the_target_rule(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let t = |list: &[&str]| list.iter().map(|x| target(x)).collect::<Vec<_>>();
    let shapes: Vec<(Vec<Target>, Vec<Vec<Target>>)> = vec![
        (vec![], vec![]),
        (t(&["a"]), vec![]),
        (t(&["a", "b"]), vec![]),
        (vec![], vec![t(&["region-a", "residential"])]),
        (vec![], vec![t(&["region-a"]), t(&["b", "residential"])]),
        (t(&["c"]), vec![t(&["region-a", "residential"])]),
        (t(&["residential"]), vec![t(&["region-b"])]),
    ];
    let mut stored = Vec::new();
    for (targets, nested) in &shapes {
        let mut e = hourly(&p.id, now(), 1);
        e.targets = targets.clone();
        e.nested_targets = nested.clone();
        let event = s.create_event(e, now(), &Fanout::none()).await.unwrap();
        stored.push(event);
    }

    let grants: &[&[&str]] = &[
        &[],
        &["a"],
        &["region-a"],
        &["region-a", "residential"],
        &["b", "residential"],
        &["a", "b", "c", "region-a", "region-b", "residential"],
    ];
    let asks: &[&[&str]] = &[&[], &["a"], &["residential"], &["region-b", "b"]];
    let mut accesses = Vec::new();
    for ask in asks {
        accesses.push(Access::list(Role::BusinessLogic, t(ask)));
        for grant in grants {
            accesses.push(Access::list(ven_role("c", grant), t(ask)));
        }
    }

    for access in accesses {
        let filter = access.target_filter();
        let mut want: Vec<String> = stored
            .iter()
            .filter(|e| filter.admits(e.content.targeting()))
            .map(|e| e.id.to_string())
            .collect();
        let mut got: Vec<String> = s
            .list_events(&events(access.clone()))
            .await
            .unwrap()
            .iter()
            .map(|e| e.id.to_string())
            .collect();
        want.sort();
        got.sort();
        assert_eq!(got, want, "{filter:?}");
    }
}

pub async fn ownership_filters_reports(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let e = s
        .create_event(EventRequest::new(p.id.clone()), now(), &Fanout::none())
        .await
        .unwrap();
    for client in ["c1", "c2"] {
        s.create_report(
            ReportRequest::new(e.id.clone(), ClientName::new(client).unwrap(), Vec::new()),
            ClientId::new(client).unwrap(),
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    }

    let mine = ReportQuery {
        program_id: None,
        event_id: None,
        client_name: None,
        access: Access::list(ven_role("c1", &[]), vec![]),
        page: page(),
    };
    let all = ReportQuery {
        access: bl(),
        ..mine.clone()
    };
    assert_eq!(s.list_reports(&mine).await.unwrap().len(), 1);
    assert_eq!(s.list_reports(&all).await.unwrap().len(), 2);
}

pub async fn a_resource_is_owned_through_its_ven(s: &dyn Storage) {
    let a = s
        .create_ven(ven("c1", "ven-a", &[]), &Fanout::none())
        .await
        .unwrap();
    let b = s
        .create_ven(ven("c2", "ven-b", &[]), &Fanout::none())
        .await
        .unwrap();
    for (v, name) in [(&a, "meter-a"), (&b, "meter-b")] {
        s.create_resource(
            crate::model::Resource {
                id: oid("pending"),
                created_date_time: now(),
                modification_date_time: now(),
                object_type: ObjectType::Resource,
                resource_name: ResourceName::new(name).unwrap(),
                ven_id: v.id.clone(),
                client_id: ClientId::new("c1").unwrap(),
                targets: Vec::new(),
                attributes: None,
            },
            &Fanout::none(),
        )
        .await
        .unwrap();
    }

    let query = |access| ResourceQuery {
        ven_id: None,
        resource_name: None,
        access,
        page: page(),
    };
    let mine = s
        .list_resources(&query(Access::list(ven_role("c1", &[]), vec![])))
        .await
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].resource_name.as_str(), "meter-a");
    assert_eq!(s.list_resources(&query(bl())).await.unwrap().len(), 2);
}

/// A VEN is findable by the client that owns it, and an unknown client owns none.
///
/// The one query the notification fan-out narrows itself with: an owned object reaches its owner's
/// VEN topic and no other, so this lookup decides which topic that is (D-124). It had no behaviour
/// in this suite at all, which meant the three backends could have disagreed about it — including
/// about the *absent* case, where the choice is between `None` and an error and only one of them is
/// "this client has no VEN yet", which is an ordinary state during enrolment.
pub async fn a_ven_is_found_by_the_client_that_owns_it(s: &dyn Storage) {
    let created = s
        .create_ven(ven("c1", "ven-a", &["group1"]), &Fanout::none())
        .await
        .unwrap();
    s.create_ven(ven("c2", "ven-b", &[]), &Fanout::none())
        .await
        .unwrap();

    let found = s
        .get_ven_by_client(&ClientId::new("c1").unwrap())
        .await
        .unwrap()
        .expect("c1 owns a VEN");
    assert_eq!(found.id, created.id);
    assert_eq!(found.ven_name.as_str(), "ven-a");
    assert_eq!(found.targets, vec![target("group1")], "the whole object");

    // Absent is `Ok(None)`, not an error: a client that has not enrolled yet is a state, not a
    // failure, and the fan-out reads it on every owned write.
    assert!(
        s.get_ven_by_client(&ClientId::new("nobody").unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

/// Every collection's `update` keeps the object's identity and replaces its content.
///
/// Four of the six object types had no update behaviour here at all, so the SQL backends' update
/// paths for `ven`, `resource`, `report` and `subscription` were exercised only through the HTTP
/// tests — which run against the in-memory backend (D-129). The rule is the same for all of them:
/// the id and `createdDateTime` survive, `modificationDateTime` moves, and the content is the new
/// content rather than a merge of the two.
pub async fn an_update_keeps_the_identity_and_replaces_the_content(s: &dyn Storage) {
    // -- ven
    let v = s
        .create_ven(ven("c1", "ven-a", &["group1"]), &Fanout::none())
        .await
        .unwrap();
    let renamed = VenUpdate {
        ven_name: VenName::new("ven-renamed").unwrap(),
        attributes: None,
        grant: Some((v.client_id.clone(), vec![target("group2")])),
    };
    let updated = s
        .update_ven(&v.id, renamed, later(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(updated.id, v.id);
    assert_eq!(updated.created_date_time, v.created_date_time);
    assert_eq!(updated.modification_date_time, later());
    assert_eq!(updated.ven_name.as_str(), "ven-renamed");
    assert_eq!(updated.targets, vec![target("group2")], "targets replaced");
    // And the store agrees on a re-read, which is what distinguishes a write from a return value.
    let read = s.get_ven(&v.id).await.unwrap();
    assert_eq!(read.ven_name.as_str(), "ven-renamed");
    assert_eq!(read.targets, vec![target("group2")]);
    // The new name is the one the index answers to, and the old one is gone.
    assert!(
        s.get_ven_by_client(&ClientId::new("c1").unwrap())
            .await
            .unwrap()
            .is_some_and(|found| found.ven_name.as_str() == "ven-renamed")
    );

    // -- resource
    let r = s
        .create_resource(resource(&v.id, "meter", &["group1"]), &Fanout::none())
        .await
        .unwrap();
    let moved = ResourceUpdate {
        resource_name: ResourceName::new("meter-2").unwrap(),
        attributes: None,
        grant: Some((v.id.clone(), Vec::new())),
    };
    let updated = s
        .update_resource(&r.id, moved, later(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(updated.id, r.id);
    assert_eq!(updated.created_date_time, r.created_date_time);
    assert_eq!(updated.resource_name.as_str(), "meter-2");
    assert!(updated.targets.is_empty(), "targets replaced, not merged");
    assert_eq!(
        s.get_resource(&r.id).await.unwrap().resource_name.as_str(),
        "meter-2"
    );
    // The grant is the union of the VEN's targets and its resources', so dropping a resource's
    // targets must move it. This is the read the whole privacy model hangs off.
    assert_eq!(
        s.grant_for(&ClientId::new("c1").unwrap())
            .await
            .unwrap()
            .targets(),
        [target("group2")],
        "the grant still carries a target no object has any more"
    );

    // -- report
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let e = s
        .create_event(hourly(&p.id, now(), 1), now(), &Fanout::none())
        .await
        .unwrap();
    let filed = s
        .create_report(
            ReportRequest::new(e.id.clone(), ClientName::new("ven-a").unwrap(), Vec::new()),
            ClientId::new("c1").unwrap(),
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    let mut revised =
        ReportRequest::new(e.id.clone(), ClientName::new("ven-a").unwrap(), Vec::new());
    revised.report_name = Some("revised".into());
    let updated = s
        .update_report(&filed.id, revised, later(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(updated.id, filed.id);
    assert_eq!(updated.created_date_time, filed.created_date_time);
    assert_eq!(updated.modification_date_time, later());
    assert_eq!(updated.content.report_name.as_deref(), Some("revised"));
    assert_eq!(
        updated.client_id, filed.client_id,
        "an update must not re-stamp the owner: the body carries no clientID to take it from"
    );

    // -- subscription
    let sub = s
        .create_subscription(
            watching("c1", ObjectType::Event, "https://example.com/a"),
            ClientId::new("c1").unwrap(),
            OwnerKind::Ven,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    let updated = s
        .update_subscription(
            &sub.id,
            watching("c1", ObjectType::Report, "https://example.com/b"),
            later(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    assert_eq!(updated.id, sub.id);
    assert_eq!(updated.created_date_time, sub.created_date_time);
    assert_eq!(updated.modification_date_time, later());
    assert_eq!(
        updated.client_id, sub.client_id,
        "an update must not re-stamp the owner"
    );
    let read = s.get_subscription(&sub.id).await.unwrap();
    assert_eq!(
        read.content.object_operations[0].objects,
        [ObjectType::Report]
    );
    assert_eq!(
        read.content.object_operations[0].callback_url.as_deref(),
        Some("https://example.com/b")
    );
    // The watched-type index has to move with the document, or the fan-out keeps answering from the
    // old one — the index is what `subscribers` reads, and it is a separate table on both SQL
    // backends.
    let by_type = |t| SubscriptionQuery {
        program_id: None,
        client_name: None,
        objects: vec![t],
        access: bl(),
        page: page(),
    };
    assert_eq!(
        s.list_subscriptions(&by_type(ObjectType::Report))
            .await
            .unwrap()
            .len(),
        1,
        "the subscription did not move to the type it now watches"
    );
    assert!(
        s.list_subscriptions(&by_type(ObjectType::Event))
            .await
            .unwrap()
            .is_empty(),
        "the subscription still answers for the type it stopped watching"
    );
}

/// Every collection's `delete` returns the object it removed, and it is then gone.
///
/// `report`, `resource` and `subscription` had no delete behaviour in this suite (D-129). The
/// return value is not a nicety: the API answers `200` with the deleted object, and the cascade
/// announcement is built from it.
pub async fn a_delete_returns_the_object_and_then_it_is_gone(s: &dyn Storage) {
    let v = s
        .create_ven(ven("c1", "ven-a", &[]), &Fanout::none())
        .await
        .unwrap();
    let r = s
        .create_resource(resource(&v.id, "meter", &[]), &Fanout::none())
        .await
        .unwrap();
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let e = s
        .create_event(hourly(&p.id, now(), 1), now(), &Fanout::none())
        .await
        .unwrap();
    let filed = s
        .create_report(
            ReportRequest::new(e.id.clone(), ClientName::new("ven-a").unwrap(), Vec::new()),
            ClientId::new("c1").unwrap(),
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    let sub = s
        .create_subscription(
            watching("c1", ObjectType::Event, "https://example.com/a"),
            ClientId::new("c1").unwrap(),
            OwnerKind::Ven,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();

    let removed = s.delete_report(&filed.id, &Fanout::none()).await.unwrap();
    assert_eq!(removed.id, filed.id);
    assert_eq!(
        removed.client_id, filed.client_id,
        "the owner comes back too"
    );
    assert!(matches!(
        s.get_report(&filed.id).await,
        Err(StorageError::NotFound { .. })
    ));

    let removed = s
        .delete_subscription(&sub.id, &Fanout::none())
        .await
        .unwrap();
    assert_eq!(removed.id, sub.id);
    assert!(matches!(
        s.get_subscription(&sub.id).await,
        Err(StorageError::NotFound { .. })
    ));
    // And the fan-out no longer finds it.
    s.create_event(hourly(&p.id, now(), 1), now(), &everyone())
        .await
        .unwrap();
    assert!(s.outbox_stats(now()).await.unwrap().is_idle());

    let removed = s.delete_resource(&r.id, &Fanout::none()).await.unwrap();
    assert_eq!(removed.id, r.id);
    assert!(matches!(
        s.get_resource(&r.id).await,
        Err(StorageError::NotFound { .. })
    ));

    // Deleting all of it twice is a `NotFound`, not a silent success.
    for outcome in [
        s.delete_report(&filed.id, &Fanout::none()).await.err(),
        s.delete_subscription(&sub.id, &Fanout::none()).await.err(),
        s.delete_resource(&r.id, &Fanout::none()).await.err(),
    ] {
        assert!(
            matches!(outcome, Some(StorageError::NotFound { .. })),
            "deleting a gone object should say so: {outcome:?}"
        );
    }
}

/// Waiting for work returns, and returns within the budget it was given.
///
/// The last method on the trait with no behaviour here. Its *contract* is weak on purpose — the
/// default is a sleep, and PostgreSQL replaces it with `LISTEN`/`NOTIFY` so a write wakes a
/// dispatcher on commit rather than on a timer — but "returns at all, and no later than the timeout"
/// is shared, and a backend that broke it would stall the outbox for ever with nothing to see: the
/// queue would simply stop draining (D-129).
///
/// That Postgres returns *early* is asserted where it belongs, in that backend's own tests: a
/// shared behaviour asserting it would fail on the two backends that legitimately sleep.
pub async fn waiting_for_work_returns_within_its_timeout(s: &dyn Storage) {
    let budget = core::time::Duration::from_millis(50);
    let started = std::time::Instant::now();
    s.await_outbox(budget).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < core::time::Duration::from_secs(5),
        "await_outbox({budget:?}) took {elapsed:?}; a dispatcher waiting on this never drains"
    );
}

/// A live backend says it is live.
///
/// One line, and it is what `GET /health` answers from — the endpoint an orchestrator restarts a
/// container on.
pub async fn a_reachable_backend_reports_itself_healthy(s: &dyn Storage) {
    assert!(s.healthy().await);
}

pub async fn ownership_filters_subscriptions(s: &dyn Storage) {
    // A subscription carries its subscriber's callbackUrl and bearerToken. This is the behaviour
    // the in-memory backend was missing while both SQL backends had it — the exact divergence a
    // shared suite exists to catch, and a credential leak while it lasted.
    let rule = |client: &str| SubscriptionRequest {
        client_name: ClientName::new(client).unwrap(),
        program_id: None,
        object_operations: vec![
            ObjectOperation::webhook(
                vec![ObjectType::Event],
                vec![Operation::Create],
                "https://example.com/hook",
            )
            .with_bearer_token(format!("{client}-secret")),
        ],
        targets: Vec::new(),
        nested_targets: Vec::new(),
    };
    for client in ["c1", "c2"] {
        s.create_subscription(
            rule(client),
            ClientId::new(client).unwrap(),
            OwnerKind::Ven,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    }

    let query = |access| SubscriptionQuery {
        program_id: None,
        client_name: None,
        objects: Vec::new(),
        access,
        page: page(),
    };
    let mine = s
        .list_subscriptions(&query(Access::list(ven_role("c1", &[]), vec![])))
        .await
        .unwrap();
    assert_eq!(mine.len(), 1, "a VEN must not see another's subscription");
    assert_eq!(mine[0].client_id.as_str(), "c1");
    assert_eq!(s.list_subscriptions(&query(bl())).await.unwrap().len(), 2);
}

pub async fn subscriptions_come_back_in_creation_order(s: &dyn Storage) {
    // Offset pagination over an unordered set returns non-repeatable pages, and this is
    // the one collection whose in-memory implementation forgot to order at all.
    for client in ["c3", "c1", "c2"] {
        s.create_subscription(
            SubscriptionRequest {
                client_name: ClientName::new(client).unwrap(),
                program_id: None,
                object_operations: vec![ObjectOperation::webhook(
                    vec![ObjectType::Event],
                    vec![Operation::Create],
                    "https://example.com/hook",
                )],
                targets: Vec::new(),
                nested_targets: Vec::new(),
            },
            ClientId::new(client).unwrap(),
            OwnerKind::Ven,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    }
    let all = s
        .list_subscriptions(&SubscriptionQuery {
            program_id: None,
            client_name: None,
            objects: Vec::new(),
            access: bl(),
            page: page(),
        })
        .await
        .unwrap();
    let ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(
        ids, sorted,
        "subscriptions must come back in creation order"
    );
}

pub async fn a_target_query_filters_owned_collections(s: &dyn Storage) {
    // `?targets=` on /vens and /resources is an ordinary additive filter.
    s.create_ven(ven("c1", "ven-a", &["north"]), &Fanout::none())
        .await
        .unwrap();
    s.create_ven(ven("c2", "ven-b", &["south"]), &Fanout::none())
        .await
        .unwrap();
    s.create_ven(ven("c3", "ven-c", &[]), &Fanout::none())
        .await
        .unwrap();

    let query = |requested: Vec<Target>| VenQuery {
        ven_name: None,
        access: Access::list(Role::BusinessLogic, requested),
        page: page(),
    };
    assert_eq!(s.list_vens(&query(vec![])).await.unwrap().len(), 3);
    let north = s.list_vens(&query(vec![target("north")])).await.unwrap();
    assert_eq!(north.len(), 1);
    assert_eq!(north[0].ven_name.as_str(), "ven-a");
    assert!(
        s.list_vens(&query(vec![target("east")]))
            .await
            .unwrap()
            .is_empty()
    );
}

pub async fn a_ven_sees_its_own_targeted_object_without_naming_targets(s: &dyn Storage) {
    // Ownership gates ven objects, not targeting: running the privacy rule over them would hide a
    // VEN's own object from it the moment business logic granted it a target.
    s.create_ven(ven("c1", "ven-a", &["north"]), &Fanout::none())
        .await
        .unwrap();
    let mine = s
        .list_vens(&VenQuery {
            ven_name: None,
            access: Access::list(ven_role("c1", &["north"]), vec![]),
            page: page(),
        })
        .await
        .unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].targets, vec![target("north")]);
}

pub async fn subscriptions_filter_by_watched_object_type(s: &dyn Storage) {
    use crate::model::{ObjectOperation, Operation};
    let rule = |objects: Vec<ObjectType>| SubscriptionRequest {
        client_name: ClientName::new("c1").unwrap(),
        program_id: None,
        object_operations: vec![ObjectOperation::webhook(
            objects,
            vec![Operation::Create],
            "https://example.com/hook",
        )],
        targets: Vec::new(),
        nested_targets: Vec::new(),
    };
    let owner = ClientId::new("c1").unwrap();
    s.create_subscription(
        rule(vec![ObjectType::Event]),
        owner.clone(),
        OwnerKind::Ven,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap();
    s.create_subscription(
        rule(vec![ObjectType::Report]),
        owner.clone(),
        OwnerKind::Ven,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap();

    let query = |objects| SubscriptionQuery {
        program_id: None,
        client_name: None,
        objects,
        access: bl(),
        page: page(),
    };
    assert_eq!(
        s.list_subscriptions(&query(vec![ObjectType::Event]))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        s.list_subscriptions(&query(Vec::new()))
            .await
            .unwrap()
            .len(),
        2
    );
}

pub async fn name_lookups_are_exact(s: &dyn Storage) {
    s.create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    s.create_program(program("tou-extended"), now(), &Fanout::none())
        .await
        .unwrap();

    let query = ProgramQuery {
        program_name: Some(ProgramName::new("tou").unwrap()),
        ..programs(bl())
    };
    let found = s.list_programs(&query).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].content.program_name.as_str(), "tou");

    let vens = VenQuery {
        ven_name: Some(VenName::new("ven-a").unwrap()),
        access: bl(),
        page: page(),
    };
    s.create_ven(ven("c1", "ven-a", &[]), &Fanout::none())
        .await
        .unwrap();
    s.create_ven(ven("c2", "ven-ab", &[]), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(s.list_vens(&vens).await.unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

pub async fn a_grant_unions_ven_and_resource_targets(s: &dyn Storage) {
    let client = ClientId::new("c1").unwrap();
    let v = s
        .create_ven(ven("c1", "ven-1", &["group1"]), &Fanout::none())
        .await
        .unwrap();
    s.create_resource(
        crate::model::Resource {
            id: oid("pending"),
            created_date_time: now(),
            modification_date_time: now(),
            object_type: ObjectType::Resource,
            resource_name: ResourceName::new("battery").unwrap(),
            ven_id: v.id.clone(),
            client_id: ClientId::new("c1").unwrap(),
            targets: vec![target("areaX")],
            attributes: None,
        },
        &Fanout::none(),
    )
    .await
    .unwrap();

    let grant = s.grant_for(&client).await.unwrap();
    assert_eq!(grant.targets(), &[target("areaX"), target("group1")]);
}

pub async fn an_unknown_client_has_an_empty_grant(s: &dyn Storage) {
    let grant = s
        .grant_for(&ClientId::new("nobody").unwrap())
        .await
        .unwrap();
    assert!(grant.is_empty());
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

pub async fn an_event_survives_storage_unchanged(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let mut sent = hourly(&p.id, now(), 3);
    sent.event_name = Some("day-ahead".into());
    sent.priority = crate::model::Priority::new(7);
    sent.targets = vec![target("group1"), target("group2")];
    sent.duration = Some("P1D".parse().unwrap());

    let created = s
        .create_event(sent.clone(), now(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(created.content, sent);

    let fetched = s.get_event(&created.id).await.unwrap();
    assert_eq!(fetched, created, "a round trip through storage changed it");
}

pub async fn a_ven_survives_storage_unchanged(s: &dyn Storage) {
    let sent = ven("c1", "ven-1", &["group1", "areaX"]);
    let created = s.create_ven(sent.clone(), &Fanout::none()).await.unwrap();
    assert_eq!(created.ven_name, sent.ven_name);
    assert_eq!(created.targets, sent.targets);
    assert_eq!(s.get_ven(&created.id).await.unwrap(), created);
}

// ---------------------------------------------------------------------------
// The outbox
// ---------------------------------------------------------------------------

/// A fan-out with one subscriber that wants every event, for the atomicity behaviours.
async fn one_subscriber(s: &dyn Storage) -> Fanout {
    s.create_subscription(
        SubscriptionRequest {
            client_name: ClientName::new("ven-1").unwrap(),
            program_id: None,
            object_operations: vec![ObjectOperation::webhook(
                vec![ObjectType::Event],
                vec![Operation::Create, Operation::Update, Operation::Delete],
                "https://example.com/hook",
            )],
            targets: Vec::new(),
            nested_targets: Vec::new(),
        },
        ClientId::new("c1").unwrap(),
        OwnerKind::Ven,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap();
    everyone()
}

pub async fn a_write_queues_its_own_notifications(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();

    // No separate enqueue call: the store did it, inside the same transaction as the event.
    let event = s
        .create_event(hourly(&p.id, now(), 1), now(), &fanout)
        .await
        .unwrap();

    let queued = claim(s, now(), 10, "d1").await;
    assert_eq!(queued.len(), 1, "the write did not queue its notification");
    assert_eq!(
        queued[0].delivery.notification.object.id(),
        &event.id,
        "the queued notification names a different object"
    );
    assert_eq!(queued[0].delivery.notification.operation, Operation::Create);
}

/// A subscriber that wants deletions of `objects`, owned by `client`.
async fn deletions_subscriber(s: &dyn Storage, client: &str, objects: Vec<ObjectType>) -> Fanout {
    s.create_subscription(
        SubscriptionRequest {
            client_name: ClientName::new(client).unwrap(),
            program_id: None,
            object_operations: vec![ObjectOperation::webhook(
                objects,
                vec![Operation::Delete],
                "https://example.com/hook",
            )],
            targets: Vec::new(),
            nested_targets: Vec::new(),
        },
        ClientId::new(client).unwrap(),
        OwnerKind::Ven,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap();
    everyone()
}

pub async fn a_cascade_announces_what_it_deleted(s: &dyn Storage) {
    // Deleting a programme takes its events with it. The database does that silently, so a VEN
    // subscribed to event deletions would otherwise hold a dispatch instruction for an event that
    // no longer exists — and OpenADR has no way to tell it afterwards.
    let fanout = deletions_subscriber(
        s,
        "c1",
        vec![
            ObjectType::Program,
            ObjectType::Event,
            ObjectType::Subscription,
        ],
    )
    .await;
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let event = s
        .create_event(hourly(&p.id, now(), 1), now(), &Fanout::none())
        .await
        .unwrap();

    s.delete_program(&p.id, &fanout).await.unwrap();

    let queued = claim(s, now(), 10, "d1").await;
    let announced: Vec<(ObjectType, &ObjectId)> = queued
        .iter()
        .map(|q| {
            (
                q.delivery.notification.object.object_type(),
                q.delivery.notification.object.id(),
            )
        })
        .collect();
    assert!(
        announced.contains(&(ObjectType::Event, &event.id)),
        "the cascaded event was deleted without saying so: {announced:?}"
    );
    assert!(
        announced.contains(&(ObjectType::Program, &p.id)),
        "{announced:?}"
    );
    assert!(
        queued
            .iter()
            .all(|q| q.delivery.notification.operation == Operation::Delete)
    );
}

pub async fn a_programme_scoped_subscription_goes_with_its_programme(s: &dyn Storage) {
    // `subscriptionRequest.programID` is a foreign key. Leaving one dangling gives a VEN a
    // subscription that can never match anything; deleting it silently gives it one that vanished.
    // So it goes, and it is announced — and every backend has to agree, because two of them used to
    // delete it and one did not.
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let scoped = s
        .create_subscription(
            SubscriptionRequest {
                client_name: ClientName::new("c1").unwrap(),
                program_id: Some(p.id.clone()),
                object_operations: vec![ObjectOperation::webhook(
                    vec![ObjectType::Event],
                    vec![Operation::Create],
                    "https://example.com/hook",
                )],
                targets: Vec::new(),
                nested_targets: Vec::new(),
            },
            ClientId::new("c1").unwrap(),
            OwnerKind::Ven,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();

    s.delete_program(&p.id, &Fanout::none()).await.unwrap();

    let query = SubscriptionQuery {
        program_id: None,
        client_name: None,
        objects: Vec::new(),
        access: bl(),
        page: page(),
    };
    let left = s.list_subscriptions(&query).await.unwrap();
    assert!(
        !left.iter().any(|s| s.id == scoped.id),
        "a subscription scoped to a deleted programme must not survive it: {left:?}"
    );
}

/// Create a programme whose cascade removes one of every kind of row that carries targets.
///
/// Not a behaviour — a *fixture*, for the two backends that keep targets in a side table. The
/// suite cannot state this one: `object_target` is a schema detail no trait method exposes, and the
/// in-memory backend has no such table to leak. See [`ORPHANED_TARGETS`] for what the SQL backends
/// then assert, and D-123 for what they were leaking.
///
/// Returns the programme's id.
pub async fn seed_a_cascade_of_targeted_children(s: &dyn Storage) -> ObjectId {
    // Named uniquely, because this fixture runs against a database the other behaviours are using
    // at the same time and `programName` is unique per VTN.
    static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let name = crate::std_shim::format!("cascade-{n}");

    let p = s
        .create_program(program(&name), now(), &Fanout::none())
        .await
        .unwrap();
    // A programme with targets of its own.
    let mut request = program(&name);
    request.targets = vec![target("group1")];
    s.update_program(&p.id, request, now(), &Fanout::none())
        .await
        .unwrap();
    // A targeted event under it.
    let mut event = hourly(&p.id, now(), 1);
    event.targets = vec![target("group1")];
    s.create_event(event, now(), &Fanout::none()).await.unwrap();
    // And a targeted subscription scoped to it, which is the one the cascade forgot.
    s.create_subscription(
        SubscriptionRequest {
            client_name: ClientName::new("c1").unwrap(),
            program_id: Some(p.id.clone()),
            object_operations: vec![ObjectOperation::webhook(
                vec![ObjectType::Event],
                vec![Operation::Create],
                "https://example.com/hook",
            )],
            targets: vec![target("group1")],
            nested_targets: Vec::new(),
        },
        ClientId::new("c1").unwrap(),
        OwnerKind::Ven,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap();
    p.id
}

/// Target rows whose object is gone: what a SQL backend must find none of, ever.
///
/// One statement, shared, so the two backends cannot check different things. It states the
/// invariant rather than counting rows — `SELECT COUNT(*) FROM object_target` after a truncate
/// would also do, but only on a database nothing else is using, and both backends run their
/// behaviours concurrently against one.
pub const ORPHANED_TARGETS: &str = "\
SELECT COUNT(*) FROM object_target t \
WHERE NOT EXISTS (SELECT 1 FROM program p WHERE p.id = t.object_id) \
  AND NOT EXISTS (SELECT 1 FROM event e WHERE e.id = t.object_id) \
  AND NOT EXISTS (SELECT 1 FROM subscription s WHERE s.id = t.object_id) \
  AND NOT EXISTS (SELECT 1 FROM ven v WHERE v.id = t.object_id) \
  AND NOT EXISTS (SELECT 1 FROM resource r WHERE r.id = t.object_id)";

pub async fn an_event_deletion_announces_its_reports(s: &dyn Storage) {
    // `report.eventID` cascades, so deleting an event takes the reports filed against it. The
    // database does that silently. All three backends did too — the suite named the programme
    // cascade and the VEN cascade and not this one, so all three were consistently wrong, which is
    // exactly what a shared suite is supposed to make impossible.
    let fanout = deletions_subscriber(s, "c1", vec![ObjectType::Event, ObjectType::Report]).await;
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let event = s
        .create_event(hourly(&p.id, now(), 1), now(), &Fanout::none())
        .await
        .unwrap();
    let report = s
        .create_report(
            ReportRequest::new(event.id.clone(), ClientName::new("c1").unwrap(), Vec::new()),
            ClientId::new("c1").unwrap(),
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();

    s.delete_event(&event.id, &fanout).await.unwrap();

    let announced: Vec<(ObjectType, ObjectId)> = claim(s, now(), 10, "d1")
        .await
        .iter()
        .map(|q| {
            (
                q.delivery.notification.object.object_type(),
                q.delivery.notification.object.id().clone(),
            )
        })
        .collect();
    assert!(
        announced.contains(&(ObjectType::Report, report.id.clone())),
        "the cascaded report was deleted without saying so: {announced:?}"
    );
    assert!(announced.contains(&(ObjectType::Event, event.id.clone())));
    // And it really is gone, not merely announced.
    assert!(matches!(
        s.get_report(&report.id).await,
        Err(StorageError::NotFound { .. })
    ));
}

pub async fn a_ven_deletion_announces_its_resources(s: &dyn Storage) {
    let v = s
        .create_ven(ven("c1", "ven-x", &[]), &Fanout::none())
        .await
        .unwrap();
    let resource = s
        .create_resource(
            crate::model::Resource {
                id: oid("pending"),
                created_date_time: now(),
                modification_date_time: now(),
                object_type: ObjectType::Resource,
                resource_name: ResourceName::new("battery").unwrap(),
                ven_id: v.id.clone(),
                client_id: ClientId::new("c1").unwrap(),
                targets: Vec::new(),
                attributes: None,
            },
            &Fanout::none(),
        )
        .await
        .unwrap();
    let fanout = deletions_subscriber(s, "c1", vec![ObjectType::Resource]).await;

    s.delete_ven(&v.id, &fanout).await.unwrap();

    let queued = claim(s, now(), 10, "d1").await;
    assert!(
        queued
            .iter()
            .any(|q| q.delivery.notification.object.id() == &resource.id),
        "the cascaded resource was deleted without saying so"
    );
}

pub async fn a_write_that_fails_queues_nothing(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;

    // A dangling programID: the event is refused, so nobody may be told about it.
    let mut request = hourly(&oid("prg-missing"), now(), 1);
    request.program_id = oid("prg-missing");
    assert!(s.create_event(request, now(), &fanout).await.is_err());

    assert!(
        s.outbox_stats(now()).await.unwrap().is_idle(),
        "a change that did not happen was announced anyway"
    );
}

pub async fn an_abandoned_entry_can_be_seen_and_revived(s: &dyn Storage) {
    // `GET /health` says `dead: 1`. That is a number to alert on and not one to act on: which
    // subscriber, which object, and what went wrong are all in the row, and reading them out of the
    // database by hand is not an operational procedure. Nor is fixing the receiver and having no
    // way to make the entry due again.
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d.clone()], now()).await.unwrap();
    let claimed = claim(s, now(), 1, "d1").await;
    s.record_failure(
        claimed[0].id,
        "d1",
        &DeliveryFailure::permanent("410 Gone"),
        now(),
        &eager(),
    )
    .await
    .unwrap();
    assert_eq!(s.outbox_stats(now()).await.unwrap().dead, 1);

    let dead = s.dead_letters(10).await.unwrap();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].object_type, ObjectType::Program);
    assert_eq!(dead[0].destination, "https://example.com/tou");
    assert_eq!(dead[0].last_error.as_deref(), Some("410 Gone"));
    assert_eq!(dead[0].subscription_id.as_ref(), Some(&oid("sub-1")));

    assert_eq!(s.revive_dead(now()).await.unwrap(), 1);
    let stats = s.outbox_stats(now()).await.unwrap();
    assert_eq!((stats.pending, stats.dead), (1, 0));

    // And the attempt counter went back to zero with it: charging a fixed receiver for the
    // attempts a broken one cost would abandon the entry again on its first try.
    let again = claim(s, now(), 1, "d2").await;
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].attempts, 0);
    assert_eq!(again[0].delivery, d);
}

/// A queued delivery for a freshly created programme.
async fn delivery(s: &dyn Storage, name: &str) -> Delivery {
    let p = s
        .create_program(program(name), now(), &Fanout::none())
        .await
        .unwrap();
    Delivery {
        subscription_id: Some(oid("sub-1")),
        route: Route::Webhook {
            callback_url: format!("https://example.com/{name}"),
            bearer_token: None,
        },
        notification: Notification::new(Operation::Create, AnyObject::Program(p)),
    }
}

/// A fan-out to whoever is subscribed.
fn everyone() -> Fanout {
    Fanout::new(now(), None, SubscriberLimits::default())
}

fn claiming(channel: Channel, owner: &str) -> Claim<'_> {
    Claim {
        channel,
        now: now(),
        lease: lease(),
        owner,
        limit: 100,
        per_client: 100,
        sockets: None,
    }
}

/// Claim up to `limit` due entries on every channel, whoever they are for.
async fn claim(s: &dyn Storage, at: Timestamp, limit: usize, owner: &str) -> Vec<Queued> {
    let mut claimed = Vec::new();
    for channel in Channel::ALL {
        let claim = Claim {
            now: at,
            limit,
            per_client: limit,
            ..claiming(channel, owner)
        };
        claimed.extend(s.claim_due(&claim).await.unwrap());
    }
    claimed
}

fn eager() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 3,
        // Zero, so a retry is due immediately and the test does not sleep.
        base_delay: core::time::Duration::ZERO,
        max_delay: core::time::Duration::ZERO,
        seed: 0,
    }
}

fn lease() -> core::time::Duration {
    core::time::Duration::from_secs(60)
}

pub async fn a_queued_delivery_comes_back_intact(s: &dyn Storage) {
    let sent = delivery(s, "tou").await;
    s.enqueue(vec![sent.clone()], now()).await.unwrap();

    let claimed = claim(s, now(), 10, "d1").await;
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].attempts, 0);
    assert_eq!(
        claimed[0].delivery, sent,
        "a round trip through the queue changed the delivery"
    );
}

/// Every route kind survives the queue: a webhook, a broker topic and a WebSocket client each
/// occupy their own column, and a row must come back as the route it went in as.
pub async fn every_route_kind_comes_back_as_itself(s: &dyn Storage) {
    let base = delivery(s, "routes").await;
    let routes = [
        base.route.clone(),
        Route::Topic {
            topic: "openadr/programs/create".into(),
        },
        Route::Socket {
            client_id: crate::model::ClientId::new("ven-socket").unwrap(),
        },
    ];
    let sent: Vec<Delivery> = routes
        .iter()
        .map(|route| Delivery {
            route: route.clone(),
            ..base.clone()
        })
        .collect();
    s.enqueue(sent.clone(), now()).await.unwrap();
    let claimed = claim(s, now(), 10, "d1").await;
    let mut back: Vec<Route> = claimed.into_iter().map(|c| c.delivery.route).collect();
    let mut want = routes.to_vec();
    back.sort_by_key(|r| format!("{r:?}"));
    want.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(back, want, "a route changed kind in the queue");
}

pub async fn a_claimed_entry_is_not_handed_to_a_second_dispatcher(s: &dyn Storage) {
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();

    assert_eq!(claim(s, now(), 10, "d1").await.len(), 1);
    // This is the whole point of the lease: two dispatchers must never deliver the same entry.
    assert!(claim(s, now(), 10, "d2").await.is_empty());
}

pub async fn an_expired_lease_releases_the_entry(s: &dyn Storage) {
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();
    // A lease of nothing, over at once: the clock it is judged by is the database's.
    let expired = Claim {
        lease: core::time::Duration::ZERO,
        ..claiming(Channel::Webhook, "d1")
    };
    let first = s.claim_due(&expired).await.unwrap();
    assert_eq!(first.len(), 1);

    // A dispatcher that dies mid-delivery costs one lease of delay, not the notification.
    let retaken = claim(s, now(), 10, "d2").await;
    assert_eq!(retaken.len(), 1);
    let id = first[0].id;
    assert_eq!(retaken[0].id, id);

    // And if it was only slow, what it has to say no longer counts.
    let failure = DeliveryFailure::permanent("late");
    let outcome = s
        .record_failure(id, "d1", &failure, now(), &eager())
        .await
        .unwrap();
    assert_eq!(outcome, FailureOutcome::LeaseLost);
    assert!(!s.complete(id, "d1").await.unwrap());
    assert_eq!(s.outbox_stats(now()).await.unwrap().pending, 1);
    assert!(s.complete(id, "d2").await.unwrap());
    assert!(s.outbox_stats(now()).await.unwrap().is_idle());
}

pub async fn completing_an_entry_removes_it(s: &dyn Storage) {
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();
    let claimed = claim(s, now(), 10, "d1").await;
    assert!(s.complete(claimed[0].id, "d1").await.unwrap());

    assert!(s.outbox_stats(now()).await.unwrap().is_idle());
    let after = now()
        .checked_add(core::time::Duration::from_hours(1))
        .unwrap();
    assert!(claim(s, after, 10, "d1").await.is_empty());
}

pub async fn a_failure_counts_and_is_retried_until_it_is_abandoned(s: &dyn Storage) {
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();
    let policy = eager();

    for attempt in 1..=policy.max_attempts {
        let claimed = claim(s, now(), 10, "d1").await;
        assert_eq!(claimed.len(), 1, "attempt {attempt} found nothing to do");
        assert_eq!(claimed[0].attempts, attempt - 1, "the count is not durable");
        let abandoned = s
            .record_failure(
                claimed[0].id,
                "d1",
                &DeliveryFailure::retriable("connection refused"),
                now(),
                &policy,
            )
            .await
            .unwrap();
        let expected = if attempt == policy.max_attempts {
            FailureOutcome::Abandoned
        } else {
            FailureOutcome::Retrying
        };
        assert_eq!(abandoned, expected);
    }

    // Abandoned, not deleted: an operator has to be able to see what was given up on.
    assert!(claim(s, now(), 10, "d1").await.is_empty());
    let stats = s.outbox_stats(now()).await.unwrap();
    assert_eq!(stats.pending, 0);
    assert_eq!(stats.dead, 1);
}

pub async fn a_retry_waits_for_its_backoff(s: &dyn Storage) {
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();
    let policy = RetryPolicy {
        max_attempts: 5,
        base_delay: core::time::Duration::from_secs(60),
        max_delay: core::time::Duration::from_secs(60),
        seed: 0,
    };
    let claimed = claim(s, now(), 10, "d1").await;
    s.record_failure(
        claimed[0].id,
        "d1",
        &DeliveryFailure::retriable("boom"),
        now(),
        &policy,
    )
    .await
    .unwrap();

    // Released by the failure, but not yet due.
    assert!(
        claim(s, now(), 10, "d1").await.is_empty(),
        "a failed entry was retried before its backoff elapsed"
    );
    let later = now()
        .checked_add(core::time::Duration::from_secs(61))
        .unwrap();
    assert_eq!(claim(s, later, 10, "d1").await.len(), 1);
}

pub async fn a_permanent_failure_is_abandoned_on_the_first_attempt(s: &dyn Storage) {
    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();
    let claimed = claim(s, now(), 10, "d1").await;

    // A 400 is the receiver saying "not this, ever". Seven more attempts would only be traffic.
    let abandoned = s
        .record_failure(
            claimed[0].id,
            "d1",
            &DeliveryFailure::permanent("callback returned 400"),
            now(),
            &RetryPolicy::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        abandoned,
        FailureOutcome::Abandoned,
        "a permanent failure must not be retried"
    );

    let later = now()
        .checked_add(core::time::Duration::from_hours(24))
        .unwrap();
    assert!(claim(s, later, 10, "d1").await.is_empty());
    assert_eq!(s.outbox_stats(now()).await.unwrap().dead, 1);
}

pub async fn the_queue_drains_in_the_order_it_was_filled(s: &dyn Storage) {
    let a = delivery(s, "a").await;
    let b = delivery(s, "b").await;
    let c = delivery(s, "c").await;
    s.enqueue(vec![a.clone(), b.clone()], now()).await.unwrap();
    s.enqueue(vec![c.clone()], now()).await.unwrap();

    let claimed = claim(s, now(), 2, "d1").await;
    let urls: Vec<_> = claimed
        .iter()
        .map(|q| q.delivery.route.callback_url().unwrap().to_string())
        .collect();
    assert_eq!(
        urls,
        vec![
            a.route.callback_url().unwrap().to_string(),
            b.route.callback_url().unwrap().to_string()
        ]
    );
    assert!(claimed[0].id < claimed[1].id, "ids are not monotonic");
}

pub async fn the_stats_say_how_far_behind_the_queue_is(s: &dyn Storage) {
    assert!(s.outbox_stats(now()).await.unwrap().is_idle());

    let d = delivery(s, "tou").await;
    s.enqueue(vec![d], now()).await.unwrap();
    let later = now()
        .checked_add(core::time::Duration::from_secs(90))
        .unwrap();
    let stats = s.outbox_stats(later).await.unwrap();
    assert_eq!(stats.pending, 1);
    assert_eq!(stats.dead, 0);
    // A queue that is short but old is stuck, which is the number an operator alerts on.
    assert_eq!(stats.oldest_pending_seconds, Some(90));
}

/// Who hears about a targeted event: business logic always, a VEN if its grant reaches it.
///
/// The kind of client that owns a subscription is recorded beside it, because nothing on the wire
/// says and the fan-out has no credential to ask. A backend that loses it turns every
/// business-logic subscriber into a VEN with an empty grant, which hears of no targeted object at
/// all — silently, on the one path where silence is the failure.
pub async fn a_targeted_event_reaches_business_logic_and_the_granted(s: &dyn Storage) {
    // Granted through its resource; the other VEN is granted something else.
    let granted = s
        .create_ven(ven("granted", "ven-1", &[]), &Fanout::none())
        .await
        .unwrap();
    s.create_resource(resource(&granted.id, "meter", &["areaX"]), &Fanout::none())
        .await
        .unwrap();
    s.create_ven(ven("other", "ven-2", &["areaY"]), &Fanout::none())
        .await
        .unwrap();
    for (client, kind) in [
        ("bl", OwnerKind::BusinessLogic),
        ("granted", OwnerKind::Ven),
        ("other", OwnerKind::Ven),
        ("no-ven", OwnerKind::Ven),
    ] {
        let url = format!("https://example.com/{client}");
        s.create_subscription(
            watching(client, ObjectType::Event, &url),
            ClientId::new(client).unwrap(),
            kind,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    }
    // Watching something else.
    s.create_subscription(
        watching("bl", ObjectType::Report, "https://example.com/reports"),
        ClientId::new("bl").unwrap(),
        OwnerKind::BusinessLogic,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap();

    let p = s
        .create_program(program("tou"), now(), &everyone())
        .await
        .unwrap();
    let mut event = hourly(&p.id, now(), 1);
    event.targets = vec![target("areaX")];
    s.create_event(event, now(), &everyone()).await.unwrap();

    let told: Vec<String> = claim(s, now(), 10, "d1")
        .await
        .iter()
        .map(|q| q.delivery.route.destination().to_string())
        .collect();
    // In the order the subscriptions were made, so a fan-out is reproducible.
    assert_eq!(
        told,
        ["https://example.com/bl", "https://example.com/granted"]
    );
}

/// The subscriber circuit breaker: consecutive abandonments, and everything that resets them.
///
/// Three backends and three ways to get an upsert-with-a-counter wrong. The one that matters most
/// is the last assertion: a delivery that *worked* clears the row entirely, so a subscriber that is
/// merely flaky is never cut off — a breaker that counted total failures rather than consecutive
/// ones would eventually cut off every subscriber in a busy VTN.
pub async fn the_breaker_counts_consecutive_abandonments(s: &dyn Storage) {
    let subscription = subscription_for(s, "c1").await;
    let policy = BreakerPolicy {
        threshold: 2,
        cooldown: core::time::Duration::from_secs(600),
    };

    assert!(s.subscriber_health().await.unwrap().is_empty());

    // A retry that has not been given up on counts for nothing.
    assert!(
        !s.note_delivery(&subscription, false, now(), &policy, None)
            .await
            .unwrap()
    );
    assert!(s.subscriber_health().await.unwrap().is_empty());

    // One abandonment: recorded, not yet cut off.
    assert!(
        !s.note_delivery(&subscription, true, now(), &policy, Some("500"))
            .await
            .unwrap(),
        "one failure below the threshold must not open the breaker"
    );
    let health = s.subscriber_health().await.unwrap();
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].subscription_id, subscription);
    assert_eq!(health[0].consecutive_failures, 1);
    assert_eq!(health[0].last_error.as_deref(), Some("500"));
    assert!(!health[0].is_cut_off(now()), "cut off one failure early");

    // The second opens it, and says so exactly once.
    assert!(
        s.note_delivery(&subscription, true, now(), &policy, Some("503"))
            .await
            .unwrap(),
        "reaching the threshold must report that the breaker opened"
    );
    assert!(
        !s.note_delivery(&subscription, true, now(), &policy, Some("503"))
            .await
            .unwrap(),
        "an already-open breaker must not report opening again"
    );
    let health = s.subscriber_health().await.unwrap();
    assert_eq!(health[0].consecutive_failures, 3);
    assert!(health[0].is_cut_off(now()));
    // `cut_off_since` says when the outage started, not when it was last extended.
    assert_eq!(health[0].cut_off_since, Some(now()));

    // Past the cooldown the breaker is half-open: one probe is let through.
    let later = now()
        .checked_add(core::time::Duration::from_secs(601))
        .unwrap();
    assert!(
        !health[0].is_cut_off(later),
        "the breaker never reopens, so nothing would ever probe it"
    );

    // And a delivery that works clears the row completely.
    s.note_delivery(&subscription, false, later, &policy, None)
        .await
        .unwrap();
    assert!(
        s.subscriber_health().await.unwrap().is_empty(),
        "a successful delivery must forget the failures, or a flaky subscriber accumulates for ever"
    );
}

/// Clearing every breaker is what `POST /admin/outbox/retry` does alongside reviving the queue.
pub async fn every_breaker_can_be_closed_at_once(s: &dyn Storage) {
    let policy = BreakerPolicy {
        threshold: 1,
        cooldown: core::time::Duration::from_secs(600),
    };
    for client in ["c1", "c2"] {
        let subscription = subscription_for(s, client).await;
        s.note_delivery(&subscription, true, now(), &policy, Some("gone"))
            .await
            .unwrap();
    }
    assert_eq!(s.subscriber_health().await.unwrap().len(), 2);
    assert_eq!(s.clear_subscriber_health().await.unwrap(), 2);
    assert!(s.subscriber_health().await.unwrap().is_empty());
    assert_eq!(s.clear_subscriber_health().await.unwrap(), 0);
}

/// One subscription owned by `client`, for the breaker behaviours.
async fn subscription_for(s: &dyn Storage, client: &str) -> ObjectId {
    s.create_subscription(
        SubscriptionRequest {
            client_name: ClientName::new(client).unwrap(),
            program_id: None,
            object_operations: vec![ObjectOperation::webhook(
                vec![ObjectType::Event],
                vec![Operation::Create],
                "https://example.com/hook",
            )],
            targets: Vec::new(),
            nested_targets: Vec::new(),
        },
        ClientId::new(client).unwrap(),
        OwnerKind::Ven,
        now(),
        &Fanout::none(),
    )
    .await
    .unwrap()
    .id
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

/// Three reports at three ages, for the retention behaviours.
///
/// Written through `create_report` with an explicit `now`, because retention reads
/// `createdDateTime` and a fixture that set it any other way would be testing a column the write
/// path does not fill.
async fn three_aged_reports(s: &dyn Storage) -> (Vec<ObjectId>, Timestamp) {
    let p = s
        .create_program(program("retention"), now(), &Fanout::none())
        .await
        .unwrap();
    let e = s
        .create_event(EventRequest::new(p.id.clone()), now(), &Fanout::none())
        .await
        .unwrap();

    let mut ids = Vec::new();
    let mut at = now();
    for day in 0..3 {
        at = now()
            .checked_add(core::time::Duration::from_hours(day * 24))
            .expect("inside the representable range");
        let r = s
            .create_report(
                ReportRequest::new(e.id.clone(), ClientName::new("ven-1").unwrap(), Vec::new()),
                ClientId::new("c1").unwrap(),
                at,
                &Fanout::none(),
            )
            .await
            .unwrap();
        ids.push(r.id);
    }
    (ids, at)
}

/// A bounded sweep removes the *oldest* reports, not an arbitrary `limit` of them.
///
/// The bound exists so a first sweep over a year of data is many small transactions. A backend that
/// honoured the bound but chose arbitrary rows would make progress that never reaches the far end,
/// and the table would keep the oldest data for ever while appearing to be swept.
pub async fn retention_removes_the_oldest_reports_first(s: &dyn Storage) {
    let (ids, _) = three_aged_reports(s).await;
    let cutoff = now()
        .checked_add(core::time::Duration::from_hours(48))
        .expect("inside the representable range");

    // Two are older than the cutoff; take one.
    assert_eq!(s.purge_reports(cutoff, 1).await.unwrap(), 1);
    assert!(s.get_report(&ids[0]).await.is_err(), "the oldest survived");
    assert!(s.get_report(&ids[1]).await.is_ok());
    assert!(s.get_report(&ids[2]).await.is_ok());

    // Then the second, and then nothing: the third is not old enough.
    assert_eq!(s.purge_reports(cutoff, 10).await.unwrap(), 1);
    assert_eq!(s.purge_reports(cutoff, 10).await.unwrap(), 0);
    assert!(
        s.get_report(&ids[2]).await.is_ok(),
        "a report inside the retention window was deleted"
    );
}

/// Retention removes reports and nothing else, and announces nothing.
///
/// The events and programmes a report hangs off are business logic's, and deleting one because a
/// report aged out would remove a schedule nobody asked to remove. Nor is a notification queued:
/// expiry is the VTN's housekeeping, and telling every subscriber that ten thousand old reports
/// have aged out is a fan-out nobody asked for.
pub async fn retention_touches_nothing_but_reports(s: &dyn Storage) {
    let (ids, _) = three_aged_reports(s).await;
    let event_id = s
        .get_report(&ids[0])
        .await
        .unwrap()
        .content
        .event_id
        .clone();
    let program_id = s
        .get_event(&event_id)
        .await
        .unwrap()
        .content
        .program_id
        .clone();

    // Drain whatever the fixture queued, so what is counted afterwards is retention's alone.
    claim(s, now(), 1000, "retention-test").await;

    let far_future = now()
        .checked_add(core::time::Duration::from_hours(3650 * 24))
        .expect("inside the representable range");
    assert_eq!(s.purge_reports(far_future, 100).await.unwrap(), 3);

    assert!(
        s.get_event(&event_id).await.is_ok(),
        "retention deleted an event"
    );
    assert!(
        s.get_program(&program_id).await.is_ok(),
        "retention deleted a programme"
    );

    let queued = claim(s, now(), 1000, "retention-test-2").await.len();
    assert_eq!(
        queued, 0,
        "retention queued {queued} notification(s); it must queue none"
    );
}

/// The report table reports its own size and age.
pub async fn the_report_stats_say_how_far_back_the_data_goes(s: &dyn Storage) {
    let empty = s.report_stats(now()).await.unwrap();
    assert_eq!(empty.count, 0);
    assert_eq!(empty.oldest_seconds, None);

    let (_, newest) = three_aged_reports(s).await;
    let stats = s.report_stats(newest).await.unwrap();
    assert_eq!(stats.count, 3);
    // The oldest was written two days before the newest.
    assert_eq!(stats.oldest_seconds, Some(2 * 86_400));
}

// ---------------------------------------------------------------------------
// Order
// ---------------------------------------------------------------------------

/// `operation` on programme `d` is about, to where `d` goes.
fn then(d: &Delivery, operation: Operation) -> Delivery {
    let object = d.notification.object.clone();
    Delivery {
        notification: Notification::new(operation, object),
        ..d.clone()
    }
}

/// Two changes to one object, queued together, are handed out one after the other.
///
/// An UPDATE that arrives after the DELETE brings a cancelled event back to life.
pub async fn an_entry_waits_for_the_one_before_it(s: &dyn Storage) {
    let update = then(&delivery(s, "a").await, Operation::Update);
    let delete = then(&update, Operation::Delete);
    let other = delivery(s, "b").await;
    let queue = vec![update.clone(), delete.clone(), other.clone()];
    s.enqueue(queue, now()).await.unwrap();

    let first = claim(s, now(), 10, "d1").await;
    let handed: Vec<&Delivery> = first.iter().map(|q| &q.delivery).collect();
    assert_eq!(handed, [&update, &other], "the DELETE left with its UPDATE");
    assert!(claim(s, now(), 10, "d2").await.is_empty());

    assert!(s.complete(first[0].id, "d1").await.unwrap());
    let next = claim(s, now(), 10, "d2").await;
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].delivery, delete);

    // On a broker an operation is part of the topic, and the order still holds.
    let on = |operation: &str, d: &Delivery| Delivery {
        subscription_id: None,
        route: Route::Topic {
            topic: format!("programs/{operation}"),
        },
        ..d.clone()
    };
    let queue = vec![on("update", &update), on("delete", &delete)];
    s.enqueue(queue, now()).await.unwrap();
    let first = claim(s, now(), 10, "d1").await;
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].delivery.notification.operation, Operation::Update);
}

/// The same across a failure: what is behind a retry waits for the retry.
pub async fn an_entry_waits_for_a_retry_before_it(s: &dyn Storage) {
    let update = then(&delivery(s, "a").await, Operation::Update);
    let delete = then(&update, Operation::Delete);
    s.enqueue(vec![update, delete], now()).await.unwrap();
    let claimed = claim(s, now(), 10, "d1").await;
    let policy = RetryPolicy {
        max_attempts: 5,
        base_delay: core::time::Duration::from_secs(60),
        max_delay: core::time::Duration::from_secs(60),
        seed: 0,
    };
    let failure = DeliveryFailure::retriable("503");
    s.record_failure(claimed[0].id, "d1", &failure, now(), &policy)
        .await
        .unwrap();

    assert!(
        claim(s, now(), 10, "d1").await.is_empty(),
        "the DELETE overtook an UPDATE that is still to be retried"
    );
    let retried = claim(s, later(), 10, "d1").await;
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].id, claimed[0].id);
}

/// One that was given up on holds up nothing, and is gone once something newer has arrived.
pub async fn an_abandoned_entry_holds_up_nothing(s: &dyn Storage) {
    let update = then(&delivery(s, "a").await, Operation::Update);
    let delete = then(&update, Operation::Delete);
    s.enqueue(vec![update, delete.clone()], now())
        .await
        .unwrap();
    let claimed = claim(s, now(), 10, "d1").await;
    let failure = DeliveryFailure::permanent("400");
    s.record_failure(claimed[0].id, "d1", &failure, now(), &eager())
        .await
        .unwrap();

    let next = claim(s, now(), 10, "d1").await;
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].delivery, delete);
    assert!(s.complete(next[0].id, "d1").await.unwrap());
    // Reviving the UPDATE now would undo the DELETE at the receiver.
    assert!(s.outbox_stats(now()).await.unwrap().is_idle());
}

/// Nor does it come back while a newer change is on its way, or after that one has arrived.
pub async fn a_revived_entry_never_follows_a_newer_one(s: &dyn Storage) {
    let update = then(&delivery(s, "a").await, Operation::Update);
    let delete = then(&update, Operation::Delete);
    s.enqueue(vec![update, delete.clone()], now())
        .await
        .unwrap();
    let claimed = claim(s, now(), 10, "d1").await;
    let failure = DeliveryFailure::permanent("400");
    s.record_failure(claimed[0].id, "d1", &failure, now(), &eager())
        .await
        .unwrap();
    let in_flight = claim(s, now(), 10, "d1").await;
    assert_eq!(in_flight[0].delivery, delete);

    assert_eq!(s.revive_dead(now()).await.unwrap(), 1);
    let beside = claim(s, now(), 10, "d2").await;
    assert!(beside.is_empty(), "two changes to one object in flight");
    assert!(s.complete(in_flight[0].id, "d1").await.unwrap());
    assert!(s.outbox_stats(now()).await.unwrap().is_idle());
}

/// A subscription to one programme's reports hears of those, and of no other programme's.
pub async fn a_programme_scoped_subscription_hears_that_programmes_reports(s: &dyn Storage) {
    let mut events = Vec::new();
    for name in ["a", "b"] {
        let p = s
            .create_program(program(name), now(), &Fanout::none())
            .await
            .unwrap();
        let e = s
            .create_event(EventRequest::new(p.id.clone()), now(), &Fanout::none())
            .await
            .unwrap();
        s.create_subscription(
            SubscriptionRequest {
                program_id: Some(p.id),
                ..watching("bl", ObjectType::Report, "https://example.com/hook")
            },
            ClientId::new("bl").unwrap(),
            OwnerKind::BusinessLogic,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
        events.push(e.id);
    }
    for event in &events {
        let request =
            ReportRequest::new(event.clone(), ClientName::new("ven-1").unwrap(), Vec::new());
        s.create_report(request, ClientId::new("c1").unwrap(), now(), &everyone())
            .await
            .unwrap();
    }
    let queued = claim(s, now(), 10, "d1").await;
    let mut told: Vec<_> = queued
        .iter()
        .map(|q| q.delivery.subscription_id.clone())
        .collect();
    told.dedup();
    assert_eq!((queued.len(), told.len()), (2, 2), "{queued:?}");
}

/// A resource belongs to whoever its VEN belongs to, also after business logic moved the VEN.
pub async fn a_ven_takes_its_resources_to_another_client(s: &dyn Storage) {
    let v = s
        .create_ven(ven("c1", "ven-x", &[]), &Fanout::none())
        .await
        .unwrap();
    let meter = s
        .create_resource(
            crate::model::Resource {
                client_id: v.client_id.clone(),
                ..resource(&v.id, "meter", &[])
            },
            &Fanout::none(),
        )
        .await
        .unwrap();
    let c2 = ClientId::new("c2").unwrap();
    let update = VenUpdate {
        ven_name: v.ven_name.clone(),
        attributes: None,
        grant: Some((c2.clone(), Vec::new())),
    };
    s.update_ven(&v.id, update, later(), &Fanout::none())
        .await
        .unwrap();

    let moved = s.get_resource(&meter.id).await.unwrap();
    assert_eq!(moved.client_id, c2);
    assert!(moved.modification_date_time > meter.modification_date_time);
    for (client, count) in [("c1", 0), ("c2", 1)] {
        let query = ResourceQuery {
            ven_id: None,
            resource_name: None,
            access: Access::list(ven_role(client, &[]), Vec::new()),
            page: page(),
        };
        let seen = s.list_resources(&query).await.unwrap();
        assert_eq!(seen.len(), count, "{client}");
    }
}

/// The VEN changed hands between a caller's look at it and the write: the resource states the
/// owner the VEN has now.
pub async fn a_resource_states_the_owner_its_ven_has_now(s: &dyn Storage) {
    let v = s
        .create_ven(ven("c1", "ven-x", &[]), &Fanout::none())
        .await
        .unwrap();
    let c2 = ClientId::new("c2").unwrap();
    let update = VenUpdate {
        ven_name: v.ven_name.clone(),
        attributes: None,
        grant: Some((c2.clone(), Vec::new())),
    };
    s.update_ven(&v.id, update, later(), &Fanout::none())
        .await
        .unwrap();
    let stale = crate::model::Resource {
        client_id: v.client_id.clone(),
        ..resource(&v.id, "meter", &[])
    };
    let made = s.create_resource(stale, &Fanout::none()).await.unwrap();
    assert_eq!(made.client_id, c2);
    assert_eq!(s.get_resource(&made.id).await.unwrap(), made);

    let other = s
        .create_ven(ven("c3", "ven-y", &[]), &Fanout::none())
        .await
        .unwrap();
    let to_other = ResourceUpdate {
        resource_name: made.resource_name.clone(),
        attributes: None,
        grant: Some((other.id.clone(), Vec::new())),
    };
    let moved = s
        .update_resource(&made.id, to_other, later(), &Fanout::none())
        .await
        .unwrap();
    assert_eq!(moved.client_id, other.client_id);
    assert_eq!(s.get_resource(&made.id).await.unwrap(), moved);
}

/// Two subscriptions with one callback URL share a lane, not a fate: what one was refused stays on
/// record when the other is served.
pub async fn a_delivery_leaves_another_subscriptions_dead_letter(s: &dyn Storage) {
    let hook = "https://example.com/hook";
    for client in ["alice", "bob"] {
        s.create_subscription(
            watching(client, ObjectType::Program, hook),
            ClientId::new(client).unwrap(),
            OwnerKind::BusinessLogic,
            now(),
            &Fanout::none(),
        )
        .await
        .unwrap();
    }
    s.create_program(program("x"), now(), &everyone())
        .await
        .unwrap();
    let first = claim(s, now(), 10, "d").await;
    let refused = DeliveryFailure::permanent("401");
    s.record_failure(first[0].id, "d", &refused, now(), &eager())
        .await
        .unwrap();
    let second = claim(s, now(), 10, "d").await;
    assert_ne!(
        first[0].delivery.subscription_id,
        second[0].delivery.subscription_id
    );
    assert!(s.complete(second[0].id, "d").await.unwrap());
    assert_eq!(s.dead_letters(10).await.unwrap().len(), 1);
    assert_eq!(s.revive_dead(now()).await.unwrap(), 1);
}

// ---------------------------------------------------------------------------
// Fairness and bounds
// ---------------------------------------------------------------------------

/// One client's backlog is that client's: it gets its share of a claim, and the rest get theirs.
pub async fn a_backlog_takes_no_more_than_its_clients_share(s: &dyn Storage) {
    let to = |client: &str, d: &Delivery| Delivery {
        subscription_id: None,
        route: Route::Socket {
            client_id: ClientId::new(client).unwrap(),
        },
        ..d.clone()
    };
    let mut queue = Vec::new();
    for n in 0..6 {
        queue.push(to("busy", &delivery(s, &format!("p{n}")).await));
    }
    queue.push(to("quiet", &queue[0]));
    s.enqueue(queue, now()).await.unwrap();

    let fair = |limit| Claim {
        limit,
        per_client: 2,
        ..claiming(Channel::WebSocket, "d1")
    };
    let clients = |claimed: &[Queued]| -> Vec<String> {
        let to = claimed
            .iter()
            .filter_map(|q| q.delivery.route.socket_client());
        to.map(ToString::to_string).collect()
    };
    // Last in the queue, and still in a claim of two: everybody's first before anybody's second.
    let first = s.claim_due(&fair(2)).await.unwrap();
    assert_eq!(clients(&first), ["busy", "quiet"]);
    let second = s.claim_due(&fair(10)).await.unwrap();
    assert_eq!(clients(&second), ["busy"], "two in flight is its share");
    assert!(s.claim_due(&fair(10)).await.unwrap().is_empty());

    assert!(s.complete(first[0].id, "d1").await.unwrap());
    assert_eq!(s.claim_due(&fair(10)).await.unwrap().len(), 1);
}

/// A frame goes to an instance that holds its client's socket, and is dropped if none turns up.
pub async fn a_frame_waits_for_its_socket_and_not_for_ever(s: &dyn Storage) {
    let base = delivery(s, "tou").await;
    let frame = Delivery {
        subscription_id: None,
        route: Route::Socket {
            client_id: ClientId::new("here").unwrap(),
        },
        ..base.clone()
    };
    s.enqueue(vec![frame, base], now()).await.unwrap();

    let elsewhere = [ClientId::new("elsewhere").unwrap()];
    let here = [ClientId::new("here").unwrap()];
    let with = |sockets| Claim {
        sockets: Some(sockets),
        ..claiming(Channel::WebSocket, "d1")
    };
    assert!(s.claim_due(&with(&elsewhere)).await.unwrap().is_empty());
    assert_eq!(s.expire_frames(now()).await.unwrap(), 0, "not yet");
    let soon = now()
        .checked_add(core::time::Duration::from_secs(1))
        .unwrap();
    assert_eq!(s.expire_frames(soon).await.unwrap(), 1);
    assert!(s.claim_due(&with(&here)).await.unwrap().is_empty());
    // A webhook is a matter for retries, not for this.
    assert_eq!(s.outbox_stats(now()).await.unwrap().pending, 1);
}

/// A client may hold so many subscriptions, and one of those so many undelivered notifications.
pub async fn a_subscriber_costs_no_more_than_its_limits(s: &dyn Storage) {
    let limits = SubscriberLimits {
        subscriptions_per_client: 2,
        undelivered_per_subscription: 3,
    };
    let fanout = Fanout::new(now(), None, limits);
    let subscribe = |client: &'static str| {
        s.create_subscription(
            watching(client, ObjectType::Program, "https://example.com/hook"),
            ClientId::new(client).unwrap(),
            OwnerKind::BusinessLogic,
            now(),
            &fanout,
        )
    };
    let full = subscribe("c1").await.unwrap();
    let spare = subscribe("c1").await.unwrap();
    let refused = subscribe("c1").await;
    assert!(
        matches!(refused, Err(StorageError::LimitReached { limit: 2, .. })),
        "{refused:?}"
    );
    s.delete_subscription(&spare.id, &fanout).await.unwrap();

    for n in 0..5 {
        s.create_program(program(&format!("p{n}")), now(), &fanout)
            .await
            .unwrap();
    }
    assert_eq!(s.outbox_stats(now()).await.unwrap().pending, 3);
    // Dropped where somebody can see it, and the subscriber is not thereby called dead.
    let health = s.subscriber_health().await.unwrap();
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].subscription_id, full.id);
    assert_eq!((health[0].dropped, health[0].consecutive_failures), (2, 0));
    assert!(!health[0].is_cut_off(now()));

    // What was lost stays lost when the next one gets through.
    let policy = BreakerPolicy::default();
    s.note_delivery(&full.id, false, now(), &policy, None)
        .await
        .unwrap();
    let health = s.subscriber_health().await.unwrap();
    assert_eq!(health.len(), 1, "a success wiped out what was dropped");
    assert_eq!(health[0].dropped, 2);
}

/// Past its cooldown a cut-off subscriber gets one notification, not all of them: that one is the
/// probe, and until it is settled the endpoint is still presumed dead.
pub async fn a_cut_off_subscriber_is_probed_once(s: &dyn Storage) {
    let subscription = subscription_for(s, "c1").await;
    let policy = BreakerPolicy {
        threshold: 1,
        cooldown: core::time::Duration::from_secs(600),
    };
    s.note_delivery(&subscription, true, now(), &policy, Some("gone"))
        .await
        .unwrap();
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let write = |at| {
        let request = hourly(&p.id, now(), 1);
        async move {
            let fanout = Fanout::new(at, None, SubscriberLimits::default());
            s.create_event(request, at, &fanout).await.unwrap();
        }
    };
    write(now()).await;
    assert_eq!(s.outbox_stats(now()).await.unwrap().pending, 0);
    for _ in 0..3 {
        write(later()).await;
    }
    assert_eq!(s.outbox_stats(now()).await.unwrap().pending, 1);
    // It answers, and everything flows again.
    let probe = claim(s, later(), 10, "d1").await;
    assert!(s.complete(probe[0].id, "d1").await.unwrap());
    s.note_delivery(&subscription, false, later(), &policy, None)
        .await
        .unwrap();
    for _ in 0..3 {
        write(later()).await;
    }
    assert_eq!(s.outbox_stats(now()).await.unwrap().pending, 3);
}

/// Deleting a subscription stops its deliveries, retries and dead letters included, and forgets its
/// health. Its owner still hears that it is gone, if it asked to.
pub async fn what_a_subscription_had_queued_goes_with_it(s: &dyn Storage) {
    let fanout = deletions_subscriber(s, "c1", vec![ObjectType::Subscription]).await;
    let doomed = subscription_for(s, "c1").await;
    let p = s
        .create_program(program("tou"), now(), &fanout)
        .await
        .unwrap();
    for _ in 0..2 {
        s.create_event(hourly(&p.id, now(), 1), now(), &fanout)
            .await
            .unwrap();
    }
    let claimed = claim(s, now(), 1, "d1").await;
    let failure = DeliveryFailure::permanent("410");
    s.record_failure(claimed[0].id, "d1", &failure, now(), &eager())
        .await
        .unwrap();
    let policy = BreakerPolicy::default();
    s.note_delivery(&doomed, true, now(), &policy, Some("410"))
        .await
        .unwrap();
    let stats = s.outbox_stats(now()).await.unwrap();
    assert_eq!((stats.pending, stats.dead), (1, 1));

    s.delete_subscription(&doomed, &fanout).await.unwrap();
    let left = claim(s, now(), 10, "d1").await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].delivery.notification.object.id(), &doomed);
    assert_eq!(s.outbox_stats(now()).await.unwrap().dead, 0);
    // A delivery that was in flight comes back to a subscription that is no longer there.
    s.note_delivery(&doomed, true, now(), &policy, Some("410"))
        .await
        .unwrap();
    assert!(s.subscriber_health().await.unwrap().is_empty());
}

/// Dead letters are kept for a while and not for ever, oldest first and so many at a time.
pub async fn dead_letters_age_out(s: &dyn Storage) {
    for (name, at) in [("a", now()), ("b", now()), ("c", later())] {
        let d = delivery(s, name).await;
        s.enqueue(vec![d], at).await.unwrap();
    }
    let waiting = delivery(s, "d").await;
    let failure = DeliveryFailure::permanent("410");
    for entry in claim(s, later(), 10, "d1").await {
        s.record_failure(entry.id, "d1", &failure, now(), &eager())
            .await
            .unwrap();
    }
    s.enqueue(vec![waiting], now()).await.unwrap();

    assert_eq!(s.purge_dead_letters(later(), 1).await.unwrap(), 1);
    let left: Vec<String> = s
        .dead_letters(10)
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.destination)
        .collect();
    assert_eq!(left, ["https://example.com/c", "https://example.com/b"]);
    assert_eq!(s.purge_dead_letters(later(), 10).await.unwrap(), 1);
    assert_eq!(s.purge_dead_letters(later(), 10).await.unwrap(), 0);
    let stats = s.outbox_stats(now()).await.unwrap();
    assert_eq!(
        (stats.pending, stats.dead),
        (1, 1),
        "only what is old and dead goes"
    );
}

// ---------------------------------------------------------------------------
// Walking a collection
// ---------------------------------------------------------------------------

/// "Exactly one representation of each object in a collection is returned over the sequence of
/// requests" `[Def §Pagination]`, also when objects of pages already read are deleted meanwhile.
/// Counting them, as `skip` does, would then miss as many of the ones still to come.
pub async fn a_walk_survives_deletions_behind_it(s: &dyn Storage) {
    let mut expected = Vec::new();
    for n in 0..7 {
        // The first four in one second, so that the tie-break carries the walk too.
        let at = if n < 4 { now() } else { later() };
        let p = s
            .create_program(program(&format!("p{n}")), at, &Fanout::none())
            .await
            .unwrap();
        expected.push(p.id);
    }
    let mut walked = Vec::new();
    let mut after = None;
    loop {
        let query = ProgramQuery {
            page: Page {
                after,
                skip: 0,
                limit: 2,
            },
            ..programs(bl())
        };
        let found = s.list_programs(&query).await.unwrap();
        let Some(last) = found.last() else {
            break;
        };
        after = Some(last.position());
        // By turns the object the walk stands on, and the one before it. The other of the two stays,
        // so a walk that ignores where it stands meets it again.
        let gone = usize::from(walked.len() % 4 == 0).min(found.len() - 1);
        s.delete_program(&found[gone].id, &Fanout::none())
            .await
            .unwrap();
        walked.extend(found.into_iter().map(|p| p.id));
        assert!(walked.len() <= expected.len(), "the walk repeats itself");
    }
    assert_eq!(walked, expected);
}

// ---------------------------------------------------------------------------
// Races
//
// Each runs its writes at once, many times over. On a backend that computes from a row it has not
// locked, some round goes wrong; none may, so a failure here is a defect and never bad luck.
// ---------------------------------------------------------------------------

const ROUNDS: usize = 20;

/// Everything announced so far, in the order it is delivered.
async fn announced(s: &dyn Storage) -> Vec<Notification> {
    let mut out = Vec::new();
    loop {
        let claimed = claim(s, later(), 100, "races").await;
        if claimed.is_empty() {
            return out;
        }
        for entry in claimed {
            assert!(s.complete(entry.id, "races").await.unwrap());
            out.push(entry.delivery.notification);
        }
    }
}

fn is_gone<T>(outcome: &Result<T, StorageError>) -> bool {
    matches!(outcome, Err(StorageError::NotFound { .. }))
}

/// A programme and an event under it, with somebody watching events.
async fn an_event_to_race_for(s: &dyn Storage, n: usize) -> crate::model::Event {
    let p = s
        .create_program(program(&format!("race-{n}")), now(), &Fanout::none())
        .await
        .unwrap();
    s.create_event(hourly(&p.id, now(), 1), now(), &Fanout::none())
        .await
        .unwrap()
}

fn named(event: &crate::model::Event, name: &str) -> EventRequest {
    EventRequest {
        event_name: Some(name.into()),
        ..event.content.clone()
    }
}

/// Two updates at once: both happen, one after the other, and the last one announced is the one
/// that is stored.
pub async fn racing_updates_are_announced_as_they_happened(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;
    for n in 0..ROUNDS {
        let event = an_event_to_race_for(s, n).await;
        let (a, b) = tokio::join!(
            s.update_event(&event.id, named(&event, "a"), now(), &fanout),
            s.update_event(&event.id, named(&event, "b"), now(), &fanout),
        );
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_ne!(
            a.modification_date_time, b.modification_date_time,
            "two changes with one stamp: a poller sees one of them"
        );
        let stored = AnyObject::Event(s.get_event(&event.id).await.unwrap());
        let told = announced(s).await;
        assert_eq!(told.len(), 2);
        assert_eq!(
            told[1].object, stored,
            "receivers end up with the older version"
        );
    }
}

/// An update and a deletion at once: the object ends up gone, and the last thing said is that.
pub async fn a_deletion_is_the_last_thing_announced(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;
    for n in 0..ROUNDS {
        let event = an_event_to_race_for(s, n).await;
        let (updated, deleted) = tokio::join!(
            s.update_event(&event.id, named(&event, "a"), now(), &fanout),
            s.delete_event(&event.id, &fanout),
        );
        assert!(updated.is_ok() || is_gone(&updated), "{updated:?}");
        let deleted = deleted.unwrap();
        if let Ok(updated) = &updated {
            assert_eq!(&deleted, updated, "it deleted a version nobody has seen");
        }
        assert!(is_gone(&s.get_event(&event.id).await));
        let told = announced(s).await;
        assert_eq!(told.len(), 1 + usize::from(updated.is_ok()));
        assert_eq!(told[told.len() - 1].operation, Operation::Delete);
    }
}

/// Two deletions at once: one deletes, the other finds nothing, and it is announced once.
pub async fn a_deletion_happens_once(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;
    for n in 0..ROUNDS {
        let event = an_event_to_race_for(s, n).await;
        let (a, b) = tokio::join!(
            s.delete_event(&event.id, &fanout),
            s.delete_event(&event.id, &fanout),
        );
        assert!(
            (a.is_ok() && is_gone(&b)) || (is_gone(&a) && b.is_ok()),
            "{a:?} {b:?}"
        );
        assert_eq!(announced(s).await.len(), 1);
    }
}

/// An event created while its programme is deleted either was refused, or went with the programme
/// and was announced as going.
pub async fn nothing_is_created_under_a_deletion(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;
    for n in 0..ROUNDS {
        let event = an_event_to_race_for(s, n).await;
        let program_id = &event.content.program_id;
        let (deleted, created) = tokio::join!(
            s.delete_program(program_id, &fanout),
            s.create_event(named(&event, "late"), now(), &fanout),
        );
        deleted.unwrap();
        let told = announced(s).await;
        let gone = |id: &ObjectId| {
            told.iter()
                .any(|t| t.operation == Operation::Delete && t.object.id() == id)
        };
        assert!(gone(&event.id));
        match created {
            Ok(late) => {
                assert!(is_gone(&s.get_event(&late.id).await));
                assert!(gone(&late.id), "it went without a word: {told:?}");
            }
            Err(e) => assert!(matches!(e, StorageError::DanglingReference { .. }), "{e:?}"),
        }
    }
}

/// A VEN renames itself while business logic takes a target from it: the target stays taken.
pub async fn a_ven_cannot_write_back_a_revoked_target(s: &dyn Storage) {
    let client = ClientId::new("c1").unwrap();
    let v = s
        .create_ven(ven("c1", "ven-0", &[]), &Fanout::none())
        .await
        .unwrap();
    let r = s
        .create_resource(resource(&v.id, "meter-0", &[]), &Fanout::none())
        .await
        .unwrap();
    let of_ven = |n: usize, targets: Option<Vec<Target>>| VenUpdate {
        ven_name: VenName::new(format!("ven-{n}")).unwrap(),
        attributes: None,
        grant: targets.map(|t| (client.clone(), t)),
    };
    let of_resource = |n: usize, targets: Option<Vec<Target>>| ResourceUpdate {
        resource_name: ResourceName::new(format!("meter-{n}")).unwrap(),
        attributes: None,
        grant: targets.map(|t| (v.id.clone(), t)),
    };
    let none = Fanout::none();
    for n in 0..ROUNDS {
        let granted = Some(vec![target("group1")]);
        s.update_ven(&v.id, of_ven(n, granted.clone()), now(), &none)
            .await
            .unwrap();
        s.update_resource(&r.id, of_resource(n, granted), now(), &none)
            .await
            .unwrap();
        let revoked = Some(Vec::new());
        let (a, b, c, d) = tokio::join!(
            s.update_ven(&v.id, of_ven(n + 1, None), now(), &none),
            s.update_ven(&v.id, of_ven(n + 2, revoked.clone()), now(), &none),
            s.update_resource(&r.id, of_resource(n + 1, None), now(), &none),
            s.update_resource(&r.id, of_resource(n + 2, revoked), now(), &none),
        );
        a.unwrap();
        b.unwrap();
        c.unwrap();
        d.unwrap();
        assert!(s.grant_for(&client).await.unwrap().is_empty());
        assert!(s.get_ven(&v.id).await.unwrap().targets.is_empty());
        assert!(s.get_resource(&r.id).await.unwrap().targets.is_empty());
    }
}

/// Once a subscription's deletion is answered nothing is queued for it, by a write that was already
/// under way either.
pub async fn a_deleted_subscription_hears_nothing_more(s: &dyn Storage) {
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    for _ in 0..ROUNDS {
        let subscription = subscription_for(s, "c1").await;
        let fanout = everyone();
        let write = || s.create_event(hourly(&p.id, now(), 1), now(), &fanout);
        let (a, gone, b) = tokio::join!(
            write(),
            s.delete_subscription(&subscription, &fanout),
            write(),
        );
        a.unwrap();
        gone.unwrap();
        b.unwrap();
        assert!(s.outbox_stats(now()).await.unwrap().is_idle());
    }
}

/// Writes go through while a dispatcher works, and what they queue is delivered once each.
pub async fn a_busy_dispatcher_and_writers_do_not_fail_each_other(s: &dyn Storage) {
    let fanout = one_subscriber(s).await;
    let p = s
        .create_program(program("tou"), now(), &Fanout::none())
        .await
        .unwrap();
    let writer = || async {
        for _ in 0..ROUNDS {
            s.create_event(hourly(&p.id, now(), 1), now(), &fanout)
                .await
                .unwrap();
        }
    };
    let seen = std::sync::Mutex::new(Vec::new());
    let dispatcher = |owner: &'static str| {
        let seen = &seen;
        async move {
            while seen.lock().unwrap().len() < 3 * ROUNDS {
                let few = Claim {
                    limit: 5,
                    ..claiming(Channel::Webhook, owner)
                };
                for entry in s.claim_due(&few).await.unwrap() {
                    assert!(s.complete(entry.id, owner).await.unwrap());
                    let id = entry.delivery.notification.object.id().clone();
                    seen.lock().unwrap().push(id);
                }
                tokio::task::yield_now().await;
            }
        }
    };
    // Waiting for ever is how losing one would look.
    let all = async {
        tokio::join!(
            writer(),
            writer(),
            writer(),
            dispatcher("a"),
            dispatcher("b")
        )
    };
    tokio::time::timeout(core::time::Duration::from_secs(60), all)
        .await
        .expect("a notification was never delivered");
    let mut seen = seen.into_inner().unwrap();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 3 * ROUNDS, "delivered twice");
}

/// A broker's topics are fed without a single subscription, and a write announced to nobody queues
/// nothing.
pub async fn a_broker_hears_every_write(s: &dyn Storage) {
    let v = s
        .create_ven(ven("c1", "ven-1", &["group1"]), &Fanout::none())
        .await
        .unwrap();
    let topics = Topics::new("openadr");
    let fanout = Fanout::new(now(), Some(topics), SubscriberLimits::default());
    let mut targeted = program("tou");
    targeted.targets = vec![target("group1")];
    s.create_program(targeted, now(), &fanout).await.unwrap();
    s.create_program(program("quiet"), now(), &Fanout::none())
        .await
        .unwrap();
    let topics: Vec<String> = claim(s, now(), 10, "d1")
        .await
        .iter()
        .filter_map(|q| q.delivery.route.topic().map(ToString::to_string))
        .collect();
    let private = format!("openadr/programs/vens/{}/create", v.id);
    assert_eq!(topics, ["openadr/programs/create".to_string(), private]);
}

/// Run everything against one backend.
///
/// Each behaviour gets a freshly built backend, because they are not independent otherwise.
macro_rules! run_suite {
    // A backend that needs a server produces `None` only when whoever runs the tests has switched
    // it off, and says so. With no server to be had it fails instead: a suite that quietly passes
    // because it did nothing is how a backend stops being tested without anyone noticing.
    //
    // The first store is for that decision. Each behaviour then builds its own backend, because
    // they are not independent otherwise.
    (@optional $make:expr) => {
        #[tokio::test]
        async fn storage_conformance() {
            if $make.await.is_none() {
                return;
            }
            macro_rules! check {
                ($name:ident) => {{
                    let backend = $make
                        .await
                        .expect("the backend answered a moment ago");
                    super::super::suite::$name(backend.as_ref()).await;
                }};
            }
            super::super::suite::run_suite!(@list);
        }
    };
    ($make:expr) => {
        #[tokio::test]
        async fn storage_conformance() {
            macro_rules! check {
                ($name:ident) => {{
                    let backend = $make.await;
                    super::super::suite::$name(backend.as_ref()).await;
                }};
            }
            super::super::suite::run_suite!(@list);
        }
    };
    (@list) => {{
            // Listed explicitly rather than discovered, so that adding a behaviour to the suite
            // fails to compile until every backend runs it.
            check!(programme_names_are_unique);
            check!(every_1_1_0_optional_field_survives_storage);
            check!(an_event_needs_an_existing_programme);
            check!(deleting_a_programme_takes_its_events_and_reports);
            check!(deleting_a_ven_takes_its_resources);
            check!(one_ven_object_per_client);
            check!(ven_names_are_unique);
            check!(resource_names_are_unique_within_a_ven);
            check!(a_no_op_update_does_not_bump_the_modification_time);
            check!(identifiers_are_sequenced_per_kind);
            check!(a_missing_object_is_reported_not_invented);
            check!(pagination_is_ordered_and_complete);
            check!(creation_order_survives_same_second_stamps);
            check!(a_change_always_moves_the_modification_stamp);
            check!(privacy_filtering_happens_before_pagination);
            check!(the_active_filter_narrows_before_pagination);
            check!(an_event_with_no_intervals_is_always_active);
            check!(a_cancelled_event_is_never_active);
            check!(an_updated_event_gets_a_fresh_active_window);
            check!(untargeted_objects_are_visible_to_everyone);
            check!(a_ven_sees_what_it_is_granted_without_asking);
            check!(the_target_query_is_the_target_rule);
            check!(ownership_filters_reports);
            check!(a_resource_is_owned_through_its_ven);
            check!(a_ven_is_found_by_the_client_that_owns_it);
            check!(an_update_keeps_the_identity_and_replaces_the_content);
            check!(a_delete_returns_the_object_and_then_it_is_gone);
            check!(a_reachable_backend_reports_itself_healthy);
            check!(waiting_for_work_returns_within_its_timeout);
            check!(subscriptions_filter_by_watched_object_type);
            check!(ownership_filters_subscriptions);
            check!(subscriptions_come_back_in_creation_order);
            check!(a_target_query_filters_owned_collections);
            check!(a_ven_sees_its_own_targeted_object_without_naming_targets);
            check!(name_lookups_are_exact);
            check!(a_grant_unions_ven_and_resource_targets);
            check!(an_unknown_client_has_an_empty_grant);
            check!(an_event_survives_storage_unchanged);
            check!(a_ven_survives_storage_unchanged);
            check!(a_queued_delivery_comes_back_intact);
            check!(every_route_kind_comes_back_as_itself);
            check!(a_claimed_entry_is_not_handed_to_a_second_dispatcher);
            check!(an_expired_lease_releases_the_entry);
            check!(completing_an_entry_removes_it);
            check!(a_failure_counts_and_is_retried_until_it_is_abandoned);
            check!(a_retry_waits_for_its_backoff);
            check!(a_permanent_failure_is_abandoned_on_the_first_attempt);
            check!(the_queue_drains_in_the_order_it_was_filled);
            check!(the_stats_say_how_far_behind_the_queue_is);
            check!(an_abandoned_entry_can_be_seen_and_revived);
            check!(a_write_queues_its_own_notifications);
            check!(a_cascade_announces_what_it_deleted);
            check!(a_programme_scoped_subscription_goes_with_its_programme);
            check!(an_event_deletion_announces_its_reports);
            check!(a_ven_deletion_announces_its_resources);
            check!(a_write_that_fails_queues_nothing);
            check!(a_targeted_event_reaches_business_logic_and_the_granted);
            check!(the_breaker_counts_consecutive_abandonments);
            check!(every_breaker_can_be_closed_at_once);
            check!(retention_removes_the_oldest_reports_first);
            check!(retention_touches_nothing_but_reports);
            check!(the_report_stats_say_how_far_back_the_data_goes);
            check!(an_entry_waits_for_the_one_before_it);
            check!(an_entry_waits_for_a_retry_before_it);
            check!(an_abandoned_entry_holds_up_nothing);
            check!(a_revived_entry_never_follows_a_newer_one);
            check!(a_programme_scoped_subscription_hears_that_programmes_reports);
            check!(a_ven_takes_its_resources_to_another_client);
            check!(a_resource_states_the_owner_its_ven_has_now);
            check!(a_delivery_leaves_another_subscriptions_dead_letter);
            check!(a_backlog_takes_no_more_than_its_clients_share);
            check!(a_frame_waits_for_its_socket_and_not_for_ever);
            check!(a_subscriber_costs_no_more_than_its_limits);
            check!(a_cut_off_subscriber_is_probed_once);
            check!(what_a_subscription_had_queued_goes_with_it);
            check!(dead_letters_age_out);
            check!(a_walk_survives_deletions_behind_it);
            check!(racing_updates_are_announced_as_they_happened);
            check!(a_deletion_is_the_last_thing_announced);
            check!(a_deletion_happens_once);
            check!(nothing_is_created_under_a_deletion);
            check!(a_ven_cannot_write_back_a_revoked_target);
            check!(a_deleted_subscription_hears_nothing_more);
            check!(a_busy_dispatcher_and_writers_do_not_fail_each_other);
            check!(a_broker_hears_every_write);
    }};
}

pub(crate) use run_suite;
