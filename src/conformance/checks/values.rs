//! What must survive a write and a read, and what must be refused.

use serde_json::{Value, json};

use super::super::Runner;
use super::super::run::{As, Step, expect, id_of};
use crate::client::Query;

/// Create an event and read it back by id.
async fn round_trip(run: &Runner, body: &Value) -> Step<Value> {
    let id = id_of(&run.create(As::Bl, "events", body).await?);
    run.fetch(As::Bl, &format!("events/{id}"), &Query::new())
        .await
}

/// Whether `got` says what `sent` said: equal numbers however they are written, and members the
/// VTN added ignored.
pub(super) fn says_the_same(sent: &Value, got: &Value) -> bool {
    match (sent, got) {
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| says_the_same(a, b))
        }
        (Value::Object(a), Value::Object(_)) => a.iter().all(|(k, v)| says_the_same(v, &got[k])),
        _ => sent == got,
    }
}

pub(super) async fn forever(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    body["intervalPeriod"]["duration"] = json!("P9999Y");
    let back = round_trip(run, &body).await?;
    expect(
        back["intervalPeriod"]["duration"] == "P9999Y",
        format!(
            "P9999Y came back as {}; a reader that knows only the specification's spelling takes \
             that for a finite interval",
            back["intervalPeriod"]["duration"]
        ),
    )
}

pub(super) async fn now(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    body["intervalPeriod"]["start"] = json!("0001-01-01T00:00:00Z");
    let back = round_trip(run, &body).await?;
    let start = back["intervalPeriod"]["start"].as_str().unwrap_or_default();
    expect(
        start.starts_with("0001-01-01"),
        format!(
            "a 0001-01-01 start came back as {start:?}; it means \"now\" to the reader, and \
             resolving it at write time fixes it to the writer's clock"
        ),
    )
}

pub(super) async fn intervals(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    body["intervals"] = json!([
        { "id": 0, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [60] }] },
        { "id": 1,
          "intervalPeriod": { "start": "2026-02-11T12:15:00Z", "duration": "PT30M" },
          "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [40] }] },
    ]);
    let back = round_trip(run, &body).await?;
    expect(
        says_the_same(&body["intervals"], &back["intervals"]),
        format!(
            "the intervals came back changed.\n  sent: {}\n  got:  {}",
            body["intervals"], back["intervals"]
        ),
    )
}

/// Numbers, not spellings: `60` and `60.0` are the same price. Nor does this say how the VTN
/// stores them; a 64-bit float passes. A 32-bit one, or a column with two decimals, does not.
pub(super) async fn prices(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    let sent = json!([0.1, 0.28735, 1234.5678, -0.0001, 60]);
    body["intervals"] = json!([{ "id": 0, "payloads": [{ "type": "PRICE", "values": sent }] }]);
    let back = round_trip(run, &body).await?;
    let got = &back["intervals"][0]["payloads"][0]["values"];
    expect(
        says_the_same(&sent, got),
        format!("the prices {sent} came back as {got}"),
    )
}

/// `[CL DEF-02, API-04]`: a VTN writes `2026-01-20T01:01:00Z`, and refuses a fractional, lower-case
/// or `-00:00` timestamp with `400`.
pub(super) async fn datetime_form(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("datetime") });
    let created = run.create(As::Bl, "programs", &body).await?;
    for field in ["createdDateTime", "modificationDateTime"] {
        let value = created[field].as_str().unwrap_or_default();
        let b = value.as_bytes();
        let shaped = match b.len() {
            20 => b[19] == b'Z',
            25 => matches!(b[19], b'+' | b'-') && &value[19..] != "-00:00",
            _ => false,
        };
        expect(
            shaped && b.get(10) == Some(&b'T'),
            format!(
                "{field} was written as {value:?}; 1.1.0 wants a capital T, Z or an offset, and \
                 whole seconds"
            ),
        )?;
    }

    let start = "2026-02-11T12:00:00Z";
    for (start, duration) in [
        ("2026-02-11T12:00:00.000Z", "PT1H"),
        ("2026-02-11t12:00:00Z", "PT1H"),
        ("2026-02-11T12:00:00-00:00", "PT1H"),
        (start, "PT"),
        (start, "one hour"),
    ] {
        let body = json!({
            "programName": run.name("datetime"),
            "intervalPeriod": { "start": start, "duration": duration },
        });
        let response = run.post(As::Bl, "programs", &body).await?;
        expect(
            response.status.as_u16() == 400,
            format!(
                "a programme starting {start:?} for {duration:?} answered {} (expected 400)",
                response.status
            ),
        )?;
    }
    Ok(())
}

/// `[CL API-17]`: a payload may carry its descriptor's `payloadLabel` as its `type`, which is how
/// two series of one payload type are told apart.
pub(super) async fn payload_labels(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    body["payloadDescriptors"] = json!([
        { "payloadType": "PRICE", "payloadLabel": "DAY_AHEAD", "units": "KWH", "currency": "EUR" },
        { "payloadType": "PRICE", "payloadLabel": "INTRADAY", "units": "KWH", "currency": "EUR" }
    ]);
    body["intervals"] = json!([{ "id": 0, "payloads": [
        { "type": "DAY_AHEAD", "values": [0.5] },
        { "type": "INTRADAY", "values": [0.25] }
    ]}]);
    let back = round_trip(run, &body).await?;
    for (part, what) in [
        ("/payloadDescriptors", "the payloadLabels"),
        ("/intervals/0/payloads", "the labelled payloads"),
    ] {
        let got = back.pointer(part).unwrap_or(&Value::Null);
        expect(
            says_the_same(&body.pointer(part).cloned().unwrap_or_default(), got),
            format!("{what} did not come back as written: {got}"),
        )?;
    }
    Ok(())
}

/// `[CL API-13]`: "A reportDescriptor with conditions MUST contain a readingType."
pub(super) async fn report_conditions(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    body["reportDescriptors"] = json!([{
        "payloadType": "USAGE", "frequency": 0,
        "conditions": [{ "type": "DELTA_ABSOLUTE", "values": [2000] }]
    }]);
    let response = run.post(As::Bl, "events", &body).await?;
    expect(
        response.status.as_u16() == 400,
        format!(
            "an event whose reportDescriptor has conditions and no readingType answered {} \
             (expected 400); a VEN cannot tell which reading the thresholds apply to",
            response.status
        ),
    )
}

/// Recommended: the schema bounds the list at 128, and the rule that a violated constraint is a
/// `400` names lengths, ranges, formats and patterns, not item counts `[CL API-03]`.
pub(super) async fn target_lists_are_bounded(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let mut body = run.unseen_event(&program);
    let many: Vec<String> = (0..129).map(|n| format!("t{n}")).collect();
    body["targets"] = json!(many);
    let response = run.post(As::Bl, "events", &body).await?;
    expect(
        response.status.as_u16() == 400,
        format!(
            "an event with 129 targets answered {} (expected 400)",
            response.status
        ),
    )
}
