//! What a VEN files.

use super::super::Runner;
use super::super::run::{As, Step, expect, id_of, ids};
use crate::client::Query;

pub(super) async fn round_trip(run: &Runner) -> Step {
    let event = run.reportable_event().await?;
    let sent = run.report_body(&event);
    let id = id_of(&run.create(As::Ven, "reports", &sent).await?);
    let read = run
        .fetch(As::Bl, &format!("reports/{id}"), &Query::new())
        .await?;
    expect(
        read["objectType"] == "REPORT",
        format!("objectType is {} (expected REPORT)", read["objectType"]),
    )?;
    for (part, why) in [
        ("eventID", "it says which event the numbers answer"),
        ("reportName", "it is the VEN's name for the report"),
        (
            "payloadDescriptors",
            "they carry the unit and the readingType",
        ),
        ("resources", "they carry the readings"),
    ] {
        expect(
            super::values::says_the_same(&sent[part], &read[part]),
            format!(
                "a report's {part} came back changed; {why}.\n  sent: {}\n  got:  {}",
                sent[part], read[part]
            ),
        )?;
    }
    Ok(())
}

/// "A VTN will write the clientID of the requesting VEN": every ownership rule reads that field.
pub(super) async fn is_stamped(run: &Runner) -> Step {
    let event = run.reportable_event().await?;
    let filed = run
        .create(As::Ven, "reports", &run.report_body(&event))
        .await?;
    let read = run
        .fetch(As::Bl, &format!("reports/{}", id_of(&filed)), &Query::new())
        .await?;
    expect(
        read["clientID"].as_str() == Some(run.client_id()),
        format!(
            "a report filed by {:?} carries clientID {}",
            run.client_id(),
            read["clientID"]
        ),
    )
}

pub(super) async fn filters_by_event(run: &Runner) -> Step {
    let (wanted, other) = (run.reportable_event().await?, run.reportable_event().await?);
    let mut filed = Vec::new();
    for event in [&wanted, &other] {
        let report = run
            .create(As::Ven, "reports", &run.report_body(event))
            .await?;
        filed.push(id_of(&report));
    }
    let query = Query::new().param("eventID", &wanted);
    let found = ids(&run.walk(As::Bl, "reports", &query).await?);
    expect(
        found == filed[..1],
        format!(
            "?eventID={wanted} returned {found:?} (expected {:?})",
            &filed[..1]
        ),
    )
}

pub(super) async fn needs_an_event(run: &Runner) -> Step {
    let body = run.report_body("oadr-conformance-no-such-event");
    let response = run.post(As::Ven, "reports", &body).await?;
    expect(
        matches!(response.status.as_u16(), 400 | 404 | 409),
        format!(
            "a report naming an event that does not exist answered {} (expected 400, 404 or 409)",
            response.status
        ),
    )
}
