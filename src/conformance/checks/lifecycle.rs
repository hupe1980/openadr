//! Creating, replacing, naming and deleting objects.

use serde_json::{Value, json};

use super::super::Runner;
use super::super::run::{As, Step, expect, fail, id_of};
use crate::model::Timestamp;

/// A timestamp field, which must be there and in the 1.1.0 form.
fn stamp(object: &Value, field: &str) -> Step<Timestamp> {
    match object[field].as_str().map(str::parse) {
        Some(Ok(stamp)) => Ok(stamp),
        _ => fail(format!(
            "{field} is {}; it must be an RFC 3339 instant with T, Z or an offset, and whole seconds",
            object[field]
        )),
    }
}

pub(super) async fn create_stamps_metadata(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("program") });
    let created = run.create(As::Bl, "programs", &body).await?;
    expect(
        created["objectType"] == "PROGRAM",
        format!("objectType is {} (expected PROGRAM)", created["objectType"]),
    )?;
    stamp(&created, "createdDateTime")?;
    stamp(&created, "modificationDateTime").map(drop)
}

pub(super) async fn create_ignores_client_metadata(run: &Runner) -> Step {
    let body = json!({
        "programName": run.name("program"),
        "id": "client-chosen-id",
        "createdDateTime": "1999-01-01T00:00:00Z",
        "objectType": "PROGRAM",
    });
    let created = run.create(As::Bl, "programs", &body).await?;
    expect(
        created["id"] != "client-chosen-id",
        "the VTN honoured an id supplied by the client; ids are the VTN's to assign",
    )?;
    expect(
        created["createdDateTime"] != "1999-01-01T00:00:00Z",
        "the VTN honoured a createdDateTime supplied by the client",
    )
}

pub(super) async fn update_moves_modification_time(run: &Runner) -> Step {
    let name = run.name("program");
    let created = run
        .create(As::Bl, "programs", &json!({ "programName": name }))
        .await?;
    // Timestamps are whole seconds: a VTN that reads its clock writes the same one twice within
    // a second, and is right to.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let path = format!("programs/{}", id_of(&created));
    let body = json!({
        "programName": name,
        "programDescriptions": [{ "URL": "https://example.com/tariff" }],
    });
    let response = run.put(As::Bl, &path, &body).await?;
    let Some(updated) = response.json().filter(|_| response.status.is_success()) else {
        return fail(format!("PUT /{path} answered {}", response.status));
    };
    expect(
        stamp(&updated, "createdDateTime")? == stamp(&created, "createdDateTime")?,
        "PUT changed createdDateTime; it records when the object was created",
    )?;
    let (before, after) = (
        stamp(&created, "modificationDateTime")?,
        stamp(&updated, "modificationDateTime")?,
    );
    expect(
        after > before,
        format!(
            "modificationDateTime was {before} and is {after} after a change more than a second \
             later; a client that compares it never sees the update"
        ),
    )
}

pub(super) async fn missing_object(run: &Runner) -> Step {
    let path = "programs/oadr-conformance-no-such-program";
    let response = run.get(As::Bl, path).await?;
    expect(
        response.status.as_u16() == 404,
        format!(
            "a missing programme answered {} (expected 404)",
            response.status
        ),
    )?;
    let Some(problem) = response.problem().filter(|_| is_object(&response.json())) else {
        return fail("the 404 carried no problem body");
    };
    // Every member of `problem` is optional; one that is there must be right.
    expect(
        problem.status.is_none_or(|status| status == 404),
        format!("the 404's problem body says status {:?}", problem.status),
    )
}

fn is_object(json: &Option<Value>) -> bool {
    json.as_ref().is_some_and(Value::is_object)
}

pub(super) async fn malformed_body(run: &Runner) -> Step {
    // A programme with no `programName`, which the schema requires.
    let body = json!({ "programDescriptions": [] });
    let response = run.post(As::Bl, "programs", &body).await?;
    expect(
        response.status.as_u16() == 400,
        format!(
            "a body missing the required programName answered {} (expected 400)",
            response.status
        ),
    )?;
    expect(
        response.problem().is_some() && is_object(&response.json()),
        "the 400 carried no problem body",
    )
}

pub(super) async fn program_name_is_unique(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("program") });
    run.create(As::Bl, "programs", &body).await?;
    let second = run.post(As::Bl, "programs", &body).await?;
    expect(
        second.status.as_u16() == 409,
        format!(
            "a duplicate programName answered {} (expected 409); the name must be unique to a VTN \
             instance",
            second.status
        ),
    )
}

/// The document names `409` for programmes only, so here any refusal counts.
fn refused_as_duplicate(status: u16) -> bool {
    matches!(status, 400 | 409)
}

pub(super) async fn ven_name_is_unique(run: &Runner) -> Step {
    let name = run.name("same-name");
    let body = |client: String| json!({ "clientID": client, "venName": name });
    run.create(As::Bl, "vens", &body(run.name("client")))
        .await?;
    let second = run.post(As::Bl, "vens", &body(run.name("client"))).await?;
    expect(
        refused_as_duplicate(second.status.as_u16()),
        format!(
            "a second ven named {name:?}, of another client, answered {} (expected 409 or 400)",
            second.status
        ),
    )
}

pub(super) async fn resource_name_is_unique(run: &Runner) -> Step {
    let name = run.name("same-name");
    let ven = async || -> Step<Value> {
        let client = run.name("client");
        let body = json!({ "clientID": client, "venName": run.name("ven") });
        let id = id_of(&run.create(As::Bl, "vens", &body).await?);
        Ok(json!({ "clientID": client, "venID": id, "resourceName": name }))
    };
    let (one, other) = (ven().await?, ven().await?);
    run.create(As::Bl, "resources", &one).await?;
    let second = run.post(As::Bl, "resources", &one).await?;
    expect(
        refused_as_duplicate(second.status.as_u16()),
        format!(
            "a second resource named {name:?} under one ven answered {} (expected 409 or 400)",
            second.status
        ),
    )?;
    let elsewhere = run.post(As::Bl, "resources", &other).await?;
    expect(
        elsewhere.status.as_u16() == 201,
        format!(
            "a resource whose name another ven already uses answered {}; the name is unique to its \
             ven, not to the VTN",
            elsewhere.status
        ),
    )
}

pub(super) async fn event_needs_a_programme(run: &Runner) -> Step {
    let body = run.unseen_event("oadr-conformance-no-such-program");
    let response = run.post(As::Bl, "events", &body).await?;
    expect(
        matches!(response.status.as_u16(), 400 | 404 | 409),
        format!(
            "an event naming a programme that does not exist answered {} (expected 400, 404 or \
             409)",
            response.status
        ),
    )
}

/// Delete `parent`, then demand that it and every child answer `404`.
///
/// "Whenever a parent object is deleted a VTN SHALL delete all its children": refusing the delete
/// because there are children is not one of the choices.
async fn delete_takes(run: &Runner, parent: &str, children: &[String]) -> Step {
    let deleted = run.delete(As::Bl, parent).await?;
    expect(
        deleted.status.is_success(),
        format!(
            "DELETE /{parent} answered {}; a VTN deletes a parent together with its children",
            deleted.status
        ),
    )?;
    for path in std::iter::once(parent).chain(children.iter().map(String::as_str)) {
        let after = run.get(As::Bl, path).await?;
        expect(
            after.status.as_u16() == 404,
            format!(
                "after DELETE /{parent}, GET /{path} answered {} (expected 404)",
                after.status
            ),
        )?;
    }
    Ok(())
}

pub(super) async fn programme_delete(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let event = run.make_event(&run.unseen_event(&program)).await?;
    let mut children = vec![format!("events/{event}")];
    if run.offers_websocket().await? {
        let body = run.socket_subscription(Some(&program));
        let subscription = run.create(As::Bl, "subscriptions", &body).await?;
        children.push(format!("subscriptions/{}", id_of(&subscription)));
    }
    delete_takes(run, &format!("programs/{program}"), &children).await
}

pub(super) async fn event_delete(run: &Runner) -> Step {
    for through_programme in [false, true] {
        let program = run.make_program().await?;
        let event = run.make_event(&run.event_body(&program, &[])).await?;
        let report = run
            .create(As::Ven, "reports", &run.report_body(&event))
            .await?;
        let mut children = vec![format!("reports/{}", id_of(&report))];
        let event = format!("events/{event}");
        if through_programme {
            children.push(event);
            delete_takes(run, &format!("programs/{program}"), &children).await?;
        } else {
            delete_takes(run, &event, &children).await?;
        }
    }
    Ok(())
}

pub(super) async fn ven_delete(run: &Runner) -> Step {
    let resource = run.foreign_resource().await?;
    let path = format!("resources/{resource}");
    let found = run
        .fetch(As::Bl, &path, &crate::client::Query::new())
        .await?;
    let ven = found["venID"].as_str().unwrap_or_default();
    delete_takes(run, &format!("vens/{ven}"), &[path]).await
}
