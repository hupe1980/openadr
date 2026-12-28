//! What belongs to one client and is out of reach of another
//! `[Def §VEN Created Object Privacy]`: `vens`, `resources`, `subscriptions` and `reports`.

use serde_json::{Value, json};

use super::super::Runner;
use super::super::run::{As, Step, expect, fail, id_of, skip};
use crate::client::Query;

/// Skip if the VEN under test has a `ven` object this run did not make: a check that needs a VEN
/// without one will not delete it.
async fn needs_no_ven(run: &Runner) -> Step {
    match run.existing_ven().await? {
        Some(_) => skip(
            "the VEN credential already has a ven object, which this suite does not touch; use a \
             credential that has none",
        ),
        None => Ok(()),
    }
}

/// Undo a `POST` that should have been refused, so that later checks start from a VEN without a
/// `ven` object. What cannot be deleted stays in the run's list and is tried again at the end.
async fn undo(run: &Runner, collection: &str, created: Option<Value>) -> Step {
    if let Some(object) = created.filter(|o| o["id"].is_string()) {
        run.delete(As::Bl, &format!("{collection}/{}", id_of(&object)))
            .await?;
    }
    Ok(())
}

/// A VEN's `POST` that must answer `403`.
async fn forbidden(run: &Runner, collection: &str, body: &Value, what: &str) -> Step {
    let response = run.post(As::Ven, collection, body).await?;
    if response.status.is_success() {
        undo(run, collection, response.json()).await?;
    }
    expect(
        response.status.as_u16() == 403,
        format!("{what} answered {} (expected 403)", response.status),
    )
}

// -- enrolment -------------------------------------------------------------

pub(super) async fn resource_needs_a_ven(run: &Runner) -> Step {
    needs_no_ven(run).await?;
    let body = json!({ "resourceName": run.name("resource") });
    let response = run.post(As::Ven, "resources", &body).await?;
    expect(
        response.status.as_u16() == 400,
        format!(
            "a resource from a VEN client without a ven object answered {} (expected 400)",
            response.status
        ),
    )
}

pub(super) async fn ven_grants_itself_targets(run: &Runner) -> Step {
    needs_no_ven(run).await?;
    let body = json!({ "venName": run.name("ven"), "targets": [run.name("stolen")] });
    forbidden(run, "vens", &body, "a VEN-written ven body naming targets").await
}

pub(super) async fn ven_names_its_identity(run: &Runner) -> Step {
    // First, and only while there is no ven object: a second one is refused for being that.
    let enrolled = run.existing_ven().await?.is_some();
    if !enrolled {
        let body = json!({ "venName": run.name("ven"), "clientID": run.name("someone-else") });
        forbidden(
            run,
            "vens",
            &body,
            "a VEN-written ven body naming a clientID",
        )
        .await?;
    }
    // Then with one: without, a resource is refused for the lack of it.
    run.own_ven().await?;
    let body = json!({ "resourceName": run.name("resource"), "venID": run.foreign_ven().await? });
    forbidden(
        run,
        "resources",
        &body,
        "a VEN-written resource body naming a venID",
    )
    .await?;
    let body = json!({
        "resourceName": run.name("resource"),
        "clientID": run.name("someone-else"),
    });
    forbidden(
        run,
        "resources",
        &body,
        "a VEN-written resource body naming a clientID",
    )
    .await?;
    if enrolled {
        return needs_no_ven(run).await;
    }
    Ok(())
}

/// "If a VEN request body contains a non-null clientID […] the VTN SHALL respond with 403
/// Forbidden." The sentence names no collection, so it covers these two, whose schemas do not
/// list the member at all.
pub(super) async fn ven_claims_a_client(run: &Runner) -> Step {
    let event = run.reportable_event().await?;
    let mut report = run.report_body(&event);
    report["clientID"] = json!(run.name("someone-else"));
    forbidden(run, "reports", &report, "a VEN's report naming a clientID").await?;
    if !run.offers_websocket().await? {
        return Ok(());
    }
    let mut subscription = run.socket_subscription(None);
    subscription["clientID"] = json!(run.name("someone-else"));
    let what = "a VEN's subscription naming a clientID";
    forbidden(run, "subscriptions", &subscription, what).await
}

pub(super) async fn client_has_one_ven(run: &Runner) -> Step {
    run.own_ven().await?;
    let body = json!({ "venName": run.name("second-ven") });
    let response = run.post(As::Ven, "vens", &body).await?;
    expect(
        response.status.as_u16() == 409,
        format!(
            "a second ven object from one VEN client answered {} (expected 409)",
            response.status
        ),
    )
}

pub(super) async fn ven_grants_a_resource_targets(run: &Runner) -> Step {
    // With a ven object, so that the targets are the only thing wrong.
    run.own_ven().await?;
    let body = json!({ "resourceName": run.name("resource"), "targets": [run.name("stolen")] });
    let what = "a VEN-written resource body naming targets";
    forbidden(run, "resources", &body, what).await
}

pub(super) async fn ven_update_keeps_targets(run: &Runner) -> Step {
    let ven = run.own_ven().await?;
    let target = run.name("kept");
    let body = json!({
        "clientID": run.client_id(),
        "venID": ven.id,
        "resourceName": run.name("resource"),
        "targets": [target],
    });
    let resource = id_of(&run.create(As::Bl, "resources", &body).await?);
    let mut updates = vec![(
        format!("resources/{resource}"),
        json!({ "resourceName": run.name("renamed") }),
        target,
    )];
    // Only a ven object this run created has a target of ours, and only that one is written.
    if let Some(target) = ven.target {
        updates.push((
            format!("vens/{}", ven.id),
            json!({ "venName": run.name("renamed") }),
            target,
        ));
    }
    for (path, body, target) in updates {
        let response = run.put(As::Ven, &path, &body).await?;
        expect(
            response.status.is_success(),
            format!(
                "a VEN's PUT of its own /{path} answered {}",
                response.status
            ),
        )?;
        let after = run.fetch(As::Bl, &path, &Query::new()).await?;
        let kept = after["targets"]
            .as_array()
            .is_some_and(|t| t.iter().any(|t| *t == target.as_str()));
        expect(
            kept,
            format!(
                "after a VEN's own PUT of /{path}, its targets are {}; the VTN keeps those \
                 business logic wrote",
                after["targets"]
            ),
        )?;
    }
    Ok(())
}

// -- reads -----------------------------------------------------------------

/// List a collection as the VEN: `foreign` must be absent, and everything present must be the
/// caller's.
async fn reads_only_its_own(run: &Runner, collection: &str, foreign: &str, mine: &str) -> Step {
    let me = run.client_id();
    let listed = run.walk(As::Ven, collection, &Query::new()).await?;
    expect(
        !listed.iter().any(|o| id_of(o) == foreign),
        format!("GET /{collection} as a VEN returned {foreign}, which belongs to another client"),
    )?;
    expect(
        listed.iter().any(|o| id_of(o) == mine),
        format!("GET /{collection} as a VEN did not return {mine}, which is its own"),
    )?;
    for object in &listed {
        match object["clientID"].as_str() {
            Some(client) if client == me => {}
            Some(client) => {
                return fail(format!(
                    "GET /{collection} as {me:?} returned an object of {client:?}"
                ));
            }
            None => {
                return fail(format!(
                    "GET /{collection} returned an object without the clientID the VTN writes \
                     into it: {object}"
                ));
            }
        }
    }
    Ok(())
}

pub(super) async fn reads_own_vens(run: &Runner) -> Step {
    let (foreign, mine) = (run.foreign_ven().await?, run.own_ven().await?.id);
    reads_only_its_own(run, "vens", &foreign, &mine).await
}

pub(super) async fn reads_own_resources(run: &Runner) -> Step {
    run.own_ven().await?;
    let foreign = run.foreign_resource().await?;
    let body = json!({ "resourceName": run.name("resource") });
    let mine = id_of(&run.create(As::Ven, "resources", &body).await?);
    reads_only_its_own(run, "resources", &foreign, &mine).await
}

pub(super) async fn reads_own_subscriptions(run: &Runner) -> Step {
    let foreign = run.foreign_subscription().await?;
    let body = run.socket_subscription(None);
    let mine = id_of(&run.create(As::Ven, "subscriptions", &body).await?);
    reads_only_its_own(run, "subscriptions", &foreign, &mine).await
}

/// A report of the second VEN. Skips if both credentials turn out to be the same client: then
/// there is nothing foreign about it.
async fn foreign_report(run: &Runner) -> Step<String> {
    let event = run.reportable_event().await?;
    let report = run
        .create(As::OtherVen, "reports", &run.report_body(&event))
        .await?;
    if report["clientID"].as_str() == Some(run.client_id()) {
        return skip("the two VEN credentials belong to the same clientID");
    }
    Ok(id_of(&report))
}

pub(super) async fn reads_own_reports(run: &Runner) -> Step {
    let foreign = foreign_report(run).await?;
    let event = run.reportable_event().await?;
    let mine = run
        .create(As::Ven, "reports", &run.report_body(&event))
        .await?;
    reads_only_its_own(run, "reports", &foreign, &id_of(&mine)).await
}

// -- writes ----------------------------------------------------------------

/// `PUT` and `DELETE` as the VEN on an object of another client. The status is not the point here,
/// what the object looks like afterwards is.
async fn cannot_change(run: &Runner, path: &str, body: &Value) -> Step {
    let before = run.fetch(As::Bl, path, &Query::new()).await?;
    for method in ["PUT", "DELETE"] {
        let sent = (method == "PUT").then_some(body);
        let response = run
            .send(As::Ven, method, path, &Query::new(), sent, &[])
            .await?;
        expect(
            response.status.is_client_error(),
            format!(
                "a VEN's {method} /{path}, an object of another client, answered {}",
                response.status
            ),
        )?;
        let after = run.get(As::Bl, path).await?;
        expect(
            after.json().as_ref() == Some(&before),
            format!(
                "a VEN's {method} /{path} answered {} and still changed the object of another \
                 client",
                response.status
            ),
        )?;
    }
    Ok(())
}

pub(super) async fn changes_foreign_ven(run: &Runner) -> Step {
    let path = format!("vens/{}", run.foreign_ven().await?);
    cannot_change(run, &path, &json!({ "venName": run.name("taken-over") })).await
}

pub(super) async fn changes_foreign_resource(run: &Runner) -> Step {
    let path = format!("resources/{}", run.foreign_resource().await?);
    cannot_change(
        run,
        &path,
        &json!({ "resourceName": run.name("taken-over") }),
    )
    .await
}

pub(super) async fn changes_foreign_subscription(run: &Runner) -> Step {
    let path = format!("subscriptions/{}", run.foreign_subscription().await?);
    cannot_change(run, &path, &run.socket_subscription(None)).await
}

pub(super) async fn changes_foreign_report(run: &Runner) -> Step {
    let foreign = foreign_report(run).await?;
    let found = run
        .fetch(As::Bl, &format!("reports/{foreign}"), &Query::new())
        .await?;
    let event = found["eventID"].as_str().unwrap_or_default();
    cannot_change(run, &format!("reports/{foreign}"), &run.report_body(event)).await
}

/// One object per collection that the VEN must not reach, with a body its owner could `PUT`.
/// Subscriptions and reports are left out where they cannot be planted.
async fn out_of_reach(run: &Runner) -> Step<Vec<(String, Value)>> {
    let mut planted = vec![
        (
            format!("vens/{}", run.foreign_ven().await?),
            json!({ "venName": run.name("probe") }),
        ),
        (
            format!("resources/{}", run.foreign_resource().await?),
            json!({ "resourceName": run.name("probe") }),
        ),
    ];
    if run.offers_websocket().await? {
        let id = run.foreign_subscription().await?;
        planted.push((format!("subscriptions/{id}"), run.socket_subscription(None)));
    }
    if run.has_other_ven() {
        let id = foreign_report(run).await?;
        let event = run.reportable_event().await?;
        planted.push((format!("reports/{id}"), run.report_body(&event)));
    }
    Ok(planted)
}

/// What the VEN gets for `GET`, `PUT` and `DELETE` of one path.
async fn verbs(run: &Runner, path: &str, body: &Value) -> Step<[(&'static str, u16); 3]> {
    let get = run.get(As::Ven, path).await?.status.as_u16();
    let put = run.put(As::Ven, path, body).await?.status.as_u16();
    let delete = run.delete(As::Ven, path).await?.status.as_u16();
    Ok([("GET", get), ("PUT", put), ("DELETE", delete)])
}

/// Two verbs refused and the third allowed is what a forgotten check in one handler looks like.
pub(super) async fn every_verb_is_refused(run: &Runner) -> Step {
    for (path, body) in out_of_reach(run).await? {
        let answers = verbs(run, &path, &body).await?;
        for (verb, status) in answers {
            expect(
                (400..500).contains(&status),
                format!(
                    "{verb} /{path} as a VEN answered {status}, on an object of another client; \
                     all three verbs: {answers:?}"
                ),
            )?;
        }
    }
    Ok(())
}

/// A different status for "not yours" and "not there" lets a VEN find out which ids exist.
/// Recommended: the Definition asks for `404` where targeting hides an object, and names no status
/// for an object of another client.
pub(super) async fn foreign_looks_missing(run: &Runner) -> Step {
    for (path, body) in out_of_reach(run).await? {
        let foreign = verbs(run, &path, &body).await?;
        // The same id, once it is really gone.
        let deleted = run.delete(As::Bl, &path).await?;
        expect(
            deleted.status.is_success(),
            format!(
                "DELETE /{path} as business logic answered {}",
                deleted.status
            ),
        )?;
        let missing = verbs(run, &path, &body).await?;
        expect(
            foreign == missing,
            format!(
                "/{path} answered a VEN {foreign:?} while it existed and {missing:?} once it was \
                 deleted; the difference tells a VEN which ids are in use"
            ),
        )?;
    }
    Ok(())
}
