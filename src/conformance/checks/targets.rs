//! What targeting shows a VEN, and what it hides `[Def §Targeted Objects]`.
//!
//! Every target here is fresh, so only this run's objects carry it, and a grant is a new resource
//! of the VEN under test.

use serde_json::{Value, json};

use super::super::Runner;
use super::super::run::{As, Step, expect, id_of, ids};
use crate::client::Query;

/// The events of one programme that the VEN is shown.
async fn shown(run: &Runner, program: &str) -> Step<Vec<Value>> {
    let query = Query::new().param("programID", program);
    run.walk(As::Ven, "events", &query).await
}

pub(super) async fn ven_writes_programmes(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("ven-should-not-create") });
    let response = run.post(As::Ven, "programs", &body).await?;
    expect(
        matches!(response.status.as_u16(), 401 | 403),
        format!(
            "a VEN's POST /programs answered {} (expected 403); write_programs is business \
             logic's",
            response.status
        ),
    )
}

pub(super) async fn untargeted_visible(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let listed = ids(&run.walk(As::Ven, "programs", &Query::new()).await?);
    expect(
        listed.contains(&program),
        "a VEN's list of programmes lacks one that has no targets; such an object is for everyone",
    )?;
    run.fetch(As::Ven, &format!("programs/{program}"), &Query::new())
        .await
        .map(drop)
}

pub(super) async fn ungranted_invisible(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let secret = run.name("not-granted");
    let event = run
        .make_event(&run.event_body(&program, &[&secret]))
        .await?;
    expect(
        !ids(&shown(run, &program).await?).contains(&event),
        "a VEN listing events saw one targeted at a group it was not granted",
    )?;
    let query = Query::new().param("targets", &secret);
    let asked = ids(&run.walk(As::Ven, "events", &query).await?);
    expect(
        !asked.contains(&event),
        format!(
            "a VEN read an event targeted at {secret:?} by asking for that target; without a \
             grant, knowing a group's name is enough to read its events"
        ),
    )
}

pub(super) async fn granted_visible(run: &Runner) -> Step {
    let through_resource = run.grant("granted").await?;
    // A VEN that was there before keeps the targets it has, so its own are tested only on a VEN
    // object this run made.
    let through_ven = run.own_ven().await?.target;
    let grants = [
        ("one of its resources", Some(through_resource)),
        ("its ven object", through_ven),
    ];
    for (holder, target) in grants {
        let Some(target) = target else { continue };
        let program = run.make_program().await?;
        let event = run
            .make_event(&run.event_body(&program, &[&target]))
            .await?;
        expect(
            ids(&shown(run, &program).await?).contains(&event),
            format!(
                "a VEN whose target was granted on {holder} is not shown an event aimed at it; \
                 what a VEN is granted is the union of both, and it names no target itself"
            ),
        )?;
        run.fetch(As::Ven, &format!("events/{event}"), &Query::new())
            .await?;
    }
    Ok(())
}

pub(super) async fn target_hiding(run: &Runner) -> Step {
    let (mine, theirs) = (run.grant("mine").await?, run.name("theirs"));
    let program = run.make_program().await?;
    let mut body = run.event_body(&program, &[&mine, &theirs]);
    body["nestedTargets"] = json!([[mine, theirs]]);
    let event = run.make_event(&body).await?;

    let listed = shown(run, &program).await?;
    let listed = listed.into_iter().find(|e| id_of(e) == event);
    expect(
        listed.is_some(),
        format!("a VEN granted {mine:?} is not shown an event aimed at it"),
    )?;
    let read = run
        .fetch(As::Ven, &format!("events/{event}"), &Query::new())
        .await?;
    for (how, seen) in [
        ("the list", listed.unwrap_or_default()),
        ("a read by id", read),
    ] {
        // Anywhere in the body: `targets`, and a nested list of which the VEN holds a part.
        expect(
            !seen.to_string().contains(&theirs),
            format!("{how} showed the VEN {theirs:?}, a target it was not granted: {seen}"),
        )?;
    }
    Ok(())
}

/// Without this, a VEN granted `A` asks `?targets=B` and learns from the answer that an event aimed
/// at it is aimed at `B` too. Recommended: the Definition's pseudocode matches the filter against
/// the stored list, which is filed as an erratum.
pub(super) async fn filter_cannot_probe(run: &Runner) -> Step {
    let (mine, theirs) = (run.grant("mine").await?, run.name("theirs"));
    let program = run.make_program().await?;
    let event = run
        .make_event(&run.event_body(&program, &[&mine, &theirs]))
        .await?;
    let query = Query::new().param("targets", &theirs);
    let probed = ids(&run.walk(As::Ven, "events", &query).await?);
    expect(
        !probed.contains(&event),
        format!(
            "?targets={theirs} from a VEN granted only {mine:?} returned the event, which tells \
             it that the event is aimed at {theirs:?} as well"
        ),
    )
}

pub(super) async fn nested_targets(run: &Runner) -> Step {
    let (region, class) = (run.grant("region").await?, run.name("class"));
    let program = run.make_program().await?;
    let event = async |nested: Value| {
        let mut body = run.event_body(&program, &[]);
        body["nestedTargets"] = nested;
        run.make_event(&body).await
    };
    let partly = event(json!([[region, class]])).await?;
    let wholly = event(json!([[region]])).await?;

    let listed = ids(&shown(run, &program).await?);
    expect(
        listed.contains(&wholly),
        format!("a VEN granted {region:?} is not shown an event with nestedTargets [[{region:?}]]"),
    )?;
    expect(
        !listed.contains(&partly),
        format!(
            "a VEN granted only {region:?} is shown an event with nestedTargets [[{region:?}, \
             {class:?}]]; a nested list matches when all of it is granted"
        ),
    )
}

/// "If an object is hidden, the VTN SHALL reply with a Not Found (404)."
pub(super) async fn hidden_is_404(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("hidden"), "targets": [run.name("not-granted")] });
    let hidden = id_of(&run.create(As::Bl, "programs", &body).await?);
    let open = run.make_program().await?;
    let event = run.make_event(&run.unseen_event(&open)).await?;
    for path in [format!("programs/{hidden}"), format!("events/{event}")] {
        let response = run.get(As::Ven, &path).await?;
        expect(
            response.status.as_u16() == 404,
            format!(
                "a VEN's GET /{path}, an object it was granted no target for, answered {} \
                 (expected 404)",
                response.status
            ),
        )?;
    }
    Ok(())
}
