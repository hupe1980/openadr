//! Filters and pages.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::super::Runner;
use super::super::run::{As, Step, expect, fail, id_of, ids};
use crate::client::Query;

/// A query for the events of one programme, which this run made.
fn of(program: &str) -> Query {
    Query::new().param("programID", program)
}

/// `count` events only business logic sees, in a programme of their own.
async fn events(run: &Runner, count: usize) -> Step<(String, Vec<String>)> {
    let program = run.make_program().await?;
    let mut made = Vec::with_capacity(count);
    for _ in 0..count {
        made.push(run.make_event(&run.unseen_event(&program)).await?);
    }
    Ok((program, made))
}

/// `mine`, each once, whatever else is in `seen`.
fn exactly_once(seen: &[String], mine: &[String], how: &str) -> Step {
    for id in mine {
        let count = seen.iter().filter(|s| *s == id).count();
        expect(
            count == 1,
            format!(
                "{how} returned {id} {count} times; exactly one representation of each object \
                 belongs in the sequence"
            ),
        )?;
    }
    Ok(())
}

/// The ids of a page and of every page after it.
async fn rest(run: &Runner, first: (Vec<Value>, Option<String>)) -> Step<Vec<String>> {
    let (page, mut next) = first;
    let mut seen = ids(&page);
    for _ in 0..200 {
        let Some(link) = next else { return Ok(seen) };
        let (page, link) = run.page(As::Bl, &link, &Query::new()).await?;
        seen.extend(ids(&page));
        next = link;
    }
    fail("200 next links for a handful of objects; the walk never ended")
}

pub(super) async fn large_limit(run: &Runner) -> Step {
    run.make_program().await?;
    let query = Query::new().param("limit", "500");
    let body = run.fetch(As::Bl, "programs", &query).await?;
    expect(
        body.as_array().is_some_and(|page| !page.is_empty()),
        "?limit=500 returned no objects",
    )
}

pub(super) async fn page_size(run: &Runner) -> Step {
    let (program, made) = events(run, 51).await?;
    for (what, query) in [
        ("no limit", of(&program)),
        ("limit=50", of(&program).limit(50)),
    ] {
        let (page, next) = run.page(As::Bl, "events", &query).await?;
        expect(
            page.len() == 50,
            format!(
                "with {what}, a page of {} events came back while {} match; the page size is 50 \
                 without a limit, and a VTN supports at least 50",
                page.len(),
                made.len()
            ),
        )?;
        expect(
            next.is_some(),
            format!("with {what}, one more event remains and there is no next link"),
        )?;
    }
    Ok(())
}

pub(super) async fn next_link(run: &Runner) -> Step {
    let (program, made) = events(run, 3).await?;
    let first = run.page(As::Bl, "events", &of(&program).limit(1)).await?;
    let seen = rest(run, first).await?;
    exactly_once(&seen, &made, "following next links from limit=1")
}

/// "A VTN SHALL return object representations in a consistent order such that exactly one
/// representation of each object in a collection is returned over the sequence of requests."
///
/// An update and a creation, not a deletion: the Definition also lets a `next` link count with
/// `skip`, and no order makes a counted link right once an object before it is gone.
pub(super) async fn paging_survives_changes(run: &Runner) -> Step {
    let (program, made) = events(run, 4).await?;
    let first = run.page(As::Bl, "events", &of(&program).limit(2)).await?;
    let Some(touched) = ids(&first.0).into_iter().next() else {
        return fail("the first page of four events is empty");
    };
    let body = run.unseen_event(&program);
    run.put(As::Bl, &format!("events/{touched}"), &body).await?;
    run.make_event(&run.unseen_event(&program)).await?;

    let seen = rest(run, first).await?;
    exactly_once(
        &seen,
        &made,
        "a walk during which one object was updated and one created",
    )
}

pub(super) async fn skip_and_limit(run: &Runner) -> Step {
    let (program, made) = events(run, 5).await?;
    let mut seen = Vec::new();
    for skip in (0..400).step_by(2) {
        let query = of(&program).skip(skip).limit(2);
        let page = run.fetch(As::Bl, "events", &query).await?;
        let page = page.as_array().cloned().unwrap_or_default();
        if page.is_empty() {
            break;
        }
        seen.extend(ids(&page));
    }
    exactly_once(&seen, &made, "walking with skip and limit=2")
}

/// "VTN SHALL treat filtering params as additive, that is, results must match every filter term."
pub(super) async fn filters_are_additive(run: &Runner) -> Step {
    let (a, b) = (run.make_program().await?, run.make_program().await?);
    let (x, y) = (run.name("x"), run.name("y"));
    let wanted = run.make_event(&run.event_body(&a, &[&x])).await?;
    let other_target = run.make_event(&run.event_body(&a, &[&y])).await?;
    let other_program = run.make_event(&run.event_body(&b, &[&x])).await?;
    // Both orders: a VTN that keeps the first filter or the last passes one of them.
    for query in [
        of(&a).param("targets", &x),
        Query::new().param("targets", &x).param("programID", &a),
    ] {
        let found = ids(&run.walk(As::Bl, "events", &query).await?);
        expect(
            found.contains(&wanted),
            "?programID=A&targets=x did not return the event that matches both",
        )?;
        for (id, broken) in [(&other_target, "targets"), (&other_program, "programID")] {
            expect(
                !found.contains(id),
                format!("?programID=A&targets=x returned an event that does not match {broken}"),
            )?;
        }
    }
    Ok(())
}

pub(super) async fn targets_accept_both_forms(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let (x, y) = (run.name("x"), run.name("y"));
    let event_x = run.make_event(&run.event_body(&program, &[&x])).await?;
    let event_y = run.make_event(&run.event_body(&program, &[&y])).await?;
    let find = async |query: Query| -> Step<BTreeSet<String>> {
        Ok(ids(&run.walk(As::Bl, "events", &query).await?)
            .into_iter()
            .collect())
    };
    let both = BTreeSet::from([event_x.clone(), event_y]);
    for (form, query) in [
        (
            "a&targets=b",
            Query::new().param("targets", &x).param("targets", &y),
        ),
        ("a,b", Query::new().param("targets", format!("{x},{y}"))),
    ] {
        let found = find(query).await?;
        expect(
            found == both,
            format!("?targets={form} returned {found:?} (expected {both:?})"),
        )?;
    }
    let one = find(Query::new().param("targets", &x)).await?;
    expect(
        one == BTreeSet::from([event_x]),
        format!("?targets={x} returned {one:?}; the filter was accepted and not applied"),
    )
}

/// "Active" is "has not transpired", so an event scheduled for later stays.
pub(super) async fn active(run: &Runner) -> Step {
    let program = run.make_program().await?;
    let event = |start: &str| {
        let mut body = run.unseen_event(&program);
        body["intervalPeriod"] = json!({ "start": start, "duration": "PT15M" });
        body
    };
    let past = run.make_event(&event("2020-01-01T00:00:00Z")).await?;
    let future = run.make_event(&event("2099-01-01T00:00:00Z")).await?;

    let all = ids(&run.walk(As::Bl, "events", &of(&program)).await?);
    expect(
        all.contains(&past) && all.contains(&future),
        "without ?active both events should be listed; the filter cannot be measured otherwise",
    )?;
    let active = ids(&run
        .walk(As::Bl, "events", &of(&program).active(true))
        .await?);
    expect(
        !active.contains(&past),
        "?active=true listed an event whose only interval ended in 2020",
    )?;
    expect(
        active.contains(&future),
        "?active=true dropped an event scheduled for 2099, which has not transpired",
    )
}

pub(super) async fn program_name_lookup(run: &Runner) -> Step {
    let name = run.name("lookup");
    let created: Value = run
        .create(As::Bl, "programs", &json!({ "programName": name }))
        .await?;
    let query = Query::new().param("programName", &name);
    let found = run.fetch(As::Bl, "programs", &query).await?;
    let found = ids(found.as_array().map(Vec::as_slice).unwrap_or_default());
    expect(
        found == [id_of(&created)],
        format!("?programName={name} returned {} programmes", found.len()),
    )
}
