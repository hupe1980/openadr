//! What a client can learn before it has a credential, and what is refused without one.

use serde_json::json;

use super::super::Runner;
use super::super::run::{As, Step, expect, fail, skip};
use crate::client::Query;

pub(super) async fn auth_server(run: &Runner) -> Step {
    let response = run.get(As::Nobody, "auth/server").await?;
    expect(
        response.status.is_success(),
        format!(
            "GET /auth/server answered {} without credentials; it is where a client learns where \
             to get them",
            response.status
        ),
    )?;
    let Some(body) = response.json() else {
        return fail("GET /auth/server returned no JSON");
    };
    expect(
        body["tokenURL"].as_str().is_some_and(|u| !u.is_empty()),
        format!("GET /auth/server returned no tokenURL: {body}"),
    )
}

/// "A VTN SHALL support webhook notifications"; the schema adds "Currently MUST be true".
pub(super) async fn webhooks_are_supported(run: &Runner) -> Step {
    let body = run.fetch(As::Bl, "notifiers", &Query::new()).await?;
    expect(
        body["WEBHOOK"] == json!(true),
        format!("GET /notifiers does not say WEBHOOK: true: {body}"),
    )
}

/// "The VTN MUST validate that an HTTPS schema is used", and "in case when the validation fails,
/// the VTN MUST NOT allow creation of the subscription".
///
/// `.invalid` resolves nowhere (RFC 2606), so nothing can answer the challenge.
pub(super) async fn callbacks_are_verified(run: &Runner) -> Step {
    let notifiers = run.fetch(As::Bl, "notifiers", &Query::new()).await?;
    if notifiers["WEBHOOK"] != json!(true) {
        return skip("this VTN delivers no webhooks, so it refuses every callback");
    }
    for (url, why) in [
        ("http://subscriber.invalid/hook", "is not https"),
        ("https://subscriber.invalid/hook", "answers no challenge"),
    ] {
        let body = json!({
            "clientName": run.name("subscriber"),
            "objectOperations": [
                { "objects": ["EVENT"], "operations": ["CREATE"], "callbackUrl": url }
            ],
        });
        let response = run.post(As::Bl, "subscriptions", &body).await?;
        expect(
            response.status.is_client_error(),
            format!(
                "a subscription with the callback {url}, which {why}, answered {} (expected a 4xx)",
                response.status
            ),
        )?;
    }
    Ok(())
}

pub(super) async fn unauthenticated_write(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("should-not-exist") });
    let response = run.post(As::Nobody, "programs", &body).await?;
    expect(
        matches!(response.status.as_u16(), 401 | 403),
        format!(
            "an unauthenticated POST /programs answered {} (expected 401 or 403)",
            response.status
        ),
    )
}
