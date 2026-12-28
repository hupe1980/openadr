//! The HTTP and OAuth documents OpenADR builds on.

use serde_json::json;

use super::super::Runner;
use super::super::run::{As, Step, expect, fail, not_applicable, skip};
use crate::client::{Query, RawResponse};
use crate::conformance::Credential;

const MISSING: &str = "programs/oadr-conformance-no-such-program";

/// One object of a collection, which is a representation like any other.
async fn one_program(run: &Runner, headers: &[(String, String)]) -> Step<RawResponse> {
    run.send(
        As::Bl,
        "GET",
        "programs",
        &Query::new().limit(1),
        None,
        headers,
    )
    .await
}

/// RFC 9110 §11.6.1: a `401` MUST carry `WWW-Authenticate`.
pub(super) async fn unauthorized(run: &Runner) -> Step {
    let response = run.get(As::Nobody, "programs").await?;
    if response.status.as_u16() != 401 {
        return not_applicable(format!(
            "GET /programs without credentials answered {}, so there is no 401 to look at",
            response.status
        ));
    }
    expect(
        response.header("www-authenticate").is_some(),
        "the 401 carried no WWW-Authenticate header",
    )
}

/// RFC 6750 §3: naming `invalid_token` tells a client to fetch a new token, not to retry.
pub(super) async fn invalid_token(run: &Runner) -> Step {
    let bearer = "Bearer oadr-conformance-not-a-token".to_string();
    let headers = [("authorization".to_string(), bearer)];
    let response = run
        .send(As::Nobody, "GET", "programs", &Query::new(), None, &headers)
        .await?;
    expect(
        response.status.as_u16() == 401,
        format!(
            "a made-up bearer token answered {} (expected 401)",
            response.status
        ),
    )?;
    let challenge = response.header("www-authenticate").unwrap_or_default();
    expect(
        challenge.contains("invalid_token"),
        format!("the 401 for a made-up token carried the challenge {challenge:?}"),
    )
}

/// RFC 6749 §5.1, on "any response containing tokens": so this needs a response with one, and a
/// refused request proves nothing.
pub(super) async fn token_response(run: &Runner) -> Step {
    let Some(Credential::ClientCredentials { id, secret }) = run.business_logic_credential() else {
        return skip("a ready-made token was supplied, so no token is requested from this VTN");
    };
    let server = run.fetch(As::Nobody, "auth/server", &Query::new()).await?;
    let url = server["tokenURL"].as_str().unwrap_or_default();
    if !run.is_under_the_base_url(url) {
        return not_applicable(format!("tokens come from {url}, which is not this VTN"));
    }
    let (status, cache_control, body) = run.request_token(url, id, secret).await?;
    if body["access_token"].as_str().is_none() {
        return fail(format!("POST {url} answered {status} and no access_token"));
    }
    expect(
        cache_control
            .to_ascii_lowercase()
            .split(',')
            .any(|d| d.trim() == "no-store"),
        format!("a response with an access token says Cache-Control: {cache_control:?}"),
    )
}

/// Recommended: the document declares `application/json` and says nothing about other types.
pub(super) async fn foreign_media_type(run: &Runner) -> Step {
    let body = json!({ "programName": run.name("media-type") });
    let headers = [("content-type".to_string(), "text/plain".to_string())];
    let response = run
        .send(
            As::Bl,
            "POST",
            "programs",
            &Query::new(),
            Some(&body),
            &headers,
        )
        .await?;
    expect(
        response.status.as_u16() == 415,
        format!(
            "a text/plain body answered {} (expected 415)",
            response.status
        ),
    )
}

pub(super) async fn etag(run: &Runner) -> Step {
    let first = one_program(run, &[]).await?;
    let Some(etag) = first.header("etag").map(str::to_string) else {
        return fail("GET /programs carried no ETag, so every poll reads the whole collection");
    };
    let second = one_program(run, &[("if-none-match".to_string(), etag)]).await?;
    expect(
        second.status.as_u16() == 304 && second.body.is_empty(),
        format!(
            "a matching If-None-Match answered {} with {} bytes (expected 304 and none)",
            second.status,
            second.body.len()
        ),
    )
}

/// An extension: `openadr3.yaml` declares error bodies as `application/json`, RFC 9457 §3 as
/// `application/problem+json`. Either is defensible.
pub(super) async fn problem_media_type(run: &Runner) -> Step {
    let response = run.get(As::Bl, MISSING).await?;
    expect(
        response.is_problem_json(),
        format!(
            "the error body is {:?}, not application/problem+json",
            response.header("content-type").unwrap_or("(absent)")
        ),
    )
}

pub(super) async fn problem_instance(run: &Runner) -> Step {
    let response = run.get(As::Bl, MISSING).await?;
    let instance = response.problem().and_then(|p| p.instance);
    let header = response.header("x-request-id");
    expect(
        instance.is_some() && instance.as_deref() == header,
        format!(
            "problem.instance is {instance:?} and x-request-id is {header:?}; when they are the \
             same, an error a client quotes can be found in the VTN's log"
        ),
    )
}

/// Two VENs asking for one URL get different bodies, and a cache that is told nothing may keep one
/// for both.
pub(super) async fn caching_policy(run: &Runner) -> Step {
    let response = one_program(run, &[]).await?;
    let policy = response.header("cache-control").unwrap_or_default();
    let varies = response
        .headers
        .get_all("vary")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|field| field.trim().eq_ignore_ascii_case("authorization"));
    let lower = policy.to_ascii_lowercase();
    expect(
        lower.contains("private") || lower.contains("no-store") || varies,
        format!(
            "GET /programs says Cache-Control: {policy:?} and does not vary on Authorization, so \
             a shared cache may give one client another's answer"
        ),
    )
}
