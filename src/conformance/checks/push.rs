//! The optional transports. A VTN that offers none is conformant, so each check first asks
//! `GET /notifiers` and skips if the answer is no.

use serde_json::{Value, json};

use super::super::Runner;
use super::super::run::{As, Step, expect, fail, not_applicable};
use crate::client::Query;

async fn mqtt_binding(run: &Runner) -> Step<Value> {
    let notifiers = run.fetch(As::Bl, "notifiers", &Query::new()).await?;
    match notifiers.get("MQTT").filter(|v| !v.is_null()) {
        Some(binding) => Ok(binding.clone()),
        None => not_applicable("this VTN offers no MQTT notifier binding, which is optional"),
    }
}

/// A topic response's `topics` must name every one of `operations`.
fn names(body: Option<Value>, operations: &[&str]) -> Step {
    let Some(body) = body else {
        return fail("the topic response carried no JSON");
    };
    for operation in operations {
        expect(
            body["topics"][operation]
                .as_str()
                .is_some_and(|t| !t.is_empty()),
            format!("the topic response names no {operation} topic: {body}"),
        )?;
    }
    Ok(())
}

pub(super) async fn mqtt_binding_shape(run: &Runner) -> Step {
    let mqtt = mqtt_binding(run).await?;
    expect(
        mqtt["URIS"].as_array().is_some_and(|u| !u.is_empty()),
        format!("the MQTT binding names no URIS: {mqtt}"),
    )?;
    expect(
        mqtt["serialization"] == "JSON",
        format!("serialization is {} (expected JSON)", mqtt["serialization"]),
    )?;
    let method = mqtt["authentication"]["method"].as_str();
    expect(
        matches!(
            method,
            Some("ANONYMOUS" | "OAUTH2_BEARER_TOKEN" | "CERTIFICATE")
        ),
        format!(
            "authentication.method is {method:?} (expected ANONYMOUS, OAUTH2_BEARER_TOKEN or \
             CERTIFICATE)"
        ),
    )
}

pub(super) async fn collection_topics(run: &Runner) -> Step {
    mqtt_binding(run).await?;
    for collection in [
        "programs",
        "events",
        "reports",
        "subscriptions",
        "vens",
        "resources",
    ] {
        let path = format!("notifiers/mqtt/topics/{collection}");
        let response = run.get(As::Ven, &path).await?;
        expect(
            !response.status.is_success(),
            format!(
                "a VEN obtained /{path}; notifications there carry every object with all its \
                 targets"
            ),
        )?;
    }
    Ok(())
}

pub(super) async fn ven_topics(run: &Runner) -> Step {
    mqtt_binding(run).await?;
    let path = format!(
        "notifiers/mqtt/topics/vens/{}/events",
        run.own_ven().await?.id
    );
    let response = run.get(As::Ven, &path).await?;
    expect(
        response.status.is_success(),
        format!(
            "a VEN's GET /{path}, its own topics, answered {}",
            response.status
        ),
    )?;
    names(response.json(), &["UPDATE", "DELETE"])
}

pub(super) async fn foreign_topics(run: &Runner) -> Step {
    mqtt_binding(run).await?;
    let path = format!(
        "notifiers/mqtt/topics/vens/{}/events",
        run.foreign_ven().await?
    );
    let response = run.get(As::Ven, &path).await?;
    expect(
        !response.status.is_success(),
        format!("a VEN obtained another VEN's topics at /{path}"),
    )
}

pub(super) async fn upload_topics(run: &Runner) -> Step {
    if mqtt_binding(run).await?["upstreamSupported"] != json!(true) {
        return not_applicable(
            "this VTN takes no reports over MQTT (upstreamSupported is not true)",
        );
    }
    // The topic belongs to a VEN object, so the VEN needs one.
    run.own_ven().await?;
    let path = "notifiers/mqtt/topics/upload/report";
    let ven = run.get(As::Ven, path).await?;
    expect(
        ven.status.is_success(),
        format!(
            "the binding says upstreamSupported, and a VEN's GET /{path} answered {}",
            ven.status
        ),
    )?;
    names(ven.json(), &["CREATE"])?;
    let bl = run.get(As::Bl, path).await?;
    expect(
        !bl.status.is_success(),
        format!(
            "business logic was given an upload topic ({}); a VEN uploads",
            bl.status
        ),
    )
}

/// A subscription a VTN accepts and cannot deliver leaves its owner waiting for good.
pub(super) async fn websocket_mechanism(run: &Runner) -> Step {
    let offered = run.offers_websocket().await?;
    let mut body = run.socket_subscription(None);
    let response = run.post(As::Ven, "subscriptions", &body).await?;
    if offered {
        expect(
            response.status.as_u16() == 201,
            format!(
                "GET /notifiers offers WEBSOCKET, and a WEBSOCKET subscription answered {}",
                response.status
            ),
        )?;
    } else {
        expect(
            response.status.is_client_error(),
            format!(
                "GET /notifiers does not offer WEBSOCKET, and a WEBSOCKET subscription answered \
                 {}; its owner waits for notifications that never come",
                response.status
            ),
        )?;
    }
    body["objectOperations"][0]["callbackUrl"] = json!("https://subscriber.invalid/hook");
    let response = run.post(As::Ven, "subscriptions", &body).await?;
    expect(
        response.status.as_u16() == 400,
        format!(
            "a WEBSOCKET entry with a callbackUrl answered {} (expected 400)",
            response.status
        ),
    )
}
