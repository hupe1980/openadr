//! `/notifiers`: push-transport discovery.
//!
//! A client asks which notifier bindings the VTN supports, then which topic names it may
//! subscribe to. A VTN offering a topic binding must support all the topic-name `GET` endpoints
//! `[Def §Notifications > MQTT]`; `cargo xtask check-paths` enforces that every row is routed.
//!
//! Scopes are taken from the OpenAPI document's `security` blocks:
//!
//! | Endpoint | Scope |
//! |---|---|
//! | `mqtt/topics/programs`, `…/programs/{id}`, `…/programs/{id}/events` | `read_all` |
//! | `mqtt/topics/{events,reports,subscriptions,vens,resources}` | `read_bl` |
//! | `mqtt/topics/vens/{id}` and everything under it | `read_ven_objects`, and the VEN must be the
//!   caller's own |
//!
//! Every topic outside `vens/{id}` is collection-wide and carries full target sets, so only
//! business logic gets those; a VEN reads its own under `mqtt/topics/vens/{venID}/…`.
//!
//! `GET /notifiers` itself is opened to VENs despite the document's `read_all`: without it a VEN
//! cannot learn the broker URI. It carries no object data.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};

use crate::model::{NotifiersResponse, ObjectType, TopicsResponse};

use super::super::{ApiError, AppState, auth::Scope, notify::Topics};
use super::{Ctx, ok, parse_id};

/// `GET /notifiers`
pub async fn describe(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    // `read_ven_objects`, which both roles hold `[CL API-10]`: a VEN reads how to reach the
    // notifiers that exist for it.
    ctx.require(Scope::ReadVenObjects)?;
    // `WEBHOOK` reports whether a transport is installed rather than a constant `true`, so a
    // client is not told to subscribe to notifications it would never receive
    // `[Def §Notifications]`.
    let response = NotifiersResponse {
        webhook: state.notifier.handles(crate::vtn::notify::Channel::Webhook),
        // The same question `POST /subscriptions` asks before accepting a `WEBSOCKET` entry.
        websocket: state.serves_websocket(),
        mqtt: state.config.mqtt.clone(),
    };
    ok(&state, &headers, &response)
}

fn topics(state: &AppState) -> Topics {
    Topics::new(state.config.mqtt_topic_prefix.clone())
}

/// Refuse unless the VTN actually has a broker to point at.
fn require_mqtt(state: &AppState) -> Result<(), ApiError> {
    if state.config.mqtt.is_some() {
        Ok(())
    } else {
        Err(ApiError::NotImplemented(
            "this VTN does not offer an MQTT notifier; see GET /notifiers".into(),
        ))
    }
}

macro_rules! collection_topics {
    ($name:ident, $object_type:expr, $scope:expr, $doc:literal) => {
        #[doc = $doc]
        pub async fn $name(
            State(state): State<AppState>,
            ctx: Ctx,
            headers: HeaderMap,
        ) -> Result<Response, ApiError> {
            // Authorization before configuration, by scope rather than role: a caller without
            // the scope learns nothing about whether a broker exists.
            ctx.require($scope)?;
            require_mqtt(&state)?;
            let t = topics(&state);
            ok(
                &state,
                &headers,
                &TopicsResponse::under(&t.collection($object_type)),
            )
        }
    };
}

collection_topics!(
    programs,
    ObjectType::Program,
    Scope::ReadAll,
    "`GET /notifiers/mqtt/topics/programs`"
);
collection_topics!(
    events,
    ObjectType::Event,
    Scope::ReadBl,
    "`GET /notifiers/mqtt/topics/events`"
);
collection_topics!(
    reports,
    ObjectType::Report,
    Scope::ReadBl,
    "`GET /notifiers/mqtt/topics/reports`"
);
collection_topics!(
    subscriptions,
    ObjectType::Subscription,
    Scope::ReadBl,
    "`GET /notifiers/mqtt/topics/subscriptions`"
);
collection_topics!(
    vens,
    ObjectType::Ven,
    Scope::ReadBl,
    "`GET /notifiers/mqtt/topics/vens`"
);
collection_topics!(
    resources,
    ObjectType::Resource,
    Scope::ReadBl,
    "`GET /notifiers/mqtt/topics/resources`"
);

/// `GET /notifiers/mqtt/topics/upload/report` — where this VEN publishes its reports
/// `[Def §MQTT Upstream]`.
///
/// The topic belongs to the caller's VEN, found by `clientID`. Business logic gets `403`; a caller
/// with no VEN object gets `400`.
pub async fn upload_report(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    ctx.require(Scope::ReadVenObjects)?;
    if ctx.is_business_logic() {
        return Err(ApiError::Forbidden(
            "upload topics are for VENs; business logic writes over REST".into(),
        ));
    }
    require_mqtt(&state)?;
    if !state.config.mqtt_uploads() {
        return Err(ApiError::NotImplemented(
            "this VTN takes no uploads over MQTT (upstreamSupported is false); use POST /reports"
                .into(),
        ));
    }
    let Some(ven) = state.storage.get_ven_by_client(ctx.client_id()?).await? else {
        return Err(ApiError::BadRequest(
            "register a VEN first: an upload topic belongs to a VEN object".into(),
        ));
    };
    ok(
        &state,
        &headers,
        &TopicsResponse::upload(&topics(&state).upload_report(&ven.id)),
    )
}

/// `GET /notifiers/mqtt/topics/programs/{id}`
pub async fn program_by_id(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::ReadAll)?;
    require_mqtt(&state)?;
    let id = parse_id(&id)?;
    // Confirm the programme exists, so topic names are not minted for missing objects.
    let _ = state.storage.get_program(&id).await?;
    let t = topics(&state);
    ok(
        &state,
        &headers,
        // No CREATE: a programme that does not exist yet has no id to watch.
        &TopicsResponse::under_without_create(&t.object(ObjectType::Program, &id)),
    )
}

/// `GET /notifiers/mqtt/topics/programs/{id}/events`
pub async fn program_events(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::ReadAll)?;
    require_mqtt(&state)?;
    let id = parse_id(&id)?;
    let _ = state.storage.get_program(&id).await?;
    let t = topics(&state);
    ok(
        &state,
        &headers,
        &TopicsResponse::under(&t.program_events(&id)),
    )
}

/// `GET /notifiers/mqtt/topics/vens/{id}`
pub async fn ven_by_id(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let id = parse_id(&id)?;
    require_own_ven(&state, &ctx, &id).await?;
    require_mqtt(&state)?;
    let t = topics(&state);
    ok(
        &state,
        &headers,
        // The same call the fan-out makes, so the advertised topic is the published one. No
        // CREATE: a VEN object's creation predates any routing snapshot.
        &TopicsResponse::under_without_create(&t.ven_scoped(ObjectType::Ven, &id)),
    )
}

macro_rules! ven_scoped_topics {
    ($name:ident, $object_type:expr, $doc:literal) => {
        #[doc = $doc]
        pub async fn $name(
            State(state): State<AppState>,
            ctx: Ctx,
            headers: HeaderMap,
            Path(id): Path<String>,
        ) -> Result<Response, ApiError> {
            let id = parse_id(&id)?;
            require_own_ven(&state, &ctx, &id).await?;
            require_mqtt(&state)?;
            let t = topics(&state);
            ok(
                &state,
                &headers,
                &TopicsResponse::under(&t.ven_scoped($object_type, &id)),
            )
        }
    };
}

ven_scoped_topics!(
    ven_events,
    ObjectType::Event,
    "`GET /notifiers/mqtt/topics/vens/{id}/events`"
);
ven_scoped_topics!(
    ven_programs,
    ObjectType::Program,
    "`GET /notifiers/mqtt/topics/vens/{id}/programs`"
);
ven_scoped_topics!(
    ven_resources,
    ObjectType::Resource,
    "`GET /notifiers/mqtt/topics/vens/{id}/resources`"
);
// Beyond the document: the fan-out publishes a VEN's own reports and subscriptions to its private
// topics, but 3.1.0 defines no endpoint naming them, so these make them discoverable.
ven_scoped_topics!(
    ven_reports,
    ObjectType::Report,
    "`GET /notifiers/mqtt/topics/vens/{id}/reports}` — an extension; see the module note."
);
ven_scoped_topics!(
    ven_subscriptions,
    ObjectType::Subscription,
    "`GET /notifiers/mqtt/topics/vens/{id}/subscriptions` — an extension; see the module note."
);

/// A VEN may ask for its own topics; business logic may ask for anyone's.
///
/// Reported as `404` rather than `403` so that a caller cannot enumerate VEN ids.
async fn require_own_ven(
    state: &AppState,
    ctx: &Ctx,
    ven_id: &crate::model::ObjectId,
) -> Result<(), ApiError> {
    // Scope first, so a token without it is refused before any lookup.
    if !ctx.is_business_logic() {
        ctx.require(Scope::ReadVenObjects)?;
    }
    let ven = state.storage.get_ven(ven_id).await?;
    if ctx.is_business_logic() {
        return Ok(());
    }
    if ctx.principal.client_id.as_ref() == Some(&ven.client_id) {
        return Ok(());
    }
    Err(ApiError::Storage(
        super::super::store::StorageError::NotFound {
            object_type: ObjectType::Ven,
            id: ven_id.clone(),
        },
    ))
}
