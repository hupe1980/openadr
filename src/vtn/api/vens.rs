//! `/vens`.
//!
//! One request schema for business logic and VENs since 1.1.0; the token says who is asking
//! `[CL API-02]`. What keeps a VEN from granting itself targets is therefore a check in
//! `build`, refused out loud with `403` rather than dropped in silence, and every refusal is in
//! one place.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::model::{ObjectId, ObjectType, Ven, VenName, VenRequest};

use crate::schema::PayloadGroup;

use super::super::{ApiError, AppState, auth::Scope, store::VenQuery};
use super::{
    Ctx, JsonBody, check_attributes, created, fanout_owned, ok, ok_page, params, parse_id,
    require_owner,
};

/// `GET /vens`
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let p = params(&raw);
    let page = p.page()?;

    let vens = state
        .storage
        .list_vens(&VenQuery {
            ven_name: p.parse_one::<VenName>("venName")?,
            access: ctx.owned_access(p.targets()?),
            page: page.probe(),
        })
        .await?;
    ok_page(&state, &headers, &p, "vens", page, vens)
}

/// `POST /vens`
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteVens)?;
    let request: VenRequest = body.parse()?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let now = state.stamp();
    // Built before the snapshot, because the snapshot is keyed on the object's owner. Neither
    // touches storage, and the write still follows both.
    let ven = build(&ctx, request, now, None)?;
    let fanout = fanout_owned(&state, ObjectType::Ven, Some(&ven.client_id)).await;
    let ven = state.storage.create_ven(ven, &fanout).await?;
    created(&ven)
}

/// `GET /vens/{id}`
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let id = parse_id(&id)?;
    let ven = state.storage.get_ven(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        Some(&ven.client_id),
        ObjectType::Ven,
        &id,
    )?;
    ok(&state, &headers, &ven)
}

/// `PUT /vens/{id}`
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteVens)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_ven(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        Some(&existing.client_id),
        ObjectType::Ven,
        &id,
    )?;

    let request: VenRequest = body.parse()?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let ven = build(&ctx, request, state.stamp(), Some(&existing))?;
    let fanout = fanout_owned(&state, ObjectType::Ven, Some(&ven.client_id)).await;
    let ven = state.storage.update_ven(&id, ven, &fanout).await?;
    ok(&state, &HeaderMap::new(), &ven)
}

/// `DELETE /vens/{id}`
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteVens)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_ven(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        Some(&existing.client_id),
        ObjectType::Ven,
        &id,
    )?;
    let fanout = fanout_owned(&state, ObjectType::Ven, Some(&existing.client_id)).await;
    let ven = state.storage.delete_ven(&id, &fanout).await?;
    ok(&state, &HeaderMap::new(), &ven)
}

/// Turn a request body into the object to store, enforcing who may say what.
///
/// A VEN may not name a `clientID` or a non-empty `targets` — `403`, not a silent drop, because a
/// VEN that sent them back believes it set them `[CL API-02; Def §Targeted Objects]`. `null` and
/// `[]` pass. On update the VEN keeps whatever business logic granted.
fn build(
    ctx: &Ctx,
    request: VenRequest,
    now: crate::model::Timestamp,
    existing: Option<&Ven>,
) -> Result<Ven, ApiError> {
    let placeholder = ObjectId::new("pending").expect("literal is a valid id");
    let (client_id, targets) = if ctx.is_business_logic() {
        let client_id = match (request.client_id, existing) {
            (Some(id), _) => id,
            (None, Some(e)) => e.client_id.clone(),
            (None, None) => {
                return Err(ApiError::BadRequest(
                    "business logic must name the `clientID` this VEN authenticates as: a `ven` \
                     object carries one `[CL API-02]`"
                        .into(),
                ));
            }
        };
        (client_id, request.targets)
    } else {
        if request.client_id.is_some() {
            return Err(ApiError::Forbidden(
                "a VEN may not set `clientID`; the VTN writes it from the token `[CL API-02]`"
                    .into(),
            ));
        }
        if !request.targets.is_empty() {
            return Err(ApiError::Forbidden(
                "a VEN may not set `targets`; only business logic grants them `[CL API-02]`".into(),
            ));
        }
        (
            ctx.client_id()?.clone(),
            existing.map(|e| e.targets.clone()).unwrap_or_default(),
        )
    };
    Ok(Ven {
        id: existing.map(|v| v.id.clone()).unwrap_or(placeholder),
        created_date_time: existing.map(|v| v.created_date_time).unwrap_or(now),
        modification_date_time: now,
        object_type: ObjectType::Ven,
        client_id,
        ven_name: request.ven_name,
        targets,
        attributes: request.attributes,
    })
}
