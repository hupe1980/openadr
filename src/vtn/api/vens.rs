//! `/vens`.
//!
//! One request schema for business logic and VENs since 1.1.0; the token says who is asking
//! `[CL API-02]`. What keeps a VEN from granting itself targets is therefore a check in
//! `authored`, refused out loud with `403` rather than dropped in silence, and every refusal is in
//! one place.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::model::{ClientId, ObjectId, ObjectType, Target, Ven, VenName, VenRequest};

use crate::schema::PayloadGroup;

use super::super::{
    ApiError, AppState,
    auth::Scope,
    store::{VenQuery, VenUpdate},
};
use super::{
    Ctx, JsonBody, check_attributes, created, fanout, ok, ok_page, params, parse_id, require_owner,
    written,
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
    let request: VenRequest = body.parse(&ctx)?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let now = state.stamp();
    let (client_id, targets) = authored(&ctx, &request)?;
    let client_id = match client_id {
        Some(id) => id,
        None if ctx.is_business_logic() => {
            return Err(ApiError::BadRequest(
                "business logic must name the `clientID` this VEN authenticates as: a `ven` \
                 object carries one `[CL API-02]`"
                    .into(),
            ));
        }
        None => ctx.client_id()?.clone(),
    };
    let ven = Ven {
        id: ObjectId::new("pending").expect("literal is a valid id"),
        created_date_time: now,
        modification_date_time: now,
        object_type: ObjectType::Ven,
        client_id,
        ven_name: request.ven_name,
        targets,
        attributes: request.attributes,
    };
    let fanout = fanout(&state);
    let ven = state.storage.create_ven(ven, &fanout).await?;
    created(&state, ObjectType::Ven, &ven.id, &ven)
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

    let request: VenRequest = body.parse(&ctx)?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let (client_id, targets) = authored(&ctx, &request)?;
    let update = VenUpdate {
        ven_name: request.ven_name,
        attributes: request.attributes,
        // A VEN's update says nothing about its grant, not "what I read a moment ago": business
        // logic may have revoked a target since.
        grant: ctx
            .is_business_logic()
            .then(|| (client_id.unwrap_or(existing.client_id), targets)),
    };
    let fanout = fanout(&state);
    let ven = state
        .storage
        .update_ven(&id, update, state.stamp(), &fanout)
        .await?;
    Ok(written(&ven))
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
    let fanout = fanout(&state);
    let ven = state.storage.delete_ven(&id, &fanout).await?;
    Ok(written(&ven))
}

/// The `clientID` and `targets` a request sets, enforcing who may.
///
/// A VEN may not name a non-empty `targets` — `403`, not a silent drop, because a VEN that sent them
/// back believes it set them `[CL API-02; Def §Targeted Objects]`. `[]` passes. A `clientID` was
/// refused when the body was parsed.
fn authored(ctx: &Ctx, request: &VenRequest) -> Result<(Option<ClientId>, Vec<Target>), ApiError> {
    if !ctx.is_business_logic() && !request.targets.is_empty() {
        return Err(ApiError::Forbidden(
            "a VEN may not set `targets`; only business logic grants them `[CL API-02]`".into(),
        ));
    }
    Ok((request.client_id.clone(), request.targets.clone()))
}
