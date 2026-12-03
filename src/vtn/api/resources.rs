//! `/resources`.
//!
//! Promoted to a top-level collection in 3.1; in 3.0 it hung off `/vens/{id}/resources`. A resource
//! is owned through its VEN, so every authorization decision here resolves the parent first.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::model::{ObjectId, ObjectType, Resource, ResourceName, ResourceRequest};

use crate::schema::PayloadGroup;

use super::super::{ApiError, AppState, auth::Scope, store::ResourceQuery};
use super::{
    Ctx, JsonBody, check_attributes, created, fanout_owned, ok, ok_page, params, parse_id,
};

/// `GET /resources`
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let p = params(&raw);
    let page = p.page()?;

    let resources = state
        .storage
        .list_resources(&ResourceQuery {
            ven_id: p.first("venID").map(parse_id).transpose()?,
            resource_name: p.parse_one::<ResourceName>("resourceName")?,
            access: ctx.owned_access(p.targets()?),
            page: page.probe(),
        })
        .await?;
    ok_page(&state, &headers, &p, "resources", page, resources)
}

/// `POST /resources`
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteVens)?;
    let request: ResourceRequest = body.parse()?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let now = state.stamp();
    // Built before the snapshot, because the snapshot is keyed on the object's owner — and a
    // resource's owner is its VEN's.
    let resource = build(&state, &ctx, request, now, None).await?;
    let fanout = owned_fanout(&state, &resource).await;
    let resource = state.storage.create_resource(resource, &fanout).await?;
    created(&resource)
}

/// `GET /resources/{id}`
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let id = parse_id(&id)?;
    let resource = state.storage.get_resource(&id).await?;
    require_owner(&state, &ctx, &resource, &id).await?;
    ok(&state, &headers, &resource)
}

/// `PUT /resources/{id}`
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteVens)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_resource(&id).await?;
    require_owner(&state, &ctx, &existing, &id).await?;

    let request: ResourceRequest = body.parse()?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let resource = build(&state, &ctx, request, state.stamp(), Some(&existing)).await?;
    let fanout = owned_fanout(&state, &resource).await;
    let resource = state
        .storage
        .update_resource(&id, resource, &fanout)
        .await?;
    ok(&state, &HeaderMap::new(), &resource)
}

/// `DELETE /resources/{id}`
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteVens)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_resource(&id).await?;
    require_owner(&state, &ctx, &existing, &id).await?;
    let fanout = owned_fanout(&state, &existing).await;
    let resource = state.storage.delete_resource(&id, &fanout).await?;
    ok(&state, &HeaderMap::new(), &resource)
}

/// Turn a request body into the object to store, enforcing who may say what `[CL API-02, DEF-04,
/// DEF-05]`.
///
/// Business logic names the VEN (`venID`) and may name its owner (`clientID`), which must then be
/// that VEN's owner — a field read and then ignored is the shape of D-045. A VEN names neither: its
/// resource joins its own VEN, and saying so anyway is a `403`, as is a non-empty `targets`. A VEN
/// with no `ven` object yet gets `400`, because the request is premature rather than forbidden.
async fn build(
    state: &AppState,
    ctx: &Ctx,
    request: ResourceRequest,
    now: crate::model::Timestamp,
    existing: Option<&Resource>,
) -> Result<Resource, ApiError> {
    let placeholder = ObjectId::new("pending").expect("literal is a valid id");
    let (ven_id, client_id, targets) = if ctx.is_business_logic() {
        let ven_id = match (request.ven_id, existing) {
            (Some(id), _) => id,
            (None, Some(e)) => e.ven_id.clone(),
            (None, None) => {
                return Err(ApiError::BadRequest(
                    "business logic must name the `venID` this resource belongs to `[CL API-02]`"
                        .into(),
                ));
            }
        };
        let owner = state.storage.get_ven(&ven_id).await?.client_id;
        if let Some(claimed) = &request.client_id
            && claimed != &owner
        {
            return Err(ApiError::BadRequest(format!(
                "clientID {claimed} does not own venID {ven_id}; a resource's owner is its VEN's \
                 owner ({owner})"
            )));
        }
        (ven_id, owner, request.targets)
    } else {
        for (present, field, who) in [
            (
                request.client_id.is_some(),
                "clientID",
                "the VTN writes it from the token",
            ),
            (
                request.ven_id.is_some(),
                "venID",
                "a VEN's resource joins its own VEN",
            ),
            (
                !request.targets.is_empty(),
                "targets",
                "only business logic grants them",
            ),
        ] {
            if present {
                return Err(ApiError::Forbidden(format!(
                    "a VEN may not set `{field}` on a resource; {who} `[CL API-02]`"
                )));
            }
        }
        let client_id = ctx.client_id()?.clone();
        let ven_id = own_ven_id(state, ctx).await?.ok_or_else(|| {
            ApiError::BadRequest(
                "this client has no `ven` object; create one before its resources `[CL DEF-05]`"
                    .into(),
            )
        })?;
        let targets = existing.map(|e| e.targets.clone()).unwrap_or_default();
        (ven_id, client_id, targets)
    };
    Ok(Resource {
        id: existing.map(|r| r.id.clone()).unwrap_or(placeholder),
        created_date_time: existing.map(|r| r.created_date_time).unwrap_or(now),
        modification_date_time: now,
        object_type: ObjectType::Resource,
        resource_name: request.resource_name,
        ven_id,
        client_id,
        targets,
        attributes: request.attributes,
    })
}

/// The VEN object belonging to the caller, if any.
async fn own_ven_id(state: &AppState, ctx: &Ctx) -> Result<Option<ObjectId>, ApiError> {
    let Some(client_id) = ctx.principal.client_id.as_ref() else {
        return Ok(None);
    };
    Ok(state
        .storage
        .get_ven_by_client(client_id)
        .await?
        .map(|v| v.id))
}

/// The notification snapshot for a resource write.
///
/// A resource is owned through its VEN, and the snapshot is keyed on the owning *client* — so this
/// is the one owned collection whose owner is not already on the object. One indexed read of the
/// parent, against a fleet sweep on every write (D-124). A parent that cannot be read leaves the
/// snapshot without a VEN topic rather than failing the write, which is the same way the rest of
/// the fan-out fails: open, because a subscriber that is not told recovers by polling and a write
/// that is refused does not.
async fn owned_fanout(state: &AppState, resource: &Resource) -> super::super::notify::Fanout {
    let owner = state
        .storage
        .get_ven(&resource.ven_id)
        .await
        .map(|v| v.client_id)
        .ok();
    fanout_owned(state, ObjectType::Resource, owner.as_ref()).await
}

/// A resource is owned through its VEN, so the parent decides.
async fn require_owner(
    state: &AppState,
    ctx: &Ctx,
    resource: &Resource,
    id: &ObjectId,
) -> Result<(), ApiError> {
    let ven = state.storage.get_ven(&resource.ven_id).await.ok();
    super::require_owner(
        &ctx.owned_id_access(),
        ven.as_ref().map(|v| &v.client_id),
        ObjectType::Resource,
        id,
    )
}
