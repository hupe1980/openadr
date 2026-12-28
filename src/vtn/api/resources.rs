//! `/resources`.
//!
//! Promoted to a top-level collection in 3.1; in 3.0 it hung off `/vens/{id}/resources`. A resource
//! is owned through its VEN, so every authorization decision here resolves the parent first.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::model::{
    ClientId, ObjectId, ObjectType, Resource, ResourceName, ResourceRequest, Target,
};

use crate::schema::PayloadGroup;

use super::super::{
    ApiError, AppState,
    auth::Scope,
    store::{ResourceQuery, ResourceUpdate, StorageError},
};
use super::{
    Ctx, JsonBody, check_attributes, created, fanout, ok, ok_page, params, parse_id, written,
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
    let request: ResourceRequest = body.parse(&ctx)?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let now = state.stamp();
    let (ven_id, targets) = match authored(&state, &ctx, &request, None).await? {
        Some(grant) => grant,
        None => {
            let ven_id = own_ven_id(&state, &ctx).await?.ok_or_else(|| {
                ApiError::BadRequest(
                    "this client has no `ven` object; create one before its resources \
                     `[CL DEF-05]`"
                        .into(),
                )
            })?;
            (ven_id, Vec::new())
        }
    };
    let resource = Resource {
        id: ObjectId::new("pending").expect("literal is a valid id"),
        created_date_time: now,
        modification_date_time: now,
        object_type: ObjectType::Resource,
        resource_name: request.resource_name,
        // As the id, for the store to set: the VEN's owner at the moment of the write.
        client_id: ClientId::new("pending").expect("literal is a valid clientID"),
        ven_id,
        targets,
        attributes: request.attributes,
    };
    let fanout = fanout(&state);
    let resource = state.storage.create_resource(resource, &fanout).await?;
    created(&state, ObjectType::Resource, &resource.id, &resource)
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

    let request: ResourceRequest = body.parse(&ctx)?;
    check_attributes(
        &state,
        request.attributes.as_ref(),
        PayloadGroup::VenAttribute,
    )?;
    let update = ResourceUpdate {
        grant: authored(&state, &ctx, &request, Some(&existing)).await?,
        resource_name: request.resource_name,
        attributes: request.attributes,
    };
    let fanout = fanout(&state);
    let resource = state
        .storage
        .update_resource(&id, update, state.stamp(), &fanout)
        .await?;
    Ok(written(&resource))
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
    let fanout = fanout(&state);
    let resource = state.storage.delete_resource(&id, &fanout).await?;
    Ok(written(&resource))
}

/// The `venID` and the `targets` a request from business logic sets, or `None` for a VEN, which may
/// set neither `[CL API-02, DEF-04, DEF-05]`.
///
/// Business logic names the VEN (`venID`) and may name its owner (`clientID`), which must then be
/// that VEN's owner — a field read and then ignored is the shape of D-045. A VEN names neither: its
/// resource joins its own VEN, and saying so anyway is a `403`, as is a non-empty `targets`.
async fn authored(
    state: &AppState,
    ctx: &Ctx,
    request: &ResourceRequest,
    existing: Option<&Resource>,
) -> Result<Option<(ObjectId, Vec<Target>)>, ApiError> {
    if ctx.is_business_logic() {
        let ven_id = request.ven_id.as_ref().or(existing.map(|e| &e.ven_id));
        let Some(ven_id) = ven_id else {
            return Err(ApiError::BadRequest(
                "business logic must name the `venID` this resource belongs to `[CL API-02]`"
                    .into(),
            ));
        };
        let owner = match state.storage.get_ven(ven_id).await {
            Ok(ven) => ven.client_id,
            // The URL is fine; the body names what is not there.
            Err(StorageError::NotFound { .. }) => {
                return Err(ApiError::Storage(StorageError::DanglingReference {
                    field: "venID",
                    value: ven_id.to_string(),
                }));
            }
            Err(e) => return Err(e.into()),
        };
        if let Some(claimed) = &request.client_id
            && claimed != &owner
        {
            return Err(ApiError::BadRequest(format!(
                "clientID {claimed} does not own venID {ven_id}; a resource's owner is its VEN's \
                 owner ({owner})"
            )));
        }
        return Ok(Some((ven_id.clone(), request.targets.clone())));
    }
    for (present, field, who) in [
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
    Ok(None)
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
