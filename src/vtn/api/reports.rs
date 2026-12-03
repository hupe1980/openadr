//! `/reports`.
//!
//! Reports are owned objects: a VEN sees only the ones it created. The specification also says only
//! VENs write reports, which leaves a report unreachable once its VEN's credentials are revoked, so
//! business logic may delete but not create — the smallest deviation that keeps the data manageable.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::core::{Access, Grant, Role};
use crate::model::{ClientId, ClientName, ObjectType, ReportRequest};
use crate::schema::PayloadGroup;

use super::super::{
    ApiError, AppState,
    auth::Scope,
    store::{ReportQuery, StorageError},
};
use super::{
    Ctx, JsonBody, check_labelled_payloads, created, fanout_owned, ok, ok_page, params, parse_id,
    require_owner,
};

/// `GET /reports`
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let p = params(&raw);
    let page = p.page()?;

    let reports = state
        .storage
        .list_reports(&ReportQuery {
            program_id: p.first("programID").map(parse_id).transpose()?,
            event_id: p.first("eventID").map(parse_id).transpose()?,
            client_name: p.parse_one::<ClientName>("clientName")?,
            access: ctx.owned_access(Vec::new()),
            page: page.probe(),
        })
        .await?;
    ok_page(&state, &headers, &p, "reports", page, reports)
}

/// `POST /reports`
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteReports)?;
    if ctx.is_business_logic() {
        return Err(ApiError::Forbidden(
            "reports are written by VENs; business logic may read and delete them".into(),
        ));
    }
    let request: ReportRequest = body.parse()?;
    // The VTN stamps the identity; a client cannot claim someone else's.
    let owner = ctx.client_id()?.clone();
    let report = store_report(&state, owner, request).await?;
    created(&report)
}

/// File a report as `owner`: the one write path, shared by `POST /reports` and the MQTT upload
/// ingest `[Def §MQTT Upstream]`, so a rule one of them applies the other cannot skip (FR-002).
///
/// The event must be one `owner` may read. A VEN reporting against an event it was never sent is
/// writing into another group's settlement data, and the answer must not tell it whether that
/// event exists: an event it cannot see is refused exactly as a missing one is, `eventID` dangling.
pub(crate) async fn store_report(
    state: &AppState,
    owner: ClientId,
    request: ReportRequest,
) -> Result<crate::model::Report, ApiError> {
    check_report_payloads(state, &request)?;
    let dangling = || {
        ApiError::Storage(StorageError::DanglingReference {
            field: "eventID",
            value: request.event_id.to_string(),
        })
    };
    let event = match state.storage.get_event(&request.event_id).await {
        Ok(event) => event,
        Err(StorageError::NotFound { .. }) => return Err(dangling()),
        Err(e) => return Err(e.into()),
    };
    // Fail closed, as `Ctx::role` does: a grant that cannot be read grants nothing.
    let grant = state.storage.grant_for(&owner).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, client_id = %owner, "grant lookup failed; denying targets");
        Grant::empty()
    });
    let access = Access::by_id(Role::Ven {
        client_id: owner.clone(),
        grant,
    });
    if access.visible(event.content.targeting()).is_none() {
        return Err(dangling());
    }
    let fanout = fanout_owned(state, ObjectType::Report, Some(&owner)).await;
    Ok(state
        .storage
        .create_report(request, Some(owner), state.stamp(), &fanout)
        .await?)
}

/// `GET /reports/{id}`
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let id = parse_id(&id)?;
    let report = state.storage.get_report(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        report.client_id.as_ref(),
        ObjectType::Report,
        &id,
    )?;
    ok(&state, &headers, &report)
}

/// `PUT /reports/{id}`
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteReports)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_report(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        existing.client_id.as_ref(),
        ObjectType::Report,
        &id,
    )?;
    if ctx.is_business_logic() {
        return Err(ApiError::Forbidden(
            "reports are written by the VEN that created them".into(),
        ));
    }
    let request: ReportRequest = body.parse()?;
    // The same check `create` makes. A `PUT` that skipped it was a way round `Policy::Strict`:
    // post an empty report, then replace it with the payloads the policy refuses.
    check_report_payloads(&state, &request)?;
    let fanout = fanout_owned(&state, ObjectType::Report, existing.client_id.as_ref()).await;
    let report = state
        .storage
        .update_report(&id, request, state.stamp(), &fanout)
        .await?;
    ok(&state, &HeaderMap::new(), &report)
}

/// `DELETE /reports/{id}`
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::DeleteReports)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_report(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        existing.client_id.as_ref(),
        ObjectType::Report,
        &id,
    )?;
    // After the read, because the snapshot is keyed on the object's owner — and still before the
    // write, which is the only ordering the transactional outbox requires.
    let fanout = fanout_owned(&state, ObjectType::Report, existing.client_id.as_ref()).await;
    let report = state.storage.delete_report(&id, &fanout).await?;
    ok(&state, &HeaderMap::new(), &report)
}

/// Check every interval of every resource against the report enumerations.
///
/// One function, called by `create` and by `update`, because a validation rule that only one of
/// the two write paths applies is a validation rule with a way round it.
fn check_report_payloads(state: &AppState, request: &ReportRequest) -> Result<(), ApiError> {
    for resource in &request.resources {
        for interval in &resource.intervals {
            check_labelled_payloads(
                state,
                &interval.payloads,
                PayloadGroup::Report,
                request.payload_descriptors.as_deref().unwrap_or_default(),
            )?;
        }
    }
    Ok(())
}
