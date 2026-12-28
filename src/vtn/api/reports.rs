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

use crate::core::{Grant, Role};
use crate::model::{ClientId, ClientName, ObjectId, ObjectType, ReportRequest};
use crate::schema::PayloadGroup;

use super::super::{ApiError, AppState, auth::Scope, store::ReportQuery};
use super::{
    Ctx, JsonBody, check_labelled_payloads, created, fanout, ok, ok_page, params, parse_id,
    references, require_owner, written,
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
    let request: ReportRequest = body.parse(&ctx)?;
    // The VTN stamps the identity; a client cannot claim someone else's.
    let owner = ctx.client_id()?.clone();
    let report = store_report(&state, owner, request).await?;
    created(&state, ObjectType::Report, &report.id, &report)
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
    require_reportable(state, &owner, &request.event_id).await?;
    let fanout = fanout(state);
    Ok(state
        .storage
        .create_report(request, owner, state.stamp(), &fanout)
        .await?)
}

/// Refuse a report against an event `owner` may not read, as one against an event that is missing.
async fn require_reportable(
    state: &AppState,
    owner: &ClientId,
    event_id: &ObjectId,
) -> Result<(), ApiError> {
    // Fail closed, as `Ctx::role` does: a grant that cannot be read grants nothing.
    let grant = state.storage.grant_for(owner).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, client_id = %owner, "grant lookup failed; denying targets");
        Grant::empty()
    });
    let role = Role::Ven {
        client_id: owner.clone(),
        grant,
    };
    references::event(state, role, event_id).await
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
        Some(&report.client_id),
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
        Some(&existing.client_id),
        ObjectType::Report,
        &id,
    )?;
    if ctx.is_business_logic() {
        return Err(ApiError::Forbidden(
            "reports are written by the VEN that created them".into(),
        ));
    }
    let request: ReportRequest = body.parse(&ctx)?;
    // The same check `create` makes. A `PUT` that skipped it was a way round `Policy::Strict`:
    // post an empty report, then replace it with the payloads the policy refuses.
    check_report_payloads(&state, &request)?;
    // Moving a report to another event is judged as filing it there. An event it already names is
    // not: a VEN whose grant was withdrawn may still correct what it reported.
    if request.event_id != existing.content.event_id {
        require_reportable(&state, &existing.client_id, &request.event_id).await?;
    }
    let fanout = fanout(&state);
    let report = state
        .storage
        .update_report(&id, request, state.stamp(), &fanout)
        .await?;
    Ok(written(&report))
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
        Some(&existing.client_id),
        ObjectType::Report,
        &id,
    )?;
    let fanout = fanout(&state);
    let report = state.storage.delete_report(&id, &fanout).await?;
    Ok(written(&report))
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
