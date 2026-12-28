//! `/events`.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::core::IntervalExpander;
use crate::model::{Duration, Event, EventRequest, IntervalPeriod, ObjectType};
use crate::schema::PayloadGroup;

use super::super::{ApiError, AppState, auth::Scope, store::EventQuery};
use super::{
    Ctx, JsonBody, check_labelled_payloads, created, fanout, hide_targets, ok, ok_page_at, params,
    parse_id, require_visible, written,
};

/// `GET /events`
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let p = params(&raw);
    let page = p.page()?;

    // `?active=true` is resolved against each event's stored window, inside the query, so that it
    // narrows the set *before* pagination cuts a page from it.
    let active_at = p.active_at(state.clock.now())?;

    let access = ctx.list_access(p.targets()?).await;
    let mut events = state
        .storage
        .list_events(&EventQuery {
            program_id: p.first("programID").map(parse_id).transpose()?,
            active_at,
            access: access.clone(),
            page: page.probe(),
        })
        .await?;

    // Storage already applied `access`; this only narrows the targets each object shows.
    hide_targets(&access, &mut events);
    ok_page_at(&state, &headers, &p, "events", page, active_at, events)
}

/// `POST /events`
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteEvents)?;
    let request: EventRequest = body.parse(&ctx)?;
    validate_event(&state, &request)?;
    let fanout = fanout(&state);
    let event = state
        .storage
        .create_event(request, state.stamp(), &fanout)
        .await?;
    created(&state, ObjectType::Event, &event.id, &event)
}

/// `GET /events/{id}`
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let id = parse_id(&id)?;
    let event: Event = require_visible(
        &ctx.id_access().await,
        state.storage.get_event(&id).await?,
        ObjectType::Event,
        &id,
    )?;
    ok(&state, &headers, &event)
}

/// `PUT /events/{id}`
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteEvents)?;
    let id = parse_id(&id)?;
    let request: EventRequest = body.parse(&ctx)?;
    validate_event(&state, &request)?;
    let fanout = fanout(&state);
    let event = state
        .storage
        .update_event(&id, request, state.stamp(), &fanout)
        .await?;
    Ok(written(&event))
}

/// `DELETE /events/{id}`
///
/// Deleting an event is how the specification cancels one; subscribers see a `DELETE` notification.
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteEvents)?;
    let fanout = fanout(&state);
    let id = parse_id(&id)?;
    let event = state.storage.delete_event(&id, &fanout).await?;
    Ok(written(&event))
}

/// Refuse an event whose intervals cannot be resolved to absolute time.
///
/// The specification places content validation on the client, but an interval with no start and
/// nothing to inherit one from cannot be placed in time by any VEN. Catching it here turns a silent
/// field failure into an error the publisher sees at publication.
fn validate_event(state: &AppState, request: &EventRequest) -> Result<(), ApiError> {
    if let Some(intervals) = &request.intervals {
        for interval in intervals {
            check_labelled_payloads(
                state,
                &interval.payloads,
                PayloadGroup::Event,
                request.payload_descriptors.as_deref().unwrap_or_default(),
            )?;
        }
    }
    check_durations_run_forwards(request)?;
    // A VEN handed conditions it cannot evaluate would report on a schedule nobody asked for, or
    // never; the business logic should hear that now `[CL API-13]`.
    for (index, descriptor) in request.report_descriptors.iter().flatten().enumerate() {
        descriptor
            .conditions()
            .map_err(|e| ApiError::BadRequest(format!("reportDescriptors[{index}]: {e}")))?;
    }
    // The sequence resolves what the event only implies, one pass what its payloads divide.
    let expander = IntervalExpander::at(state.clock.now());
    expander
        .sequence(request)
        .and_then(|_| expander.expand(request))
        .map_err(|e| {
            ApiError::BadRequest(format!("the event's intervals are not resolvable: {e}"))
        })?;
    Ok(())
}

/// Refuse an event carrying a duration that runs backwards.
///
/// The schema's `duration` pattern begins `^(-?)P`, so `-PT1H` is well formed and the wire model
/// parses it — deliberately, because a client has to be able to report what a peer sent (see
/// [`Duration::is_negative`](crate::model::Duration::is_negative)). Nothing OpenADR uses a duration
/// for has a backwards reading, though, and such an event is *inert*: its active window ends before
/// it starts, so `?active=true` never returns it and no VEN following the collection ever sees it.
/// A `201` and a dispatch that never dispatches is the failure this refusal exists to prevent
/// (D-126).
fn check_durations_run_forwards(request: &EventRequest) -> Result<(), ApiError> {
    if request.duration.as_ref().is_some_and(Duration::is_negative) {
        return Err(backwards("duration"));
    }
    check_period(request.interval_period.as_ref(), "intervalPeriod")?;
    for (index, interval) in request.intervals.iter().flatten().enumerate() {
        check_period(
            interval.interval_period.as_ref(),
            &format!("intervals[{index}].intervalPeriod"),
        )?;
    }
    Ok(())
}

fn check_period(period: Option<&IntervalPeriod>, field: &str) -> Result<(), ApiError> {
    let Some(period) = period else {
        return Ok(());
    };
    if period.duration.as_ref().is_some_and(Duration::is_negative) {
        return Err(backwards(&format!("{field}.duration")));
    }
    if period
        .randomize_start
        .as_ref()
        .is_some_and(Duration::is_negative)
    {
        return Err(backwards(&format!("{field}.randomizeStart")));
    }
    Ok(())
}

fn backwards(field: &str) -> ApiError {
    ApiError::BadRequest(format!(
        "{field} runs backwards; a duration in OpenADR is a length, and an event carrying a \
         negative one is never active"
    ))
}
