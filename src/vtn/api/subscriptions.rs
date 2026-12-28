//! `/subscriptions`.

use axum::{
    extract::{Path, RawQuery, State},
    http::HeaderMap,
    response::Response,
};

use crate::model::{ClientName, Mechanism, ObjectType, SubscriptionRequest};

use super::super::{ApiError, AppState, auth::Scope, store::OwnerKind, store::SubscriptionQuery};
use super::{
    Ctx, JsonBody, created, fanout, ok, ok_page, params, parse_id, references, require_owner,
    written,
};

/// `GET /subscriptions`
pub async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let p = params(&raw);
    let page = p.page()?;

    let subscriptions = state
        .storage
        .list_subscriptions(&SubscriptionQuery {
            program_id: p.first("programID").map(parse_id).transpose()?,
            client_name: p.parse_one::<ClientName>("clientName")?,
            objects: p.object_types()?,
            access: ctx.owned_access(Vec::new()),
            page: page.probe(),
        })
        .await?;
    ok_page(&state, &headers, &p, "subscriptions", page, subscriptions)
}

/// `POST /subscriptions`
pub async fn create(
    State(state): State<AppState>,
    ctx: Ctx,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteSubscriptions)?;
    let request: SubscriptionRequest = body.parse(&ctx)?;
    validate(&state, &request)?;
    if let Some(program_id) = &request.program_id {
        references::program(&state, ctx.role().await, program_id).await?;
    }
    challenge(&state, &request).await?;
    let owner = ctx.client_id()?.clone();
    // Record what the creator may read now: a subscription is a standing read, and the fan-out runs
    // without a credential to ask.
    let owner_kind = if ctx.reads_everything() {
        OwnerKind::BusinessLogic
    } else {
        OwnerKind::Ven
    };
    let fanout = fanout(&state);
    let subscription = state
        .storage
        .create_subscription(request, owner, owner_kind, state.stamp(), &fanout)
        .await?;
    created(
        &state,
        ObjectType::Subscription,
        &subscription.id,
        &subscription,
    )
}

/// `GET /subscriptions/{id}`
pub async fn get(
    State(state): State<AppState>,
    ctx: Ctx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require_read()?;
    let id = parse_id(&id)?;
    let subscription = state.storage.get_subscription(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        Some(&subscription.client_id),
        ObjectType::Subscription,
        &id,
    )?;
    ok(&state, &headers, &subscription)
}

/// `PUT /subscriptions/{id}`
pub async fn update(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
    body: JsonBody,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteSubscriptions)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_subscription(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        Some(&existing.client_id),
        ObjectType::Subscription,
        &id,
    )?;
    let request: SubscriptionRequest = body.parse(&ctx)?;
    validate(&state, &request)?;
    // As on create, for a programme it did not name before.
    if let Some(program_id) = &request.program_id
        && existing.content.program_id.as_ref() != Some(program_id)
    {
        references::program(&state, ctx.role().await, program_id).await?;
    }
    challenge(&state, &request).await?;
    let fanout = fanout(&state);
    let subscription = state
        .storage
        .update_subscription(&id, request, state.stamp(), &fanout)
        .await?;
    Ok(written(&subscription))
}

/// `DELETE /subscriptions/{id}`
pub async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    ctx.require(Scope::WriteSubscriptions)?;
    let id = parse_id(&id)?;
    let existing = state.storage.get_subscription(&id).await?;
    require_owner(
        &ctx.owned_id_access(),
        Some(&existing.client_id),
        ObjectType::Subscription,
        &id,
    )?;
    let fanout = fanout(&state);
    let subscription = state.storage.delete_subscription(&id, &fanout).await?;
    Ok(written(&subscription))
}

/// The most `objectOperations` one subscription may carry: every object type with its own operations
/// and callback fits several times over.
const MAX_OBJECT_OPERATIONS: usize = 32;

/// A subscription must be actionable, and every entry deliverable by a transport this VTN has.
/// Refused now because OpenADR cannot tell a subscriber later that its subscription will never
/// deliver. The URL rule is [`CallbackPolicy`](crate::vtn::notify::CallbackPolicy), the same object
/// the webhook transport re-checks against the resolved address on every delivery.
fn validate(state: &AppState, request: &SubscriptionRequest) -> Result<(), ApiError> {
    use crate::vtn::notify::Channel;
    if request.object_operations.is_empty() {
        return Err(ApiError::BadRequest(
            "a subscription needs at least one objectOperations entry".into(),
        ));
    }
    if request.object_operations.len() > MAX_OBJECT_OPERATIONS {
        return Err(ApiError::BadRequest(format!(
            "a subscription carries at most {MAX_OBJECT_OPERATIONS} objectOperations entries"
        )));
    }
    // One change is one notification per destination: saying it twice would queue it twice.
    let mut asked = std::collections::HashSet::new();
    for op in &request.object_operations {
        for (object, operation) in op.objects.iter().flat_map(|object| {
            op.operations
                .iter()
                .map(move |operation| (object, operation))
        }) {
            if !asked.insert((op.callback_url.as_deref(), object, operation)) {
                return Err(ApiError::BadRequest(format!(
                    "objectOperations names {operation} on {object} twice for one destination"
                )));
            }
        }
        if op.objects.is_empty() {
            return Err(ApiError::BadRequest(
                "an objectOperations entry needs at least one object type".into(),
            ));
        }
        if op.operations.is_empty() {
            return Err(ApiError::BadRequest(
                "an objectOperations entry needs at least one operation".into(),
            ));
        }
        // `callbackUrl` is optional in the schema so a `WEBSOCKET` entry can omit it; its rules
        // are checked here `[CL API-11]`.
        match op.mechanism {
            Mechanism::WebSocket => {
                if !state.serves_websocket() {
                    return Err(ApiError::BadRequest(
                        "this VTN offers no WebSocket notifier (`GET /notifiers` says \
                         `WEBSOCKET: false`); use `WEBHOOK` or MQTT `[CL API-11]`"
                            .into(),
                    ));
                }
                // Refused rather than ignored: the client expects the callback called, and the
                // token would be a secret stored for nothing.
                if op.callback_url.is_some() || op.bearer_token.is_some() {
                    return Err(ApiError::BadRequest(
                        "a `WEBSOCKET` objectOperations entry carries no `callbackUrl` or \
                         `bearerToken`: it is delivered on the subscriber's own \
                         `GET /notifiers/ws` connection `[CL API-11]`"
                            .into(),
                    ));
                }
            }
            Mechanism::Webhook => {
                if !state.notifier.handles(Channel::Webhook) {
                    return Err(ApiError::NotImplemented(
                        "this VTN has no webhook transport configured, so a `WEBHOOK` entry \
                         could never be delivered; see GET /notifiers"
                            .into(),
                    ));
                }
                let url = op.callback_url.as_deref().ok_or_else(|| {
                    ApiError::BadRequest(
                        "a `WEBHOOK` objectOperations entry needs a `callbackUrl` `[CL API-11]`"
                            .into(),
                    )
                })?;
                state
                    .config
                    .callback_policy
                    .check_literal(url)
                    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
            }
        }
    }
    Ok(())
}

/// Prove the subscriber controls every callback URL it named.
/// `[Def §Security > Webhooks]` requires the echo challenge before the subscription exists, so one
/// pointed at a third party is never created. The transport decides what proving means; a VTN with
/// no webhook transport accepts.
async fn challenge(state: &AppState, request: &SubscriptionRequest) -> Result<(), ApiError> {
    let mut seen: Vec<&str> = Vec::new();
    for url in request
        .object_operations
        .iter()
        .filter_map(|op| op.callback_url.as_deref())
    {
        if seen.contains(&url) {
            continue;
        }
        seen.push(url);
        state.notifier.verify_callback(url).await.map_err(|e| {
            ApiError::BadRequest(format!(
                "callbackUrl {url} did not pass the echo challenge: {e}"
            ))
        })?;
    }
    Ok(())
}
