//! `GET /notifiers/ws`: WebSocket notifications `[Def §Notifications > WebSocket]` `[CL API-11]`.
//!
//! The upgrade is an ordinary authenticated request. Because the bearer token rides in the
//! `Authorization` header, the VTN refuses an upgrade that did not arrive over its own TLS
//! listener (unless TLS is declared terminated upstream), and closes each connection at its
//! maximum age or token expiry, whichever is sooner `[Def §Security > WebSocket]` (SR-006). The
//! connection is registered under the token's `clientID` (SR-007) and receives what the client's
//! `WEBSOCKET` subscriptions select, with the same fan-out and target hiding as a webhook (SR-005).
//!
//! One text frame per notification, carrying the webhook body. Pings are answered; anything else
//! the client sends is ignored. Close codes:
//!
//! | Code | Why |
//! |---|---|
//! | `4009` | A newer connection from the same `clientID` replaced this one. |
//! | `1013` | The client fell behind and its queue filled. Reconnect, then re-read over REST. |
//! | `1000` | The connection reached [`WebSocketPolicy::max_age`]. Reconnect with a fresh token. |
//!
//! [`WebSocketPolicy::max_age`]: crate::vtn::WebSocketPolicy::max_age

use std::sync::Arc;

use axum::{
    Extension,
    extract::{
        State, WebSocketUpgrade,
        ws::{CloseFrame, Message, WebSocket, rejection::WebSocketUpgradeRejection},
    },
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt as _, StreamExt as _};

use crate::model::ClientId;
use crate::vtn::notify::{CloseReason, Registration, WebSocketHub};

use super::super::{ApiError, AppState, ServedOverTls, auth::Scope};
use super::Ctx;

/// `GET /notifiers/ws`
pub(crate) async fn connect(
    State(state): State<AppState>,
    ctx: Ctx,
    tls: Option<Extension<ServedOverTls>>,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, ApiError> {
    // Routed only when on; checked again so a hand-built router cannot serve it while off.
    let (Some(policy), Some(hub)) = (&state.config.websocket, &state.websockets) else {
        return Err(ApiError::NoSuchRoute);
    };
    if !ctx.is_business_logic() {
        ctx.require(Scope::ReadVenObjects)?;
    }
    let client_id = ctx.client_id()?.clone();
    if policy.require_tls && tls.is_none() {
        return Err(ApiError::BadRequest(
            "WebSocket requires wss: the bearer token rides the upgrade request. Connect over \
             this VTN's TLS listener; an operator terminating TLS in front of it sets \
             `WebSocketPolicy::require_tls` to false"
                .into(),
        ));
    }
    let upgrade = upgrade.map_err(|e| ApiError::BadRequest(e.body_text()))?;
    let hub = hub.clone();
    // Close at the policy's age or token expiry, whichever is sooner `[Def §Security > WebSocket]`.
    let max_age = match ctx.principal.expires_at {
        Some(expires) => {
            let left = expires.as_second() - state.clock.now().as_second();
            policy.max_age.min(std::time::Duration::from_secs(
                u64::try_from(left).unwrap_or(0),
            ))
        }
        None => policy.max_age,
    };
    // Registered before the `101`, so no change made after the client sees it can be missed. A
    // failed upgrade releases the slot.
    let registration = hub.register(client_id.clone());
    let id = registration.id;
    let (failed_hub, failed_client) = (hub.clone(), client_id.clone());
    tracing::info!(%client_id, "websocket connected");
    Ok(upgrade
        .on_failed_upgrade(move |e| {
            tracing::debug!(error = %e, "websocket upgrade failed");
            failed_hub.unregister(&failed_client, id);
        })
        .on_upgrade(move |socket| run(socket, hub, client_id, registration, max_age))
        .into_response())
}

/// Write frames until the hub, the clock or the client ends the connection.
async fn run(
    socket: WebSocket,
    hub: Arc<WebSocketHub>,
    client_id: ClientId,
    registration: Registration,
    max_age: std::time::Duration,
) {
    let Registration {
        id,
        mut frames,
        mut close,
    } = registration;
    let (mut sink, mut incoming) = socket.split();
    let expire = tokio::time::sleep(max_age);
    tokio::pin!(expire);

    let reason = loop {
        tokio::select! {
            // Check the hub first: a client dropped for falling behind must not drain its queue.
            biased;
            why = &mut close => break why.ok(),
            () = &mut expire => break Some(CloseReason::Expired),
            frame = frames.recv() => match frame {
                Some(text) => {
                    if sink.send(Message::Text(text.into())).await.is_err() {
                        break None;
                    }
                }
                None => break None,
            },
            message = incoming.next() => match message {
                // Pings are answered by the protocol layer; nothing else is defined.
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break None,
                Some(Ok(_)) => {}
            },
        }
    };
    hub.unregister(&client_id, id);
    if let Some(why) = reason {
        let _ = sink
            .send(Message::Close(Some(CloseFrame {
                code: why.code(),
                reason: why.text().into(),
            })))
            .await;
    }
    tracing::info!(%client_id, reason = ?reason, "websocket closed");
}
