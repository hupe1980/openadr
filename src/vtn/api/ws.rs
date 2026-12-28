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
use std::time::Duration;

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

/// The largest frame or message accepted from a client, in bytes.
const MAX_INCOMING: usize = 4096;

/// How long the close frame may take to leave.
const GOODBYE: Duration = Duration::from_secs(5);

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
    if !ctx.reads_everything() {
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
            policy
                .max_age
                .min(Duration::from_secs(u64::try_from(left).unwrap_or(0)))
        }
        None => policy.max_age,
    };
    // Registered before the `101`, so no change made after the client sees it can be missed. A
    // failed upgrade releases the slot.
    let registration = hub.register(client_id.clone(), ctx.reads_everything());
    let id = registration.id;
    let (failed_hub, failed_client) = (hub.clone(), client_id.clone());
    tracing::info!(%client_id, "websocket connected");
    let ping_interval = policy.ping_interval;
    Ok(upgrade
        // The client has nothing to say but pings and a close.
        .max_message_size(MAX_INCOMING)
        .max_frame_size(MAX_INCOMING)
        .on_failed_upgrade(move |e| {
            tracing::debug!(error = %e, "websocket upgrade failed");
            failed_hub.unregister(&failed_client, id);
        })
        .on_upgrade(move |socket| run(socket, hub, client_id, registration, max_age, ping_interval))
        .into_response())
}

/// Write frames until the hub, the clock or the client ends the connection.
///
/// No wait outlasts the reasons to close: a client that stops reading is closed on time, not when
/// its socket buffer drains.
async fn run(
    socket: WebSocket,
    hub: Arc<WebSocketHub>,
    client_id: ClientId,
    registration: Registration,
    max_age: Duration,
    ping_interval: Duration,
) {
    let Registration {
        id,
        mut frames,
        mut close,
    } = registration;
    let (mut sink, mut incoming) = socket.split();
    let expire = tokio::time::sleep(max_age);
    tokio::pin!(expire);
    let ping_interval = ping_interval.max(Duration::from_millis(1));
    let mut ping =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_interval, ping_interval);
    // Pings sent since the client was last heard from.
    let mut unanswered = 0;

    let reason = loop {
        let outgoing = tokio::select! {
            // Check the hub first: a client dropped for falling behind must not drain its queue.
            biased;
            why = &mut close => break why.ok(),
            () = &mut expire => break Some(CloseReason::Expired),
            message = incoming.next() => match message {
                // Pings are answered by the protocol layer; nothing else is defined.
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break None,
                Some(Ok(_)) => {
                    unanswered = 0;
                    continue;
                }
            },
            frame = frames.recv() => match frame {
                Some(text) => Message::Text(text.into()),
                None => break None,
            },
            _ = ping.tick() => {
                if unanswered == 2 {
                    break None;
                }
                unanswered += 1;
                Message::Ping(Default::default())
            }
        };
        tokio::select! {
            biased;
            why = &mut close => break why.ok(),
            () = &mut expire => break Some(CloseReason::Expired),
            sent = tokio::time::timeout(ping_interval, sink.send(outgoing)) => match sent {
                Ok(Ok(())) => {}
                Ok(Err(_)) => break None,
                Err(_) => break Some(CloseReason::TooSlow),
            },
        }
    };
    hub.unregister(&client_id, id);
    if let Some(why) = reason {
        let goodbye = Message::Close(Some(CloseFrame {
            code: why.code(),
            reason: why.text().into(),
        }));
        // Best effort: the client being closed may be the one that does not read.
        let _ = tokio::time::timeout(GOODBYE, sink.send(goodbye)).await;
    }
    tracing::info!(%client_id, reason = ?reason, "websocket closed");
}
