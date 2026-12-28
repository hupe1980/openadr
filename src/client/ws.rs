//! WebSocket notifications, the client side `[Def §Notifications > WebSocket]`.
//!
//! The connection is `reqwest`'s own (an HTTP/1.1 upgrade via [`reqwest::Response::upgrade`]), so
//! TLS, trusted roots and user agent match the REST client. `tokio-tungstenite` only does framing.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{Sink, Stream};
use reqwest::{StatusCode, header};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::Role as WsRole,
    },
};

use crate::model::Notification;

use super::{Client, ClientError, Inner, Role, api_error, decode_with, read_body};

/// How long a connection may be silent before it is asked for a sign of life, and how long that may
/// take. Longer than the 30 seconds after which this crate's VTN pings by itself.
///
/// Without it, a connection whose other end is gone without a word, as after a router's restart,
/// would be waited on for ever.
const SILENCE: Duration = Duration::from_secs(45);

/// How the client opens WebSockets: built once, with the REST client.
pub(super) struct Settings {
    /// An HTTP/1.1-only twin of the REST client, without its overall timeout.
    pub(super) http: reqwest::Client,
    /// Whether a `ws://` connection to an `http://` base is allowed.
    pub(super) allow_insecure: bool,
    /// How long the upgrade itself may take.
    pub(super) handshake_timeout: std::time::Duration,
}

/// Why the VTN closed a connection: its close code and reason.
///
/// `4009`: a newer connection from the same `clientID` replaced this one (do not reconnect, or it
/// is replaced in turn). `1013`: this client fell behind. `1000`: maximum age reached. After
/// either of the last two, reconnect and re-read what may have been missed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseFrame {
    /// The RFC 6455 close code.
    pub code: u16,
    /// The VTN's reason text.
    pub reason: String,
}

impl CloseFrame {
    /// Whether another connection from the same `clientID` took this one's place.
    pub fn replaced(&self) -> bool {
        self.code == 4009
    }
}

/// The notifications a VTN sends on a WebSocket, in order. See [`Client::notifications`].
///
/// Ends when the connection closes, or with an error when the VTN has not answered for a minute and a
/// half; [`Notifications::close_frame`] then gives the VTN's reason, if
/// any. There is no replay: re-read over REST after reconnecting.
pub struct Notifications {
    socket: WebSocketStream<reqwest::Upgraded>,
    // For the adapters: a frame is decoded as any response body is.
    client: std::sync::Arc<Inner>,
    /// When the silence has lasted too long.
    silence: Pin<Box<tokio::time::Sleep>>,
    /// A ping was sent since the VTN was last heard from.
    pinged: bool,
    closed: Option<CloseFrame>,
    done: bool,
}

impl std::fmt::Debug for Notifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifications")
            .field("closed", &self.closed)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl Notifications {
    /// The silence has lasted too long: ping, or give up if that was done already.
    fn silent(&mut self, cx: &mut Context<'_>) -> Result<(), ClientError> {
        if self.pinged {
            return Err(ClientError::WebSocket("the VTN no longer answers".into()));
        }
        self.pinged = true;
        self.silence
            .as_mut()
            .reset(tokio::time::Instant::now() + SILENCE);
        let mut socket = Pin::new(&mut self.socket);
        // A socket that takes no more is not going to answer either.
        if let Poll::Ready(Ok(())) = socket.as_mut().poll_ready(cx) {
            let _ = socket
                .as_mut()
                .start_send(Message::Ping(Default::default()));
            let _ = socket.poll_flush(cx);
        }
        Ok(())
    }

    /// Why the VTN closed the connection, once the stream has ended.
    pub fn close_frame(&self) -> Option<&CloseFrame> {
        self.closed.as_ref()
    }
}

impl Stream for Notifications {
    type Item = Result<Notification, ClientError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            let message = match Pin::new(&mut this.socket).poll_next(cx) {
                Poll::Pending => {
                    std::task::ready!(this.silence.as_mut().poll(cx));
                    if let Err(e) = this.silent(cx) {
                        this.done = true;
                        return Poll::Ready(Some(Err(e)));
                    }
                    continue;
                }
                Poll::Ready(None) => {
                    this.done = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(e))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(ClientError::WebSocket(e.to_string()))));
                }
                Poll::Ready(Some(Ok(message))) => message,
            };
            this.pinged = false;
            this.silence
                .as_mut()
                .reset(tokio::time::Instant::now() + SILENCE);
            match message {
                Message::Text(text) => {
                    return Poll::Ready(Some(decode_with(&this.client.adapters, text.as_bytes())));
                }
                Message::Close(frame) => {
                    this.closed = frame.map(|f| CloseFrame {
                        code: f.code.into(),
                        reason: f.reason.to_string(),
                    });
                    this.done = true;
                    return Poll::Ready(None);
                }
                // Pings are answered by the protocol layer; the VTN sends nothing else.
                _ => continue,
            }
        }
    }
}

impl<R: Role> Client<R> {
    /// Open a WebSocket to `GET {base}/notifiers/ws` and receive notifications on it
    /// `[Def §Notifications > WebSocket]`.
    ///
    /// Delivers what this client's `mechanism: WEBSOCKET` subscriptions select (create those
    /// first), one notification per frame with webhook target hiding.
    ///
    /// Refuses an `http://` base unless
    /// [`allow_insecure_websocket`](super::ClientBuilder::allow_insecure_websocket) is set, since
    /// the bearer token rides the upgrade. A refusal from the VTN is [`ClientError::Api`].
    pub async fn notifications(&self) -> Result<Notifications, ClientError> {
        let settings = &self.inner.websocket;
        let url = self.url_for("notifiers/ws", &[])?;
        if url.scheme() != "https" && !settings.allow_insecure {
            return Err(ClientError::WebSocket(format!(
                "refusing a {}:// WebSocket: the bearer token would cross the network in the \
                 clear. Use an https base, or allow_insecure_websocket() for local testing",
                if url.scheme() == "http" {
                    "ws"
                } else {
                    url.scheme()
                }
            )));
        }
        let token = self.access_token().await?;
        let key = generate_key();
        let mut request = settings
            .http
            .get(url)
            .timeout(settings.handshake_timeout)
            .header(header::CONNECTION, "Upgrade")
            .header(header::UPGRADE, "websocket")
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header(header::SEC_WEBSOCKET_KEY, &key);
        if let Some(token) = &token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let response = request.send().await?;
        let status = response.status();
        if status != StatusCode::SWITCHING_PROTOCOLS {
            let headers = response.headers().clone();
            let bytes = read_body(response).await.unwrap_or_default();
            if let Some(token) = token.filter(|_| status == StatusCode::UNAUTHORIZED) {
                // The caller reconnects; it must not do so with the token just refused.
                self.discard_token(&token).await;
            }
            return Err(api_error(status, &headers, &bytes));
        }
        // Confirms the `101` answers this handshake, not a proxy replaying someone else's.
        let accepted = response
            .headers()
            .get(header::SEC_WEBSOCKET_ACCEPT)
            .and_then(|v| v.to_str().ok());
        if accepted != Some(derive_accept_key(key.as_bytes()).as_str()) {
            return Err(ClientError::WebSocket(
                "the VTN switched protocols without a matching Sec-WebSocket-Accept".into(),
            ));
        }
        let upgraded = response.upgrade().await?;
        let socket = WebSocketStream::from_raw_socket(upgraded, WsRole::Client, None).await;
        Ok(Notifications {
            socket,
            client: self.inner.clone(),
            silence: Box::pin(tokio::time::sleep(SILENCE)),
            pinged: false,
            closed: None,
            done: false,
        })
    }
}
