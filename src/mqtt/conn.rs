//! The socket half: one task owns the connection, everybody else owns a channel.
//!
//! * **A publish completes on `PUBACK`**, not on a queue insert (D-057), and many may be
//!   outstanding at once (D-133): the caller allocates the packet identifier and registers a
//!   channel under it before anything is written.
//! * **A message is acknowledged by whoever handled it**, through its [`Receipt`]. One that is
//!   dropped instead stays with the broker, which sends it again on the next connection.
//! * **Every wait has a deadline.** Connecting, writing, and the answers to `PINGREQ` and
//!   `SUBSCRIBE` each end the session after [`ConnectionConfig::ack_timeout`].
//! * **Credentials are asked for on every connect** ([`BrokerCredentials`]), because an access
//!   token does not outlive the connection it opened.
//! * **Subscriptions are sent on every connect**, whatever `session_present` says, and a refused
//!   one ends the session (D-172). Re-sending costs one packet `[MQTT 3.1.1 §3.8.4]`; trusting a
//!   restored session that never held the subscription costs every message.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, Interval};

use super::codec::{self, ConnAck, Connect, Packet, Publish, QoS};
use super::{BrokerAddress, MqttError};
use crate::pace::{Backoff, seed_from};

/// What the connection reports upwards.
#[derive(Debug)]
pub enum Incoming {
    /// A message arrived.
    Message {
        /// The topic it arrived on.
        topic: String,
        /// The message body.
        payload: Vec<u8>,
        /// Acknowledges it. Call [`Receipt::acknowledge`] once the message is dealt with.
        receipt: Receipt,
    },
    /// The connection was established. `session_present` says whether the broker restored state.
    Connected(ConnAck),
    /// The broker granted every subscription. A message published before this may have been missed.
    Subscribed,
    /// The connection dropped and will be retried.
    Disconnected(String),
}

/// The right to acknowledge one message.
///
/// Dropping it leaves a QoS 1 message unacknowledged: the broker delivers it again on the next
/// connection. A QoS 0 message has nothing to acknowledge.
#[derive(Debug)]
#[must_use = "a message that is not acknowledged is delivered again"]
pub struct Receipt(Option<(u16, mpsc::UnboundedSender<u16>)>);

impl Receipt {
    /// Tell the broker the message has been dealt with.
    ///
    /// Has no effect once the connection it arrived on is gone; the broker then sends it again.
    pub fn acknowledge(self) {
        if let Some((id, acks)) = self.0 {
            let _ = acks.send(id);
        }
    }
}

/// A username and password for one connection. `Debug` does not print the password.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Login {
    /// The username, when the broker wants one.
    pub username: Option<String>,
    /// The password, which is where OpenADR puts the access token `[Def §Notifier Constants]`.
    pub password: Option<String>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What [`BrokerCredentials::per_connect`] returns.
pub type LoginFuture = Pin<Box<dyn Future<Output = Result<Login, MqttError>> + Send>>;

/// Where a connection's username and password come from.
#[derive(Clone)]
pub enum BrokerCredentials {
    /// The same every time.
    Fixed(Login),
    /// Asked for before every connect. The argument is `true` when the broker refused the last
    /// login, so a cached token can be thrown away.
    PerConnect(Arc<dyn Fn(bool) -> LoginFuture + Send + Sync>),
}

impl Default for BrokerCredentials {
    fn default() -> Self {
        Self::Fixed(Login::default())
    }
}

impl std::fmt::Debug for BrokerCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fixed(login) => f.debug_tuple("Fixed").field(login).finish(),
            Self::PerConnect(_) => f.write_str("PerConnect(..)"),
        }
    }
}

impl BrokerCredentials {
    /// Credentials fetched before every connect.
    pub fn per_connect<F, Fut>(fetch: F) -> Self
    where
        F: Fn(bool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Login, MqttError>> + Send + 'static,
    {
        Self::PerConnect(Arc::new(move |refused| Box::pin(fetch(refused))))
    }

    async fn login(&self, refused: bool) -> Result<Login, MqttError> {
        match self {
            Self::Fixed(login) => Ok(login.clone()),
            Self::PerConnect(fetch) => fetch(refused).await,
        }
    }
}

/// How a connection behaves.
#[derive(Debug, Clone)]
pub struct ConnectionConfig {
    /// Client identifier. Must be unique per connection to a broker.
    pub client_id: String,
    /// The username and password, or where to get them.
    pub credentials: BrokerCredentials,
    /// CA certificates to trust besides the platform's.
    pub trusted_roots: Vec<CertificateDer<'static>>,
    /// How often a `PINGREQ` goes out. Zero switches it off `[MQTT 3.1.1 §3.1.2.10]`, and with it
    /// the only way to notice a broker that has gone without closing.
    pub keep_alive: Duration,
    /// Longest pause between reconnection attempts.
    pub max_backoff: Duration,
    /// How long any one step may take: connecting, a write, or the broker's answer to a
    /// `CONNECT`, `SUBSCRIBE` or `PINGREQ`.
    pub ack_timeout: Duration,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            credentials: BrokerCredentials::default(),
            trusted_roots: Vec::new(),
            keep_alive: Duration::from_secs(30),
            max_backoff: Duration::from_secs(30),
            ack_timeout: Duration::from_secs(15),
        }
    }
}

/// A publish on its way to the connection task.
struct Command {
    publish: Publish,
    done: oneshot::Sender<Result<(), MqttError>>,
}

/// A live MQTT connection.
///
/// Cloning shares one connection. Dropping the last handle stops the task and disconnects.
#[derive(Debug)]
pub struct Connection {
    commands: mpsc::Sender<Command>,
    next_id: AtomicU16,
    connected: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
    address: BrokerAddress,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The packet identifier of the connection's own `SUBSCRIBE`. [`Connection::publish`] skips it.
const SUBSCRIBE_ID: u16 = u16::MAX;

impl Connection {
    /// Open a connection and start its task.
    ///
    /// Returns at once: a broker that is not up yet delays messages, so a site can boot in any
    /// order. `subscriptions` are sent on every connect.
    pub fn open(
        address: BrokerAddress,
        config: ConnectionConfig,
        subscriptions: Vec<(String, QoS)>,
        events: mpsc::Sender<Incoming>,
    ) -> Arc<Self> {
        let (commands, queue) = mpsc::channel(256);
        let connected = Arc::new(AtomicBool::new(false));
        let task = Task {
            address: address.clone(),
            config,
            subscriptions,
            commands: queue,
            events,
            pending: BTreeMap::new(),
            connected: connected.clone(),
        };
        Arc::new(Self {
            commands,
            // Zero is not a valid packet identifier.
            next_id: AtomicU16::new(1),
            connected,
            task: tokio::spawn(task.run()),
            address,
        })
    }

    /// Whether the broker connection is currently up.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    /// The broker this is pointed at.
    pub fn address(&self) -> &BrokerAddress {
        &self.address
    }

    fn allocate_id(&self) -> u16 {
        loop {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 && id != SUBSCRIBE_ID {
                return id;
            }
        }
    }

    /// Publish, resolving when the broker has acknowledged it.
    ///
    /// For [`QoS::AtMostOnce`] this resolves when the bytes reach the socket. While the broker is
    /// away the publish waits. Dropping the future, as a timeout does, withdraws a publish that
    /// has not been written yet.
    pub async fn publish(
        &self,
        topic: &str,
        payload: Vec<u8>,
        qos: QoS,
        retain: bool,
    ) -> Result<(), MqttError> {
        let publish = Publish {
            topic: topic.to_string(),
            qos,
            retain,
            dup: false,
            packet_id: match qos {
                QoS::AtMostOnce => None,
                QoS::AtLeastOnce => Some(self.allocate_id()),
            },
            payload,
        };
        let stopped = || MqttError::Disconnected("the connection task has stopped".into());
        let (done, wait) = oneshot::channel();
        self.commands
            .send(Command { publish, done })
            .await
            .map_err(|_| stopped())?;
        wait.await.map_err(|_| stopped())?
    }
}

/// Either kind of connected socket, boxed so TCP and TLS share one code path.
pub(crate) type Stream = Box<dyn Duplex>;

/// What the read and write halves need.
pub trait Duplex: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Duplex for T {}

/// Room for the next message in the consumer's channel.
enum Room {
    /// The consumer is behind. Nothing is read from the broker until it catches up.
    None,
    Reserved(mpsc::OwnedPermit<Incoming>),
    /// Nobody listens. Messages are read and dropped, unacknowledged.
    Closed,
}

struct Task {
    address: BrokerAddress,
    config: ConnectionConfig,
    subscriptions: Vec<(String, QoS)>,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<Incoming>,
    pending: BTreeMap<u16, oneshot::Sender<Result<(), MqttError>>>,
    connected: Arc<AtomicBool>,
}

impl Task {
    async fn run(mut self) {
        let mut backoff = Backoff::new(
            Duration::from_millis(250),
            self.config.max_backoff,
            seed_from(&self.config.client_id),
        );
        let mut refused = false;
        loop {
            let started = Instant::now();
            let Err(e) = self.session(refused).await else {
                // Every handle is gone.
                return;
            };
            self.connected.store(false, Ordering::Relaxed);
            // Told now rather than left to a timeout: the acknowledgement can no longer arrive.
            for (_, done) in core::mem::take(&mut self.pending) {
                let _ = done.send(Err(MqttError::Disconnected(e.to_string())));
            }
            refused = matches!(e, MqttError::Refused(..));
            backoff.after(started.elapsed());
            tracing::warn!(error = %e, broker = %self.address, "MQTT connection lost; reconnecting");
            let _ = self
                .events
                .send(Incoming::Disconnected(e.to_string()))
                .await;
            tokio::time::sleep(backoff.next()).await;
        }
    }

    /// One connection, from `CONNECT` to the socket dying. `Ok` when every handle is gone.
    async fn session(&mut self, refused: bool) -> Result<(), MqttError> {
        let patience = self.config.ack_timeout;
        let login = self.config.credentials.login(refused).await?;
        let mut stream = within(
            patience,
            "accept a connection",
            self.address.connect(&self.config.trusted_roots),
        )
        .await?;
        let keep_alive = self.config.keep_alive;
        let connect = codec::encode_connect(&Connect {
            client_id: self.config.client_id.clone(),
            // Rounded up: a sub-second interval must not become zero, which means "never".
            keep_alive_secs: u16::try_from(keep_alive.as_millis().div_ceil(1_000))
                .unwrap_or(u16::MAX),
            // Never clean: the broker keeps QoS 1 messages across a blip.
            clean_session: false,
            username: login.username,
            password: login.password,
        });
        write(&mut stream, &connect, patience).await?;

        let mut buf = Vec::with_capacity(4096);
        let answer = within(
            patience,
            "answer CONNECT",
            read_packet(&mut stream, &mut buf),
        )
        .await?;
        let Some(Packet::ConnAck(ack)) = answer else {
            return Err(MqttError::Disconnected(
                "the broker did not answer CONNECT with a CONNACK".into(),
            ));
        };
        if !ack.is_accepted() {
            // Retried all the same: an expired token is refused now and replaced on the next try
            // (D-102).
            return Err(MqttError::Refused(ack.code, ack.reason()));
        }
        let session_present = ack.session_present;
        let _ = self.events.send(Incoming::Connected(ack)).await;

        let mut suback_by = None;
        if !self.subscriptions.is_empty() {
            let packet = codec::encode_subscribe(SUBSCRIBE_ID, &self.subscriptions);
            write(&mut stream, &packet, patience).await?;
            suback_by = Some(Instant::now() + patience);
            tracing::debug!(
                filters = self.subscriptions.len(),
                session_present,
                "subscribing"
            );
        }
        self.connected.store(true, Ordering::Relaxed);

        let mut ping = (!keep_alive.is_zero()).then(|| {
            let mut ping = tokio::time::interval_at(Instant::now() + keep_alive, keep_alive);
            ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ping
        });
        let mut pong_by: Option<Instant> = None;
        let (receipts, mut acks) = mpsc::unbounded_channel();
        let mut room = Room::None;

        loop {
            // Answers are only owed while we read.
            let reading = !matches!(room, Room::None);
            let deadline = [suback_by, pong_by].into_iter().flatten().min();
            tokio::select! {
                command = self.commands.recv() => {
                    let Some(command) = command else {
                        // `DISCONNECT` says this was deliberate `[MQTT 3.1.1 §3.14]`.
                        let _ = write(&mut stream, &codec::encode_disconnect(), patience).await;
                        let _ = stream.shutdown().await;
                        return Ok(());
                    };
                    self.send(command, &mut stream).await?;
                }
                Some(id) = acks.recv() => {
                    write(&mut stream, &codec::encode_puback(id), patience).await?;
                }
                permit = self.events.clone().reserve_owned(), if !reading => {
                    room = permit.map_or(Room::Closed, Room::Reserved);
                    // The broker may have answered long ago, unread.
                    let fresh = Instant::now() + patience;
                    suback_by = suback_by.map(|_| fresh);
                    pong_by = pong_by.map(|_| fresh);
                }
                packet = read_packet(&mut stream, &mut buf), if reading => {
                    let packet = packet?;
                    // Any packet shows the broker is alive.
                    pong_by = None;
                    match packet {
                        Some(Packet::PubAck(id)) => {
                            if let Some(done) = self.pending.remove(&id) {
                                let _ = done.send(Ok(()));
                            }
                        }
                        Some(Packet::SubAck { codes, .. }) => {
                            suback_by = None;
                            self.check_grants(&codes)?;
                            let _ = self.events.send(Incoming::Subscribed).await;
                        }
                        Some(Packet::Publish(message)) => {
                            let receipt = Receipt(message.packet_id.map(|id| (id, receipts.clone())));
                            if let Room::Reserved(permit) = core::mem::replace(&mut room, Room::None) {
                                permit.send(Incoming::Message {
                                    topic: message.topic,
                                    payload: message.payload,
                                    receipt,
                                });
                            }
                        }
                        Some(Packet::ConnAck(_)) => {
                            return Err(MqttError::Disconnected(
                                "the broker sent a second CONNACK".into(),
                            ));
                        }
                        Some(Packet::PingResp) | None => {}
                    }
                }
                () = tokio::time::sleep_until(deadline.unwrap_or_else(Instant::now)),
                    if reading && deadline.is_some() =>
                {
                    return Err(MqttError::Timeout(patience));
                }
                () = tick(&mut ping) => {
                    write(&mut stream, &codec::encode_pingreq(), patience).await?;
                    pong_by.get_or_insert(Instant::now() + patience);
                    // Publishes whose caller stopped waiting.
                    self.pending.retain(|_, done| !done.is_closed());
                }
            }
        }
    }

    /// Write one publish, unless its caller has stopped waiting.
    async fn send(&mut self, command: Command, stream: &mut Stream) -> Result<(), MqttError> {
        let Command { publish, done } = command;
        if done.is_closed() {
            return Ok(());
        }
        let bytes = codec::encode_publish(&publish);
        let patience = self.config.ack_timeout;
        match publish.packet_id {
            // Registered before the write, so an answer always has somewhere to land.
            Some(id) => {
                self.pending.insert(id, done);
                write(stream, &bytes, patience).await
            }
            None => {
                let result = write(stream, &bytes, patience).await;
                let _ = done.send(result.clone());
                result
            }
        }
    }

    /// `0x80` is a refusal `[MQTT 3.1.1 §3.9.3]`. Staying connected would deliver nothing.
    fn check_grants(&self, codes: &[u8]) -> Result<(), MqttError> {
        let refused: Vec<&str> = self
            .subscriptions
            .iter()
            .zip(codes)
            .filter(|(_, code)| **code == 0x80)
            .map(|((filter, _), _)| filter.as_str())
            .collect();
        if refused.is_empty() {
            return Ok(());
        }
        Err(MqttError::Disconnected(format!(
            "the broker refused the subscription to {}",
            refused.join(", ")
        )))
    }
}

/// The next keep-alive tick; never, when there is none.
async fn tick(ping: &mut Option<Interval>) {
    match ping {
        Some(ping) => {
            ping.tick().await;
        }
        None => std::future::pending().await,
    }
}

/// Bound a step, naming what the broker failed to do.
async fn within<T>(
    patience: Duration,
    what: &str,
    step: impl Future<Output = Result<T, MqttError>>,
) -> Result<T, MqttError> {
    tokio::time::timeout(patience, step).await.map_err(|_| {
        MqttError::Disconnected(format!("the broker did not {what} within {patience:?}"))
    })?
}

async fn write(stream: &mut Stream, bytes: &[u8], patience: Duration) -> Result<(), MqttError> {
    within(patience, "take a packet", async {
        stream
            .write_all(bytes)
            .await
            .map_err(|e| MqttError::Disconnected(e.to_string()))
    })
    .await
}

/// Read until one packet is complete. Cancellation-safe: partial input stays in `buf`.
///
/// `Ok(None)` is a well-framed packet this client does not model, consumed and ignored.
async fn read_packet(stream: &mut Stream, buf: &mut Vec<u8>) -> Result<Option<Packet>, MqttError> {
    loop {
        if let Some((packet, used)) = codec::decode(buf)? {
            buf.drain(..used);
            return Ok(packet);
        }
        let mut chunk = [0u8; 4096];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| MqttError::Disconnected(e.to_string()))?;
        if n == 0 {
            return Err(MqttError::Disconnected(
                "the broker closed the connection".into(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    /// One packet from the client: its first byte and its body.
    async fn packet(socket: &mut TcpStream) -> (u8, Vec<u8>) {
        let header = tokio::time::timeout(Duration::from_secs(5), socket.read_u8())
            .await
            .expect("the client sent nothing")
            .unwrap();
        let (mut length, mut shift) = (0_usize, 0);
        loop {
            let byte = socket.read_u8().await.unwrap();
            length |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        let mut body = vec![0; length];
        socket.read_exact(&mut body).await.unwrap();
        (header, body)
    }

    /// Accept, answer `CONNECT`, and answer the `SUBSCRIBE` that must follow with `code`.
    async fn connect_and_subscribe(
        listener: &TcpListener,
        session_present: bool,
        code: u8,
    ) -> TcpStream {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the client never connected again")
            .unwrap();
        assert_eq!(packet(&mut socket).await.0, 0x10, "CONNECT first");
        socket
            .write_all(&[0x20, 0x02, u8::from(session_present), 0x00])
            .await
            .unwrap();
        let (header, body) = packet(&mut socket).await;
        assert_eq!(header, 0x82, "a SUBSCRIBE on every connect, session or not");
        socket
            .write_all(&[0x90, 0x03, body[0], body[1], code])
            .await
            .unwrap();
        socket
    }

    #[tokio::test]
    async fn a_refused_subscription_is_retried_until_the_broker_grants_it() {
        // EMQX asks the VTN whether a subscription is allowed. Before that answer is wired up it
        // says 0x80, and a client that stayed connected — and, reconnecting into the restored
        // session, did not subscribe again — never received an upload for the rest of its life.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address =
            BrokerAddress::parse(&format!("mqtt://{}", listener.local_addr().unwrap())).unwrap();
        let (events, mut incoming) = mpsc::channel(16);
        let _connection = Connection::open(
            address,
            ConnectionConfig {
                client_id: "ingest".into(),
                max_backoff: Duration::from_millis(50),
                ..Default::default()
            },
            vec![("openadr3/upload/reports/+".into(), QoS::AtLeastOnce)],
            events,
        );

        let _refused = connect_and_subscribe(&listener, false, 0x80).await;
        let mut granted = connect_and_subscribe(&listener, true, 0x01).await;
        let topic = b"openadr3/upload/reports/ven-1";
        let mut publish = vec![0x30, (2 + topic.len() + 2) as u8, 0x00, topic.len() as u8];
        publish.extend_from_slice(topic);
        publish.extend_from_slice(b"{}");
        granted.write_all(&publish).await.unwrap();

        let mut seen = Vec::new();
        let delivered = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match incoming.recv().await.unwrap() {
                    Incoming::Message { topic, .. } => return topic,
                    other => seen.push(format!("{other:?}")),
                }
            }
        })
        .await
        .expect("the granted subscription never delivered");
        assert_eq!(delivered, "openadr3/upload/reports/ven-1");
        assert!(
            seen.iter()
                .any(|e| e.contains("refused the subscription to openadr3/upload/reports/+")),
            "the refusal must reach the owner of the connection, naming the filter: {seen:?}"
        );
    }
}
