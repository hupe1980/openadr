//! The accept loop every `Vtn::serve*` runs, plain or TLS.
//!
//! One loop, because a listener's limits are not a property of its transport: an accept error is
//! waited out rather than returned, connections are counted, and every wait on a peer has an end.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tower::Service as _;

/// What the VTN's own listener allows a peer.
///
/// Applies to [`Vtn::serve`](super::Vtn::serve) and its siblings. An embedder that serves
/// [`Vtn::router`](super::Vtn::router) itself sets its own limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerPolicy {
    /// Connections served at once. Further ones wait in the kernel's backlog.
    ///
    /// Keep it below the process's open-file limit. An upgraded WebSocket no longer counts: there
    /// is one per authenticated client.
    pub max_connections: usize,
    /// How long a TLS handshake may take.
    pub handshake_timeout: Duration,
    /// How long a connection may go without starting a request while none is being answered and
    /// the peer reads nothing of an answer already on its way.
    ///
    /// Covers a client that connects and says nothing, one that sends its headers a byte at a time,
    /// and an idle keep-alive. Checked once per period, so the end comes within
    /// two, or four when an HTTP/2 peer does not answer the goodbye.
    pub idle_timeout: Duration,
    /// How long requests in flight get to finish once shutdown begins.
    pub drain_timeout: Duration,
}

impl Default for ListenerPolicy {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            drain_timeout: Duration::from_secs(10),
        }
    }
}

/// What an accepted socket speaks.
#[derive(Clone)]
pub(super) enum Transport {
    Plain,
    #[cfg(feature = "tls")]
    Tls(tokio_rustls::TlsAcceptor),
}

/// How long to wait after an accept error that is the process's rather than the peer's, such as
/// running out of file descriptors.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(500);

/// Serve `router` until `shutdown` resolves, then drain.
pub(super) async fn serve(
    listener: TcpListener,
    router: axum::Router,
    transport: Transport,
    policy: ListenerPolicy,
    shutdown: impl Future<Output = ()>,
) -> std::io::Result<()> {
    let slots = Arc::new(Semaphore::new(
        policy.max_connections.clamp(1, Semaphore::MAX_PERMITS),
    ));
    let (stopping, stopped) = watch::channel(false);
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let accepted = async {
            // The slot first: a connection that cannot be served is better left in the backlog.
            let slot = slots.clone().acquire_owned().await.ok()?;
            Some((slot, listener.accept().await))
        };
        let (slot, accepted) = tokio::select! {
            accepted = accepted => match accepted {
                Some(accepted) => accepted,
                None => break,
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            () = &mut shutdown => break,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) if is_the_peers(&e) => continue,
            Err(e) => {
                tracing::error!(error = %e, "could not accept a connection; trying again");
                tokio::select! {
                    () = tokio::time::sleep(ACCEPT_BACKOFF) => continue,
                    () = &mut shutdown => break,
                }
            }
        };
        // Answers are small and a VEN waits for each one.
        let _ = stream.set_nodelay(true);
        let task = connection(
            stream,
            peer,
            router.clone(),
            transport.clone(),
            policy.clone(),
            stopped.clone(),
        );
        connections.spawn(async move {
            task.await;
            drop(slot);
        });
    }

    // Refuse new connections at once, so a load balancer moves on.
    drop(listener);
    let _ = stopping.send(true);
    let drained = tokio::time::timeout(policy.drain_timeout, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tracing::warn!(
            connections = connections.len(),
            "the drain deadline passed; closing what is left"
        );
    }
    Ok(())
}

/// Whether an accept error is about one peer, so the next accept may succeed at once.
fn is_the_peers(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    )
}

async fn connection(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    router: axum::Router,
    transport: Transport,
    policy: ListenerPolicy,
    #[cfg_attr(not(feature = "tls"), allow(unused_mut))] mut stopped: watch::Receiver<bool>,
) {
    match transport {
        Transport::Plain => {
            exchange(
                stream,
                peer,
                router,
                http::Extensions::new(),
                policy,
                stopped,
            )
            .await;
        }
        #[cfg(feature = "tls")]
        Transport::Tls(acceptor) => {
            // A failed handshake on a public listener is a scan: one line each at debug.
            let stream = tokio::select! {
                done = tokio::time::timeout(policy.handshake_timeout, acceptor.accept(stream)) => {
                    match done {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(e)) => {
                            tracing::debug!(%peer, error = %e, "TLS handshake failed");
                            return;
                        }
                        Err(_) => {
                            tracing::debug!(%peer, "TLS handshake timed out");
                            return;
                        }
                    }
                }
                _ = stopped.changed() => return,
            };
            let extensions = super::tls::session_extensions(&stream, peer);
            exchange(stream, peer, router, extensions, policy, stopped).await;
        }
    }
}

/// Requests seen on one connection, those not answered yet, and whether answers are being read.
#[derive(Default)]
struct Activity {
    started: AtomicU64,
    /// Writes the peer made room for. An answer on its way to a slow reader moves this.
    written: AtomicU64,
    in_flight: AtomicUsize,
}

/// Counts a request as in flight until dropped, so a cancelled one is counted out too.
struct InFlight(Arc<Activity>);

impl InFlight {
    fn start(activity: &Arc<Activity>) -> Self {
        activity.started.fetch_add(1, Ordering::Relaxed);
        activity.in_flight.fetch_add(1, Ordering::Relaxed);
        Self(activity.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A stream that counts its writes.
struct Counted<S> {
    stream: S,
    activity: Arc<Activity>,
}

impl<S> Counted<S> {
    fn count(&self, done: &Poll<std::io::Result<usize>>) {
        if matches!(done, Poll::Ready(Ok(n)) if *n > 0) {
            self.activity.written.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let done = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.count(&done);
        done
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let done = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.count(&done);
        done
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Speak HTTP on an established stream until the peer, the clock or shutdown ends it.
async fn exchange<S>(
    stream: S,
    peer: std::net::SocketAddr,
    router: axum::Router,
    extensions: http::Extensions,
    policy: ListenerPolicy,
    mut stopped: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let activity = Arc::new(Activity::default());
    let stream = Counted {
        stream,
        activity: activity.clone(),
    };
    let service = {
        let activity = activity.clone();
        hyper::service::service_fn(move |mut request: hyper::Request<_>| {
            let in_flight = InFlight::start(&activity);
            request.extensions_mut().extend(extensions.clone());
            let answer = router.clone().call(request);
            async move {
                let _in_flight = in_flight;
                answer.await
            }
        })
    };
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    let mut connection = std::pin::pin!(connection);

    let period = policy.idle_timeout.max(Duration::from_millis(1));
    let mut check = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    let mut seen = (0, 0);
    let mut closing = false;
    let mut shutting_down = false;
    loop {
        tokio::select! {
            done = connection.as_mut() => {
                if let Err(e) = done {
                    tracing::debug!(%peer, error = %e, "connection ended");
                }
                return;
            }
            _ = stopped.changed(), if !shutting_down => {
                shutting_down = true;
                if activity.started.load(Ordering::Relaxed) == 0 {
                    return;
                }
                connection.as_mut().graceful_shutdown();
            }
            _ = check.tick() => {
                let started = activity.started.load(Ordering::Relaxed);
                // Writes count once there was a request: a goodbye or a handshake is no answer.
                let now = (started, activity.written.load(Ordering::Relaxed));
                let moved = started > 0 && now != seen;
                if moved || activity.in_flight.load(Ordering::Relaxed) > 0 {
                    seen = now;
                    continue;
                }
                // Say goodbye once, so a request already on its way is answered; then hang up on
                // a peer that neither sends nor reads. An HTTP/2 goodbye is itself a write, which
                // costs one period more.
                if closing || started == 0 {
                    tracing::debug!(%peer, "idle connection closed");
                    return;
                }
                closing = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::sync::{Notify, oneshot};

    const LONG: Duration = Duration::from_secs(20);
    const LARGE: usize = 32 << 20;

    /// A listener serving `/` at once, `/gate` when told, and `/never`.
    struct Served {
        addr: std::net::SocketAddr,
        gate: Arc<Notify>,
        entered: Arc<Notify>,
        stop: oneshot::Sender<()>,
        done: tokio::task::JoinHandle<std::io::Result<()>>,
    }

    async fn served(policy: ListenerPolicy) -> Served {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (gate, entered) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let waiting = (gate.clone(), entered.clone());
        let never = entered.clone();
        let router = axum::Router::new()
            .route("/", get(async || "hello"))
            // More than the sockets of both ends hold.
            .route("/large", get(async || "x".repeat(LARGE)))
            .route(
                "/gate",
                get(move || async move {
                    waiting.1.notify_one();
                    waiting.0.notified().await;
                    "through"
                }),
            )
            .route(
                "/never",
                get(move || async move {
                    never.notify_one();
                    std::future::pending::<()>().await;
                }),
            );
        let (stop, stopped) = oneshot::channel::<()>();
        let done = tokio::spawn(serve(listener, router, Transport::Plain, policy, async {
            let _ = stopped.await;
        }));
        Served {
            addr,
            gate,
            entered,
            stop,
            done,
        }
    }

    async fn send(addr: std::net::SocketAddr, bytes: &str) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(bytes.as_bytes()).await.unwrap();
        stream
    }

    fn request(path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nhost: vtn\r\nconnection: close\r\n\r\n")
    }

    /// Everything the server sends until it hangs up.
    async fn rest(stream: &mut TcpStream) -> String {
        let mut answer = Vec::new();
        let read = tokio::time::timeout(LONG, stream.read_to_end(&mut answer)).await;
        // A reset is a hang-up too.
        let _ = read.expect("the server should have hung up");
        String::from_utf8_lossy(&answer).into_owned()
    }

    fn short(idle: u64) -> ListenerPolicy {
        ListenerPolicy {
            idle_timeout: Duration::from_millis(idle),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn a_peer_that_starts_no_request_is_hung_up_on() {
        let served = served(short(100)).await;
        for half in [
            "",
            "GET / HTTP/1.1\r\nhost:",
            // Part of the HTTP/2 preface, which decides the protocol before any request exists.
            "PRI * HT",
            // One request, then half of another.
            "GET / HTTP/1.1\r\nhost: vtn\r\n\r\nGET / HT",
            // One request, then an idle keep-alive.
            "GET / HTTP/1.1\r\nhost: vtn\r\n\r\n",
        ] {
            rest(&mut send(served.addr, half).await).await;
        }
    }

    #[tokio::test]
    async fn an_idle_http2_peer_that_ignores_the_goodbye_is_hung_up_on() {
        let served = served(short(300)).await;
        let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        // SETTINGS, its acknowledgement, and `GET /` as stream 1.
        hello.extend([0, 0, 0, 4, 0, 0, 0, 0, 0]);
        hello.extend([0, 0, 0, 4, 1, 0, 0, 0, 0]);
        hello.extend([0, 0, 6, 1, 5, 0, 0, 0, 1]);
        hello.extend([0x82, 0x86, 0x84, 0x41, 0x01, b'a']);
        let mut stream = TcpStream::connect(served.addr).await.unwrap();
        stream.write_all(&hello).await.unwrap();
        let started = std::time::Instant::now();
        let mut answer = Vec::new();
        let end = tokio::time::timeout(LONG, stream.read_to_end(&mut answer)).await;
        end.expect("hung up on").ok();
        assert!(answer.windows(5).any(|w| w == b"hello"));
        // Four periods, and half of one for a busy machine.
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1_350), "{took:?}");
    }

    #[tokio::test]
    async fn a_slow_answer_is_not_an_idle_connection() {
        let served = served(short(20)).await;
        let mut stream = send(served.addr, &request("/gate")).await;
        served.entered.notified().await;
        // Several periods with the request in flight.
        let quiet = tokio::time::timeout(Duration::from_millis(200), stream.readable()).await;
        assert!(quiet.is_err(), "hung up on a request being answered");
        served.gate.notify_one();
        assert!(rest(&mut stream).await.ends_with("through"));
    }

    #[tokio::test]
    async fn a_slow_reader_gets_its_whole_answer() {
        let served = served(short(100)).await;
        let mut stream = send(served.addr, &request("/large")).await;
        let (mut read, mut buf) = (0, vec![0; 4 << 20]);
        let started = std::time::Instant::now();
        loop {
            // Slower than several idle periods altogether, and never still for one.
            tokio::time::sleep(Duration::from_millis(30)).await;
            match stream.read(&mut buf).await.unwrap() {
                0 => break,
                n => read += n,
            }
        }
        assert!(read > LARGE, "cut off after {read} bytes");
        assert!(started.elapsed() > Duration::from_millis(200));
    }

    #[tokio::test]
    async fn a_peer_that_reads_nothing_is_hung_up_on() {
        let served = served(ListenerPolicy {
            max_connections: 1,
            ..short(50)
        })
        .await;
        let _deaf = send(served.addr, &request("/large")).await;
        // The only place there is comes free although the first peer never hangs up.
        let mut next = send(served.addr, &request("/")).await;
        assert!(rest(&mut next).await.ends_with("hello"));
    }

    #[tokio::test]
    async fn a_connection_over_the_cap_waits_its_turn() {
        let served = served(ListenerPolicy {
            max_connections: 1,
            ..Default::default()
        })
        .await;
        let mut first = send(served.addr, &request("/gate")).await;
        served.entered.notified().await;
        let mut second = send(served.addr, &request("/")).await;
        let waiting = tokio::time::timeout(Duration::from_millis(200), second.readable()).await;
        assert!(waiting.is_err(), "served over the cap");
        served.gate.notify_one();
        assert!(rest(&mut first).await.ends_with("through"));
        assert!(rest(&mut second).await.ends_with("hello"));
    }

    #[tokio::test]
    async fn shutdown_answers_what_is_in_flight() {
        let served = served(ListenerPolicy::default()).await;
        let _idle = TcpStream::connect(served.addr).await.unwrap();
        let mut stream = send(served.addr, &request("/gate")).await;
        served.entered.notified().await;
        served.stop.send(()).unwrap();
        served.gate.notify_one();
        assert!(rest(&mut stream).await.ends_with("through"));
        let done = tokio::time::timeout(LONG, served.done).await;
        done.expect("drained").unwrap().unwrap();
        assert!(TcpStream::connect(served.addr).await.is_err());
    }

    #[tokio::test]
    async fn shutdown_does_not_wait_for_ever() {
        let served = served(ListenerPolicy {
            drain_timeout: Duration::from_millis(100),
            ..Default::default()
        })
        .await;
        let mut stream = send(served.addr, &request("/never")).await;
        served.entered.notified().await;
        served.stop.send(()).unwrap();
        let done = tokio::time::timeout(LONG, served.done).await;
        done.expect("the drain deadline").unwrap().unwrap();
        assert_eq!(rest(&mut stream).await, "");
    }
}
