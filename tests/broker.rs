//! Object privacy on a real broker, asserted rather than described.
//!
//! `deploy/` is not documentation *about* a broker; it is a configuration a broker has to accept.
//! So this puts the claims `deploy/README.md` makes to a real MQTT client, three times: against
//! `deploy/compose.yaml` as shipped, and against EMQX and Mosquitto each running its shipped file in
//! its own image with the VTN in this process.
//!
//! ```console
//! $ cargo test --all-features --test broker -- --ignored --nocapture
//! ```
//!
//! `#[ignore]`d: they need Docker, and the first builds an image. `OPENADR_VTN_URL` and `OPENADR_BROKER` point it at a
//! stack you already have.
//!
//! Every wait is on an **event**, never a clock: a sleep long enough to be reliable is also long
//! enough to hide a message that arrived late.

#![cfg(all(feature = "vtn", feature = "mqtt", feature = "client"))]

use std::time::Duration;

use openadr::mqtt::{
    BrokerAddress, BrokerCredentials, Connection, ConnectionConfig, Incoming, Login, QoS,
};
use openadr::vtn::{
    Vtn, VtnConfig,
    api::broker::CallbackSecret,
    auth::StaticTokenAuth,
    notify::{MqttConfig, MqttNotifier},
    store::MemoryStorage,
};
use openadr::{
    client::{BusinessLogic, Client},
    model::{EventRequest, Interval, IntervalPeriod, ProgramRequest, VenRequest},
};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt as _,
    compose::DockerCompose,
    core::{Host, IntoContainerPort as _},
    runners::AsyncRunner as _,
};

const BL_TOKEN: &str = "bl-secret";
const VEN_TOKEN: &str = "ven-secret";
/// The `clientID` `--ven-token` authenticates as, and so the MQTT username a VEN connects with.
const VEN_CLIENT: &str = "ven";
const PREFIX: &str = "openadr3/1.1.0";

/// A broker `deploy/` ships a configuration for.
#[derive(Clone, Copy)]
enum Broker {
    Emqx,
    Mosquitto,
}

impl Broker {
    /// Run it on the shipped file, with only the VTN's port changed.
    async fn start(self, vtn_port: u16) -> ContainerAsync<GenericImage> {
        let (image, tag, target, file, shipped, port) = match self {
            Broker::Emqx => (
                "emqx/emqx",
                "5.8",
                "/opt/emqx/etc/emqx.conf",
                include_str!("../deploy/emqx.conf"),
                "http://vtn:3000/",
                format!("http://vtn:{vtn_port}/"),
            ),
            Broker::Mosquitto => (
                "iegomez/mosquitto-go-auth",
                "latest",
                "/etc/mosquitto/mosquitto.conf",
                include_str!("../deploy/mosquitto.conf"),
                "auth_opt_http_port 3000",
                format!("auth_opt_http_port {vtn_port}"),
            ),
        };
        assert!(file.contains(shipped), "the shipped file names no VTN");
        GenericImage::new(image, tag)
            .with_exposed_port(1883.tcp())
            .with_host("vtn", Host::HostGateway)
            .with_copy_to(target, file.replace(shipped, &port).into_bytes())
            .start()
            .await
            .expect("the broker accepts the shipped configuration")
    }
}

/// The stack under test: either one this brought up, or one already running.
struct Stack {
    /// Held so the containers outlive the test. `None` when somebody else owns them.
    _compose: Option<DockerCompose>,
    _broker: Option<ContainerAsync<GenericImage>>,
    /// Whether a refused publish reaches its publisher. EMQX disconnects it; MQTT 3.1.1 gives
    /// Mosquitto no way to say so, and it acknowledges and drops.
    refusals_are_said: bool,
    vtn: String,
    broker_host: String,
    broker_port: u16,
}

impl Stack {
    async fn start() -> Option<Self> {
        let vtn = std::env::var("OPENADR_VTN_URL").ok();
        let broker = std::env::var("OPENADR_BROKER").ok();
        assert_eq!(
            vtn.is_some(),
            broker.is_some(),
            "set both OPENADR_VTN_URL and OPENADR_BROKER to use an existing stack"
        );
        if let (Some(vtn), Some(broker)) = (vtn, broker) {
            let (host, port) = broker.rsplit_once(':')?;
            let stack = Self {
                _compose: None,
                _broker: None,
                refusals_are_said: true,
                vtn,
                broker_host: host.to_string(),
                broker_port: port.parse().ok()?,
            };
            // The same readiness gate as the compose path: a stack somebody else started is not
            // necessarily one whose broker can reach its VTN yet.
            return stack.wait_until_ready().await.then_some(stack);
        }

        // The shipped file, built and run as shipped. Re-creating the wiring here would test a
        // wiring nobody deploys.
        //
        // Absolute: the local compose client runs `docker compose` from the file's own directory
        // *and* passes the path it was given, so a relative one resolves twice. The directory has to
        // be `deploy/` either way, because the file's build context is `..`.
        const COMPOSE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/compose.yaml");
        let mut compose = DockerCompose::with_local_client(&[COMPOSE])
            .with_build(true)
            .with_wait(true);
        // Not a skip. Docker is here, so a compose file that will not come up is this repository's
        // problem — and a green test that quietly built nothing is how `deploy/` stops being tested.
        compose
            .up()
            .await
            .expect("deploy/compose.yaml must come up: it is the configuration under test");

        let vtn = compose.service("vtn")?;
        let broker = compose.service("broker")?;
        let vtn_port = vtn.get_host_port_ipv4(3000).await.ok()?;
        let broker_port = broker.get_host_port_ipv4(1883).await.ok()?;

        let stack = Self {
            _compose: Some(compose),
            _broker: None,
            refusals_are_said: true,
            vtn: format!("http://127.0.0.1:{vtn_port}"),
            broker_host: "127.0.0.1".to_string(),
            broker_port,
        };
        stack.wait_until_ready().await.then_some(stack)
    }

    /// A VTN in this process, and `broker` in its own image running the file `deploy/` ships.
    async fn in_process(broker: Broker) -> Self {
        openadr::install_crypto_provider().unwrap();
        // Bound first, because the broker's file has to name the port. Every interface, because the
        // broker calls from its container.
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let vtn_port = listener.local_addr().unwrap().port();
        let container = broker.start(vtn_port).await;
        let broker_port = container.get_host_port_ipv4(1883).await.unwrap();

        let publisher = MqttConfig {
            url: format!("mqtt://127.0.0.1:{broker_port}"),
            username: Some("business-logic".into()),
            password: Some(BL_TOKEN.into()),
            ..Default::default()
        };
        let config = VtnConfig {
            base_path: format!("/{PREFIX}"),
            mqtt_topic_prefix: PREFIX.into(),
            mqtt_business_logic_clients: vec!["business-logic".parse().unwrap()],
            mqtt_publisher_client: Some("business-logic".parse().unwrap()),
            mqtt_callback_secret: Some(CallbackSecret::new("demo-callback-secret").unwrap()),
            ..Default::default()
        };
        let notifier = MqttNotifier::connect(publisher.clone()).unwrap();
        let vtn = Vtn::builder()
            .storage(MemoryStorage::shared())
            .authenticator(std::sync::Arc::new(
                StaticTokenAuth::new("http://vtn.test/auth/token")
                    .with_business_logic(BL_TOKEN, "business-logic".parse().unwrap())
                    .with_ven(VEN_TOKEN, VEN_CLIENT.parse().unwrap()),
            ))
            .config(config)
            .mqtt(openadr::model::MqttNotifierBinding {
                upstream_supported: true,
                uris: vec![publisher.url.clone()],
                serialization: openadr::model::Serialization::Json,
                authentication: openadr::model::MqttAuthentication::Anonymous,
            })
            .notifier(notifier)
            .mqtt_uploads(publisher)
            .build();
        tokio::spawn(async move { vtn.serve_on(listener).await });

        let stack = Self {
            _compose: None,
            _broker: Some(container),
            refusals_are_said: matches!(broker, Broker::Emqx),
            vtn: format!("http://127.0.0.1:{vtn_port}"),
            broker_host: "127.0.0.1".to_string(),
            broker_port,
        };
        assert!(stack.wait_until_ready().await, "the broker never got ready");
        stack
    }

    fn api(&self) -> String {
        format!("{}/openadr3/1.1.0", self.vtn)
    }

    /// Wait until the broker's answers are the VTN's, in **both** directions.
    ///
    /// The broker authenticates *through* the VTN, and during start-up neither answer is
    /// trustworthy yet: before the listener is up nothing connects at all, and there is a window in
    /// which the broker has not finished wiring its authentication source to the VTN. Waiting only
    /// for a good credential to be accepted is not enough — "accepted" is also what a broker that is
    /// not yet asking anybody says.
    ///
    /// So readiness is both answers being right: a credential the VTN knows is accepted, and one it
    /// does not is refused. That is the weakest condition under which the four claims below mean
    /// anything, and it is what makes check 1 a check rather than a coin toss.
    async fn wait_until_ready(&self) -> bool {
        if !self.wait_until_serving().await {
            return false;
        }
        for _ in 0..90 {
            let good = connect_result(self, "readiness-good", VEN_CLIENT, VEN_TOKEN).await;
            let bad = connect_result(self, "readiness-bad", VEN_CLIENT, "definitely-wrong").await;
            if good.is_none() && bad.is_some() {
                return true;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        eprintln!(
            "the broker never settled into answering with the VTN's decisions — a good \
             credential and a bad one did not get different answers"
        );
        false
    }

    async fn wait_until_serving(&self) -> bool {
        openadr::install_crypto_provider().unwrap();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("an HTTP client");
        for _ in 0..120 {
            if http
                .get(format!("{}/auth/server", self.api()))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        eprintln!("the VTN never answered GET /auth/server");
        false
    }

    fn business_logic(&self) -> Client<BusinessLogic> {
        Client::<BusinessLogic>::builder(&self.api())
            .expect("the base URL parses")
            .bearer_token(BL_TOKEN)
            .build()
            .expect("a client")
    }

    /// An MQTT connection, as a VEN presents one: the `clientID` as the username, the access token
    /// as the password. `emqx.conf` sends both to `POST /internal/mqtt/auth`.
    ///
    /// This is **this crate's own client** rather than a second one. Against a real broker that is
    /// the point: the codec, the `CONNACK` reading, the `SUBACK` codes and the re-subscribe are the
    /// code a deployment runs, and a test that proved a different client could talk to EMQX would
    /// prove nothing about this one.
    fn mqtt(
        &self,
        id: &str,
        username: &str,
        password: &str,
        subscriptions: Vec<(String, QoS)>,
    ) -> (
        std::sync::Arc<Connection>,
        tokio::sync::mpsc::Receiver<Incoming>,
    ) {
        let address =
            BrokerAddress::parse(&format!("mqtt://{}:{}", self.broker_host, self.broker_port))
                .expect("the broker URL parses");
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        let connection = Connection::open(
            address,
            ConnectionConfig {
                client_id: id.to_string(),
                credentials: BrokerCredentials::Fixed(Login {
                    username: Some(username.to_string()),
                    password: Some(password.to_string()),
                }),
                keep_alive: Duration::from_secs(30),
                ..Default::default()
            },
            subscriptions,
            tx,
        );
        (connection, rx)
    }
}

/// Drive a fresh connection to its `CONNACK`, and say what the broker decided.
///
/// `None` means accepted. Everything is dropped on the way out, so asking the question costs nothing
/// afterwards — which matters because readiness asks it up to ninety times, and a version of this
/// that left a live client behind each time left ninety of them reconnecting in the background.
async fn connect_result(stack: &Stack, id: &str, username: &str, password: &str) -> Option<String> {
    let (_connection, mut events) = stack.mqtt(id, username, password, Vec::new());
    match tokio::time::timeout(Duration::from_secs(20), events.recv()).await {
        Ok(Some(Incoming::Connected(ack))) if ack.is_accepted() => None,
        Ok(Some(Incoming::Connected(ack))) => Some(ack.reason().to_string()),
        // A refusal reaches the caller as a disconnect carrying the broker's own reason, which is
        // what `MqttError::Refused` renders.
        Ok(Some(Incoming::Disconnected(why))) => Some(why),
        Ok(Some(other)) => Some(format!("before a CONNACK: {other:?}")),
        Ok(None) => Some("the connection task stopped".to_string()),
        Err(_) => Some("the broker did not answer CONNECT within 20s".to_string()),
    }
}

/// Ask the broker for a subscription, and say whether it granted one.
///
/// `Err` when it refused — either a `SUBACK` carrying a failure code, or, with EMQX's
/// `deny_action = disconnect`, by closing the connection. Both are the broker enforcing the VTN's
/// answer, and both are what a cross-VEN subscription must produce.
///
/// This is stronger than waiting for silence, and faster: "nothing arrived" also describes a
/// fan-out that published nothing, and it costs a timeout to establish.
async fn subscribe_result(
    stack: &Stack,
    id: &str,
    username: &str,
    password: &str,
    filter: &str,
) -> Result<(), String> {
    let (_connection, mut events) = stack.mqtt(
        id,
        username,
        password,
        vec![(filter.to_string(), QoS::AtLeastOnce)],
    );
    // Connected first, so a refusal after it is the broker's answer to the *filter* rather than to
    // the credential.
    match tokio::time::timeout(Duration::from_secs(20), events.recv()).await {
        Ok(Some(Incoming::Connected(ack))) if ack.is_accepted() => {}
        Ok(Some(Incoming::Connected(ack))) => return Err(ack.reason().to_string()),
        Ok(Some(Incoming::Disconnected(why))) => return Err(why),
        Ok(_) => return Err("no CONNACK".to_string()),
        Err(_) => return Err("the broker did not answer CONNECT within 20s".to_string()),
    }

    // Refused, the connection reports why it closed: the `SUBACK` said no, or the broker hung up.
    match tokio::time::timeout(Duration::from_secs(20), events.recv()).await {
        Ok(Some(Incoming::Subscribed)) => Ok(()),
        Ok(Some(Incoming::Disconnected(why))) => Err(why),
        Ok(other) => Err(format!("neither granted nor refused: {other:?}")),
        Err(_) => Err("the broker neither granted nor refused within 20s".to_string()),
    }
}

/// A live subscription, and the messages that arrive on it.
///
/// The subscription is confirmed before the caller publishes anything, so "nothing arrived" cannot
/// mean "the subscription had not landed yet". That is the difference between this and a `sleep`.
struct Subscriber {
    _connection: std::sync::Arc<Connection>,
    events: tokio::sync::mpsc::Receiver<Incoming>,
}

impl Subscriber {
    /// Connect and subscribe. The caller has already established that this credential is accepted —
    /// [`connect_result`] is the question, this is the consequence.
    ///
    /// The filter is handed to the connection, which sends it on connect and re-sends it on any
    /// reconnect. Waiting for `Subscribed` before returning
    /// is what makes "nothing arrived" mean the fan-out published nothing, rather than that the
    /// subscription had not landed yet — the difference between this and a `sleep`.
    async fn connect(
        stack: &Stack,
        id: &str,
        username: &str,
        password: &str,
        filter: &str,
    ) -> Self {
        let (connection, mut events) = stack.mqtt(
            id,
            username,
            password,
            vec![(filter.to_string(), QoS::AtLeastOnce)],
        );
        let connected = tokio::time::timeout(Duration::from_secs(20), events.recv()).await;
        assert!(
            matches!(connected, Ok(Some(Incoming::Connected(ack))) if ack.is_accepted()),
            "the broker never accepted a connection for {filter}: {connected:?}"
        );
        let subscribed = tokio::time::timeout(Duration::from_secs(20), events.recv()).await;
        assert!(
            matches!(subscribed, Ok(Some(Incoming::Subscribed))),
            "the broker never granted {filter}: {subscribed:?}"
        );
        Self {
            _connection: connection,
            events,
        }
    }

    /// The next message, or `None` if the broker sends none within `patience`.
    ///
    /// The negative checks depend on this bound, so it is generous: a false "nothing arrived" is a
    /// privacy claim that is not true.
    async fn next(&mut self, patience: Duration) -> Option<(String, serde_json::Value)> {
        let deadline = tokio::time::Instant::now() + patience;
        loop {
            match tokio::time::timeout_at(deadline, self.events.recv()).await {
                Ok(Some(Incoming::Message {
                    topic,
                    payload,
                    receipt,
                })) => {
                    receipt.acknowledge();
                    return Some((
                        topic,
                        serde_json::from_slice(&payload).unwrap_or(serde_json::Value::Null),
                    ));
                }
                // Reconnects are not messages; keep waiting for one.
                Ok(Some(_)) => continue,
                Ok(None) | Err(_) => return None,
            }
        }
    }
}

/// One VEN object per `clientID`, so this reuses an existing one rather than creating a second —
/// the same idempotent registration a real VEN performs.
async fn ven_for(
    bl: &Client<BusinessLogic>,
    client_id: &str,
    name: &str,
    targets: &[&str],
) -> String {
    let request = VenRequest::for_client(
        client_id.parse().expect("a client id"),
        name.parse().expect("a ven name"),
        targets
            .iter()
            .map(|t| t.parse().expect("a target"))
            .collect(),
    );
    let existing = bl
        .vens()
        .list()
        .await
        .expect("the VEN list is readable")
        .into_iter()
        .find(|v| v.client_id.as_str() == client_id);
    match existing {
        Some(v) => bl.vens().update(&v.id, &request).await.expect("update").id,
        None => bl.vens().create(&request).await.expect("create").id,
    }
    .to_string()
}

/// A targeted event on `program`, which the fan-out then publishes.
async fn targeted_event(bl: &Client<BusinessLogic>, program: &str, name: &str, target: &str) {
    let mut event = EventRequest::new(program.parse().expect("a program id"));
    event.event_name = Some(name.parse().expect("an event name"));
    event.targets = vec![target.parse().expect("a target")];
    event.interval_period = Some(IntervalPeriod::new(
        "2026-02-11T12:00:00Z".parse().expect("a start"),
        "PT15M".parse().expect("a duration"),
    ));
    event.intervals = Some(vec![Interval::new(
        0,
        vec![openadr::model::ValuesMap::single(
            "SIMPLE".parse().expect("a payload type"),
            openadr::model::Value::Integer(1),
        )],
    )]);
    bl.events()
        .create(&event)
        .await
        .expect("the event is created");
}

#[tokio::test]
#[ignore = "brings up deploy/compose.yaml: run with --ignored --nocapture"]
// `[Def §Targeted Objects]` and `[Def §Security > MQTT]`: "A VTN MUST configure, and enforce, access to the MQTT
// broker's topics in accordance with its security and access policy … by any means necessary."
// Enforced by a real broker calling the real callbacks, which is the only arrangement in which
// "enforce" means anything.
async fn object_privacy_holds_across_a_real_broker() {
    let stack = Stack::start()
        .await
        .expect("broker test requires a ready VTN and broker with reachable ports");
    object_privacy_holds(&stack).await;
}

/// The same, with `deploy/emqx.conf` alone and no image to build.
#[tokio::test]
#[ignore = "runs EMQX in a container: run with --ignored --nocapture"]
async fn emqx_enforces_the_vtns_answers() {
    object_privacy_holds(&Stack::in_process(Broker::Emqx).await).await;
}

/// The same, with `deploy/mosquitto.conf`.
#[tokio::test]
#[ignore = "runs Mosquitto in a container: run with --ignored --nocapture"]
async fn mosquitto_enforces_the_vtns_answers() {
    object_privacy_holds(&Stack::in_process(Broker::Mosquitto).await).await;
}

async fn object_privacy_holds(stack: &Stack) {
    let bl = stack.business_logic();
    let run = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Two VENs, one of them granted `group1`.
    let ven_a = ven_for(&bl, VEN_CLIENT, &format!("probe-a-{run}"), &["group1"]).await;
    let ven_b = ven_for(&bl, "other", &format!("probe-b-{run}"), &["group2"]).await;
    assert_ne!(ven_a, ven_b);

    let program = bl
        .programs()
        .create(&ProgramRequest::new(
            format!("broker-check-{run}")
                .parse()
                .expect("a program name"),
        ))
        .await
        .expect("the programme is created")
        .id
        .to_string();

    // 1. A wrong password is refused at connect — by the VTN, through the broker.
    //
    // `Stack::start` has already proved a *good* credential is accepted, which is what stops this
    // from passing on a broker that simply cannot reach the VTN.
    assert!(
        connect_result(stack, "bad", VEN_CLIENT, "definitely-wrong")
            .await
            .is_some(),
        "the broker accepted a credential the VTN does not know"
    );
    println!("ok   a wrong password is refused");

    // 2. A targeted event reaches the entitled VEN's private topic, carrying its own target.
    let mut entitled = Subscriber::connect(
        stack,
        "probe-a",
        VEN_CLIENT,
        VEN_TOKEN,
        &format!("{PREFIX}/events/vens/{ven_a}/#"),
    )
    .await;
    targeted_event(&bl, &program, "curtail", "group1").await;

    let (topic, body) = entitled
        .next(Duration::from_secs(30))
        .await
        .expect("the entitled VEN's private topic received nothing");
    assert!(
        topic.starts_with(&format!("{PREFIX}/events/vens/{ven_a}/")),
        "{topic}"
    );
    assert_eq!(body["operation"], "CREATE", "{body}");
    // Parsed, not grepped: the claim is that the copy carries *this VEN's* target and no other.
    // 1.1.0 dropped the envelope's `targets` `[CL API-08]`: the trimmed list is the object's own.
    assert_eq!(
        body["object"]["targets"],
        serde_json::json!(["group1"]),
        "the notification did not carry exactly this VEN's own target: {body}"
    );
    println!("ok   a targeted event reached the entitled VEN, carrying its own target");

    // Business logic reaches the VEN topics `GET /notifiers/mqtt/topics/vens/{venID}/…` names for it.
    subscribe_result(
        stack,
        "utility",
        "business-logic",
        BL_TOKEN,
        &format!("{PREFIX}/events/vens/{ven_a}/#"),
    )
    .await
    .expect("business logic may read a VEN's topic");
    println!("ok   business logic may read a VEN's topic");

    // 3. A VEN cannot see another VEN's private topic.
    //
    // Asserted as a *refusal* rather than as silence. Silence is also what an event that was never
    // published looks like, so a silence-based check passes on a VTN whose fan-out has stopped —
    // which is how a privacy claim becomes untestable. A refusal needs nothing to have been
    // published at all, and check 2 above has just established that the fan-out is working.
    //
    // Only one VEN credential exists on this stack (`--ven-token` authenticates exactly one
    // `clientID`), which is why the subscriber here is that VEN reaching for somebody else's topic
    // — the case that matters — rather than the other VEN reaching for its own.
    let refused = subscribe_result(
        stack,
        "eavesdropper",
        VEN_CLIENT,
        VEN_TOKEN,
        &format!("{PREFIX}/events/vens/{ven_b}/#"),
    )
    .await;
    assert!(
        refused.is_err(),
        "one VEN was granted a subscription to another VEN's private topic"
    );

    println!("ok   the broker kept one VEN out of another's private topic");

    // 4. A VEN's forged publish reaches nobody.
    let (forger, _forger_events) = stack.mqtt("forger", VEN_CLIENT, VEN_TOKEN, Vec::new());
    // Ignored deliberately: `/internal/mqtt/acl` refuses every publish it has not been told about,
    // and EMQX may answer by closing the connection rather than by staying silent. Either way the
    // assertion is about what the *subscriber* receives, which is the only observation that
    // distinguishes "refused" from "delivered to nobody in particular".
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        forger.publish(
            &format!("{PREFIX}/events/vens/{ven_a}/create"),
            br#"{"forged":true}"#.to_vec(),
            QoS::AtLeastOnce,
            false,
        ),
    )
    .await;
    let forged = entitled.next(Duration::from_secs(5)).await;
    assert!(
        forged.is_none_or(|(_, body)| body["forged"].is_null()),
        "a VEN published a forged dispatch instruction and a subscriber received it"
    );
    println!("ok   a VEN's publish reached no subscriber");

    // 5. Uploads `[Def §MQTT Upstream]` (SC-001): a VEN files reports on its own upload topic and on
    //    nobody else's.
    //
    // Its own topic first, observed as the notification business logic receives for the report it
    // produced. Tried again until then: the broker acknowledges an upload that comes before the
    // VTN's first subscription and keeps it for nobody.
    let mut reports = Subscriber::connect(
        stack,
        "reports-watch",
        "business-logic",
        BL_TOKEN,
        &format!("{PREFIX}/reports/create"),
    )
    .await;
    let event = program_event(&bl, &program, &run).await;
    let own_topic = format!("{PREFIX}/upload/reports/{ven_a}");
    let mut filed = None;
    for _ in 0..12 {
        publish_result(stack, "uploader", &own_topic, upload_body(&event))
            .await
            .expect("a VEN may publish on its own upload topic");
        filed = reports.next(Duration::from_secs(5)).await;
        if filed.is_some() {
            break;
        }
    }
    let (_, body) = filed.expect("no uploaded report was ever filed");
    assert_eq!(body["object"]["eventID"], event.as_str(), "{body}");
    assert_eq!(body["object"]["clientID"], VEN_CLIENT, "{body}");
    println!("ok   a VEN's own upload was filed under its clientID");

    // Now that uploads are known to be read, another VEN's topic, asserted as a refusal: EMQX's
    // `deny_action = disconnect` closes the connection of a client publishing where the VTN said no.
    let forged = program_event(&bl, &program, &run).await;
    let other = publish_result(
        stack,
        "upload-forger",
        &format!("{PREFIX}/upload/reports/{ven_b}"),
        upload_body(&forged),
    )
    .await;
    assert_eq!(
        other.is_err(),
        stack.refusals_are_said,
        "a VEN published on another VEN's upload topic: {other:?}"
    );

    // One more of its own: uploads are read in order, so once this is filed the forged one would be.
    let last = program_event(&bl, &program, &run).await;
    publish_result(stack, "uploader", &own_topic, upload_body(&last))
        .await
        .expect("a VEN may publish on its own upload topic");
    loop {
        let (_, body) = reports
            .next(Duration::from_secs(30))
            .await
            .expect("the last upload was never filed");
        if body["object"]["eventID"] == last.as_str() {
            break;
        }
    }
    let filed = bl.reports().list().await.expect("the reports are readable");
    assert!(
        filed.iter().all(|r| r.content.event_id.as_str() != forged),
        "an upload on another VEN's topic was filed"
    );
    println!("ok   the broker refused an upload on another VEN's topic");
}

/// An untargeted event, which every VEN may report on.
async fn program_event(bl: &Client<BusinessLogic>, program: &str, run: &u64) -> String {
    let mut event = EventRequest::new(program.parse().expect("a program id"));
    event.event_name = Some(format!("upload-{run}").parse().expect("an event name"));
    bl.events()
        .create(&event)
        .await
        .expect("the event is created")
        .id
        .to_string()
}

fn upload_body(event: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "objectType": "REPORT",
        "operation": "POST",
        "object": { "eventID": event, "clientName": "broker-check", "resources": [] },
    }))
    .expect("JSON")
}

/// Connect as the stack's VEN, publish once at QoS 1, and say whether the broker took it.
///
/// `Err` when the broker refused: with `deny_action = disconnect` the connection closes instead of
/// acknowledging, which reaches the publisher as an error.
async fn publish_result(
    stack: &Stack,
    id: &str,
    topic: &str,
    payload: Vec<u8>,
) -> Result<(), String> {
    let (connection, mut events) = stack.mqtt(id, VEN_CLIENT, VEN_TOKEN, Vec::new());
    match tokio::time::timeout(Duration::from_secs(20), events.recv()).await {
        Ok(Some(Incoming::Connected(ack))) if ack.is_accepted() => {}
        other => return Err(format!("no accepted CONNACK: {other:?}")),
    }
    tokio::time::timeout(
        Duration::from_secs(20),
        connection.publish(topic, payload, QoS::AtLeastOnce, false),
    )
    .await
    .map_err(|_| "the broker neither acknowledged nor refused within 20s".to_string())?
    .map_err(|e| e.to_string())
}
