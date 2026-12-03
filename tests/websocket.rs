//! WebSocket notifications, over a real TLS listener, end to end `[Def §Notifications > WebSocket]`.
//!
//! The client is this crate's own [`Client::notifications`], so each test drives both halves. The
//! privacy claims are a webhook's; these tests show the socket is no way round them.

#![cfg(all(
    feature = "tls",
    feature = "vtn",
    feature = "client",
    feature = "websocket"
))]

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt as _;
use openadr::client::{BusinessLogic, Client, Notifications, VirtualEndNode};
use openadr::model::{Notification, ObjectOperation, ObjectType, Operation, SubscriptionRequest};
use openadr::vtn::{
    Vtn, VtnConfig, WebSocketPolicy, auth::StaticTokenAuth, store::MemoryStorage, tls::TlsConfig,
};
use serde_json::{Value, json};

const BL: &str = "bl-secret";
const VEN_A: &str = "ven-a-secret";
const VEN_B: &str = "ven-b-secret";

/// A self-signed authority and one `localhost` leaf, generated per test so nothing expires.
fn certificates() -> (String, TlsConfig) {
    let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "openadr ws test CA");
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_pem = params.clone().self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(params, ca_key);
    let mut leaf = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    leaf.use_authority_key_identifier_extension = true;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&key, &issuer).unwrap();
    let tls = TlsConfig::from_pem(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
    (ca_pem, tls)
}

fn vtn(policy: WebSocketPolicy) -> Vtn {
    Vtn::builder()
        .storage(MemoryStorage::shared())
        .authenticator(Arc::new(
            StaticTokenAuth::new("https://vtn.test/auth/token")
                .with_business_logic(BL, "bl".parse().unwrap())
                .with_ven(VEN_A, "client-a".parse().unwrap())
                .with_ven(VEN_B, "client-b".parse().unwrap()),
        ))
        .config(VtnConfig {
            base_path: "/openadr3/1.1.0".into(),
            ..Default::default()
        })
        .websocket(policy)
        .build()
}

/// A VTN over TLS, its base URL, and the CA that signed it.
struct Served {
    base: String,
    ca: String,
}

async fn serve(policy: WebSocketPolicy) -> Served {
    openadr::install_crypto_provider().unwrap();
    let (ca, tls) = certificates();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tls.server_config().unwrap();
    let vtn = vtn(policy);
    tokio::spawn(async move {
        let _ = vtn.serve_tls_on(listener, server).await;
    });
    Served {
        base: format!("https://localhost:{port}/openadr3/1.1.0"),
        ca,
    }
}

impl Served {
    fn ven(&self, token: &str) -> Client<VirtualEndNode> {
        Client::builder(&self.base)
            .unwrap()
            .bearer_token(token)
            .trust_root_pem(self.ca.as_bytes())
            .unwrap()
            .build()
            .unwrap()
    }

    fn bl(&self) -> Client<BusinessLogic> {
        Client::builder(&self.base)
            .unwrap()
            .bearer_token(BL)
            .trust_root_pem(self.ca.as_bytes())
            .unwrap()
            .build()
            .unwrap()
    }

    /// A programme, and venA in group1 and venB in group2.
    async fn seed(&self) -> String {
        let bl = self.bl();
        let program: Value = bl
            .send_json("POST", "programs", Some(&json!({ "programName": "p" })))
            .await
            .unwrap();
        for (client, name, group) in [
            ("client-a", "ven-a", "group1"),
            ("client-b", "ven-b", "group2"),
        ] {
            let _: Value = bl
                .send_json(
                    "POST",
                    "vens",
                    Some(&json!({ "clientID": client, "venName": name, "targets": [group] })),
                )
                .await
                .unwrap();
        }
        program["id"].as_str().unwrap().to_string()
    }

    async fn event(&self, program_id: &str, name: &str, targets: &[&str]) {
        let _: Value = self
            .bl()
            .send_json(
                "POST",
                "events",
                Some(&json!({
                    "programID": program_id, "eventName": name, "targets": targets,
                    "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                    "intervals": [{ "id": 0, "payloads": [{ "type": "SIMPLE", "values": [1] }] }]
                })),
            )
            .await
            .unwrap();
    }
}

async fn subscribe(client: &Client<VirtualEndNode>, name: &str) {
    client
        .subscriptions()
        .create(&SubscriptionRequest {
            client_name: name.parse().unwrap(),
            program_id: None,
            object_operations: vec![ObjectOperation::websocket(
                vec![ObjectType::Event],
                vec![Operation::Create],
            )],
            targets: Vec::new(),
            nested_targets: Vec::new(),
        })
        .await
        .unwrap();
}

/// The next notification, or `None` if none arrives within `wait`.
async fn next(stream: &mut Notifications, wait: Duration) -> Option<Notification> {
    tokio::time::timeout(wait, stream.next())
        .await
        .ok()
        .flatten()
        .map(|item| item.expect("a readable notification"))
}

fn targets(n: &Notification) -> Vec<String> {
    n.object
        .targeting()
        .targets
        .iter()
        .map(|t| t.as_str().to_string())
        .collect()
}

/// SC-002, spec-v110-optional/SR-005, spec-v110-optional/SR-007: each VEN hears what a REST read
/// would show it, on its own socket only.
#[tokio::test]
async fn each_ven_hears_only_what_it_may_read_on_its_own_socket() {
    let vtn = serve(WebSocketPolicy::default()).await;
    let program_id = vtn.seed().await;
    let (a, b) = (vtn.ven(VEN_A), vtn.ven(VEN_B));
    subscribe(&a, "ven-a").await;
    subscribe(&b, "ven-b").await;
    let mut socket_a = a.notifications().await.unwrap();
    let mut socket_b = b.notifications().await.unwrap();

    vtn.event(&program_id, "both", &["group1", "group2"]).await;
    let to_a = next(&mut socket_a, Duration::from_secs(5))
        .await
        .expect("venA hears it");
    let to_b = next(&mut socket_b, Duration::from_secs(5))
        .await
        .expect("venB hears it");
    assert_eq!(targets(&to_a), ["group1"], "venA must not learn of group2");
    assert_eq!(targets(&to_b), ["group2"], "venB must not learn of group1");

    vtn.event(&program_id, "b-only", &["group2"]).await;
    let to_b = next(&mut socket_b, Duration::from_secs(5))
        .await
        .expect("venB hears it");
    assert_eq!(to_b.object.object_type(), ObjectType::Event);
    assert!(
        next(&mut socket_a, Duration::from_millis(500))
            .await
            .is_none(),
        "a group2-only event must not reach venA's socket"
    );
}

/// spec-v110-optional/SR-008: one socket per clientID; the older one is told why.
#[tokio::test]
async fn a_second_connection_replaces_the_first_with_4009() {
    let vtn = serve(WebSocketPolicy::default()).await;
    let program_id = vtn.seed().await;
    let a = vtn.ven(VEN_A);
    subscribe(&a, "ven-a").await;
    let mut first = a.notifications().await.unwrap();
    let mut second = a.notifications().await.unwrap();

    assert!(next(&mut first, Duration::from_secs(5)).await.is_none());
    let close = first.close_frame().expect("the VTN says why it closed");
    assert_eq!(close.code, 4009);
    assert!(close.replaced());

    vtn.event(&program_id, "after", &["group1"]).await;
    assert!(next(&mut second, Duration::from_secs(5)).await.is_some());
}

/// spec-v110-optional/SR-008, `[Def §Security > WebSocket]`: a connection does not outlive its
/// maximum age, so a revoked token cannot stay connected.
#[tokio::test]
async fn a_connection_closes_at_its_maximum_age() {
    let vtn = serve(WebSocketPolicy {
        max_age: Duration::from_millis(300),
        ..WebSocketPolicy::default()
    })
    .await;
    vtn.seed().await;
    let mut socket = vtn.ven(VEN_A).notifications().await.unwrap();
    assert!(next(&mut socket, Duration::from_secs(5)).await.is_none());
    assert_eq!(socket.close_frame().map(|c| c.code), Some(1000));
}

/// spec-v110-optional/SR-006, `[Def §Security > WebSocket]`: an upgrade that did not arrive over
/// TLS is refused, and nothing is registered.
#[tokio::test]
async fn an_upgrade_over_plain_http_is_refused() {
    use tower::ServiceExt as _;
    let vtn = vtn(WebSocketPolicy::default());
    let response = vtn
        .router()
        .oneshot(
            axum::http::Request::get("/openadr3/1.1.0/notifiers/ws")
                .header("authorization", format!("Bearer {VEN_A}"))
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("wss"));
    assert_eq!(vtn.state().websockets.as_ref().unwrap().connected(), 0);

    // And the client will not send its token over `ws://` unless told it may.
    let plain = Client::<VirtualEndNode>::builder("http://localhost:1/openadr3/1.1.0")
        .unwrap()
        .bearer_token(VEN_A)
        .build()
        .unwrap();
    let refused = plain.notifications().await.unwrap_err();
    assert!(refused.to_string().contains("in the clear"), "{refused}");
}

/// The contract's other refusals: no token, and a token without `read_ven_objects`.
#[tokio::test]
async fn an_upgrade_needs_a_token() {
    let vtn = serve(WebSocketPolicy::default()).await;
    let anonymous = Client::<VirtualEndNode>::builder(&vtn.base)
        .unwrap()
        .trust_root_pem(vtn.ca.as_bytes())
        .unwrap()
        .build()
        .unwrap();
    let status = anonymous.notifications().await.unwrap_err().status();
    assert!(matches!(status, Some(401 | 403)), "{status:?}");
}

/// The VEN runtime's push source: a frame shortens its wait, and its subscription is made once.
#[cfg(feature = "ven")]
#[tokio::test]
async fn a_ven_runtime_wakes_on_a_websocket_frame() {
    use openadr::ven::{VenConfig, VenRuntime, WebSocketPush};
    let vtn = serve(WebSocketPolicy::default()).await;
    let program_id = vtn.seed().await;
    let config = VenConfig::new("ven-a".parse().unwrap());
    let ven = VenRuntime::new(vtn.ven(VEN_A), config);
    let push = WebSocketPush::connect(&ven)
        .await
        .unwrap()
        .expect("the VTN offers WebSocket");
    // Connecting again finds the subscription rather than adding a second.
    drop(push);
    let push = WebSocketPush::connect(&ven).await.unwrap().unwrap();
    let subscriptions = vtn.ven(VEN_A).subscriptions().list().await.unwrap();
    assert_eq!(subscriptions.len(), 1);
    assert_eq!(subscriptions[0].id, push.subscription().id);

    vtn.event(&program_id, "wake", &["group1"]).await;
    tokio::time::timeout(Duration::from_secs(5), ven.wait_for_work())
        .await
        .expect("the frame wakes the runtime long before its 60 s poll");
}
