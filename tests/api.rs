//! End-to-end tests against the HTTP surface.
//!
//! These drive the real router, so they cover routing, extraction, authorization, object privacy,
//! status codes and caching together — the places where a unit-tested component can still be wired
//! up wrongly.

#![cfg(feature = "vtn")]

use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use openadr::{
    core::FixedClock,
    model::{ClientId, Timestamp},
    vtn::{
        Vtn, VtnConfig,
        auth::StaticTokenAuth,
        notify::RecordingNotifier,
        store::{MemoryStorage, SharedStorage},
    },
};
use serde_json::{Value, json};
use tower::ServiceExt;

const BL: &str = "bl-secret";
const VEN_A: &str = "ven-a-secret";
const VEN_B: &str = "ven-b-secret";
/// A VEN that exists but has been granted no targets.
const VEN_C: &str = "ven-c-secret";
/// A credential carrying `read_bl` and nothing else — the scope the five collection-topic
/// endpoints ask for, and the one whose name invites it to be read as an identity (D-121).
const TOPICS_ONLY: &str = "topics-only-secret";
/// A credential holding `write_reports` and nothing else.
const WRITE_REPORTS_ONLY: &str = "write-reports-only-secret";
/// A credential holding `read_all` and nothing else.
const READ_ALL_ONLY: &str = "read-all-only-secret";
/// The business-logic client with a token narrowed to publishing events.
const EVENTS_ONLY: &str = "events-only-secret";
/// What the broker presents on its callbacks.
const CALLBACK_SECRET: &str = "callback-secret-0123456789";

fn now() -> Timestamp {
    "2026-02-11T06:00:00Z".parse().unwrap()
}

struct Harness {
    router: Router,
    vtn: Vtn,
    notifier: Arc<RecordingNotifier>,
    #[allow(dead_code)]
    storage: SharedStorage,
}

impl Harness {
    fn new() -> Self {
        Self::with_policy(openadr::schema::Policy::default())
    }

    /// A VTN that refuses a payload contradicting its enumeration.
    fn strict() -> Self {
        Self::with_policy(openadr::schema::Policy::Strict)
    }

    fn with_policy(payload_policy: openadr::schema::Policy) -> Self {
        let notifier = RecordingNotifier::shared();
        Self::build(payload_policy, now(), notifier.clone(), notifier)
    }

    /// A VTN whose clock reads `at` and whose deliveries go to `transport`.
    fn build(
        payload_policy: openadr::schema::Policy,
        at: Timestamp,
        transport: Arc<dyn openadr::vtn::notify::Notifier>,
        notifier: Arc<RecordingNotifier>,
    ) -> Self {
        let storage = MemoryStorage::shared();
        Self::on(storage, payload_policy, at, transport, notifier)
    }

    fn on(
        storage: SharedStorage,
        payload_policy: openadr::schema::Policy,
        at: Timestamp,
        transport: Arc<dyn openadr::vtn::notify::Notifier>,
        notifier: Arc<RecordingNotifier>,
    ) -> Self {
        let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
            .with_business_logic(BL, ClientId::new("bl").unwrap())
            .with_ven(VEN_A, ClientId::new("client-a").unwrap())
            .with_ven(VEN_B, ClientId::new("client-b").unwrap())
            .with_ven(VEN_C, ClientId::new("client-c").unwrap())
            .with_token(
                TOPICS_ONLY,
                ClientId::new("client-topics").unwrap(),
                openadr::vtn::auth::Scopes::new([openadr::vtn::auth::Scope::ReadBl]),
            )
            .with_token(
                WRITE_REPORTS_ONLY,
                ClientId::new("client-a").unwrap(),
                openadr::vtn::auth::Scopes::new([openadr::vtn::auth::Scope::WriteReports]),
            )
            .with_token(
                EVENTS_ONLY,
                ClientId::new("bl").unwrap(),
                openadr::vtn::auth::Scopes::new([
                    openadr::vtn::auth::Scope::WriteEvents,
                    openadr::vtn::auth::Scope::ReadVenObjects,
                    openadr::vtn::auth::Scope::WriteSubscriptions,
                ]),
            )
            .with_token(
                READ_ALL_ONLY,
                ClientId::new("client-reader").unwrap(),
                openadr::vtn::auth::Scopes::new([openadr::vtn::auth::Scope::ReadAll]),
            );

        let vtn = Vtn::builder()
            .storage(storage.clone())
            .authenticator(Arc::new(auth))
            .clock(Arc::new(FixedClock::new(at)))
            .notifier(transport)
            .config(VtnConfig {
                base_path: "/openadr3/1.1.0".into(),
                payload_policy,
                ..Default::default()
            })
            .build();

        Self {
            router: vtn.router(),
            notifier,
            storage,
            vtn,
        }
    }

    /// Everything a write queued, once the outbox has been drained.
    ///
    /// Notifications are queued by the write and delivered afterwards, so a test that asserts on
    /// them has to drain first. Draining explicitly rather than sleeping keeps the assertions exact.
    async fn delivered(&self) -> Vec<openadr::vtn::notify::Delivery> {
        self.vtn.dispatcher().drain().await;
        self.notifier.delivered()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value, axum::http::HeaderMap) {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("/openadr3/1.1.0{path}"));
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&b).unwrap()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };

        let response = self.router.clone().oneshot(req).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value, headers)
    }

    async fn get(&self, path: &str, token: Option<&str>) -> (StatusCode, Value) {
        let (s, v, _) = self.send(Method::GET, path, token, None).await;
        (s, v)
    }

    async fn post(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.send(Method::POST, path, Some(token), Some(body)).await;
        (s, v)
    }

    async fn put(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        let (s, v, _) = self.send(Method::PUT, path, Some(token), Some(body)).await;
        (s, v)
    }

    /// A programme, an event targeted at `targets`, and VEN objects for both test clients.
    async fn seed(&self) -> (String, String) {
        let (status, program) = self
            .post(
                "/programs",
                BL,
                json!({ "programName": "grid-aware-charging" }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{program}");
        let program_id = program["id"].as_str().unwrap().to_string();

        for (client, ven_name, targets) in [
            ("client-a", "ven-a", vec!["group1"]),
            ("client-b", "ven-b", vec!["group2"]),
        ] {
            let (status, body) = self
                .post(
                    "/vens",
                    BL,
                    json!({
                        "clientID": client,
                        "venName": ven_name,
                        "targets": targets,
                    }),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }

        let (status, event) = self
            .post(
                "/events",
                BL,
                json!({
                    "programID": program_id,
                    "eventName": "curtailment",
                    "targets": ["group1", "group2"],
                    "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                    "intervals": [
                        { "id": 0, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [60] }] }
                    ]
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{event}");
        (program_id, event["id"].as_str().unwrap().to_string())
    }
}

// ---------------------------------------------------------------------------
// Routing and shape
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_api_is_reachable_under_the_base_path_and_at_the_root() {
    let h = Harness::new();
    let (status, _) = h.get("/programs", Some(BL)).await;
    assert_eq!(status, StatusCode::OK);

    // Also at the root, for clients configured with a bare base URL.
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/programs")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
// `[Def §Token Endpoint Discovery]`: "VTNs MUST still implement at least `/auth/server`, and MAY
// implement `/auth/token` at their discretion." Without a token, because a client that has no token
// yet is the only client that needs this endpoint.
async fn auth_server_is_reachable_without_a_token() {
    let h = Harness::new();
    let (status, body) = h.get("/auth/server", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["tokenURL"], "http://vtn.test/auth/token");
}

#[tokio::test]
async fn the_optional_token_endpoint_reports_501_as_the_specification_suggests() {
    let h = Harness::new();
    let (status, body, _) = h
        .send(Method::POST, "/auth/token", None, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["status"], 501);
}

#[cfg(feature = "internal-auth")]
#[tokio::test]
async fn the_token_endpoint_is_a_real_grant_when_the_vtn_runs_one() {
    use openadr::vtn::auth::{InternalAuth, Scope, Scopes};

    let auth = InternalAuth::builder("http://vtn.test/openadr3/1.1.0/auth/token")
        .client("ven-7", "hunter2", Scopes::new(Scope::VEN))
        .unwrap()
        .build();
    let vtn = Vtn::builder()
        .storage(MemoryStorage::shared())
        .authenticator(Arc::new(auth))
        .clock(Arc::new(FixedClock::new(now())))
        .config(VtnConfig {
            base_path: "/openadr3/1.1.0".into(),
            ..Default::default()
        })
        .build();
    let router = vtn.router();

    let post_form = |body: &'static str| {
        let router = router.clone();
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/openadr3/1.1.0/auth/token")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    // The RFC 6749 body shape, which is what the OpenAPI document specifies.
    let (status, token) =
        post_form("grant_type=client_credentials&client_id=ven-7&client_secret=hunter2").await;
    assert_eq!(status, StatusCode::OK, "{token}");
    assert_eq!(token["token_type"], "Bearer");
    let access_token = token["access_token"].as_str().unwrap().to_string();

    // A bad secret is an RFC 6749 error body, not a `problem` body: the token endpoint is OAuth2's.
    let (status, error) =
        post_form("grant_type=client_credentials&client_id=ven-7&client_secret=wrong").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(error["error"], "invalid_client");

    // And the token it minted actually authenticates.
    let response = router
        .oneshot(
            Request::builder()
                .uri("/openadr3/1.1.0/vens")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
// `[Def §Problem]`: "On 40x and 500 responses, a VTN SHALL respond with a *problem* object that
// contains details of the error." The media type is the assertion, not the status: the rule is about
// every error, so a test naming statuses would only ever cover the ones somebody had met (D-108).
async fn every_error_carries_a_problem_body_and_a_traceable_id() {
    let h = Harness::new();
    let (status, body, headers) = h.send(Method::GET, "/events/nope", Some(BL), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["status"], 404);
    assert_eq!(body["title"], "Not Found");
    // The id in the body is the id in the header, so a client quoting one is quoting the other.
    let header_id = headers
        .get("x-request-id")
        .expect("every response carries a request id")
        .to_str()
        .unwrap();
    assert_eq!(body["instance"].as_str(), Some(header_id));
    assert!(body["type"].as_str().unwrap().starts_with("https://"));
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "application/problem+json"
    );
}

#[tokio::test]
async fn a_missing_token_is_401_with_a_www_authenticate_header() {
    let h = Harness::new();
    let (status, _, headers) = h.send(Method::GET, "/programs", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));
}

#[tokio::test]
async fn an_unsupported_method_is_405_with_a_problem_body() {
    let h = Harness::new();
    let (status, body, _) = h
        .send(Method::PATCH, "/programs", Some(BL), Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(body["status"], 405);
}

// ---------------------------------------------------------------------------
// Scopes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_ven_cannot_write_programmes_or_events() {
    let h = Harness::new();
    let (status, body) = h
        .post("/programs", VEN_A, json!({ "programName": "sneaky" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["detail"].as_str().unwrap().contains("write_programs"));

    let (status, _) = h
        .post("/events", VEN_A, json!({ "programID": "prg-00000000" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn business_logic_may_not_write_reports() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    let (status, body) = h
        .post(
            "/reports",
            BL,
            json!({
                "eventID": event_id,
                "clientName": "bl",
                "resources": [],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

// ---------------------------------------------------------------------------
// Object privacy — the part that leaks money if it is wrong
// ---------------------------------------------------------------------------

#[tokio::test]
// `[Def §Targeted Objects]`: a VEN reads a targeted object when one of its granted targets matches;
// `?targets=` only narrows `[CL API-14]`.
async fn a_ven_sees_the_targeted_events_it_is_granted() {
    let h = Harness::new();
    h.seed().await;

    // Nothing named: the grant alone decides.
    let (status, body) = h.get("/events", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);

    // Naming a target it holds and the event carries: still visible.
    let (status, body) = h.get("/events?targets=group1", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);

    // Naming one the event carries but the VEN does not hold matches nothing: a VEN cannot probe
    // for another group's existence through the filter.
    let (status, body) = h.get("/events?targets=group2", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);

    // A VEN granted nothing the event carries sees nothing.
    let (status, body) = h.get("/events", Some(VEN_C)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn a_ven_never_learns_the_other_groups_an_event_targets() {
    let h = Harness::new();
    h.seed().await;

    let (_, body) = h.get("/events?targets=group1", Some(VEN_A)).await;
    let targets = body[0]["targets"].as_array().unwrap();
    assert_eq!(
        targets,
        &vec![json!("group1")],
        "group2 must not appear in ven-a's view"
    );

    // Business logic sees the whole set.
    let (_, body) = h.get("/events", Some(BL)).await;
    let targets = body[0]["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
}

#[tokio::test]
async fn asking_for_a_target_you_were_not_granted_reveals_nothing() {
    let h = Harness::new();
    h.seed().await;
    // ven-a is in group1 only.
    let (status, body) = h.get("/events?targets=group2", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn a_hidden_object_reads_as_missing_not_as_forbidden() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    // An event targeted only at group2, which ven-c is not in.
    let (status, event) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "eventName": "group2-only",
                "targets": ["group2"],
                "intervalPeriod": { "start": "2026-02-11T14:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": [{"type": "SIMPLE", "values": [1]}] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{event}");
    let event_id = event["id"].as_str().unwrap();

    // ven-c holds a VEN object but was granted nothing.
    let (status, body) = h
        .post(
            "/vens",
            BL,
            json!({
                "clientID": "client-c",
                "venName": "ven-c",
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // A 403 would confirm the event exists, which is exactly what targeting conceals.
    let (status, _) = h.get(&format!("/events/{event_id}"), Some(VEN_C)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // ven-b is in group2 and sees it without having to name the target.
    let (status, _) = h.get(&format!("/events/{event_id}"), Some(VEN_B)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn reading_by_id_does_not_require_naming_targets_but_still_needs_the_grant() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;

    // The id is the request; a VEN in a targeted group reads it directly.
    let (status, body) = h.get(&format!("/events/{event_id}"), Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    // Target hiding still applies.
    assert_eq!(body["targets"], json!(["group1"]));

    // A VEN with no grant still cannot, so guessing ids reveals nothing.
    let (status, _) = h.get(&format!("/events/{event_id}"), Some(VEN_C)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn untargeted_programmes_are_visible_to_everyone() {
    let h = Harness::new();
    h.seed().await;
    for token in [BL, VEN_A, VEN_B] {
        let (status, body) = h.get("/programs", Some(token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_array().unwrap().len(), 1, "token {token}");
    }
}

#[tokio::test]
async fn a_ven_sees_only_its_own_ven_object() {
    let h = Harness::new();
    h.seed().await;

    let (_, body) = h.get("/vens", Some(VEN_A)).await;
    let vens = body.as_array().unwrap();
    assert_eq!(vens.len(), 1);
    assert_eq!(vens[0]["venName"], "ven-a");

    let (_, body) = h.get("/vens", Some(BL)).await;
    assert_eq!(body.as_array().unwrap().len(), 2);
}

#[tokio::test]
// `[CL API-02]`: one `venRequest` for both roles; a VEN naming `clientID` or non-empty `targets`
// gets 403, so a self-grant is refused rather than silently dropped.
async fn a_ven_cannot_grant_itself_targets() {
    let h = Harness::new();

    let (status, body) = h
        .post(
            "/vens",
            VEN_A,
            json!({ "venName": "self-promoted", "targets": ["group1", "group2"] }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (status, body) = h
        .post(
            "/vens",
            VEN_A,
            json!({ "clientID": "client-a", "venName": "self-named" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // `null` and `[]` say nothing and pass; the VTN writes the client id from the token.
    for targets in [json!(null), json!([])] {
        let (status, body) = h
            .post(
                "/vens",
                VEN_A,
                json!({ "venName": "honest-ven", "targets": targets }),
            )
            .await;
        if status == StatusCode::CREATED {
            assert_eq!(body["clientID"], "client-a");
            assert!(
                body["targets"].as_array().is_none_or(|t| t.is_empty()),
                "a VEN-written body must never yield targets: {body}"
            );
        } else {
            // The second attempt meets the first ven: one ven per client.
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
        }
    }
}

#[tokio::test]
// Every request 1.1.0 newly forbids is refused, and the refusal names the rule it broke — so the
// developer reading the problem body knows which Changelog entry to read rather than guessing.
async fn every_1_1_0_refusal_names_its_rule() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;
    let period = |start: &str| json!({ "start": start, "duration": "PT1H" });
    let many: Vec<String> = (0..129).map(|i| format!("t{i}")).collect();
    let hook = |entry: Value| json!({ "clientName": "ven-a", "objectOperations": [entry] });

    // (what, method, path, token, body, status, the rule the detail names)
    type Case<'a> = (
        &'a str,
        Method,
        &'a str,
        &'a str,
        Option<Value>,
        StatusCode,
        &'a str,
    );
    let cases: Vec<Case> = vec![
        (
            "a VEN naming targets",
            Method::POST,
            "/vens",
            VEN_A,
            Some(json!({ "venName": "v", "targets": ["x"] })),
            StatusCode::FORBIDDEN,
            "API-02",
        ),
        (
            "a VEN naming its clientID",
            Method::POST,
            "/vens",
            VEN_A,
            Some(json!({ "venName": "v", "clientID": "client-a" })),
            StatusCode::FORBIDDEN,
            "API-02",
        ),
        (
            "a VEN naming a resource's venID",
            Method::POST,
            "/resources",
            VEN_A,
            Some(json!({ "resourceName": "r", "venID": "x" })),
            StatusCode::FORBIDDEN,
            "API-02",
        ),
        (
            "a lower-case timestamp",
            Method::POST,
            "/programs",
            BL,
            Some(json!({ "programName": "p1", "intervalPeriod": period("2026-01-20t01:01:00z") })),
            StatusCode::BAD_REQUEST,
            "DEF-02",
        ),
        (
            "a -00:00 offset",
            Method::POST,
            "/programs",
            BL,
            Some(
                json!({ "programName": "p2", "intervalPeriod": period("2026-01-20T01:01:00-00:00") }),
            ),
            StatusCode::BAD_REQUEST,
            "DEF-02",
        ),
        (
            "fractional seconds",
            Method::POST,
            "/programs",
            BL,
            Some(
                json!({ "programName": "p3", "intervalPeriod": period("2026-01-20T01:01:00.000Z") }),
            ),
            StatusCode::BAD_REQUEST,
            "DEF-02",
        ),
        (
            "a 129-character eventName",
            Method::POST,
            "/events",
            BL,
            Some(json!({ "programID": program_id, "eventName": "e".repeat(129), "intervals": [] })),
            StatusCode::BAD_REQUEST,
            "DEF-01",
        ),
        (
            "129 targets",
            Method::POST,
            "/programs",
            BL,
            Some(json!({ "programName": "p4", "targets": many })),
            StatusCode::BAD_REQUEST,
            "API-14",
        ),
        (
            "a WEBSOCKET entry with a callbackUrl",
            Method::POST,
            "/subscriptions",
            VEN_A,
            Some(hook(
                json!({ "objects": ["EVENT"], "operations": ["CREATE"],
                "mechanism": "WEBSOCKET", "callbackUrl": "https://a.example.com/hook" }),
            )),
            StatusCode::BAD_REQUEST,
            "API-11",
        ),
        (
            "a WEBHOOK entry without a callbackUrl",
            Method::POST,
            "/subscriptions",
            VEN_A,
            Some(hook(
                json!({ "objects": ["EVENT"], "operations": ["CREATE"], "mechanism": "WEBHOOK" }),
            )),
            StatusCode::BAD_REQUEST,
            "API-11",
        ),
        // Scopes: the detail names the scope, which is the operator's fix.
        (
            "deleting reports with write_reports alone",
            Method::DELETE,
            "/reports/any",
            WRITE_REPORTS_ONLY,
            None,
            StatusCode::FORBIDDEN,
            "delete_reports",
        ),
        (
            "reading notifiers with read_all alone",
            Method::GET,
            "/notifiers",
            READ_ALL_ONLY,
            None,
            StatusCode::FORBIDDEN,
            "read_ven_objects",
        ),
    ];

    for (what, method, path, token, body, status, rule) in cases {
        let (got, problem, _) = h.send(method, path, Some(token), body).await;
        assert_eq!(got, status, "{what}: {problem}");
        let detail = problem["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains(rule),
            "{what}: the detail should name {rule}: {problem}"
        );
    }

    // And a refusal is a refusal: nothing was stored on the way to it.
    for (collection, seeded) in [
        ("/programs", 1),
        ("/events", 1),
        ("/vens", 2),
        ("/resources", 0),
    ] {
        let (status, body) = h.get(collection, Some(BL)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body.as_array().map(Vec::len),
            Some(seeded),
            "a refused write left something in {collection}: {body}"
        );
    }
}

#[tokio::test]
// `[CL API-02]`: a VEN that names its `clientID` on an update is refused, and its ven is untouched.
async fn a_ven_naming_its_client_id_on_update_changes_nothing() {
    let h = Harness::new();
    h.seed().await;
    let (_, vens) = h.get("/vens", Some(VEN_A)).await;
    let before = vens[0].clone();
    let id = before["id"].as_str().unwrap().to_string();

    let (status, body) = h
        .put(
            &format!("/vens/{id}"),
            VEN_A,
            json!({ "venName": "ven-a-renamed", "clientID": "client-a" }),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    let (_, after) = h.get(&format!("/vens/{id}"), Some(VEN_A)).await;
    assert_eq!(after, before, "a refused update changed the stored ven");
}

#[tokio::test]
// `[CL API-02]`: a VEN updating its own ven object keeps the targets business logic granted.
async fn a_ven_update_keeps_its_granted_targets() {
    let h = Harness::new();
    h.seed().await;
    let (_, vens) = h.get("/vens", Some(VEN_A)).await;
    let id = vens[0]["id"].as_str().unwrap().to_string();

    let (status, body) = h
        .put(
            &format!("/vens/{id}"),
            VEN_A,
            json!({ "venName": "ven-a-renamed" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["venName"], "ven-a-renamed");
    assert_eq!(body["targets"], json!(["group1"]));
}

#[tokio::test]
async fn a_report_belongs_to_the_ven_that_wrote_it() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;

    let (status, report) = h
        .post(
            "/reports",
            VEN_A,
            json!({
                "eventID": event_id,
                "clientName": "ven-a",
                "resources": [{
                    "resourceName": "charger-1",
                    "intervals": [{ "id": 0, "payloads": [{"type": "USAGE", "values": [12.5]}] }]
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{report}");
    // The VTN stamps the identity from the token.
    assert_eq!(report["clientID"], "client-a");

    // The other VEN cannot see it.
    let (_, body) = h.get("/reports", Some(VEN_B)).await;
    assert_eq!(body.as_array().unwrap().len(), 0);

    // Its owner can.
    let (_, body) = h.get("/reports", Some(VEN_A)).await;
    assert_eq!(body.as_array().unwrap().len(), 1);

    // And so can business logic.
    let (_, body) = h.get("/reports", Some(BL)).await;
    assert_eq!(body.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn one_ven_cannot_read_anothers_report_by_id() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    let (_, report) = h
        .post(
            "/reports",
            VEN_A,
            json!({
                "eventID": event_id,
                "clientName": "ven-a",
                "resources": []
            }),
        )
        .await;
    let report_id = report["id"].as_str().unwrap();
    let (status, _) = h.get(&format!("/reports/{report_id}"), Some(VEN_B)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// `read_bl` names five endpoints. It must not name the object graph as well.
///
/// The scope gates the collection-wide MQTT topic listings `[API listAllMqttNotifierTopics*]` and
/// is the only scope whose spelling suggests an identity. Reading it as one made a credential
/// minted to enumerate broker topics into business logic — the one role object privacy does not
/// apply to — so it read every VEN's meter data and every targeted event in the VTN (D-121).
#[tokio::test]
async fn a_notifier_topic_credential_is_not_business_logic() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    let (_, report) = h
        .post(
            "/reports",
            VEN_A,
            json!({ "eventID": event_id, "clientName": "ven-a", "resources": [] }),
        )
        .await;
    let report_id = report["id"].as_str().unwrap();

    // Somebody else's report is not this credential's to read, by id or in a listing.
    let (status, _) = h
        .get(&format!("/reports/{report_id}"), Some(TOPICS_ONLY))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "read_bl read a report it does not own"
    );
    let (status, reports) = h.get("/reports", Some(TOPICS_ONLY)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        reports.as_array().map(Vec::len),
        Some(0),
        "read_bl listed reports it does not own: {reports}"
    );

    // Nor is a targeted event, which `seed` targets at `group1`.
    let (status, events) = h.get("/events?targets=group1", Some(TOPICS_ONLY)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        events.as_array().map(Vec::len),
        Some(0),
        "read_bl read a targeted event: {events}"
    );

    // And it still does the one thing it is for. No broker is configured here, so the answer is
    // `501` rather than `403`: the scope passed, and the deployment has nothing to list.
    let (status, _) = h
        .get("/notifiers/mqtt/topics/reports", Some(TOPICS_ONLY))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_IMPLEMENTED,
        "read_bl was refused the endpoint it exists for"
    );
    // Which is a different answer from the one a VEN gets there.
    let (status, _) = h.get("/notifiers/mqtt/topics/reports", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_duplicate_programme_name_is_409() {
    let h = Harness::new();
    let body = json!({ "programName": "tou" });
    assert_eq!(
        h.post("/programs", BL, body.clone()).await.0,
        StatusCode::CREATED
    );
    assert_eq!(h.post("/programs", BL, body).await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_event_for_a_missing_programme_is_400_not_404() {
    let h = Harness::new();
    let (status, body) = h
        .post("/events", BL, json!({ "programID": "prg-99999999" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["detail"].as_str().unwrap().contains("programID"));
}

#[tokio::test]
async fn an_unresolvable_event_is_rejected_at_the_boundary() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;
    // An interval with no start anywhere cannot be placed in time.
    let (status, body) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "intervals": [{ "id": 0, "payloads": [] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["detail"].as_str().unwrap().contains("resolvable"));
}

/// An event whose durations run backwards is refused, not stored.
///
/// The schema's `duration` pattern begins `^(-?)P`, so `-PT1H` is well formed and the wire model
/// parses it. Stored, such an event is inert and silent: its active window ends before it begins, so
/// `?active=true` never returns it and no VEN following the collection ever sees it — a `201`
/// followed by nothing at all, for ever, with nothing anywhere saying why (D-126).
#[tokio::test]
async fn an_event_whose_durations_run_backwards_is_refused() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    for (field, body) in [
        (
            "intervalPeriod.duration",
            json!({
                "programID": program_id,
                "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "-PT15M" },
                "intervals": [{ "id": 0, "payloads": [] }],
            }),
        ),
        (
            "duration",
            json!({
                "programID": program_id,
                "duration": "-PT1H",
                "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": [] }],
            }),
        ),
        (
            "intervals[0].intervalPeriod.randomizeStart",
            json!({
                "programID": program_id,
                "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                "intervals": [{
                    "id": 0,
                    "payloads": [],
                    "intervalPeriod": { "randomizeStart": "-PT5M" },
                }],
            }),
        ),
    ] {
        let (status, response) = h.post("/events", BL, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {response}");
        let detail = response["detail"].as_str().unwrap_or_default();
        assert!(
            detail.contains(field),
            "the error should name {field}, and said: {detail}"
        );
    }

    // The same shapes with positive durations are accepted, so the check is about the sign.
    let (status, response) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "duration": "PT1H",
                "intervalPeriod": {
                    "start": "2026-02-11T12:00:00Z",
                    "duration": "PT15M",
                    "randomizeStart": "PT5M",
                },
                "intervals": [{ "id": 0, "payloads": [] }],
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{response}");
}

#[tokio::test]
// `[Def §Required and Optional Properties]` — "If a representation sent to the VTN lacks a required
// property, a VTN SHALL return a 400, Bad Request response" — and `[Def §Message Validation]`, which
// says the same thing from the other end. The body here has no `programName`, and the refusal names
// the field that was missing rather than merely refusing.
async fn a_malformed_body_names_the_problem() {
    let h = Harness::new();
    let (status, body) = h.post("/programs", BL, json!({ "wrong": "field" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("programName"), "{detail}");
    // Once, not twice: `serde_json` ends its own message with the position, and naming it in front
    // as well printed it in every refusal this VTN sent.
    assert_eq!(detail.matches("at line").count(), 1, "{detail}");
}

#[tokio::test]
async fn a_refused_value_is_named_and_not_recited_in_full() {
    // A refusal that does not say which value it refused sends the reader back to their own request
    // body to guess; one that echoes two hundred characters of it buries the reason. Both halves are
    // the assertion.
    let h = Harness::new();

    let (status, body) = h
        .post(
            "/programs",
            BL,
            json!({ "programName": "ok", "targets": ["zone-a,north"] }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let detail = body["detail"].as_str().unwrap();
    assert!(
        detail.contains("comma"),
        "the reason is not stated: {detail}"
    );
    assert!(
        detail.contains("zone-a,north"),
        "the refused value is not named: {detail}"
    );

    let long = "x".repeat(200);
    let (status, body) = h
        .post("/programs", BL, json!({ "programName": long }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let detail = body["detail"].as_str().unwrap();
    assert!(detail.contains("1..=128"), "{detail}");
    assert!(
        !detail.contains(&long),
        "the whole rejected value was recited back: {detail}"
    );
    assert!(
        detail.contains('…'),
        "and it was not marked as abridged: {detail}"
    );
}

/// The `next` target of a `Link` header, if any.
fn next_link(headers: &axum::http::HeaderMap) -> Option<String> {
    let value = headers.get(header::LINK)?.to_str().ok()?;
    let (target, params) = value.split_once(';')?;
    params.contains(r#"rel="next""#).then(|| {
        target
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>')
            .to_string()
    })
}

#[tokio::test]
// `[Def §Pagination]` `[CL API-15, API-16]`: a large `limit` is capped, not refused, and the `next`
// links walk the collection exactly once, ending where no `next` link is sent.
async fn a_collection_is_walked_by_its_next_links() {
    let h = Harness::new();
    let mut want = std::collections::BTreeSet::new();
    for i in 0..120 {
        let (status, body) = h
            .post(
                "/programs",
                BL,
                json!({ "programName": format!("p{i:03}") }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        want.insert(body["id"].as_str().unwrap().to_string());
    }

    let mut seen = std::collections::BTreeSet::new();
    let mut path = "/programs?limit=500".to_string();
    let mut pages = 0;
    loop {
        let (status, body, headers) = h.send(Method::GET, &path, Some(BL), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let items = body.as_array().unwrap();
        assert!(
            items.len() <= 50,
            "a page of {} exceeds the cap",
            items.len()
        );
        for item in items {
            assert!(
                seen.insert(item["id"].as_str().unwrap().to_string()),
                "an object appeared twice"
            );
        }
        pages += 1;
        match next_link(&headers) {
            Some(target) => {
                path = target
                    .strip_prefix("/openadr3/1.1.0")
                    .expect("the link is relative to the base path")
                    .to_string();
                assert!(
                    path.contains("limit=500"),
                    "the link kept the request's query: {path}"
                );
            }
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(seen, want);

    // A negative limit is still malformed.
    let (status, _) = h.get("/programs?limit=-1", Some(BL)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
// `[Def §Pagination]`: "exactly one representation of each object in a collection is returned over
// the sequence of requests". Two things move under a client that walks: objects it has read are
// deleted, and with `active=true` time passes. Counting what was read loses an object to each.
async fn a_walk_is_whole_although_the_collection_moves() {
    let storage = MemoryStorage::shared();
    let at = |at: &str| {
        let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
            .with_business_logic(BL, ClientId::new("bl").unwrap());
        let vtn = Vtn::builder()
            .storage(storage.clone())
            .authenticator(Arc::new(auth))
            .clock(Arc::new(FixedClock::new(at.parse().unwrap())))
            .config(VtnConfig {
                base_path: "/openadr3/1.1.0".into(),
                ..Default::default()
            })
            .build();
        Harness {
            router: vtn.router(),
            notifier: RecordingNotifier::shared(),
            storage: storage.clone(),
            vtn,
        }
    };
    let before = at("2026-02-11T06:00:00Z");
    // Two hours on, the third event is over.
    let after = at("2026-02-11T08:00:00Z");

    let (_, program) = before
        .post("/programs", BL, json!({ "programName": "walked" }))
        .await;
    let mut ids = Vec::new();
    for hours in ["PT9H", "PT9H", "PT1H", "PT9H", "PT9H"] {
        let (status, event) = before
            .post(
                "/events",
                BL,
                json!({
                    "programID": program["id"],
                    "intervalPeriod": { "start": "2026-02-11T06:00:00Z", "duration": hours },
                    "intervals": [{ "id": 0, "payloads": [{ "type": "SIMPLE", "values": [1] }] }],
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{event}");
        ids.push(event["id"].as_str().unwrap().to_string());
    }

    let mut walked = Vec::new();
    let mut path = "/events?active=true&limit=2".to_string();
    let mut h = &before;
    loop {
        let (status, page, headers) = h.send(Method::GET, &path, Some(BL), None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {page}");
        for event in page.as_array().unwrap() {
            walked.push(event["id"].as_str().unwrap().to_string());
        }
        assert!(walked.len() <= ids.len(), "the walk repeats itself");
        // The object the walk stands on goes, and the clock moves on.
        let last = walked.last().unwrap();
        let (status, _, _) = h
            .send(Method::DELETE, &format!("/events/{last}"), Some(BL), None)
            .await;
        assert_eq!(status, StatusCode::OK);
        h = &after;
        match next_link(&headers) {
            Some(next) => path = next.strip_prefix("/openadr3/1.1.0").unwrap().to_string(),
            None => break,
        }
    }
    assert_eq!(walked, ids);

    // A walk that starts now does not see the event that is over: `ids[2]`.
    let (_, page) = after.get("/events?active=true", Some(BL)).await;
    let left: Vec<_> = page
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(left, [ids[0].as_str()]);
}

#[tokio::test]
// SR-007: the link names no host, so a forged `Host` or `X-Forwarded-Host` cannot point a client
// following it somewhere else.
async fn the_next_link_ignores_host_headers() {
    let h = Harness::new();
    for i in 0..3 {
        let (status, body) = h
            .post(
                "/programs",
                BL,
                json!({ "programName": format!("p{i}"), "targets": ["a>b"] }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openadr3/1.1.0/programs?limit=1&targets=a%3Eb")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::HOST, "evil.example")
                .header("x-forwarded-host", "evil.example")
                .header("forwarded", "host=evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let link = response.headers()[header::LINK]
        .to_str()
        .unwrap()
        .to_string();
    assert!(link.starts_with("</openadr3/1.1.0/programs?"), "{link}");
    assert!(!link.contains("evil"), "{link}");
    // A query value is re-encoded, so it cannot close the `<…>` early.
    assert_eq!(link.matches('>').count(), 1, "{link}");
}

#[tokio::test]
// `[Def §Security > Webhooks]`: "The VTN MUST validate that an HTTPS schema is used for the callback URL of
// the webhook subscription that is created and/or updated."
async fn a_webhook_callback_must_be_https_and_public() {
    let h = Harness::new();
    for url in [
        "http://example.com/hook",
        "https://127.0.0.1/hook",
        "https://192.168.1.10/hook",
        "https://localhost/hook",
    ] {
        let (status, body) = h
            .post(
                "/subscriptions",
                VEN_A,
                json!({
                    "clientName": "ven-a",
                    "objectOperations": [{
                        "objects": ["EVENT"],
                        "operations": ["CREATE"],
                        "callbackUrl": url,
                    }]
                }),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{url} should be refused: {body}"
        );
    }

    let (status, _) = h
        .post(
            "/subscriptions",
            VEN_A,
            json!({
                "clientName": "ven-a",
                "objectOperations": [{
                    "objects": ["EVENT"],
                    "operations": ["CREATE"],
                    "callbackUrl": "https://ven-a.example.com/hook",
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

// ---------------------------------------------------------------------------
// Caching
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_repeated_read_is_answered_with_304() {
    let h = Harness::new();
    h.seed().await;

    let (status, _, headers) = h.send(Method::GET, "/programs", Some(BL), None).await;
    assert_eq!(status, StatusCode::OK);
    let etag = headers
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openadr3/1.1.0/programs")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(body.is_empty(), "a 304 carries no body");
}

#[tokio::test]
async fn the_tag_changes_when_the_content_does() {
    let h = Harness::new();
    h.seed().await;
    let (_, _, first) = h.send(Method::GET, "/programs", Some(BL), None).await;
    h.post("/programs", BL, json!({ "programName": "second" }))
        .await;
    let (_, _, second) = h.send(Method::GET, "/programs", Some(BL), None).await;
    assert_ne!(first.get(header::ETAG), second.get(header::ETAG));
}

#[tokio::test]
async fn two_readers_with_different_visibility_get_different_tags() {
    let h = Harness::new();
    h.seed().await;
    let (_, _, bl) = h.send(Method::GET, "/events", Some(BL), None).await;
    let (_, _, ven) = h
        .send(Method::GET, "/events?targets=group1", Some(VEN_A), None)
        .await;
    assert_ne!(
        bl.get(header::ETAG),
        ven.get(header::ETAG),
        "a tag must never let one reader validate another reader's view"
    );
}

// ---------------------------------------------------------------------------
// Notifications
// ---------------------------------------------------------------------------

#[tokio::test]
async fn creating_an_event_notifies_only_entitled_subscribers() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    for token in [VEN_A, VEN_B] {
        let (status, body) = h
            .post(
                "/subscriptions",
                token,
                json!({
                    "clientName": if token == VEN_A { "ven-a" } else { "ven-b" },
                    "objectOperations": [{
                        "objects": ["EVENT"],
                        "operations": ["CREATE"],
                        "callbackUrl": format!("https://{}.example.com/hook",
                            if token == VEN_A { "a" } else { "b" }),
                    }]
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    h.notifier.clear();

    let (status, _) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "eventName": "group1-only",
                "targets": ["group1"],
                "intervalPeriod": { "start": "2026-02-11T13:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": [{"type": "SIMPLE", "values": [1]}] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let delivered = h.delivered().await;
    assert_eq!(delivered.len(), 1, "only ven-a is in group1");
    assert!(
        delivered[0]
            .route
            .callback_url()
            .unwrap()
            .contains("a.example.com")
    );
    assert_eq!(
        delivered[0].notification.object.targeting().targets,
        ["group1".parse::<openadr::model::Target>().unwrap()]
    );
}

#[tokio::test]
async fn deleting_an_event_notifies_a_delete() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    let (status, body) = h
        .post(
            "/subscriptions",
            VEN_A,
            json!({
                "clientName": "ven-a",
                "objectOperations": [{
                    "objects": ["EVENT"],
                    "operations": ["DELETE"],
                    "callbackUrl": "https://a.example.com/hook",
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    h.notifier.clear();

    let (status, _, _) = h
        .send(
            Method::DELETE,
            &format!("/events/{event_id}"),
            Some(BL),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let delivered = h.delivered().await;
    assert_eq!(delivered.len(), 1);
    assert_eq!(
        delivered[0].notification.operation,
        openadr::model::Operation::Delete
    );
}

// ---------------------------------------------------------------------------
// Notifier discovery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_ven_cannot_read_another_vens_subscription() {
    // A subscription carries its subscriber's callbackUrl and bearerToken, so the ownership rule
    // here is standing between one VEN and another's credentials.
    let h = Harness::new();
    h.seed().await;
    for (token, name) in [(VEN_A, "ven-a"), (VEN_B, "ven-b")] {
        let (status, body) = h
            .post(
                "/subscriptions",
                token,
                json!({
                    "clientName": name,
                    "objectOperations": [{
                        "objects": ["EVENT"],
                        "operations": ["CREATE"],
                        "callbackUrl": format!("https://{name}.example.com/hook"),
                        "bearerToken": format!("{name}-secret"),
                    }]
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    let (status, mine) = h.get("/subscriptions", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    let mine = mine.as_array().unwrap();
    assert_eq!(mine.len(), 1, "a VEN must see only its own: {mine:?}");
    assert_eq!(mine[0]["clientID"], "client-a");
    let serialised = serde_json::to_string(&mine).unwrap();
    assert!(
        !serialised.contains("ven-b-secret"),
        "another subscriber's bearer token leaked: {serialised}"
    );

    // Business logic sees both.
    let (_, all) = h.get("/subscriptions", Some(BL)).await;
    assert_eq!(all.as_array().unwrap().len(), 2);

    // And fetching another's by id is a 404, not a 403.
    let theirs = all
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["clientID"] == "client-b")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, _) = h
        .get(&format!("/subscriptions/{theirs}"), Some(VEN_A))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_target_query_returns_only_objects_carrying_that_target() {
    // `[Def §Response Filtering]`: targeting criteria "include only those objects that include
    // target terms found in the query", and filters are additive. An untargeted object is not gated
    // by targeting, but it does not carry the term either — it is reached by naming no target.
    let h = Harness::new();
    let (program_id, _) = h.seed().await;
    let (status, body) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "eventName": "public",
                "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": [{ "type": "PRICE", "values": [0.17] }] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (_, all) = h.get("/events", Some(BL)).await;
    assert_eq!(all.as_array().unwrap().len(), 2, "one targeted, one not");

    let (_, targeted) = h.get("/events?targets=group1", Some(BL)).await;
    let targeted = targeted.as_array().unwrap();
    assert_eq!(targeted.len(), 1, "{targeted:?}");
    assert_eq!(targeted[0]["eventName"], "curtailment");

    // And the VEN in group1 sees the same one, with only its own target on it.
    let (_, mine) = h.get("/events?targets=group1", Some(VEN_A)).await;
    let mine = mine.as_array().unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["targets"], json!(["group1"]));
}

#[tokio::test]
async fn a_target_query_narrows_the_owned_collections() {
    // `?targets=` is an additive filter on /vens and /resources `[Def §Response Filtering]`.
    // Accepting it and then ignoring it is worse than refusing it: the caller believes it worked.
    let h = Harness::new();
    h.seed().await;

    let (status, all) = h.get("/vens", Some(BL)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all.as_array().unwrap().len(), 2);

    let (status, group1) = h.get("/vens?targets=group1", Some(BL)).await;
    assert_eq!(status, StatusCode::OK);
    let group1 = group1.as_array().unwrap();
    assert_eq!(group1.len(), 1, "{group1:?}");
    assert_eq!(group1[0]["venName"], "ven-a");

    let (_, none) = h.get("/vens?targets=nobody", Some(BL)).await;
    assert!(none.as_array().unwrap().is_empty());

    // A VEN still reads its own VEN object without naming a target: ownership gates these, not
    // targeting, and its own grant must not hide it from itself.
    let (status, mine) = h.get("/vens", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    let mine = mine.as_array().unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0]["targets"], json!(["group1"]));
}

#[tokio::test]
// `[Def §Notifications]` — "The `WEBHOOK` notifier binding key MUST be provided by the VTN" — and
// `[Def §Notifier Constants]`, which both say it MUST be `true`.
// A client asking "can I subscribe?" gets an answer here or gets none at all; the surveyed peer
// omits the key entirely.
async fn notifiers_always_advertise_webhooks() {
    let h = Harness::new();
    let (status, body) = h.get("/notifiers", Some(VEN_A)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["WEBHOOK"], true);
    assert!(body.get("MQTT").is_none(), "no broker is configured");
}

#[tokio::test]
async fn mqtt_topic_endpoints_are_absent_without_a_broker() {
    let h = Harness::new();
    let (status, _) = h.get("/notifiers/mqtt/topics/events", Some(BL)).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn collection_topics_are_business_logic_only() {
    let storage = MemoryStorage::shared();
    let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
        .with_business_logic(BL, ClientId::new("bl").unwrap())
        .with_ven(VEN_A, ClientId::new("client-a").unwrap());
    let vtn = Vtn::builder()
        .storage(storage)
        .authenticator(Arc::new(auth))
        .clock(Arc::new(FixedClock::new(now())))
        .mqtt(openadr::model::MqttNotifierBinding {
            upstream_supported: false,
            uris: vec!["mqtts://broker.test:8883".into()],
            serialization: openadr::model::Serialization::Json,
            authentication: openadr::model::MqttAuthentication::Anonymous,
        })
        .build();
    let router = vtn.router();

    let call = |token: &'static str, path: &'static str| {
        let router = router.clone();
        async move {
            router
                .oneshot(
                    Request::builder()
                        .uri(format!("/openadr3/1.1.0{path}"))
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };

    let call = std::sync::Arc::new(call);
    for path in [
        "/notifiers/mqtt/topics/events",
        "/notifiers/mqtt/topics/reports",
        "/notifiers/mqtt/topics/subscriptions",
        "/notifiers/mqtt/topics/vens",
        "/notifiers/mqtt/topics/resources",
        "/notifiers/mqtt/topics/programs",
    ] {
        assert_eq!(call(BL, path).await, StatusCode::OK, "{path}");
        assert_eq!(
            call(VEN_A, path).await,
            StatusCode::FORBIDDEN,
            "{path}: a VEN must not learn a collection-wide topic — subscribing to one would \
             hand it every object of that type with its full target set"
        );
    }
}

#[tokio::test]
async fn programme_scoped_topics_are_business_logic_only() {
    // `…/topics/programs/{id}` and `…/programs/{id}/events` name topics carrying every event of a
    // programme, targets and all. The OpenAPI document puts `read_all` on both; handing them to a
    // VEN would undo object privacy on the push path however the broker were configured.
    let storage = MemoryStorage::shared();
    let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
        .with_business_logic(BL, ClientId::new("bl").unwrap())
        .with_ven(VEN_A, ClientId::new("client-a").unwrap());
    let vtn = Vtn::builder()
        .storage(storage)
        .authenticator(Arc::new(auth))
        .clock(Arc::new(FixedClock::new(now())))
        .mqtt(openadr::model::MqttNotifierBinding {
            upstream_supported: false,
            uris: vec!["mqtts://broker.test:8883".into()],
            serialization: openadr::model::Serialization::Json,
            authentication: openadr::model::MqttAuthentication::Anonymous,
        })
        .build();
    let router = vtn.router();

    let create = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/openadr3/1.1.0/programs")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"programName": "private"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(create.into_body(), usize::MAX)
        .await
        .unwrap();
    let program: Value = serde_json::from_slice(&bytes).unwrap();
    let id = program["id"].as_str().unwrap();

    for path in [
        format!("/notifiers/mqtt/topics/programs/{id}"),
        format!("/notifiers/mqtt/topics/programs/{id}/events"),
    ] {
        let call = |token: &str| {
            let router = router.clone();
            let uri = format!("/openadr3/1.1.0{path}");
            let token = token.to_string();
            async move {
                router
                    .oneshot(
                        Request::builder()
                            .uri(uri)
                            .header(header::AUTHORIZATION, format!("Bearer {token}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(call(BL).await, StatusCode::OK, "{path}");
        assert_eq!(call(VEN_A).await, StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
// `[Def §Notifications > MQTT]`: "A VTN that supports a notifier binding based on a topic-oriented protocol
// MUST support all of the topic-name `GET` endpoints detailed below."
async fn a_ven_may_only_ask_for_its_own_scoped_topics() {
    let storage = MemoryStorage::shared();
    let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
        .with_business_logic(BL, ClientId::new("bl").unwrap())
        .with_ven(VEN_A, ClientId::new("client-a").unwrap())
        .with_ven(VEN_B, ClientId::new("client-b").unwrap());
    let vtn = Vtn::builder()
        .storage(storage)
        .authenticator(Arc::new(auth))
        .clock(Arc::new(FixedClock::new(now())))
        .mqtt(openadr::model::MqttNotifierBinding {
            upstream_supported: false,
            uris: vec!["mqtts://broker.test:8883".into()],
            serialization: openadr::model::Serialization::Json,
            authentication: openadr::model::MqttAuthentication::Anonymous,
        })
        .build();
    let h = Harness {
        router: vtn.router(),
        notifier: RecordingNotifier::shared(),
        storage: MemoryStorage::shared(),
        vtn,
    };

    for (client, name) in [("client-a", "ven-a"), ("client-b", "ven-b")] {
        h.post("/vens", BL, json!({ "clientID": client, "venName": name }))
            .await;
    }
    let (_, vens) = h.get("/vens", Some(BL)).await;
    let ven_a_id = vens
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["venName"] == "ven-a")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (status, body) = h
        .get(
            &format!("/notifiers/mqtt/topics/vens/{ven_a_id}/events"),
            Some(VEN_A),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["topics"]["CREATE"]
            .as_str()
            .unwrap()
            .contains(&format!("vens/{ven_a_id}"))
    );

    // ven-b asking for ven-a's topics gets a 404, not a 403: it must not learn the id is real.
    let (status, _) = h
        .get(
            &format!("/notifiers/mqtt/topics/vens/{ven_a_id}/events"),
            Some(VEN_B),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Query semantics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn active_filters_out_events_that_have_elapsed() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    // An event that ended before the frozen clock.
    let (status, _) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "eventName": "yesterday",
                "intervalPeriod": { "start": "2026-02-10T00:00:00Z", "duration": "PT1H" },
                "intervals": [{ "id": 0, "payloads": [{"type": "SIMPLE", "values": [0]}] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let (_, all) = h.get("/events", Some(BL)).await;
    assert_eq!(all.as_array().unwrap().len(), 2);

    let (_, active) = h.get("/events?active=true", Some(BL)).await;
    let names: Vec<&str> = active
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventName"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["curtailment"]);
}

#[tokio::test]
async fn programme_name_lookup_finds_one_programme_without_paging() {
    let h = Harness::new();
    h.seed().await;
    let (status, body) = h
        .get("/programs?programName=grid-aware-charging", Some(BL))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 1);

    let (_, body) = h.get("/programs?programName=absent", Some(BL)).await;
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn targets_accept_both_repeated_and_comma_separated_forms() {
    let h = Harness::new();
    h.seed().await;
    let (_, a) = h
        .get("/events?targets=group1&targets=group2", Some(BL))
        .await;
    let (_, b) = h.get("/events?targets=group1,group2", Some(BL)).await;
    assert_eq!(a, b);
    assert_eq!(a.as_array().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Round trips
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_event_survives_a_round_trip_through_the_api() {
    // Also `[Def §Object Metadata]` — "a VTN SHALL populate object representations with the above
    // fields on object creation" — and `[Def §POST and PUT]`, which says the VTN ignores an
    // `objectID`, `createdDateTime` or `modificationDateTime` a client sends. Both are asserted
    // below: the body names all three, and none of the values it names survives.
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    let sent = json!({
        "id": "client-chosen-id",
        "createdDateTime": "1999-01-01T00:00:00Z",
        "modificationDateTime": "1999-01-01T00:00:00Z",
        "programID": program_id,
        "eventName": "day-ahead prices",
        "priority": 10,
        "duration": "P1D",
        "intervalPeriod": {
            "start": "2026-02-12T00:00:00Z",
            "duration": "PT1H",
            "randomizeStart": "PT5M"
        },
        "payloadDescriptors": [
            { "payloadType": "PRICE",
              "units": "KWH", "currency": "EUR" }
        ],
        "reportDescriptors": [
            { "payloadType": "USAGE", "aggregate": false, "startInterval": -1,
              "numIntervals": -1, "historical": true, "frequency": -1, "repeat": 1,
              "reportIntervals": "INTERVALS" }
        ],
        "intervals": [
            { "id": 0, "payloads": [{ "type": "PRICE", "values": [0.17] }] },
            { "id": 1, "payloads": [{ "type": "PRICE", "values": [0.03] }] }
        ]
    });

    let (status, created) = h.post("/events", BL, sent.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");

    let (status, fetched) = h
        .get(
            &format!("/events/{}", created["id"].as_str().unwrap()),
            Some(BL),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Every field the client sent comes back unchanged, prices included.
    for key in [
        "programID",
        "eventName",
        "priority",
        "duration",
        "intervalPeriod",
        "payloadDescriptors",
        "reportDescriptors",
        "intervals",
    ] {
        assert_eq!(fetched[key], sent[key], "field {key} did not round trip");
    }
    assert_eq!(
        fetched["intervals"][0]["payloads"][0]["values"][0],
        json!(0.17)
    );

    // The metadata the VTN owns: present, well formed, and *not* what the client asked for.
    assert_eq!(fetched["objectType"], "EVENT");
    for key in ["id", "createdDateTime", "modificationDateTime"] {
        assert!(
            fetched[key].as_str().is_some_and(|v| !v.is_empty()),
            "the VTN did not stamp {key} on creation"
        );
        assert_ne!(
            fetched[key], sent[key],
            "the VTN kept the {key} the client sent instead of minting its own"
        );
    }
    assert_eq!(
        fetched["createdDateTime"], fetched["modificationDateTime"],
        "a freshly created object has not been modified since"
    );
}

#[tokio::test]
async fn the_active_filter_narrows_before_the_page_is_cut() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    // 60 events that have already elapsed, then 3 that are still to come.
    for i in 0..60 {
        h.post(
            "/events",
            BL,
            json!({
                "programID": program_id, "eventName": format!("past-{i}"),
                "intervalPeriod": {"start":"2026-02-10T00:00:00Z","duration":"PT1H"},
                "intervals": [{"id":0,"payloads":[{"type":"SIMPLE","values":[1]}]}]
            }),
        )
        .await;
    }
    for i in 0..3 {
        h.post(
            "/events",
            BL,
            json!({
                "programID": program_id, "eventName": format!("future-{i}"),
                "intervalPeriod": {"start":"2026-02-12T00:00:00Z","duration":"PT1H"},
                "intervals": [{"id":0,"payloads":[{"type":"SIMPLE","values":[1]}]}]
            }),
        )
        .await;
    }

    // First page of active events. There are 4 active in total (seed + 3).
    let (_, page1) = h.get("/events?active=true&skip=0&limit=50", Some(BL)).await;
    let n1 = page1.as_array().unwrap().len();
    assert_eq!(
        n1, 4,
        "all four active events belong on the first page; filtering after pagination would \
         have left it short and a client stops on a short page"
    );
}

#[tokio::test]
async fn a_partly_granted_request_still_fills_the_first_page() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    // 60 events for group2 only, which ven-a may not see.
    for i in 0..60 {
        h.post(
            "/events",
            BL,
            json!({
                "programID": program_id, "eventName": format!("theirs-{i}"), "targets": ["group2"],
                "intervalPeriod": {"start":"2026-02-11T12:00:00Z","duration":"PT15M"},
                "intervals": [{"id":0,"payloads":[{"type":"SIMPLE","values":[1]}]}]
            }),
        )
        .await;
    }
    for i in 0..3 {
        h.post(
            "/events",
            BL,
            json!({
                "programID": program_id, "eventName": format!("mine-{i}"), "targets": ["group1"],
                "intervalPeriod": {"start":"2026-02-11T12:00:00Z","duration":"PT15M"},
                "intervals": [{"id":0,"payloads":[{"type":"SIMPLE","values":[1]}]}]
            }),
        )
        .await;
    }

    // ven-a asks for both targets; it is only in group1.
    let (_, page1) = h
        .get("/events?targets=group1,group2&skip=0&limit=50", Some(VEN_A))
        .await;
    let n1 = page1.as_array().unwrap().len();
    assert_eq!(
        n1, 4,
        "ven-a is entitled to one of the two requested targets and has four matching events; \
         filtering after pagination returned only one of them"
    );
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

/// A body labelled with a media type this endpoint cannot read is refused before it is parsed.
///
/// The failure this replaces was silent in the worst direction: `curl -d '{…}'` labels its body
/// `application/x-www-form-urlencoded`, the VTN parsed it as JSON anyway, and a client whose
/// serialiser was misconfigured had no way to find out.
#[tokio::test]
async fn a_body_labelled_with_a_foreign_media_type_is_refused() {
    let h = Harness::new();
    for media_type in [
        "text/plain",
        "application/x-www-form-urlencoded",
        "application/xml",
    ] {
        let response = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/openadr3/1.1.0/programs")
                    .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                    .header(header::CONTENT_TYPE, media_type)
                    .body(Body::from(r#"{"programName":"p"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{media_type} must be refused"
        );
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json"),
        );
    }
}

/// JSON, however it is spelled — and a body that claims nothing is still read.
#[tokio::test]
async fn every_json_spelling_is_accepted_and_so_is_silence() {
    let h = Harness::new();
    for (n, media_type) in [
        Some("application/json"),
        Some("application/json; charset=utf-8"),
        Some("application/openadr3+json"),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/openadr3/1.1.0/programs")
            .header(header::AUTHORIZATION, format!("Bearer {BL}"));
        if let Some(media_type) = media_type {
            req = req.header(header::CONTENT_TYPE, media_type);
        }
        let response = h
            .router
            .clone()
            .oneshot(
                req.body(Body::from(format!(r#"{{"programName":"p{n}"}}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED, "{media_type:?}");
    }
}

/// Every read says how it may be cached, because the body is a function of who asked.
#[tokio::test]
async fn reads_are_marked_private_and_revalidated() {
    let h = Harness::new();
    h.seed().await;

    let (status, _, headers) = h.send(Method::GET, "/programs", Some(BL), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CACHE_CONTROL).unwrap(),
        "private, no-cache"
    );
    // A shared cache that stored it anyway must not hand it to a different identity.
    assert!(
        headers
            .get_all(header::VARY)
            .iter()
            .any(|v| v.to_str().unwrap().eq_ignore_ascii_case("authorization"))
    );

    // The 304 carries the same instruction: a validator without a caching policy is a client
    // guessing at the policy.
    let etag = headers.get(header::ETAG).unwrap().clone();
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openadr3/1.1.0/programs")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "private, no-cache"
    );
}

/// Every path the served OpenAPI document describes is a path this VTN actually routes.
///
/// The document is a claim about the API, and a claim nothing checks is the shape half the defects
/// in this repository have had. `cargo xtask check-paths` guards the other direction — the
/// Alliance's document against the router — and needs the fetched mirror; this one needs nothing
/// and runs in every build, because the document a *client* fetches is the one served here.
#[tokio::test]
async fn the_openapi_document_describes_only_endpoints_that_exist() {
    let h = Harness::new();
    let (program, event) = h.seed().await;

    let document = openadr::vtn::openapi::document(&h.vtn.state().config);
    let paths = document["paths"].as_object().expect("paths is an object");
    assert!(!paths.is_empty());

    let mut checked = 0;
    for (template, operations) in paths {
        // A concrete instance of the template. Existing ids where the seed made one, so a `404`
        // in the answer means "not routed" rather than "no such object".
        let path = template
            .replace("{programID}", &program)
            .replace("{eventID}", &event)
            .replace("{reportID}", "rpt-does-not-exist")
            .replace("{subscriptionID}", "sub-does-not-exist")
            .replace("{venID}", "ven-does-not-exist")
            .replace("{resourceID}", "res-does-not-exist");
        assert!(
            !path.contains('{'),
            "{template} has a path parameter this test does not know how to fill"
        );

        for method in operations
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
            .filter(|k| ["get", "post", "put", "delete"].contains(&k.as_str()))
        {
            let method = Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
            let body = matches!(method, Method::POST | Method::PUT).then(|| json!({}));
            let (status, _, _) = h.send(method.clone(), &path, Some(BL), body).await;
            assert!(
                status != StatusCode::METHOD_NOT_ALLOWED,
                "the document describes {method} {template}, which this VTN does not route"
            );
            // A 404 with a `no-such-route` problem is the router saying the path is unknown; a 404
            // naming an object is the handler saying the object is not there, which is routed.
            if status == StatusCode::NOT_FOUND {
                let (_, problem, _) = h.send(method.clone(), &path, Some(BL), None).await;
                assert_ne!(
                    problem["type"], "https://hupe1980.github.io/openadr/problems/no-such-route",
                    "the document describes {method} {template}, which this VTN does not route"
                );
            }
            checked += 1;
        }
    }
    assert!(checked >= 30, "only {checked} operations were checked");
}

/// Every error is a `problem`, including the ones no handler produced.
///
/// `413` came from a `tower-http` layer outside the middleware that writes problem bodies, so it
/// went out as the eleven ASCII bytes `length limit exceeded` while three documents said the VTN
/// answered a problem on every 4xx `[D-104]`.
#[tokio::test]
async fn an_error_a_layer_produced_is_still_a_problem_body() {
    let h = Harness::new();
    let huge = "x".repeat(9 * 1024 * 1024);
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/openadr3/1.1.0/programs")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(huge))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/problem+json"),
    );
    let request_id = response
        .headers()
        .get("x-request-id")
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let problem: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(problem["status"], 413);
    assert_eq!(
        problem["type"],
        "https://hupe1980.github.io/openadr/problems/payload-too-large"
    );
    // The same traceability every other error has: without it the one error an operator cannot
    // reproduce is the one they cannot look up either.
    assert_eq!(problem["instance"].as_str().map(str::to_string), request_id);
}

/// RFC 6749 §5.1: a response carrying a token says `Cache-Control: no-store`.
#[tokio::test]
async fn a_token_response_is_never_stored() {
    let h = Harness::new();
    // This harness delegates token issuance, so the endpoint answers 501 — which is still a
    // response *from the token endpoint*, and the header is a property of the endpoint rather than
    // of the happy path. `tests/jwt_auth.rs` covers a VTN that issues.
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/openadr3/1.1.0/auth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=client_credentials&client_id=x&client_secret=y",
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
}

#[tokio::test]
async fn an_oversized_body_is_refused_rather_than_buffered() {
    let h = Harness::new();
    // Well past the 8 MiB default; the point is that it is refused, not that it is parsed.
    let huge = "x".repeat(9 * 1024 * 1024);
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/openadr3/1.1.0/programs")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(huge))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn responses_are_compressed_when_the_client_asks() {
    let h = Harness::new();
    h.seed().await;

    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openadr3/1.1.0/events")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_ENCODING)
            .map(|v| v.to_str().unwrap()),
        Some("gzip"),
        "the specification encourages gzip for bandwidth-constrained links"
    );
}

#[tokio::test]
async fn a_client_that_does_not_ask_gets_plain_json() {
    let h = Harness::new();
    h.seed().await;
    let (_, _, headers) = h.send(Method::GET, "/events", Some(BL), None).await;
    assert!(headers.get(header::CONTENT_ENCODING).is_none());
}

// ---------------------------------------------------------------------------
// The broker's authorization callbacks
// ---------------------------------------------------------------------------

/// A VTN with a broker binding, a topic prefix, and one business-logic client named to the ACL.
async fn broker_harness() -> (Router, String) {
    let storage = MemoryStorage::shared();
    let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
        .with_business_logic(BL, ClientId::new("bl").unwrap())
        .with_ven(VEN_A, ClientId::new("client-a").unwrap())
        .with_ven(VEN_B, ClientId::new("client-b").unwrap());
    let vtn = Vtn::builder()
        .storage(storage)
        .authenticator(Arc::new(auth))
        .clock(Arc::new(FixedClock::new(now())))
        .config(VtnConfig {
            base_path: "/openadr3/1.1.0".into(),
            mqtt_topic_prefix: "openadr3".into(),
            mqtt_callback_secret: Some(
                openadr::vtn::api::broker::CallbackSecret::new(CALLBACK_SECRET).unwrap(),
            ),
            ..Default::default()
        })
        .mqtt(openadr::model::MqttNotifierBinding {
            upstream_supported: false,
            uris: vec!["mqtts://broker.test:8883".into()],
            serialization: openadr::model::Serialization::Json,
            authentication: openadr::model::MqttAuthentication::Oauth2BearerToken {
                username: "{clientID}".into(),
            },
        })
        .mqtt_business_logic_clients([ClientId::new("bl").unwrap()])
        .mqtt_publisher_client(ClientId::new("bl").unwrap())
        .build();
    let router = vtn.router();

    // One VEN object per client, so the ACL has something to resolve.
    for (client, name) in [("client-a", "ven-a"), ("client-b", "ven-b")] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/openadr3/1.1.0/vens")
                    .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "clientID": client,
                            "venName": name,
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
    }

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/openadr3/1.1.0/vens?venName=ven-a")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let vens: Value = serde_json::from_slice(&bytes).unwrap();
    let ven_a_id = vens[0]["id"].as_str().unwrap().to_string();
    (router, ven_a_id)
}

/// Call a broker callback, presenting `secret` as EMQX does.
async fn call(
    router: &Router,
    path: &str,
    secret: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(secret) = secret {
        request = request.header(header::AUTHORIZATION, format!("Bearer {secret}"));
    }
    let request = request.body(Body::from(body.to_string())).unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Ask as EMQX. A refusal has to arrive as a `200` "deny": EMQX reads any other status as "ignore"
/// and moves on to its next rule instead of honouring the decision.
async fn ask(router: &Router, path: &str, body: Value) -> Value {
    let (status, answer) = call(router, path, Some(CALLBACK_SECRET), body).await;
    assert_eq!(status, StatusCode::OK, "EMQX honours only a 200");
    answer
}

/// Ask as Mosquitto's plug-in, whose default is to read the status alone.
async fn ask_mosquitto(router: &Router, path: &str, body: Value) -> bool {
    let (status, answer) = call(router, path, Some(CALLBACK_SECRET), body).await;
    assert_eq!(answer["ok"], status.is_success(), "{answer}");
    assert!(
        status.is_success() || status == StatusCode::FORBIDDEN,
        "{status}"
    );
    status.is_success()
}

#[tokio::test]
async fn a_caller_that_is_not_the_broker_learns_nothing() {
    let (router, ven_a_id) = broker_harness().await;
    let ask = |secret: Option<&'static str>, user: &str, topic: String| {
        let body = json!({ "username": user, "action": "subscribe", "topic": topic });
        let router = router.clone();
        async move { call(&router, "/internal/mqtt/acl", secret, body).await }
    };
    let own = format!("openadr3/events/vens/{ven_a_id}/create");
    let refusal = ask(Some(CALLBACK_SECRET), "client-b", own.clone()).await;
    assert_eq!(refusal, (StatusCode::OK, json!({ "result": "deny" })));

    // The right answer without the secret, or with a wrong one, is that same refusal: so are a VEN
    // that exists for somebody else and one that does not exist.
    for (secret, user, topic) in [
        (None, "client-a", own.clone()),
        (Some("not-the-secret-at-all"), "client-a", own.clone()),
        (None, "bl", "openadr3/events/create".into()),
        (
            Some(CALLBACK_SECRET),
            "client-b",
            "openadr3/events/vens/no-such-ven/create".into(),
        ),
    ] {
        assert_eq!(ask(secret, user, topic.clone()).await, refusal, "{topic}");
    }
}

#[tokio::test]
async fn the_callbacks_are_at_the_root_and_only_with_a_secret() {
    let (router, _) = broker_harness().await;
    let body = json!({ "username": "client-a", "password": VEN_A });
    for name in ["mqtt", "mosquitto"] {
        let path = format!("/internal/{name}/auth");
        let (status, _) = call(&router, &path, Some(CALLBACK_SECRET), body.clone()).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let nested = format!("/openadr3/1.1.0{path}");
        let (status, _) = call(&router, &nested, Some(CALLBACK_SECRET), body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{nested}");
        // A VTN that was given no secret serves none.
        let (status, _) = call(&Harness::new().router, &path, None, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn mosquitto_is_answered_in_its_own_terms() {
    let (router, ven_a_id) = broker_harness().await;
    let auth = "/internal/mosquitto/auth";
    let ask_auth = |password: &'static str| {
        let body = json!({ "username": "client-a", "password": password, "clientid": "c" });
        let router = router.clone();
        async move { ask_mosquitto(&router, auth, body).await }
    };
    assert!(ask_auth(VEN_A).await);
    assert!(!ask_auth("not-a-token").await);

    let own = format!("openadr3/events/vens/{ven_a_id}/create");
    let upload = format!("openadr3/upload/reports/{ven_a_id}");
    // 1 deliver, 2 publish, 3 both, 4 subscribe.
    for (user, topic, acc, allowed) in [
        ("client-a", own.as_str(), 4, true),
        ("client-a", &own, 1, true),
        ("client-a", &own, 2, false),
        ("client-a", &own, 3, false),
        ("client-b", &own, 4, false),
        ("client-b", &own, 1, false),
        ("client-a", "openadr3/events/create", 4, false),
        ("bl", "openadr3/events/create", 1, true),
        ("bl", &own, 2, true),
        ("bl", &own, 3, true),
        // This VTN takes no uploads.
        ("client-a", &upload, 2, false),
        ("client-a", &own, 0, false),
        ("client-a", &own, 9, false),
    ] {
        let body = json!({ "username": user, "clientid": "c", "topic": topic, "acc": acc });
        assert_eq!(
            ask_mosquitto(&router, "/internal/mosquitto/acl", body).await,
            allowed,
            "{user} acc {acc} on {topic}"
        );
    }
}

#[tokio::test]
async fn the_broker_authenticates_a_client_against_its_openadr_credential() {
    let (router, _) = broker_harness().await;
    let auth = "/internal/mqtt/auth";

    let ok = ask(
        &router,
        auth,
        json!({ "username": "client-a", "password": VEN_A, "clientid": "mqtt-1" }),
    )
    .await;
    assert_eq!(ok["result"], "allow");

    // A bad token is a bad token on both surfaces.
    let bad = ask(
        &router,
        auth,
        json!({ "username": "client-a", "password": "not-a-token" }),
    )
    .await;
    assert_eq!(bad["result"], "deny");

    // The username has to be the identity the token proved, because the ACL endpoint has nothing
    // else to go on: letting them differ lets a VEN choose which VEN it is.
    let impersonation = ask(
        &router,
        auth,
        json!({ "username": "client-b", "password": VEN_A }),
    )
    .await;
    assert_eq!(impersonation["result"], "deny");
}

#[tokio::test]
// `[Def §Targeted Objects]`: "A VTN MUST prevent a VEN from subscribing to topics that would expose
// objects the VEN is not authorized to access." This is the callback the broker asks; `tests/broker.rs`
// asserts the same rule with a real broker actually enforcing it.
async fn a_ven_may_subscribe_only_to_its_own_topics() {
    // The specification's one MUST for messaging notifiers: a VTN must prevent a VEN subscribing to
    // topics that would expose objects it is not authorized to see. Per-VEN topics are only privacy
    // if the broker refuses the other VEN's.
    let (router, ven_a_id) = broker_harness().await;
    let acl = "/internal/mqtt/acl";

    let mine = ask(
        &router,
        acl,
        json!({
            "username": "client-a",
            "action": "subscribe",
            "topic": format!("openadr3/events/vens/{ven_a_id}/create"),
        }),
    )
    .await;
    assert_eq!(mine["result"], "allow", "{mine}");

    let theirs = ask(
        &router,
        acl,
        json!({
            "username": "client-b",
            "action": "subscribe",
            "topic": format!("openadr3/events/vens/{ven_a_id}/create"),
        }),
    )
    .await;
    assert_eq!(
        theirs["result"], "deny",
        "client-b must not read client-a's dispatch: {theirs}"
    );

    // The subscription that would defeat the design in one line.
    let wildcard = ask(
        &router,
        acl,
        json!({
            "username": "client-a",
            "action": "subscribe",
            "topic": "openadr3/events/vens/+/create",
        }),
    )
    .await;
    assert_eq!(wildcard["result"], "deny", "{wildcard}");

    // Publishing is the VTN's alone; a client that could publish could forge a dispatch.
    let publish = ask(
        &router,
        acl,
        json!({
            "username": "client-a",
            "action": "publish",
            "topic": format!("openadr3/events/vens/{ven_a_id}/create"),
        }),
    )
    .await;
    assert_eq!(publish["result"], "deny", "{publish}");
}

#[tokio::test]
async fn collection_topics_need_a_named_business_logic_client() {
    let (router, _) = broker_harness().await;
    let acl = "/internal/mqtt/acl";

    let bl = ask(
        &router,
        acl,
        json!({ "username": "bl", "action": "subscribe", "topic": "openadr3/events/create" }),
    )
    .await;
    assert_eq!(bl["result"], "allow", "{bl}");

    // Every VEN's own topics too, which `GET /notifiers/mqtt/topics/vens/{venID}/…` hands it — and
    // nothing of another deployment on the same broker.
    for (topic, expected) in [
        ("openadr3/events/vens/some-ven/create", "allow"),
        ("someone-elses-vtn/events/create", "deny"),
        ("#", "deny"),
    ] {
        let body = json!({ "username": "bl", "action": "subscribe", "topic": topic });
        assert_eq!(ask(&router, acl, body).await["result"], expected, "{topic}");
    }

    let ven = ask(
        &router,
        acl,
        json!({ "username": "client-a", "action": "subscribe", "topic": "openadr3/events/create" }),
    )
    .await;
    assert_eq!(
        ven["result"], "deny",
        "a collection topic carries every object's full target set: {ven}"
    );
}

#[tokio::test]
// `[Def §Object Deletion]`: "A VTN SHALL notify clients of delete operations as it would if each
// delete operation were performed by a client."
async fn a_cascade_reaches_a_subscriber_watching_only_the_cascaded_type() {
    // The fan-out snapshot is narrowed to the subscriptions that could match, which is a query
    // filter on the object type. Deleting a programme announces its events, its reports and its
    // programme-scoped subscriptions as well as itself, so narrowing to PROGRAM alone would leave
    // out precisely the subscribers those announcements exist for — and nothing would say so.
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    let (status, body) = h
        .post(
            "/subscriptions",
            VEN_A,
            json!({
                "clientName": "client-a",
                "objectOperations": [{
                    "objects": ["EVENT"],
                    "operations": ["DELETE"],
                    "callbackUrl": "https://a.example.com/hook"
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, _, _) = h
        .send(
            Method::DELETE,
            &format!("/programs/{program_id}"),
            Some(BL),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    let delivered = h.delivered().await;
    assert!(
        delivered.iter().any(|d| {
            d.notification.object.object_type() == openadr::model::ObjectType::Event
                && d.notification.operation == openadr::model::Operation::Delete
        }),
        "the cascaded event deletion never reached the subscriber watching for it: {:?}",
        delivered
            .iter()
            .map(|d| (
                d.notification.object.object_type(),
                d.notification.operation
            ))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn abandoned_notifications_are_listable_and_revivable() {
    // The other half of the loop `GET /health` starts. A `dead` count is something to alert on;
    // acting on it needs the row, and re-arming it after the receiver is fixed needs an endpoint.
    let h = Harness::new();
    let (program_id, _) = h.seed().await;
    let program_id: openadr::model::ObjectId = program_id.parse().unwrap();

    // The router is mounted at the root, and so are the operational endpoints.
    let list = |token: &'static str| {
        let router = h.router.clone();
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .uri("/admin/outbox")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    // Nothing has been abandoned yet, and a VEN may not look either way.
    let (status, body) = list(BL).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_array().unwrap().len(), 0);
    let (status, _) = list(VEN_A).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a dead letter names a subscriber's callback URL"
    );

    // Abandon one by hand: the storage layer is where the dispatcher would have put it.
    let delivery = openadr::vtn::notify::Delivery {
        subscription_id: None,
        route: openadr::vtn::notify::Route::Webhook {
            callback_url: "https://gone.example.com/hook".into(),
            bearer_token: None,
        },
        notification: openadr::model::Notification::new(
            openadr::model::Operation::Create,
            openadr::model::notification::AnyObject::Program(
                h.storage.get_program(&program_id).await.unwrap(),
            ),
        ),
    };
    h.storage.enqueue(vec![delivery], now()).await.unwrap();
    let claimed = h
        .storage
        .claim_due(&openadr::vtn::store::Claim {
            channel: openadr::vtn::notify::Channel::Webhook,
            now: now(),
            lease: std::time::Duration::from_secs(30),
            owner: "test",
            limit: 1,
            per_client: 1,
            sockets: None,
        })
        .await
        .unwrap();
    h.storage
        .record_failure(
            claimed[0].id,
            "test",
            &openadr::vtn::notify::DeliveryFailure::permanent("410 Gone"),
            now(),
            &openadr::vtn::store::RetryPolicy::default(),
        )
        .await
        .unwrap();

    let (_, body) = list(BL).await;
    let entries = body.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["destination"], "https://gone.example.com/hook");
    assert_eq!(entries[0]["lastError"], "410 Gone");
    assert_eq!(entries[0]["objectType"], "PROGRAM");

    // Fixed the receiver: put it back in the queue.
    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/admin/outbox/retry")
                .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let revived: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(revived["revived"], 1);

    let (_, body) = list(BL).await;
    assert_eq!(body.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn metrics_label_by_matched_route_not_by_request_uri() {
    // A series per event id is an unbounded label set, which turns the endpoint installed to detect
    // a memory leak into one. The matched path is the only bounded thing to key on.
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    h.get(&format!("/events/{event_id}"), Some(BL)).await;
    h.get("/events/does-not-exist", Some(BL)).await;

    let response = h
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body = String::from_utf8(bytes.to_vec()).unwrap();

    assert!(
        body.contains("route=\"/openadr3/1.1.0/events/{id}\""),
        "{body}"
    );
    assert!(
        !body.contains(&event_id),
        "an id reached a label, so the series count grows with the data: {body}"
    );
    assert!(body.contains("status=\"200\""));
    assert!(body.contains("status=\"404\""));
    assert!(body.contains("openadr_outbox_pending"));
}

#[tokio::test]
async fn a_vtn_with_no_webhook_transport_says_so_and_refuses_a_subscription() {
    // A subscription is a standing request for notifications, and OpenADR has no way to tell a
    // subscriber that one will never be delivered — it would simply wait. So the VTN says so twice:
    // ahead of time in `GET /notifiers`, and at the only moment the subscriber is listening.
    let storage = MemoryStorage::shared();
    let auth = StaticTokenAuth::new("http://vtn.test/auth/token")
        .with_business_logic(BL, ClientId::new("bl").unwrap())
        .with_ven(VEN_A, ClientId::new("client-a").unwrap());
    // No `.notifier(…)`: the default is an empty set of transports.
    let vtn = Vtn::builder()
        .storage(storage)
        .authenticator(Arc::new(auth))
        .clock(Arc::new(FixedClock::new(now())))
        .config(VtnConfig {
            base_path: "/openadr3/1.1.0".into(),
            ..Default::default()
        })
        .build();
    let router = vtn.router();

    let call = |method: Method, path: &'static str, body: Option<Value>| {
        let router = router.clone();
        async move {
            let mut builder = Request::builder()
                .method(method)
                .uri(format!("/openadr3/1.1.0{path}"))
                .header(header::AUTHORIZATION, format!("Bearer {VEN_A}"));
            let request = match body {
                Some(b) => {
                    builder = builder.header(header::CONTENT_TYPE, "application/json");
                    builder
                        .body(Body::from(serde_json::to_vec(&b).unwrap()))
                        .unwrap()
                }
                None => builder.body(Body::empty()).unwrap(),
            };
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null),
            )
        }
    };

    let (status, body) = call(Method::GET, "/notifiers", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["WEBHOOK"], false,
        "reporting true here costs a subscriber real notifications: {body}"
    );

    let (status, body) = call(
        Method::POST,
        "/subscriptions",
        Some(json!({
            "clientName": "client-a",
            "objectOperations": [{
                "objects": ["EVENT"],
                "operations": ["CREATE"],
                "callbackUrl": "https://a.example.com/hook"
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{body}");
    assert!(
        body["detail"].as_str().unwrap().contains("webhook"),
        "{body}"
    );
}

// ---------------------------------------------------------------------------
// Payload and attribute typing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_strict_vtn_refuses_a_bad_payload_on_update_as_well_as_on_create() {
    // `POST /reports` checked its payloads and `PUT /reports/{id}` did not, so the policy had a way
    // round it: file an empty report, then replace it with the values the policy refuses.
    let h = Harness::strict();
    let (program, event) = h.seed().await;
    let _ = program;

    let good = json!({
        "eventID": event,
        "clientName": "ven-a",
        "resources": [{
            "resourceName": "meter",
            "intervals": [{ "id": 0, "payloads": [{ "type": "USAGE", "values": [1.5] }] }]
        }]
    });
    let (status, report) = h.post("/reports", VEN_A, good).await;
    assert_eq!(status, StatusCode::CREATED, "{report}");
    let id = report["id"].as_str().unwrap().to_string();

    // `USAGE` is a number. A string is not one, in either direction.
    let bad = json!({
        "eventID": event,
        "clientName": "ven-a",
        "resources": [{
            "resourceName": "meter",
            "intervals": [{ "id": 0, "payloads": [{ "type": "USAGE", "values": ["lots"] }] }]
        }]
    });
    let (status, body) = h.post("/reports", VEN_A, bad.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let (status, body) = h.put(&format!("/reports/{id}"), VEN_A, bad).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a PUT slipped past the payload policy: {body}"
    );
}

#[tokio::test]
async fn programme_and_resource_attributes_are_checked_against_their_own_enumerations() {
    // `program-attributes.schema.yaml` and `ven-resource-attributes.schema.yaml` are two of the six
    // enumeration files `spec-sync` fetches, and for a long time nothing read either — so every
    // attribute was an unvalidated free string and `RETAILER_NAME` in an event interval was as
    // acceptable as `LOCATION` carrying one coordinate.
    let h = Harness::strict();

    let (status, body) = h
        .post(
            "/programs",
            BL,
            json!({
                "programName": "tou",
                "attributes": [
                    { "type": "RETAILER_NAME", "values": ["Acme Energy"] },
                    { "type": "BINDING_EVENTS", "values": [true] }
                ]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let program = body["id"].as_str().unwrap().to_string();

    // `BINDING_EVENTS` is a boolean.
    let (status, body) = h
        .post(
            "/programs",
            BL,
            json!({
                "programName": "wrong",
                "attributes": [{ "type": "BINDING_EVENTS", "values": ["yes"] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // And a *report* payload type is not a programme attribute, however well formed.
    let (status, body) = h
        .put(
            &format!("/programs/{program}"),
            BL,
            json!({
                "programName": "tou",
                "attributes": [{ "type": "USAGE", "values": [1] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // A VEN's own attributes are the other enumeration: two coordinates, both in range.
    let (status, body) = h
        .post(
            "/vens",
            BL,
            json!({
                "clientID": "client-a",
                "venName": "ven-a",
                "attributes": [{ "type": "LOCATION", "values": [4.9, 52.4] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = h
        .post(
            "/vens",
            BL,
            json!({
                "clientID": "client-b",
                "venName": "ven-b",
                "attributes": [{ "type": "LOCATION", "values": [999] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn a_resource_body_naming_the_wrong_client_is_refused_not_ignored() {
    // 1.1.0's `resourceRequest` has no `clientID` member: `venID` already determines the owner, and
    // the VTN writes `clientID` from that ven `[CL API-02]`. Accepting it and never looking at it is the D-045 shape: the
    // caller believes it said something.
    let h = Harness::new();
    h.seed().await;
    let (status, vens) = h.get("/vens?venName=ven-a", Some(BL)).await;
    assert_eq!(status, StatusCode::OK);
    let ven_a = vens[0]["id"].as_str().unwrap().to_string();

    let (status, body) = h
        .post(
            "/resources",
            BL,
            json!({
                "resourceName": "meter",
                "venID": ven_a,
                "clientID": "client-a"
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, body) = h
        .post(
            "/resources",
            BL,
            json!({
                "resourceName": "other-meter",
                "venID": ven_a,
                "clientID": "client-b"
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a clientID naming another client was accepted: {body}"
    );
}

#[tokio::test]
async fn a_resource_for_a_ven_that_does_not_exist_is_the_clients_mistake() {
    let h = Harness::new();
    h.seed().await;
    let body = json!({ "resourceName": "meter", "venID": "nowhere" });
    let (status, body) = h.post("/resources", BL, body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// PostgreSQL has no text with U+0000 in it: refused before any backend sees it, by all alike.
#[tokio::test]
async fn a_nul_is_refused_and_an_escaped_backslash_is_not_one() {
    let h = Harness::new();
    let (status, body) = h
        .post("/programs", BL, json!({ "programName": "a\0b" }))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = h.get("/vens?venName=a%00b", Some(BL)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = h
        .post("/programs", BL, json!({ "programName": "a\\u0000b" }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn a_business_logic_subscriber_hears_about_a_targeted_event() {
    // Business logic reads every object whatever its targets [Def §Object Privacy], and a
    // subscription is a standing read. A utility's own integration subscribing to its own events is
    // the ordinary webhook deployment, and a targeted event is the ordinary event.
    let h = Harness::new();
    let (program_id, _) = h.seed().await;

    let (status, body) = h
        .post(
            "/subscriptions",
            BL,
            json!({
                "clientName": "utility-backend",
                "objectOperations": [{
                    "objects": ["EVENT"],
                    "operations": ["CREATE"],
                    "callbackUrl": "https://backend.example.com/hook",
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    h.notifier.clear();

    let (status, _) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "eventName": "targeted",
                "targets": ["group1", "group2"],
                "intervalPeriod": { "start": "2026-02-11T13:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": [{"type": "SIMPLE", "values": [1]}] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    let delivered = h.delivered().await;
    assert_eq!(
        delivered.len(),
        1,
        "business logic was not told about an event it can read"
    );
    let mut targets = delivered[0]
        .notification
        .object
        .targeting()
        .targets
        .to_vec();
    targets.sort();
    assert_eq!(
        targets,
        vec!["group1".parse().unwrap(), "group2".parse().unwrap()],
        "business logic saw a narrowed target set; target hiding is a VEN's rule"
    );
}

#[tokio::test]
async fn the_subscriber_health_view_is_business_logics() {
    // A row names a subscription id and the error that subscriber's endpoint returned. Both are a
    // subscriber's business and nobody else's, so the view carries the same scope as the
    // dead-letter listing beside it.
    let h = Harness::new();

    use axum::http::{Method, Request};
    use tower::ServiceExt;
    let probe = |token: &'static str| {
        let router = h.router.clone();
        async move {
            let response = router
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/admin/subscribers")
                        .header(header::AUTHORIZATION, format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            response.status()
        }
    };
    assert_eq!(probe(BL).await, StatusCode::OK);
    assert_eq!(
        probe(VEN_A).await,
        StatusCode::FORBIDDEN,
        "a VEN could read which subscribers are failing, and what their endpoints answered"
    );
}

#[tokio::test]
async fn only_the_vtns_own_publisher_may_publish() {
    // A client that could publish could forge a dispatch instruction, which is the worst thing the
    // broker callbacks can be talked into. But a broker that authenticates through
    // `/internal/mqtt/auth` authenticates the VTN too — the fan-out is a client of its own broker —
    // so a blanket refusal locks the VTN out and it reconnects for ever against `NotAuthorized`.
    // Found by running a real EMQX against a real VTN, which is the only way it could have been.
    let (router, ven_a_id) = broker_harness().await;
    let acl = "/internal/mqtt/acl";

    // The configured publisher, under this VTN's own prefix.
    let vtn = ask(
        &router,
        acl,
        json!({
            "username": "bl",
            "action": "publish",
            "topic": format!("openadr3/events/vens/{ven_a_id}/create"),
        }),
    )
    .await;
    assert_eq!(vtn["result"], "allow", "{vtn}");

    // The same identity, on a shared broker, reaching for another deployment's topics.
    let elsewhere = ask(
        &router,
        acl,
        json!({
            "username": "bl",
            "action": "publish",
            "topic": "someone-elses-vtn/events/vens/ven-1/create",
        }),
    )
    .await;
    assert_eq!(elsewhere["result"], "deny", "{elsewhere}");

    // And a VEN, on the topic it is entitled to *read*.
    let ven = ask(
        &router,
        acl,
        json!({
            "username": "client-a",
            "action": "publish",
            "topic": format!("openadr3/events/vens/{ven_a_id}/create"),
        }),
    )
    .await;
    assert_eq!(
        ven["result"], "deny",
        "a VEN could publish a forged dispatch instruction to its own topic: {ven}"
    );
}

#[tokio::test]
async fn without_a_configured_publisher_nothing_may_publish() {
    // The default. A broker that authenticates the VTN by its own user database or by mutual TLS
    // never asks this endpoint about the VTN, and the blanket refusal is right there.
    let storage = MemoryStorage::shared();
    let vtn = Vtn::builder()
        .storage(storage)
        .authenticator(Arc::new(
            StaticTokenAuth::new("http://vtn.test/auth/token")
                .with_business_logic(BL, ClientId::new("bl").unwrap()),
        ))
        .config(VtnConfig {
            base_path: "/openadr3/1.1.0".into(),
            mqtt_topic_prefix: "openadr3".into(),
            mqtt_callback_secret: Some(
                openadr::vtn::api::broker::CallbackSecret::new(CALLBACK_SECRET).unwrap(),
            ),
            ..Default::default()
        })
        .mqtt(openadr::model::MqttNotifierBinding {
            upstream_supported: false,
            uris: vec!["mqtts://broker.test:8883".into()],
            serialization: openadr::model::Serialization::Json,
            authentication: openadr::model::MqttAuthentication::Anonymous,
        })
        .build();

    let refused = ask(
        &vtn.router(),
        "/internal/mqtt/acl",
        json!({ "username": "bl", "action": "publish", "topic": "openadr3/events/create" }),
    )
    .await;
    assert_eq!(refused["result"], "deny", "{refused}");
}

/// `/_inspect` exists only when asked for, and every file of it forbids inline script, foreign
/// origins and framing (inspector/SR-001).
#[tokio::test]
async fn the_inspector_is_served_only_when_enabled_and_always_locked_down() {
    for enabled in [false, true] {
        let router = Vtn::builder()
            .storage(MemoryStorage::shared())
            .authenticator(Arc::new(StaticTokenAuth::new("http://vtn.test/auth/token")))
            .config(VtnConfig {
                inspector: enabled,
                ..Default::default()
            })
            .build()
            .router();
        for path in ["/_inspect", "/_inspect/app.js", "/_inspect/style.css"] {
            let response = router
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            if !enabled {
                assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
                continue;
            }
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap();
            for directive in [
                "default-src 'none'",
                "script-src 'self'",
                "frame-ancestors 'none'",
            ] {
                assert!(csp.contains(directive), "{path}: {csp}");
            }
            assert_eq!(
                response.headers()[header::X_CONTENT_TYPE_OPTIONS],
                "nosniff"
            );
        }
    }
}

/// spec-v110-optional/SR-009, `[CL API-17]` with `[UG §payloadLabel]`: a payload typed with a label
/// is held to the rules of the type its descriptor names. Reading the label as a private type let a
/// malformed curve through.
#[tokio::test]
async fn a_labelled_payload_is_checked_as_its_type() {
    let h = Harness::strict();
    let (program, _) = h.seed().await;
    let event = |values: Value| {
        json!({
            "programID": program,
            "payloadDescriptors": [{ "payloadType": "CURVE", "payloadLabel": "volt-var",
                                     "curveUnits": { "xUnits": "VOLTS", "yUnits": "VAR" } }],
            "intervalPeriod": { "start": "2026-02-11T06:00:00Z", "duration": "PT1H" },
            "intervals": [{ "id": 0, "payloads": [{ "type": "volt-var", "values": values }] }]
        })
    };
    let (status, body) = h.post("/events", BL, event(json!([1, 2]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body.to_string().contains("volt-var (CURVE)"),
        "the refusal names the payload as sent and the type it stands for: {body}"
    );
    let (status, body) = h
        .post(
            "/events",
            BL,
            event(json!([{ "x": 220, "y": 10 }, { "x": 240, "y": -10 }])),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// A VEN files reports only against events it was sent. The refusal for an event it cannot see is
/// the refusal for one that does not exist, so `POST /reports` is no probe for other groups' events.
/// The MQTT upload ingest files through the same function (FR-002).
#[tokio::test]
async fn a_ven_cannot_report_on_an_event_it_cannot_see() {
    let h = Harness::new();
    let (program, _) = h.seed().await;
    let (status, theirs) = h
        .post(
            "/events",
            BL,
            json!({ "programID": program, "eventName": "group2-only", "targets": ["group2"] }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{theirs}");
    let report = |event: &str| json!({ "eventID": event, "clientName": "ven-a", "resources": [] });

    let (hidden, hidden_body) = h
        .post("/reports", VEN_A, report(theirs["id"].as_str().unwrap()))
        .await;
    let (missing, missing_body) = h.post("/reports", VEN_A, report("no-such-event")).await;
    assert_eq!(hidden, StatusCode::BAD_REQUEST, "{hidden_body}");
    assert_eq!(missing, StatusCode::BAD_REQUEST, "{missing_body}");
    assert_eq!(hidden_body["type"], missing_body["type"]);
    assert_eq!(hidden_body["title"], missing_body["title"]);

    // venB, who is in group2, may.
    let (status, body) = h
        .post("/reports", VEN_B, report(theirs["id"].as_str().unwrap()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// WebSocket is off unless configured, and a VTN without it says so everywhere at once: the
/// discovery answer, the subscription write and the endpoint itself `[CL API-11]`.
#[tokio::test]
async fn a_vtn_without_websocket_says_so_and_refuses_websocket_subscriptions() {
    let h = Harness::new();
    let (status, body, _) = h.send(Method::GET, "/notifiers", Some(VEN_A), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(body["WEBSOCKET"], json!(true), "{body}");

    let (status, problem, _) = h
        .send(
            Method::POST,
            "/subscriptions",
            Some(VEN_A),
            Some(json!({ "clientName": "ven-a", "objectOperations": [
                { "objects": ["EVENT"], "operations": ["CREATE"], "mechanism": "WEBSOCKET" }
            ]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    assert!(
        problem["detail"]
            .as_str()
            .unwrap()
            .contains("WEBSOCKET: false"),
        "{problem}"
    );

    let (status, _, _) = h
        .send(Method::GET, "/notifiers/ws", Some(VEN_A), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// `[CL API-13]`: conditions a VEN cannot act on are refused when the event is written, on create
/// and on update alike, with the descriptor named. The User Guide's "Ad hoc Report" example lacks the
/// `readingType` 1.1.0 requires, so this is the refusal a copy of it meets.
#[tokio::test]
async fn report_conditions_without_a_reading_type_are_refused() {
    let h = Harness::new();
    let (program_id, event_id) = h.seed().await;
    let event = |reading: Option<&str>| {
        let mut descriptor = json!({
            "payloadType": "USAGE", "frequency": 0,
            "conditions": [{ "type": "DELTA_ABSOLUTE", "values": [2000] },
                           { "type": "DELTA_RELATIVE", "values": [0.2] }]
        });
        if let Some(r) = reading {
            descriptor["readingType"] = r.into();
        }
        json!({
            "programID": program_id, "eventName": "rbe",
            "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
            "intervals": [{ "id": 0, "payloads": [{ "type": "SIMPLE", "values": [1] }] }],
            "reportDescriptors": [descriptor]
        })
    };
    let (status, problem) = h.post("/events", BL, event(None)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{problem}");
    let detail = problem["detail"].as_str().unwrap();
    assert!(
        detail.contains("reportDescriptors[0]") && detail.contains("readingType"),
        "{detail}"
    );

    let (status, _, _) = h
        .send(
            Method::PUT,
            &format!("/events/{event_id}"),
            Some(BL),
            Some(event(None)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, body) = h.post("/events", BL, event(Some("DIRECT_READ"))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        body["reportDescriptors"][0]["conditions"][1]["values"][0],
        json!(0.2)
    );
}

// ---------------------------------------------------------------------------
// Wire fidelity: nothing written is moved, nothing read is dropped
// ---------------------------------------------------------------------------

/// Every RFC 3339 string in a body, wherever it is nested.
fn instants(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) if s.len() >= 20 && s.as_bytes()[10] == b'T' && s.ends_with('Z') => {
            out.push(s.clone());
        }
        Value::Array(items) => items.iter().for_each(|v| instants(v, out)),
        Value::Object(map) => map.values().for_each(|v| instants(v, out)),
        _ => {}
    }
}

#[tokio::test]
async fn a_vtn_on_a_sub_second_clock_serves_whole_seconds_everywhere() {
    // Before the VTN read its clock in whole seconds, the in-memory outbox kept the clock's
    // nanoseconds, and the dead-letter listing could not be written once the wire refused them.
    #[derive(Debug)]
    struct Gone;
    #[async_trait::async_trait]
    impl openadr::vtn::notify::Notifier for Gone {
        fn handles(&self, _: openadr::vtn::notify::Channel) -> bool {
            true
        }
        async fn deliver(
            &self,
            _: &openadr::vtn::notify::Delivery,
            _: u32,
        ) -> Result<(), openadr::vtn::notify::DeliveryFailure> {
            Err(openadr::vtn::notify::DeliveryFailure::permanent("410 Gone"))
        }
        fn name(&self) -> &'static str {
            "gone"
        }
    }

    let at = now()
        .checked_add(std::time::Duration::from_millis(750))
        .unwrap();
    let h = Harness::build(
        openadr::schema::Policy::default(),
        at,
        Arc::new(Gone),
        RecordingNotifier::shared(),
    );
    let (status, body) = h
        .post(
            "/subscriptions",
            BL,
            json!({
                "clientName": "bl",
                "objectOperations": [{
                    "objects": ["PROGRAM"],
                    "operations": ["CREATE"],
                    "callbackUrl": "https://hooks.example.com/openadr",
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, program) = h.post("/programs", BL, json!({ "programName": "p" })).await;
    assert_eq!(status, StatusCode::CREATED, "{program}");
    h.vtn.dispatcher().drain().await;

    let mut seen = Vec::new();
    instants(&program, &mut seen);
    for path in ["/admin/outbox", "/admin/subscribers"] {
        let response = h
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::AUTHORIZATION, format!("Bearer {BL}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(!body.as_array().unwrap().is_empty(), "{path}: {body}");
        instants(&body, &mut seen);
    }
    assert!(seen.len() >= 3, "{seen:?}");
    for instant in &seen {
        assert_eq!(instant, "2026-02-11T06:00:00Z", "{seen:?}");
    }
}

#[tokio::test]
async fn a_programme_in_the_3_0_shape_is_refused_with_the_1_1_0_name() {
    // 1.1.0 split `payloadDescriptors`. Ignoring the old key would store a programme without units,
    // whose prices no VEN could interpret.
    let h = Harness::new();
    let (status, body) = h
        .post(
            "/programs",
            BL,
            json!({
                "programName": "day-ahead",
                "payloadDescriptors": [{ "payloadType": "PRICE", "units": "KWH", "currency": "EUR" }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["type"].as_str().unwrap().ends_with("/bad-request"),
        "{body}"
    );
    let detail = body["detail"].as_str().unwrap();
    for needle in [
        "payloadDescriptors",
        "eventPayloadDescriptors",
        "reportPayloadDescriptors",
        "API-01",
    ] {
        assert!(detail.contains(needle), "{needle} missing from {detail}");
    }
    let (_, programs) = h.get("/programs", Some(BL)).await;
    assert_eq!(programs, json!([]), "a refused programme was stored");
}

// ---------------------------------------------------------------------------
// What a token, a body and an answer may say
// ---------------------------------------------------------------------------

/// Only `read_all` lifts object privacy: a token narrowed to writing events is not a way to read
/// every VEN's reports.
#[tokio::test]
async fn a_write_scope_does_not_read_other_clients_objects() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    let (_, report) = h
        .post(
            "/reports",
            VEN_A,
            json!({ "eventID": event_id, "clientName": "ven-a", "resources": [] }),
        )
        .await;
    let id = report["id"].as_str().unwrap();

    assert_eq!(h.get("/reports", Some(EVENTS_ONLY)).await.1, json!([]));
    assert_eq!(h.get("/vens", Some(EVENTS_ONLY)).await.1, json!([]));
    assert_eq!(h.get("/events", Some(EVENTS_ONLY)).await.1, json!([]));
    let (status, _) = h.get(&format!("/reports/{id}"), Some(EVENTS_ONLY)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // `read_all` does.
    let (_, reports) = h.get("/reports", Some(READ_ALL_ONLY)).await;
    assert_eq!(reports.as_array().unwrap().len(), 1);

    // A subscription is a standing read, so it hears no more than its creator could read.
    let (status, body) = h
        .post(
            "/subscriptions",
            EVENTS_ONLY,
            json!({
                "clientName": "publisher",
                "objectOperations": [{
                    "objects": ["REPORT"], "operations": ["CREATE"],
                    "callbackUrl": "https://bl.example/hook"
                }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    h.delivered().await;
    h.notifier.clear();
    h.post(
        "/reports",
        VEN_A,
        json!({ "eventID": event_id, "clientName": "again", "resources": [] }),
    )
    .await;
    assert!(h.delivered().await.is_empty());
}

/// `[Def §VEN Created Object Privacy]`: "If a VEN request body contains a non-null clientID … the
/// VTN SHALL respond with 403 Forbidden."
#[tokio::test]
async fn a_ven_body_naming_a_client_id_is_refused_for_every_object() {
    let h = Harness::new();
    let (_, event_id) = h.seed().await;
    let report = json!({ "eventID": event_id, "clientName": "ven-a", "resources": [] });
    let subscription = json!({
        "clientName": "ven-a",
        "objectOperations": [{
            "objects": ["EVENT"], "operations": ["CREATE"],
            "callbackUrl": "https://ven.example/hook"
        }]
    });
    let (_, vens) = h.get("/vens", Some(VEN_A)).await;
    let ven_id = vens[0]["id"].as_str().unwrap().to_string();

    for (collection, body, existing) in [
        ("reports", report, None),
        ("subscriptions", subscription, None),
        ("resources", json!({ "resourceName": "charger" }), None),
        ("vens", json!({ "venName": "ven-a" }), Some(ven_id)),
    ] {
        let claiming = |client: Value| {
            let mut claimed = body.clone();
            claimed["clientID"] = client;
            claimed
        };
        // The caller's own identity is as much a claim as somebody else's.
        for client in ["client-a", "client-b"] {
            let (status, answer) = h
                .post(&format!("/{collection}"), VEN_A, claiming(json!(client)))
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "POST {collection}: {answer}");
        }
        // `null` claims nothing.
        let id = match existing {
            Some(id) => id,
            None => {
                let (status, made) = h
                    .post(&format!("/{collection}"), VEN_A, claiming(Value::Null))
                    .await;
                assert_eq!(status, StatusCode::CREATED, "{collection}: {made}");
                made["id"].as_str().unwrap().to_string()
            }
        };
        let path = format!("/{collection}/{id}");
        let (status, answer) = h.put(&path, VEN_A, claiming(json!("client-b"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "PUT {collection}: {answer}");
        let (status, answer) = h.put(&path, VEN_A, claiming(Value::Null)).await;
        assert_eq!(status, StatusCode::OK, "PUT {collection}: {answer}");
    }

    // Business logic is not a VEN, and says whose a VEN object is.
    let (status, _) = h
        .post(
            "/vens",
            BL,
            json!({ "venName": "ven-c", "clientID": "client-c" }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
}

/// A reference to a hidden object is refused word for word as one to a missing object.
#[tokio::test]
async fn a_hidden_reference_reads_as_a_missing_one() {
    let h = Harness::new();
    let (program_id, _) = h.seed().await;
    let event = |targets: Value| {
        json!({
            "programID": program_id, "targets": targets,
            "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
            "intervals": [{ "id": 0, "payloads": [{ "type": "SIMPLE", "values": [1] }] }]
        })
    };
    let (_, open) = h.post("/events", BL, event(json!([]))).await;
    let (_, hidden) = h.post("/events", BL, event(json!(["group2"]))).await;
    let (_, hidden_program) = h
        .post(
            "/programs",
            BL,
            json!({ "programName": "secret", "targets": ["group2"] }),
        )
        .await;

    let report = |event: &Value| json!({ "eventID": event, "clientName": "a", "resources": [] });
    let (status, filed) = h.post("/reports", VEN_A, report(&open["id"])).await;
    assert_eq!(status, StatusCode::CREATED, "{filed}");
    let subscription = |program: &Value| {
        json!({
            "clientName": "a", "programID": program,
            "objectOperations": [{
                "objects": ["EVENT"], "operations": ["CREATE"],
                "callbackUrl": "https://ven.example/hook"
            }]
        })
    };
    let (status, subscribed) = h
        .post("/subscriptions", VEN_A, subscription(&json!(program_id)))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{subscribed}");

    let missing = json!("no-such-object");
    let at =
        |collection: &str, made: &Value| format!("/{collection}/{}", made["id"].as_str().unwrap());
    for (method, path, hidden, missing) in [
        (
            Method::PUT,
            at("reports", &filed),
            report(&hidden["id"]),
            report(&missing),
        ),
        (
            Method::POST,
            "/reports".to_string(),
            report(&hidden["id"]),
            report(&missing),
        ),
        (
            Method::PUT,
            at("subscriptions", &subscribed),
            subscription(&hidden_program["id"]),
            subscription(&missing),
        ),
        (
            Method::POST,
            "/subscriptions".to_string(),
            subscription(&hidden_program["id"]),
            subscription(&missing),
        ),
    ] {
        let hidden_id = hidden["eventID"]
            .as_str()
            .or(hidden["programID"].as_str())
            .unwrap()
            .to_string();
        let mut answers = Vec::new();
        for body in [hidden, missing] {
            let (status, mut problem, _) =
                h.send(method.clone(), &path, Some(VEN_A), Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}");
            problem["instance"] = Value::Null;
            answers.push(problem.to_string().replace(&hidden_id, "no-such-object"));
        }
        assert_eq!(answers[0], answers[1], "{method} {path}");
    }
}

#[tokio::test]
async fn object_operations_are_bounded_and_say_each_thing_once() {
    let h = Harness::new();
    let subscribe = |operations: Value| {
        let body = json!({ "clientName": "a", "objectOperations": operations });
        let h = &h;
        async move { h.post("/subscriptions", VEN_A, body).await }
    };
    let entry = |object: &str, operations: &[&str], path: usize| {
        json!({
            "objects": [object], "operations": operations,
            "callbackUrl": format!("https://ven.example/{path}")
        })
    };
    // The same change for the same destination, whole or overlapping, or within one entry.
    for twice in [
        json!([
            entry("EVENT", &["CREATE"], 0),
            entry("EVENT", &["CREATE"], 0)
        ]),
        json!([
            entry("EVENT", &["CREATE", "UPDATE"], 0),
            entry("EVENT", &["UPDATE"], 0)
        ]),
        json!([entry("EVENT", &["CREATE", "CREATE"], 0)]),
    ] {
        let (status, body) = subscribe(twice).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }
    let many = |n: usize| Value::Array((0..n).map(|i| entry("EVENT", &["CREATE"], i)).collect());
    assert_eq!(subscribe(many(33)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(subscribe(many(32)).await.0, StatusCode::CREATED);
}

/// A full last page and the same page with more after it have one body. A `304` for the second
/// would keep a poller from the rest for ever.
#[tokio::test]
async fn a_page_that_gains_a_successor_is_modified() {
    let h = Harness::new();
    let program = |name: &str| json!({ "programName": name });
    h.post("/programs", BL, program("one")).await;
    let page = |tag: Option<axum::http::HeaderValue>| {
        let mut request = Request::builder()
            .uri("/openadr3/1.1.0/programs?limit=1")
            .header(header::AUTHORIZATION, format!("Bearer {BL}"));
        if let Some(tag) = tag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        let router = h.router.clone();
        async move {
            router
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    };
    let alone = page(None).await;
    assert!(alone.headers().get(header::LINK).is_none());
    let tag = alone.headers()[header::ETAG].clone();
    assert_eq!(
        page(Some(tag.clone())).await.status(),
        StatusCode::NOT_MODIFIED
    );

    h.post("/programs", BL, program("two")).await;
    let followed = page(Some(tag)).await;
    assert_eq!(followed.status(), StatusCode::OK);
    assert!(followed.headers().contains_key(header::LINK));
    // And a 304 repeats the link it validates.
    let again = page(Some(followed.headers()[header::ETAG].clone())).await;
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        again.headers().get(header::LINK),
        followed.headers().get(header::LINK)
    );
}

#[tokio::test]
async fn a_write_says_where_and_offers_no_validator() {
    let h = Harness::new();
    let body = json!({ "programName": "tou" });
    let (status, made, headers) = h
        .send(Method::POST, "/programs", Some(BL), Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let id = made["id"].as_str().unwrap();
    let location = headers[header::LOCATION].to_str().unwrap();
    assert_eq!(location, format!("/openadr3/1.1.0/programs/{id}"));
    for (method, body) in [(Method::PUT, Some(body)), (Method::DELETE, None)] {
        let (status, _, headers) = h
            .send(method, &format!("/programs/{id}"), Some(BL), body)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::ETAG).is_none());
    }
}

/// `max_body_bytes` is the limit, not a smaller one a library brought.
#[tokio::test]
async fn a_body_below_the_configured_limit_is_read() {
    let h = Harness::new();
    let body = json!({ "programName": "big", "programLongName": "x".repeat(3 * 1024 * 1024) });
    let (status, answer) = h.post("/programs", BL, body).await;
    assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE, "{answer}");
}

#[tokio::test]
async fn invented_methods_are_one_series() {
    let h = Harness::new();
    for method in ["M1", "M2", "BREW"] {
        h.send(method.parse().unwrap(), "/programs", None, None)
            .await;
    }
    let rendered = h
        .vtn
        .state()
        .metrics
        .render(&openadr::vtn::metrics::Gauges::default());
    assert!(!rendered.contains("BREW") && !rendered.contains("M1"));
    assert!(rendered.contains("method=\"OTHER\""), "{rendered}");
}

#[tokio::test]
async fn a_long_refusal_fits_the_problem_schema() {
    let h = Harness::strict();
    let (program_id, _) = h.seed().await;
    let payloads: Vec<Value> = (0..40)
        .map(|_| json!({ "type": "SIMPLE", "values": ["not a number"] }))
        .collect();
    let (status, problem) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program_id,
                "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT15M" },
                "intervals": [{ "id": 0, "payloads": payloads }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let detail = problem["detail"].as_str().unwrap();
    assert!(detail.chars().count() <= 256, "{}", detail.len());
}

/// An instant that could be read but not written back made `GET /reports` a 500 for everyone.
async fn a_report_with_an_unwritable_start_harms_only_its_sender(storage: SharedStorage) {
    let notifier = RecordingNotifier::shared();
    let policy = openadr::schema::Policy::default();
    let h = Harness::on(storage, policy, now(), notifier.clone(), notifier);
    let (_, program) = h
        .post("/programs", BL, json!({ "programName": "usage" }))
        .await;
    let (status, event) = h
        .post("/events", BL, json!({ "programID": program["id"] }))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{event}");
    let report = |start: &str| {
        json!({
            "eventID": event["id"],
            "clientName": "client-a",
            "resources": [{
                "resourceName": "meter-1",
                "intervalPeriod": { "start": start, "duration": "PT1H" },
                "intervals": [{ "id": 0, "payloads": [{ "type": "USAGE", "values": [1] }] }]
            }]
        })
    };
    for start in [
        "2026-01-20T010100.5Z",
        "0000-01-01T00:00:00+01:00",
        "2026-01-20T01:00:60Z",
    ] {
        let (status, body) = h.post("/reports", VEN_A, report(start)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{start}: {body}");
        let (status, body) = h.get("/reports", Some(BL)).await;
        assert_eq!((status, body), (StatusCode::OK, json!([])), "{start}");
    }
    let (status, body) = h
        .post("/reports", VEN_A, report("2026-01-20T01:01:00Z"))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

#[tokio::test]
async fn an_unwritable_start_is_refused_over_memory() {
    a_report_with_an_unwritable_start_harms_only_its_sender(MemoryStorage::shared()).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn an_unwritable_start_is_refused_over_sqlite() {
    let storage = openadr::vtn::store::SqliteStorage::shared(":memory:")
        .await
        .unwrap();
    a_report_with_an_unwritable_start_harms_only_its_sender(storage).await;
}

/// One pass is checked too: the sequence alone does not see what the payloads divide.
#[tokio::test]
async fn an_event_whose_values_divide_into_too_many_intervals_is_refused() {
    let h = Harness::new();
    let (_, program) = h.post("/programs", BL, json!({ "programName": "p" })).await;
    let (status, body) = h
        .post(
            "/events",
            BL,
            json!({
                "programID": program["id"],
                "intervalPeriod": { "start": "2026-02-11T00:00:00Z", "duration": "PT24H" },
                "intervals": [{ "id": 0, "payloads": [
                    { "type": "PRICE", "values": vec![1; 10_001] }
                ] }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["detail"].as_str().unwrap().contains("limit"), "{body}");
}
