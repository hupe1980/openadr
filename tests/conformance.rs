//! The conformance suite, run against this VTN, and against VTNs that are wrong on purpose.
//!
//! Three things are tested. This VTN passes its own suite. The suite changes nothing it did not
//! create, whatever the VTN holds and however the run ends. And every check can fail: a suite that
//! passes everything looks the same as one that checks nothing, so each check is seen failing
//! against a VTN with a known defect, and no other check may fail with it.

#![cfg(all(
    feature = "conformance",
    feature = "internal-auth",
    feature = "webhook",
    feature = "websocket",
    feature = "mqtt"
))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use axum::http::{Method, StatusCode, header};
use futures_util::StreamExt as _;
use openadr::{
    client::{BusinessLogic, Client, Credentials, Query},
    conformance::{Credential, Outcome, Report, Runner, Severity, Target, checks},
    vtn::{
        Vtn, VtnConfig,
        auth::{InternalAuth, Scope, Scopes},
        notify::{Notifier, Notifiers, RecordingNotifier, WebhookConfig, WebhookNotifier},
        store::MemoryStorage,
    },
};
use serde_json::{Value, json};

const BASE_PATH: &str = "/openadr3/1.1.0";
const SECRET: &str = "a-test-secret";
const BL_CLIENT: &str = "bl-client-1";
const VEN_CLIENT: &str = "ven-client-1";
const OTHER_VEN_CLIENT: &str = "ven-client-2";

// ---------------------------------------------------------------------------
// The VTN
// ---------------------------------------------------------------------------

/// A VTN with everything on, so that every check runs. `configure` bends it.
async fn start(
    configure: impl FnOnce(VtnConfig) -> VtnConfig,
    webhooks: Option<Arc<dyn Notifier>>,
    broker: bool,
) -> String {
    // Bound first: the token endpoint this VTN advertises has to be the one it serves.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}{BASE_PATH}", listener.local_addr().unwrap());

    let scopes = |client: &str| match client {
        BL_CLIENT => Scopes::new(Scope::BUSINESS_LOGIC),
        _ => Scopes::new(Scope::VEN),
    };
    let mut auth = InternalAuth::builder(format!("{base}/auth/token"));
    for client in [BL_CLIENT, VEN_CLIENT, OTHER_VEN_CLIENT] {
        auth = auth.client(client, SECRET, scopes(client)).unwrap();
    }
    let mut notifiers = Notifiers::new();
    if let Some(webhooks) = webhooks {
        notifiers = notifiers.with(webhooks);
    }
    let mut builder = Vtn::builder()
        .storage(MemoryStorage::shared())
        .authenticator(Arc::new(auth.build()))
        .notifier(notifiers.shared())
        .config(configure(VtnConfig {
            base_path: BASE_PATH.into(),
            ..Default::default()
        }))
        .websocket(openadr::vtn::WebSocketPolicy::without_tls());
    if broker {
        // Advertised, never dialled: the checks are about the discovery endpoints and who may
        // read them, and only `serve` starts the upload ingest.
        builder = builder
            .mqtt(openadr::model::MqttNotifierBinding {
                upstream_supported: false,
                uris: vec!["mqtts://broker.test:8883".into()],
                serialization: openadr::model::Serialization::Json,
                authentication: openadr::model::MqttAuthentication::Oauth2BearerToken {
                    username: "{clientID}".into(),
                },
            })
            .mqtt_uploads(openadr::vtn::notify::MqttConfig {
                url: "mqtts://broker.test:8883".into(),
                ..Default::default()
            });
    }
    let router = builder.build().router();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    base
}

fn real_webhooks() -> Arc<dyn Notifier> {
    WebhookNotifier::shared(WebhookConfig::default()).unwrap()
}

async fn vtn() -> String {
    start(|c| c, Some(real_webhooks()), true).await
}

fn credential(client: &str) -> Credential {
    Credential::ClientCredentials {
        id: client.into(),
        secret: SECRET.into(),
    }
}

fn target(base: &str) -> Target {
    Target::new(base)
        .with_business_logic(credential(BL_CLIENT))
        .with_ven(credential(VEN_CLIENT), VEN_CLIENT)
        .with_other_ven(credential(OTHER_VEN_CLIENT))
}

async fn run(target: Target) -> Report {
    Runner::new(target).unwrap().run().await
}

fn failed(report: &Report) -> BTreeSet<&'static str> {
    report.failures().map(|f| f.check.id).collect()
}

fn skipped(report: &Report) -> BTreeSet<&'static str> {
    let findings = report.findings.iter();
    findings
        .filter(|f| f.outcome.is_skipped())
        .map(|f| f.check.id)
        .collect()
}

/// Nothing failed, and nothing was left behind.
fn assert_clean(report: &Report) {
    assert!(failed(report).is_empty(), "{report}");
    assert!(report.left_behind.is_empty(), "{report}");
}

#[tokio::test]
async fn this_vtn_passes_its_own_suite() {
    let report = run(target(&vtn().await)).await;
    assert_clean(&report);
    // Everything is configured, so nothing has an excuse to skip.
    assert!(skipped(&report).is_empty(), "{report}");
    assert_eq!(report.findings.len(), checks().len());
    assert_eq!(report.tally(Severity::Extension).1, 0, "{report}");

    let json = report.to_json();
    assert_eq!(json["findings"].as_array().unwrap().len(), checks().len());
    assert_eq!(json["leftBehind"], json!([]));
}

#[tokio::test]
async fn a_run_without_ven_credentials_skips_rather_than_passes() {
    let base = vtn().await;
    let report = run(Target::new(&base).with_business_logic(credential(BL_CLIENT))).await;
    assert!(failed(&report).is_empty(), "{report}");
    assert!(skipped(&report).contains("target-hiding-on-reads"));
    let text = report.to_string();
    assert!(text.contains("no VEN credential was supplied"), "{text}");
    assert!(text.contains("not attempted"), "{text}");

    // One VEN is enough for all but the checks on reports, which only a VEN can file.
    let mut one_ven = target(&base);
    one_ven.other_ven = None;
    let report = run(one_ven).await;
    assert_clean(&report);
    assert_eq!(
        skipped(&report),
        BTreeSet::from([
            "ven-cannot-change-a-foreign-report",
            "ven-reads-only-its-own-reports"
        ]),
        "{report}"
    );

    // The same credential twice has no foreign report to offer, and must not pass for want of one.
    let twice = target(&base).with_other_ven(credential(VEN_CLIENT));
    let report = run(twice).await;
    assert!(skipped(&report).contains("ven-reads-only-its-own-reports"));
}

#[tokio::test]
async fn a_run_with_no_credentials_at_all_checks_what_it_can() {
    let base = vtn().await;
    let report = run(Target::new(&base)).await;
    let attempted: BTreeSet<&str> = checks()
        .iter()
        .map(|c| c.id)
        .filter(|id| !skipped(&report).contains(id))
        .collect();
    assert_eq!(
        attempted,
        BTreeSet::from([
            "auth-server-unauthenticated",
            "invalid-token-is-named",
            "unauthenticated-write-refused",
            "unauthorized-names-the-scheme",
        ]),
        "{report}"
    );
}

#[tokio::test]
async fn a_vtn_with_no_broker_is_not_measured_for_mqtt() {
    let base = start(|c| c, Some(real_webhooks()), false).await;
    let report = run(target(&base)).await;
    assert_clean(&report);
    let mqtt: BTreeSet<&str> = checks()
        .iter()
        .map(|c| c.id)
        .filter(|id| id.starts_with("mqtt-") || *id == "upload-topics-are-ven-only")
        .collect();
    let findings = report.findings.iter();
    let not_applicable: BTreeSet<&str> = findings
        .filter(|f| f.outcome.is_not_applicable())
        .map(|f| f.check.id)
        .collect();
    assert_eq!(not_applicable, mqtt, "{report}");
    // MQTT is optional, so its absence costs nothing: every check that applies was attempted.
    assert!(skipped(&report).is_empty(), "{report}");
}

// ---------------------------------------------------------------------------
// The run changes nothing it did not create
// ---------------------------------------------------------------------------

const COLLECTIONS: [&str; 6] = [
    "programs",
    "events",
    "reports",
    "vens",
    "resources",
    "subscriptions",
];

fn client(base: &str, id: &str) -> Client<BusinessLogic> {
    Client::builder(base)
        .unwrap()
        .credentials(Credentials::new(id, SECRET))
        .build()
        .unwrap()
}

/// Everything the VTN holds, by path.
async fn snapshot(base: &str) -> BTreeMap<String, Value> {
    let bl = client(base, BL_CLIENT);
    let mut all = BTreeMap::new();
    for collection in COLLECTIONS {
        let objects: Vec<Value> = bl.get_all_json(collection, &Query::new()).await.unwrap();
        for object in objects {
            let path = format!("{collection}/{}", object["id"].as_str().unwrap());
            all.insert(path, object);
        }
    }
    all
}

/// Fill a VTN with somebody's data: more than four pages of programmes and events, and an
/// enrolled VEN, with targets and attributes, that uses the credential the suite is given.
async fn populate(base: &str) -> BTreeMap<String, Value> {
    let (bl, ven) = (client(base, BL_CLIENT), client(base, VEN_CLIENT));
    let create = async |who: &Client<BusinessLogic>, collection: &str, body: Value| -> String {
        let answer = who
            .exchange("POST", collection, &Query::new(), Some(&body), &[])
            .await
            .unwrap();
        assert_eq!(answer.status, StatusCode::CREATED, "{collection}: {body}");
        answer.json().unwrap()["id"].as_str().unwrap().to_string()
    };
    let mut event = String::new();
    for n in 0..210 {
        let program = json!({ "programName": format!("tariff-{n}"), "targets": ["feeder-7"] });
        let program = create(&bl, "programs", program).await;
        let body = json!({
            "programID": program,
            "targets": ["feeder-7"],
            "intervalPeriod": { "start": "2026-02-11T12:00:00Z", "duration": "PT1H" },
            "intervals": [{ "id": 0, "payloads": [{ "type": "PRICE", "values": [0.25] }] }],
        });
        event = create(&bl, "events", body).await;
    }
    let ven_id = create(
        &bl,
        "vens",
        json!({
            "clientID": VEN_CLIENT,
            "venName": "household-1",
            "targets": ["feeder-7"],
            "attributes": [{ "type": "LOCATION", "values": ["7.0,50.9"] }],
        }),
    )
    .await;
    let resource = json!({
        "clientID": VEN_CLIENT,
        "venID": ven_id,
        "resourceName": "heat-pump",
        "targets": ["feeder-7"],
        "attributes": [{ "type": "MAX_POWER_CONSUMPTION", "values": [9.0] }],
    });
    create(&bl, "resources", resource).await;
    let subscription = json!({
        "clientName": "household-1",
        "objectOperations": [
            { "objects": ["EVENT"], "operations": ["CREATE"], "mechanism": "WEBSOCKET" }
        ],
    });
    create(&ven, "subscriptions", subscription).await;
    let report = json!({ "eventID": event, "clientName": "household-1", "resources": [] });
    create(&ven, "reports", report).await;
    snapshot(base).await
}

#[tokio::test]
async fn a_vtn_in_use_is_measured_and_left_exactly_as_it_was() {
    let base = vtn().await;
    let before = populate(&base).await;
    for _ in 0..2 {
        let report = run(target(&base)).await;
        assert_clean(&report);
        // These need a VEN without a `ven` object, and the suite will not delete the one there is.
        assert_eq!(
            skipped(&report),
            BTreeSet::from([
                "resource-needs-a-ven",
                "ven-cannot-grant-itself-targets",
                "ven-cannot-name-its-identity",
            ]),
            "{report}"
        );
        assert_eq!(snapshot(&base).await, before);
    }
}

#[tokio::test]
async fn a_broken_vtn_in_use_is_left_as_it_was_too() {
    // The VTN that needs measuring most is one where a VEN's `DELETE` works on anything.
    let upstream = vtn().await;
    let before = populate(&upstream).await;
    let how: &'static Break = &Break::AsBusinessLogic(|x| x.ven);
    let proxy = behind(&upstream, how).await;
    let report = run(target(&proxy.base)).await;
    assert!(failed(&report).len() > 10, "{report}");
    assert_eq!(report.left_behind, Vec::<String>::new());
    assert_eq!(snapshot(&upstream).await, before);
}

#[tokio::test]
async fn a_vtn_that_asks_for_no_credential_is_cleaned_up_without_one() {
    use axum::{Json, Router, routing};
    let deleted = Arc::new(Mutex::new(Vec::new()));
    let seen = deleted.clone();
    let app = Router::new()
        .route(
            "/programs",
            routing::post(async || (StatusCode::CREATED, Json(json!({ "id": "p1" })))),
        )
        .route(
            "/programs/{id}",
            routing::delete(
                async move |axum::extract::Path(id): axum::extract::Path<String>| {
                    seen.lock().unwrap().push(id);
                    Json(json!({}))
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let report = run(Target::new(base)).await;
    assert_eq!(report.left_behind, Vec::<String>::new());
    assert!(!deleted.lock().unwrap().is_empty(), "{report}");
}

#[tokio::test]
async fn an_interrupted_run_deletes_what_it_created() {
    let base = vtn().await;
    let before = populate(&base).await;
    for created in [1, 4, 30, 70] {
        let runner = Runner::new(target(&base)).unwrap();
        let interrupt = async {
            while runner.created().len() < created {
                tokio::task::yield_now().await;
            }
            runner.stop();
        };
        let (report, ()) = tokio::join!(runner.run(), interrupt);
        let last = &report.findings.last().unwrap().outcome;
        assert_eq!(last, &Outcome::Skipped("the run was interrupted".into()));
        assert!(report.left_behind.is_empty(), "{report}");
        assert_eq!(snapshot(&base).await, before, "after {created} objects");
    }
}

// ---------------------------------------------------------------------------
// Every check can fail
// ---------------------------------------------------------------------------

/// How a VTN is broken for one run.
///
/// The first group makes a VTN that really misbehaves: it stores, deletes, orders or discloses the
/// wrong thing. The second changes a right VTN's answer on its way out. Both show that a check
/// notices, and only the first shows that it notices the behaviour rather than the bytes; the test
/// at the end counts them apart.
enum Break {
    // -- it does the wrong thing --
    /// A switch the VTN has.
    Config(fn(VtnConfig) -> VtnConfig),
    /// A webhook transport that is absent, or that accepts any callback.
    Webhooks(Option<fn() -> Arc<dyn Notifier>>),
    /// The request on its way in: a VTN that ignores a parameter or a header.
    Request(fn(&mut String, &mut axum::http::HeaderMap)),
    /// Requests carried out with business logic's rights although a VEN sent them: authorization
    /// by role, or none at all, for the requests the function names.
    AsBusinessLogic(fn(&Exchange) -> bool),
    /// Children outlive the parent they were deleted with.
    KeepsOrphans,
    /// Events are listed in most-recently-changed order, so a change moves objects between pages.
    NewestFirst,
    // -- it says the wrong thing --
    /// The status on its way out.
    Status(fn(&Exchange, StatusCode) -> StatusCode),
    /// The response headers.
    Header(fn(&Exchange, StatusCode, &mut axum::http::HeaderMap)),
    /// The JSON body.
    Body(fn(&Exchange, StatusCode, &mut Value)),
}

impl Break {
    fn is_behaviour(&self) -> bool {
        !matches!(self, Break::Status(_) | Break::Header(_) | Break::Body(_))
    }
}

/// A request as the proxy sees it.
struct Exchange {
    method: Method,
    path: String,
    /// The bearer token is not business logic's.
    ven: bool,
    sent: Value,
    /// The path names an object that was created and not deleted.
    exists: bool,
}

impl Exchange {
    /// Whether this is `method` on a path ending with, or containing, `part`.
    fn is(&self, method: Method, part: &str) -> bool {
        self.method == method && self.path.contains(part)
    }
}

/// One way a VTN can be wrong, and exactly the checks that must fail.
///
/// A check missing from the list did not notice the defect it is there for. A check that fails and
/// is not on the list means something other than its title says.
struct Fault {
    name: &'static str,
    how: Break,
    caught_by: &'static [&'static str],
}

fn is_read(x: &Exchange) -> bool {
    x.method == Method::GET
}

fn lists(x: &Exchange, collection: &str) -> bool {
    is_read(x) && x.path == format!("{BASE_PATH}/{collection}")
}

/// A VEN's request to an endpoint about one kind of object.
fn ven_on(x: &Exchange, method: &Method, collection: &str) -> bool {
    x.ven && x.method == method && x.path.contains(collection)
}

/// Turn `from` into `201` for a `POST` to a collection.
fn accept(x: &Exchange, status: StatusCode, from: StatusCode, collection: &str) -> StatusCode {
    if x.is(Method::POST, collection) && status == from {
        StatusCode::CREATED
    } else {
        status
    }
}

fn set(headers: &mut axum::http::HeaderMap, name: header::HeaderName, value: &'static str) {
    headers.insert(name, axum::http::HeaderValue::from_static(value));
}

const FAULTS: &[Fault] = &[
    // -- who may do what -----------------------------------------------------
    Fault {
        name: "every VEN is treated as business logic",
        how: Break::AsBusinessLogic(|x| x.ven),
        caught_by: &[
            "ven-cannot-claim-a-client",
            "client-has-one-ven",
            "event-delete-takes-its-reports",
            "foreign-objects-look-missing",
            "foreign-objects-refuse-every-verb",
            "hidden-object-is-404-not-403",
            "mqtt-collection-topics-are-business-logic-only",
            "mqtt-foreign-ven-topics-refused",
            "nested-targets-match-whole-lists",
            "report-filters-by-event",
            "report-is-stamped",
            "report-needs-an-event",
            "report-round-trips",
            "target-filter-cannot-probe",
            "target-hiding-on-reads",
            "ungranted-targets-are-invisible",
            "upload-topics-are-ven-only",
            "ven-cannot-change-a-foreign-report",
            "ven-cannot-change-a-foreign-resource",
            "ven-cannot-change-a-foreign-subscription",
            "ven-cannot-change-a-foreign-ven",
            "ven-cannot-grant-a-resource-targets",
            "ven-cannot-grant-itself-targets",
            "ven-cannot-name-its-identity",
            "ven-cannot-write-programmes",
            "ven-reads-only-its-own-reports",
            "ven-reads-only-its-own-resources",
            "ven-reads-only-its-own-subscriptions",
            "ven-reads-only-its-own-vens",
            "ven-update-keeps-targets",
        ],
    },
    Fault {
        name: "writes are authorized by role, not by owner",
        how: Break::AsBusinessLogic(|x| x.ven && matches!(x.method, Method::PUT | Method::DELETE)),
        caught_by: &[
            "foreign-objects-look-missing",
            "foreign-objects-refuse-every-verb",
            "ven-cannot-change-a-foreign-report",
            "ven-cannot-change-a-foreign-resource",
            "ven-cannot-change-a-foreign-subscription",
            "ven-cannot-change-a-foreign-ven",
            "ven-update-keeps-targets",
        ],
    },
    Fault {
        name: "DELETE on a subscription checks no owner, GET and PUT do",
        how: Break::AsBusinessLogic(|x| ven_on(x, &Method::DELETE, "/subscriptions/")),
        caught_by: &[
            "foreign-objects-look-missing",
            "foreign-objects-refuse-every-verb",
            "ven-cannot-change-a-foreign-subscription",
        ],
    },
    Fault {
        name: "GET /reports/{id} checks no owner",
        how: Break::AsBusinessLogic(|x| ven_on(x, &Method::GET, "/reports/")),
        caught_by: &[
            "foreign-objects-look-missing",
            "foreign-objects-refuse-every-verb",
        ],
    },
    Fault {
        name: "GET /reports returns every client's reports",
        how: Break::AsBusinessLogic(|x| x.ven && lists(x, "reports")),
        caught_by: &["ven-reads-only-its-own-reports"],
    },
    Fault {
        name: "GET /resources returns every client's resources",
        how: Break::AsBusinessLogic(|x| x.ven && lists(x, "resources")),
        caught_by: &["ven-reads-only-its-own-resources"],
    },
    Fault {
        name: "GET /subscriptions returns every client's subscriptions",
        how: Break::AsBusinessLogic(|x| x.ven && lists(x, "subscriptions")),
        caught_by: &["ven-reads-only-its-own-subscriptions"],
    },
    Fault {
        name: "GET /vens returns every client's ven",
        how: Break::AsBusinessLogic(|x| x.ven && lists(x, "vens")),
        caught_by: &["ven-reads-only-its-own-vens"],
    },
    Fault {
        name: "a VEN's list of events ignores targeting",
        how: Break::AsBusinessLogic(|x| x.ven && lists(x, "events")),
        caught_by: &[
            "nested-targets-match-whole-lists",
            "target-filter-cannot-probe",
            "target-hiding-on-reads",
            "ungranted-targets-are-invisible",
        ],
    },
    Fault {
        name: "GET /events/{id} ignores targeting",
        how: Break::AsBusinessLogic(|x| ven_on(x, &Method::GET, "/events/")),
        caught_by: &["hidden-object-is-404-not-403", "target-hiding-on-reads"],
    },
    Fault {
        name: "a VEN may write programmes",
        how: Break::AsBusinessLogic(|x| ven_on(x, &Method::POST, "/programs")),
        caught_by: &["ven-cannot-write-programmes"],
    },
    Fault {
        name: "a VEN's POST /vens is taken as business logic's",
        how: Break::AsBusinessLogic(|x| ven_on(x, &Method::POST, "/vens")),
        caught_by: &[
            "client-has-one-ven",
            "ven-cannot-grant-itself-targets",
            "ven-cannot-name-its-identity",
        ],
    },
    Fault {
        name: "a VEN is given any MQTT topic",
        how: Break::AsBusinessLogic(|x| ven_on(x, &Method::GET, "/mqtt/topics/")),
        caught_by: &[
            "mqtt-collection-topics-are-business-logic-only",
            "mqtt-foreign-ven-topics-refused",
            "upload-topics-are-ven-only",
        ],
    },
    Fault {
        name: "a rejected token is served as if none had been sent",
        how: Break::Request(|_, headers| {
            let bearer = headers.get(header::AUTHORIZATION);
            if bearer.is_some_and(|v| v.as_bytes().ends_with(b"not-a-token")) {
                headers.remove(header::AUTHORIZATION);
            }
        }),
        caught_by: &["invalid-token-is-named"],
    },
    // -- what is stored ------------------------------------------------------
    Fault {
        name: "children outlive their parent",
        how: Break::KeepsOrphans,
        caught_by: &[
            "event-delete-takes-its-reports",
            "programme-delete-takes-its-children",
            "ven-delete-takes-its-resources",
        ],
    },
    Fault {
        name: "events are listed in most-recently-changed order",
        how: Break::NewestFirst,
        caught_by: &["paging-survives-changes"],
    },
    // -- a parameter that is accepted and ignored ----------------------------
    Fault {
        name: "?programName= is ignored",
        how: Break::Request(|target, _| keep_params(target, |k, _| k != "programName")),
        caught_by: &["program-name-lookup"],
    },
    Fault {
        name: "?eventID= is ignored",
        how: Break::Request(|target, _| keep_params(target, |k, _| k != "eventID")),
        caught_by: &["report-filters-by-event"],
    },
    Fault {
        name: "?targets= is ignored",
        how: Break::Request(|target, _| keep_params(target, |k, _| k != "targets")),
        caught_by: &[
            "filters-are-additive",
            "target-filter-cannot-probe",
            "targets-accept-both-forms",
        ],
    },
    Fault {
        name: "only the first filter is applied",
        how: Break::Request(|target, _| {
            keep_params(target, |k, before| {
                !matches!(k, "programID" | "targets") || before.iter().all(|b| *b == k)
            })
        }),
        caught_by: &["filters-are-additive"],
    },
    Fault {
        name: "?skip= is ignored",
        how: Break::Request(|target, _| keep_params(target, |k, _| k != "skip")),
        caught_by: &["pagination-is-complete-and-ordered"],
    },
    Fault {
        // This VTN's own parameter, which its `next` targets carry.
        name: "?cursor= is ignored",
        how: Break::Request(|target, _| keep_params(target, |k, _| k != "cursor")),
        caught_by: &["next-link-walks-the-collection", "paging-survives-changes"],
    },
    Fault {
        name: "?active= is ignored",
        how: Break::Request(|target, _| keep_params(target, |k, _| k != "active")),
        caught_by: &["active-excludes-transpired-events"],
    },
    Fault {
        name: "a limit above the page size is refused",
        how: Break::Request(|target, _| *target = target.replace("limit=500", "limit=-1")),
        caught_by: &["large-limit-is-capped-not-refused"],
    },
    Fault {
        name: "the page size is 25",
        how: Break::Request(|target, _| {
            if target.contains("limit=50") {
                *target = target.replace("limit=50", "limit=25");
            } else if target.contains("/events?") && !target.contains("limit=") {
                target.push_str("&limit=25");
            }
        }),
        caught_by: &["page-size-is-at-least-50"],
    },
    Fault {
        name: "the Content-Type of a request body is not read",
        how: Break::Request(|_, headers| {
            if headers.contains_key(header::CONTENT_TYPE) {
                set(headers, header::CONTENT_TYPE, "application/json");
            }
        }),
        caught_by: &["foreign-media-type-is-refused"],
    },
    // -- push ----------------------------------------------------------------
    Fault {
        name: "there is no webhook transport",
        how: Break::Webhooks(None),
        caught_by: &["webhooks-are-supported"],
    },
    Fault {
        name: "a callback is not challenged",
        how: Break::Webhooks(Some(|| RecordingNotifier::shared())),
        caught_by: &["callbacks-are-verified"],
    },
    Fault {
        name: "GET /notifiers does not mention the WebSocket transport it has",
        how: Break::Body(|x, _, body| {
            if x.path.ends_with("/notifiers") {
                body["WEBSOCKET"] = json!(false);
            }
        }),
        caught_by: &["websocket-mechanism-follows-notifiers"],
    },
    Fault {
        name: "the MQTT binding names no URIS",
        how: Break::Body(|x, _, body| {
            if x.path.ends_with("/notifiers") {
                body["MQTT"]["URIS"] = json!([]);
            }
        }),
        caught_by: &["mqtt-binding-shape"],
    },
    Fault {
        name: "a VEN's own topics omit DELETE",
        how: Break::Body(|x, _, body| {
            if x.path.contains("/mqtt/topics/vens/") {
                body["topics"]["DELETE"] = Value::Null;
            }
        }),
        caught_by: &["mqtt-ven-scoped-topics"],
    },
    Fault {
        name: "the upload topic is not served",
        how: Break::Status(|x, status| {
            if x.path.ends_with("/topics/upload/report") {
                return StatusCode::NOT_FOUND;
            }
            status
        }),
        caught_by: &["upload-topics-are-ven-only"],
    },
    // -- refusals that are not -----------------------------------------------
    Fault {
        name: "an unauthenticated write is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::UNAUTHORIZED, "/programs")),
        caught_by: &["unauthenticated-write-refused"],
    },
    Fault {
        name: "a duplicate programName is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::CONFLICT, "/programs")),
        caught_by: &["program-name-is-unique"],
    },
    Fault {
        name: "a duplicate venName is accepted",
        how: Break::Status(|x, s| match x.ven {
            false => accept(x, s, StatusCode::CONFLICT, "/vens"),
            true => s,
        }),
        caught_by: &["ven-name-is-unique"],
    },
    Fault {
        name: "a client may have several ven objects",
        how: Break::Status(|x, s| match x.ven {
            true => accept(x, s, StatusCode::CONFLICT, "/vens"),
            false => s,
        }),
        caught_by: &["client-has-one-ven"],
    },
    Fault {
        name: "a duplicate resourceName is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::CONFLICT, "/resources")),
        caught_by: &["resource-name-is-unique-in-its-ven"],
    },
    Fault {
        name: "a resource without a ven is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::BAD_REQUEST, "/resources")),
        caught_by: &["resource-needs-a-ven"],
    },
    Fault {
        name: "a programme that breaks the schema is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::BAD_REQUEST, "/programs")),
        caught_by: &["datetime-form-is-enforced", "malformed-body-is-400-problem"],
    },
    Fault {
        name: "an event that breaks a rule is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::BAD_REQUEST, "/events")),
        caught_by: &[
            "event-needs-a-programme",
            "report-conditions-need-a-reading-type",
            "target-lists-are-bounded",
        ],
    },
    Fault {
        name: "a report naming no event is accepted",
        how: Break::Status(|x, s| accept(x, s, StatusCode::BAD_REQUEST, "/reports")),
        caught_by: &["report-needs-an-event"],
    },
    Fault {
        name: "a VEN's claim to targets or an identity is accepted",
        how: Break::Status(|x, s| match x.path.contains("/programs") {
            true => s,
            false => accept(x, s, StatusCode::FORBIDDEN, ""),
        }),
        caught_by: &[
            "ven-cannot-claim-a-client",
            "ven-cannot-grant-a-resource-targets",
            "ven-cannot-grant-itself-targets",
            "ven-cannot-name-its-identity",
        ],
    },
    // -- refusals that say too much ------------------------------------------
    Fault {
        name: "another client's ven answers 403, a missing one 404",
        how: Break::Status(|x, status| {
            if x.ven && x.exists && x.path.contains("/vens/") && status == StatusCode::NOT_FOUND {
                return StatusCode::FORBIDDEN;
            }
            status
        }),
        caught_by: &["foreign-objects-look-missing"],
    },
    Fault {
        name: "an event hidden by targeting answers 403",
        how: Break::Status(|x, status| {
            if ven_on(x, &Method::GET, "/events/") && status == StatusCode::NOT_FOUND {
                return StatusCode::FORBIDDEN;
            }
            status
        }),
        caught_by: &["hidden-object-is-404-not-403"],
    },
    Fault {
        name: "a missing programme answers 403",
        how: Break::Status(|x, status| {
            if !x.ven && x.is(Method::GET, "/programs/") && status == StatusCode::NOT_FOUND {
                return StatusCode::FORBIDDEN;
            }
            status
        }),
        caught_by: &[
            "event-delete-takes-its-reports",
            "missing-object-is-404-problem",
            "programme-delete-takes-its-children",
        ],
    },
    // -- headers -------------------------------------------------------------
    Fault {
        name: "no ETag on reads",
        how: Break::Config(|c| VtnConfig {
            http_caching: false,
            ..c
        }),
        caught_by: &["etag-and-conditional-read"],
    },
    Fault {
        name: "no Link header is sent",
        how: Break::Header(|_, _, headers| {
            headers.remove(header::LINK);
        }),
        caught_by: &[
            "next-link-walks-the-collection",
            "page-size-is-at-least-50",
            "paging-survives-changes",
        ],
    },
    Fault {
        name: "a rejected token is not named as the reason",
        how: Break::Header(|_, status, headers| {
            if status == StatusCode::UNAUTHORIZED {
                set(
                    headers,
                    header::WWW_AUTHENTICATE,
                    "Bearer realm=\"openadr\"",
                );
            }
        }),
        caught_by: &["invalid-token-is-named"],
    },
    Fault {
        name: "a 401 carries no WWW-Authenticate",
        how: Break::Header(|_, _, headers| {
            headers.remove(header::WWW_AUTHENTICATE);
        }),
        caught_by: &["invalid-token-is-named", "unauthorized-names-the-scheme"],
    },
    Fault {
        name: "a token response may be stored",
        how: Break::Header(|x, _, headers| {
            if x.path.ends_with("/auth/token") {
                headers.remove(header::CACHE_CONTROL);
            }
        }),
        caught_by: &["token-response-is-not-stored"],
    },
    Fault {
        name: "a read says nothing about caching",
        how: Break::Header(|x, _, headers| {
            if x.path.ends_with("/programs") {
                headers.remove(header::CACHE_CONTROL);
                headers.remove(header::VARY);
            }
        }),
        caught_by: &["reads-declare-a-caching-policy"],
    },
    Fault {
        name: "errors are application/json",
        how: Break::Header(|_, status, headers| {
            if status.is_client_error() {
                set(headers, header::CONTENT_TYPE, "application/json");
            }
        }),
        caught_by: &["problem-uses-the-rfc-9457-media-type"],
    },
    // -- bodies --------------------------------------------------------------
    Fault {
        name: "a problem carries no instance",
        how: Break::Body(|_, status, body| {
            if status.is_client_error() {
                body["instance"] = Value::Null;
            }
        }),
        caught_by: &["problem-carries-a-traceable-instance"],
    },
    Fault {
        name: "timestamps carry milliseconds",
        how: Break::Body(|_, _, body| {
            rewrite(body, &|key, value| {
                let text = value.as_str()?.strip_suffix('Z')?;
                matches!(key, "createdDateTime" | "modificationDateTime")
                    .then(|| json!(format!("{text}.000Z")))
            })
        }),
        caught_by: &[
            "create-stamps-metadata",
            "datetime-form-is-enforced",
            "update-moves-modification-time",
        ],
    },
    Fault {
        name: "a created object carries no objectType",
        how: Break::Body(|x, _, body| {
            if x.is(Method::POST, "/programs") {
                body["objectType"] = Value::Null;
            }
        }),
        caught_by: &["create-stamps-metadata"],
    },
    Fault {
        name: "a client-chosen id and createdDateTime are honoured",
        how: Break::Body(|x, status, body| {
            if x.is(Method::POST, "/programs") && status == StatusCode::CREATED {
                for field in ["id", "createdDateTime"] {
                    if let Some(claimed) = x.sent.get(field) {
                        body[field] = claimed.clone();
                    }
                }
            }
        }),
        caught_by: &["create-ignores-client-metadata"],
    },
    Fault {
        name: "PUT leaves modificationDateTime where it was",
        how: Break::Body(|x, _, body| {
            if x.is(Method::PUT, "/programs/") {
                body["modificationDateTime"] = body["createdDateTime"].clone();
            }
        }),
        caught_by: &["update-moves-modification-time"],
    },
    Fault {
        name: "P9999Y is written out as an ordinary span",
        how: Break::Body(|_, _, body| {
            rewrite(body, &|_, value| {
                (value == "P9999Y").then(|| json!("P9999Y0M0DT0H0M0S"))
            })
        }),
        caught_by: &["forever-duration-round-trips"],
    },
    Fault {
        name: "a 0001-01-01 start is resolved to a date",
        how: Break::Body(|_, _, body| {
            rewrite(body, &|_, value| {
                (value == "0001-01-01T00:00:00Z").then(|| json!("2026-01-01T00:00:00Z"))
            })
        }),
        caught_by: &["now-sentinel-round-trips"],
    },
    Fault {
        name: "numbers are held as 32-bit floats",
        how: Break::Body(|_, _, body| {
            rewrite(body, &|_, value| {
                let number = value.as_f64().filter(|n| n.fract() != 0.0)?;
                Some(json!(number as f32 as f64))
            })
        }),
        caught_by: &["prices-are-not-rounded"],
    },
    Fault {
        name: "payloadLabel is dropped from descriptors",
        how: Break::Body(|x, _, body| {
            if x.path.contains("/events") {
                rewrite(body, &|key, _| {
                    (key == "payloadLabel").then_some(Value::Null)
                });
            }
        }),
        caught_by: &["payload-labels-resolve"],
    },
    Fault {
        name: "an event's interval ids are reassigned",
        how: Break::Body(|x, _, body| {
            if x.is(Method::GET, "/events/") {
                for (n, interval) in body["intervals"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                    .enumerate()
                {
                    interval["id"] = json!(100 + n);
                }
            }
        }),
        caught_by: &["interval-payloads-round-trip"],
    },
    Fault {
        name: "a report comes back without its resources",
        how: Break::Body(|x, _, body| {
            if x.is(Method::GET, "/reports/") {
                body["resources"] = json!([]);
            }
        }),
        caught_by: &["report-round-trips"],
    },
    Fault {
        name: "a report comes back without its clientID",
        how: Break::Body(|x, _, body| {
            if !x.ven && x.is(Method::GET, "/reports/") {
                body["clientID"] = Value::Null;
            }
        }),
        caught_by: &["report-is-stamped"],
    },
    Fault {
        name: "an object without targets is shown to no VEN",
        how: Break::Body(|x, _, body| {
            if ven_on(x, &Method::GET, "/programs")
                && let Some(items) = body.as_array_mut()
            {
                items.retain(|p| p["targets"].as_array().is_some_and(|t| !t.is_empty()));
            }
        }),
        caught_by: &["untargeted-objects-are-visible"],
    },
    Fault {
        name: "a VEN sees a targeted event only if it names the target (3.1.0)",
        how: Break::Body(|x, _, body| {
            if ven_on(x, &Method::GET, "/events")
                && let Some(items) = body.as_array_mut()
            {
                let targeted = |v: &Value| v.as_array().is_some_and(|a| !a.is_empty());
                items.retain(|e| !targeted(&e["targets"]) && !targeted(&e["nestedTargets"]));
            }
        }),
        caught_by: &[
            "granted-targets-are-visible",
            "nested-targets-match-whole-lists",
            "target-hiding-on-reads",
        ],
    },
];

/// Drop the query parameters `keep` says no to. It is given each name and the filters kept so far.
fn keep_params(target: &mut String, keep: fn(&str, &[&str]) -> bool) {
    let Some((path, query)) = target.split_once('?') else {
        return;
    };
    let (mut kept, mut filters) = (Vec::new(), Vec::new());
    for pair in query.split('&') {
        let name = pair.split('=').next().unwrap_or(pair);
        if keep(name, &filters) {
            kept.push(pair);
            if matches!(name, "programID" | "targets") {
                filters.push(name);
            }
        }
    }
    *target = match kept.is_empty() {
        true => path.to_string(),
        false => format!("{path}?{}", kept.join("&")),
    };
}

/// Replace every member and element `f` answers for. An element has the empty name.
fn rewrite(value: &mut Value, f: &impl Fn(&str, &Value) -> Option<Value>) {
    let visit = |key: &str, value: &mut Value| match f(key, value) {
        Some(replacement) => *value = replacement,
        None => rewrite(value, f),
    };
    match value {
        Value::Array(items) => items.iter_mut().for_each(|v| visit("", v)),
        Value::Object(members) => members.iter_mut().for_each(|(k, v)| visit(k, v)),
        _ => {}
    }
}

/// A proxy in front of a right VTN that makes it wrong in one way.
struct Proxy {
    base: String,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    /// The body of every object a `POST` created, by path.
    created: BTreeMap<String, Value>,
    /// The paths of every `PUT` and `DELETE`.
    written: Vec<String>,
    deleted: BTreeSet<String>,
    /// Children whose parent was deleted, for [`Break::KeepsOrphans`].
    orphans: BTreeMap<String, Value>,
    /// Every object's place in [`Break::NewestFirst`]: when it was last written.
    changed: BTreeMap<String, usize>,
}

async fn behind(upstream: &str, how: &'static Break) -> Proxy {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}{BASE_PATH}", listener.local_addr().unwrap());
    let state: Arc<Mutex<State>> = Arc::default();
    let shared = state.clone();
    let root = upstream.trim_end_matches(BASE_PATH).to_string();
    let business_logic = token(upstream, BL_CLIENT).await;
    let http = reqwest::Client::new();
    let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
        let (root, token, http) = (root.clone(), business_logic.clone(), http.clone());
        let state = shared.clone();
        async move { relay(&http, &root, &token, how, &state, request).await }
    });
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Proxy { base, state }
}

async fn token(base: &str, client: &str) -> String {
    let form = [
        ("grant_type", "client_credentials"),
        ("client_id", client),
        ("client_secret", SECRET),
    ];
    let request = reqwest::Client::new().post(format!("{base}/auth/token"));
    let body: Value = request
        .form(&form)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body["access_token"].as_str().unwrap().to_string()
}

/// Whether the request carries a VEN's token, by the claims of the fixture's own JWT.
fn is_ven(headers: &axum::http::HeaderMap) -> bool {
    use base64::Engine as _;
    let claims = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.split('.').nth(1).map(str::to_string))
        .and_then(|c| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(c)
                .ok()
        })
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
    claims.is_some_and(|c| {
        let scope = c["scope"].as_str().unwrap_or_default();
        !scope.split(' ').any(|s| s == "read_all")
    })
}

async fn relay(
    http: &reqwest::Client,
    root: &str,
    business_logic: &str,
    how: &'static Break,
    state: &Mutex<State>,
    request: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    let (parts, body) = request.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let object = parts.uri.path().trim_start_matches(BASE_PATH);
    let object = object.trim_start_matches('/').to_string();
    let exists = {
        let state = state.lock().unwrap();
        state.created.contains_key(&object) && !state.deleted.contains(&object)
    };
    let exchange = Exchange {
        exists,
        method: parts.method.clone(),
        path: parts.uri.path().to_string(),
        ven: is_ven(&parts.headers),
        sent: serde_json::from_slice(&bytes).unwrap_or_default(),
    };
    let mut target = parts.uri.path_and_query().unwrap().to_string();
    let mut headers = parts.headers;
    let here = headers.remove(header::HOST).unwrap();
    headers.remove(header::CONTENT_LENGTH);
    let bearer = format!("Bearer {business_logic}").parse().unwrap();
    match how {
        Break::Request(apply) => apply(&mut target, &mut headers),
        Break::AsBusinessLogic(which) if which(&exchange) => {
            headers.insert(header::AUTHORIZATION, bearer);
        }
        Break::NewestFirst if is_read(&exchange) && object == "events" => {
            return newest_first(http, root, &target, headers, state).await;
        }
        _ => {}
    }

    let response = http
        .request(exchange.method.clone(), format!("{root}{target}"))
        .headers(headers)
        .body(bytes)
        .send()
        .await
        .unwrap();
    let mut status = response.status();
    let mut headers = response.headers().clone();
    let mut body = response.bytes().await.unwrap().to_vec();
    let mut json: Option<Value> = serde_json::from_slice(&body).ok();
    if exchange.path.ends_with("/auth/server") {
        // Tokens come from the VTN under test, which is this one.
        let url = format!("http://{}{BASE_PATH}/auth/token", here.to_str().unwrap());
        json = Some(json!({ "tokenURL": url }));
    }

    {
        let mut state = state.lock().unwrap();
        let place = state.changed.len() + state.written.len();
        match exchange.method {
            Method::POST if status == StatusCode::CREATED => {
                let made = json.clone().unwrap();
                let id = made["id"].as_str().unwrap().to_string();
                state.changed.insert(id.clone(), place);
                state.created.insert(format!("{object}/{id}"), made);
            }
            Method::PUT | Method::DELETE => {
                state.written.push(object.clone());
                if exchange.method == Method::DELETE && status.is_success() {
                    state.deleted.insert(object.clone());
                }
                let id = object.rsplit('/').next().unwrap().to_string();
                state.changed.insert(id, place);
            }
            _ => {}
        }
        if matches!(how, Break::KeepsOrphans) {
            if exchange.method == Method::DELETE && status.is_success() {
                state.keep_orphans(&object);
            }
            // What the VTN really deleted is still there as far as anybody can tell.
            if status == StatusCode::NOT_FOUND
                && let Some(orphan) = state.orphans.get(&object).cloned()
            {
                status = StatusCode::OK;
                json = Some(orphan);
                if exchange.method == Method::DELETE {
                    state.orphans.remove(&object);
                }
            }
        }
    }

    match how {
        Break::Status(apply) => status = apply(&exchange, status),
        Break::Header(apply) => apply(&exchange, status, &mut headers),
        // An object or a list: `body["x"] = …` on anything else panics.
        Break::Body(apply) => {
            if let Some(json) = json.as_mut().filter(|j| j.is_object() || j.is_array()) {
                apply(&exchange, status, json);
            }
        }
        _ => {}
    }
    if let Some(json) = json {
        body = serde_json::to_vec(&json).unwrap();
    }
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::TRANSFER_ENCODING);
    (status, headers, body).into_response()
}

impl State {
    /// Remember every object below `parent`, at any depth.
    fn keep_orphans(&mut self, parent: &str) {
        let id = parent.rsplit('/').next().unwrap();
        let children: Vec<(String, Value)> = self
            .created
            .iter()
            .filter(|(_, o)| ["programID", "eventID", "venID"].iter().any(|k| o[k] == id))
            .map(|(path, o)| (path.clone(), o.clone()))
            .collect();
        for (path, object) in children {
            self.keep_orphans(&path);
            self.orphans.insert(path, object);
        }
    }
}

/// A page of a collection sorted by when each object was last written, latest first, linked by
/// `skip`. In that order any write moves objects between the pages a client has yet to read.
async fn newest_first(
    http: &reqwest::Client,
    root: &str,
    target: &str,
    mut headers: axum::http::HeaderMap,
    state: &Mutex<State>,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;

    headers.remove(header::IF_NONE_MATCH);
    let mut url: url::Url = format!("{root}{target}").parse().unwrap();
    let (mut skip, mut limit, mut rest) = (0, 50, Vec::new());
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "skip" => skip = value.parse::<usize>().unwrap(),
            "limit" => limit = value.parse::<usize>().unwrap().min(50),
            _ => rest.push((key.into_owned(), value.into_owned())),
        }
    }
    let mut all: Vec<Value> = Vec::new();
    loop {
        let mut page = url.clone();
        page.query_pairs_mut()
            .clear()
            .extend_pairs(&rest)
            .append_pair("skip", &all.len().to_string());
        let request = http.get(page).headers(headers.clone());
        let items: Vec<Value> = request.send().await.unwrap().json().await.unwrap();
        if items.is_empty() {
            break;
        }
        all.extend(items);
    }
    {
        let state = state.lock().unwrap();
        let place = |o: &Value| state.changed.get(o["id"].as_str().unwrap()).copied();
        all.sort_by_key(|o| std::cmp::Reverse(place(o)));
    }
    let mut headers = axum::http::HeaderMap::new();
    if skip + limit < all.len() {
        url.query_pairs_mut()
            .clear()
            .extend_pairs(&rest)
            .append_pair("skip", &(skip + limit).to_string())
            .append_pair("limit", &limit.to_string());
        let link = format!("<{}?{}>; rel=\"next\"", url.path(), url.query().unwrap());
        headers.insert(header::LINK, link.parse().unwrap());
    }
    // The other headers a read of this VTN carries.
    set(&mut headers, header::ETAG, "\"newest-first\"");
    set(&mut headers, header::CACHE_CONTROL, "private, no-cache");
    let page: Vec<Value> = all.into_iter().skip(skip).take(limit).collect();
    (headers, axum::Json(page)).into_response()
}

/// Run the suite against a VTN with one fault. The ids that failed, and what the run wrote to
/// without having created it.
async fn caught(fault: &'static Fault) -> (BTreeSet<&'static str>, Vec<String>) {
    let upstream = match &fault.how {
        Break::Config(configure) => start(configure, Some(real_webhooks()), true).await,
        Break::Webhooks(notifier) => start(|c| c, notifier.map(|make| make()), true).await,
        _ => vtn().await,
    };
    let proxy = behind(&upstream, &fault.how).await;
    let report = run(target(&proxy.base)).await;
    let state = proxy.state.lock().unwrap();
    let strays = state
        .written
        .iter()
        .filter(|path| !state.created.contains_key(*path))
        // The ids no VTN ever gave out: the suite asks for them by name.
        .filter(|path| !path.contains("client-chosen-id"))
        .cloned()
        .collect();
    (failed(&report), strays)
}

#[tokio::test]
async fn every_fault_is_caught_by_exactly_the_checks_that_name_it() {
    let runs: Vec<_> = futures_util::stream::iter(FAULTS)
        .map(|fault| async move { (fault, caught(fault).await) })
        .buffer_unordered(6)
        .collect()
        .await;

    // Collected rather than asserted one by one, so that one run says everything the table needs.
    let mut wrong = String::new();
    let mut by_behaviour = BTreeSet::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (fault, (failed, strays)) in runs {
        assert!(
            strays.is_empty(),
            "{}: the run wrote to {strays:?}, which it did not create",
            fault.name
        );
        let expected: BTreeSet<&str> = fault.caught_by.iter().copied().collect();
        if failed != expected {
            wrong += &format!("\n  {}\n    caught by {failed:?}", fault.name);
        }
        if fault.how.is_behaviour() {
            by_behaviour.extend(failed.iter().copied());
        }
        seen.extend(failed);
    }
    assert!(wrong.is_empty(), "the table disagrees:{wrong}");

    let mut never: BTreeSet<&str> = checks().iter().map(|c| c.id).collect();
    never.retain(|id| !seen.contains(id));
    // Has a test of its own below.
    assert!(never.remove("auth-server-unauthenticated"));
    assert!(never.is_empty(), "never seen failing: {never:?}");

    // What the page says is proven is what was proven.
    let page = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/site/content/docs/conformance.md"
    );
    // The published crate has the tests and not the site.
    let Ok(page) = std::fs::read_to_string(page) else {
        return;
    };
    let page = page.split_whitespace().collect::<Vec<_>>().join(" ");
    let behaviour = FAULTS.iter().filter(|f| f.how.is_behaviour()).count();
    for claim in [
        format!("{} broken VTNs", FAULTS.len()),
        format!("**{behaviour} faults of behaviour**"),
        format!("**{} faults of answers**", FAULTS.len() - behaviour),
        format!(
            "{} of the {} checks have been seen failing on such a VTN",
            by_behaviour.len(),
            checks().len()
        ),
        format!(
            "The other {} have been seen failing only this way",
            checks().len() - by_behaviour.len()
        ),
    ] {
        assert!(
            page.contains(&claim),
            "conformance.md does not say: {claim}"
        );
    }
}

/// On its own, because every other check needs a token and finds the token endpoint through this
/// very answer.
#[tokio::test]
async fn a_vtn_that_names_no_token_url_is_caught() {
    static NO_TOKEN_URL: Break = Break::Body(|x, _, body| {
        if x.path.ends_with("/auth/server") {
            body["tokenURL"] = json!("");
        }
    });
    let proxy = behind(&vtn().await, &NO_TOKEN_URL).await;
    let report = run(Target::new(&proxy.base)).await;
    assert_eq!(
        failed(&report),
        BTreeSet::from(["auth-server-unauthenticated"]),
        "{report}"
    );
}
