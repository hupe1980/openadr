//! What a VEN does when things go wrong: outages, restarts, lost answers, brokers that stop
//! answering, tokens that expire.
//!
//! Most of these were first written as reproductions of a defect.

#![cfg(all(feature = "vtn", feature = "ven", feature = "mqtt"))]

use std::collections::BTreeSet;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering::SeqCst},
};
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use openadr::{
    client::{Client, Credentials, Query, VirtualEndNode},
    core::Clock,
    model::{
        ClientId, Interval, MqttAuthentication, MqttNotifierBinding, ReportResource, Serialization,
        Timestamp, Value, ValuesMap,
    },
    mqtt::{BrokerAddress, BrokerCredentials, Connection, ConnectionConfig, Incoming, Login, QoS},
    ven::{
        DueReport, Meter, NoMeter, Push, StateFile, StateStore, VenConfig, VenError, VenRuntime,
        VenState,
    },
    vtn::{
        Vtn, VtnConfig,
        auth::StaticTokenAuth,
        notify::MqttConfig,
        store::{MemoryStorage, Storage},
    },
};
use serde_json::{Value as Json, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const START: &str = "2026-02-11T07:00:00Z";
const HOUR: i64 = 3_600;

// -- the pieces ------------------------------------------------------------

#[derive(Debug)]
struct HandClock(Mutex<Timestamp>);

impl HandClock {
    fn advance(&self, seconds: i64) {
        let mut now = self.0.lock().unwrap();
        *now = now.checked_add_seconds(seconds).unwrap();
    }
}

impl Clock for HandClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

#[derive(Debug, Default, Clone)]
struct Saved(Arc<Mutex<Option<VenState>>>);

impl StateStore for Saved {
    fn load(&self) -> std::io::Result<Option<VenState>> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, state: &VenState) -> std::io::Result<()> {
        *self.0.lock().unwrap() = Some(state.clone());
        Ok(())
    }
}

/// Reads 1 for every interval, and fails for the events named in it.
#[derive(Default, Clone)]
struct TestMeter(Arc<Mutex<BTreeSet<String>>>);

#[async_trait]
impl Meter for TestMeter {
    async fn read(&self, due: &DueReport) -> Result<Vec<ReportResource>, VenError> {
        if self.0.lock().unwrap().contains(due.event_id.as_str()) {
            return Err(VenError::Meter("broken".into()));
        }
        let name = "site".parse().unwrap();
        let mut resource = due.resource(name, |_| vec![Value::Integer(1)]);
        if due.exceptions.is_some() {
            // Reported when it changes, so it names no interval of the event.
            let reading = ValuesMap::new(due.wire_type(), vec![Value::Integer(1)]);
            resource.intervals = vec![Interval::new(0, vec![reading])];
        }
        Ok(vec![resource])
    }
}

async fn serve(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{addr}")
}

/// A VTN whose clock the VEN shares, reached through a proxy a test can interfere with.
struct Site {
    base: String,
    router: Router,
    clock: Arc<HandClock>,
}

impl Site {
    async fn new() -> Self {
        Self::behind(|_, answer| answer).await
    }

    /// `alter` sees every answer to the VEN, with the request line it answers.
    async fn behind(
        alter: impl Fn(&str, Response) -> Response + Clone + Send + Sync + 'static,
    ) -> Self {
        let clock = Arc::new(HandClock(Mutex::new(START.parse().unwrap())));
        let router = Vtn::builder()
            .storage(MemoryStorage::shared())
            .authenticator(tokens())
            .clock(clock.clone())
            .config(VtnConfig {
                base_path: "/o".into(),
                ..Default::default()
            })
            .build()
            .router();
        let inner = router.clone();
        let proxy = Router::new().fallback(move |request: Request| {
            let (inner, alter) = (inner.clone(), alter.clone());
            async move {
                let line = format!("{} {}", request.method(), request.uri());
                alter(&line, inner.oneshot(request).await.unwrap())
            }
        });
        let base = format!("{}/o", serve(proxy).await);
        Self {
            base,
            router,
            clock,
        }
    }

    async fn bl(&self, method: &str, path: &str, body: Json) -> Json {
        let body = if body.is_null() {
            Body::empty()
        } else {
            Body::from(body.to_string())
        };
        let request = Request::builder()
            .method(method)
            .uri(format!("/o{path}"))
            .header("authorization", "Bearer bl")
            .header("content-type", "application/json")
            .body(body)
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(status.is_success(), "{method} {path}: {status} {bytes:?}");
        serde_json::from_slice(&bytes).unwrap_or(Json::Null)
    }

    async fn program(&self, name: &str) -> String {
        let made = self
            .bl("POST", "/programs", json!({ "programName": name }))
            .await;
        made["id"].as_str().unwrap().to_string()
    }

    async fn event(&self, body: Json) -> String {
        let made = self.bl("POST", "/events", body).await;
        made["id"].as_str().unwrap().to_string()
    }

    async fn reports(&self) -> usize {
        self.bl("GET", "/reports", Json::Null)
            .await
            .as_array()
            .unwrap()
            .len()
    }

    fn ven<M: Meter>(&self, config: VenConfig, meter: M) -> VenRuntime<M> {
        let client = Client::builder(&self.base)
            .unwrap()
            .bearer_token("ven")
            .build()
            .unwrap();
        // The VEN's clock is the test's; `Date` is the host's.
        let config = config.with_max_clock_skew(Duration::from_secs(86_400 * 3650));
        VenRuntime::with_meter(client, config, meter).with_clock(self.clock.clone())
    }
}

fn config() -> VenConfig {
    VenConfig::new("ven-1".parse().unwrap())
}

/// Two one-hour intervals from `start`, with a report owed after each.
fn event(program: &str, name: &str, start: &str, value: i64) -> Json {
    json!({
        "programID": program, "eventName": name,
        "intervalPeriod": { "start": start, "duration": "PT1H" },
        "intervals": [
            { "id": 0, "payloads": [{ "type": "PRICE", "values": [value] }] },
            { "id": 1, "payloads": [{ "type": "PRICE", "values": [value] }] },
        ],
        "reportDescriptors": [{
            "payloadType": "USAGE", "startInterval": 0, "numIntervals": 1, "frequency": 1, "repeat": 2,
        }],
    })
}

async fn file<M: Meter>(ven: &VenRuntime<M>) -> usize {
    ven.submit_due_reports().await.into_result().unwrap().len()
}

// -- reports ---------------------------------------------------------------

#[tokio::test]
async fn the_report_on_the_last_interval_is_filed_after_the_event_ends() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let id = site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), TestMeter::default());
    let (mut filed, mut ended) = (0, 0);
    for _ in 0..180 {
        let outcome = ven.sync().await.unwrap();
        assert!(
            outcome.removed.is_empty(),
            "an ended event was taken for a cancelled one"
        );
        ended += outcome.ended.len();
        filed += file(&ven).await;
        site.clock.advance(60);
    }
    assert_eq!((filed, ended), (2, 1), "filed, ended");
    assert_eq!(site.reports().await, 2);
    assert!(ven.events().iter().all(|e| e.id.as_str() != id));
}

#[tokio::test]
async fn a_report_owed_when_the_ven_stopped_is_filed_after_it_starts_again() {
    let site = Site::new().await;
    let program = site.program("p").await;
    site.event(event(&program, "e", START, 1)).await;
    let saved = Saved::default();
    let first = site
        .ven(config(), TestMeter::default())
        .with_state(saved.clone())
        .unwrap();
    first.sync().await.unwrap();
    drop(first);
    // The event is over and no longer listed when the VEN comes back.
    site.clock.advance(3 * HOUR);
    let again = site
        .ven(config(), TestMeter::default())
        .with_state(saved.clone())
        .unwrap();
    again.sync().await.unwrap();
    assert_eq!(file(&again).await, 2);
    // And once more, with nothing left to do.
    let third = site
        .ven(config(), TestMeter::default())
        .with_state(saved)
        .unwrap();
    third.sync().await.unwrap();
    assert_eq!(file(&third).await, 0);
}

#[tokio::test]
async fn one_broken_meter_does_not_hold_up_the_others() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let broken = site.event(event(&program, "a", START, 1)).await;
    site.event(event(&program, "b", START, 1)).await;
    let meter = TestMeter::default();
    meter.0.lock().unwrap().insert(broken.clone());
    let ven = site.ven(config(), meter.clone());
    ven.sync().await.unwrap();
    site.clock.advance(HOUR + 60);
    let filing = ven.submit_due_reports().await;
    assert_eq!((filing.filed.len(), filing.failed.len()), (1, 1));
    assert_eq!(filing.failed[0].0.event_id.as_str(), broken);
    // Repaired, it is still owed.
    meter.0.lock().unwrap().clear();
    assert_eq!(file(&ven).await, 1);
}

#[tokio::test]
async fn a_moved_event_owes_its_new_reports() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let id = site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), TestMeter::default());
    ven.sync().await.unwrap();
    site.clock.advance(HOUR + 60);
    assert_eq!(file(&ven).await, 1);
    let moved = event(&program, "e", "2026-02-11T10:00:00Z", 1);
    site.bl("PUT", &format!("/events/{id}"), moved).await;
    ven.sync().await.unwrap();
    site.clock.advance(3 * HOUR);
    ven.sync().await.unwrap();
    assert_eq!(file(&ven).await, 1, "10:00 to 11:00 has not been reported");
}

#[tokio::test]
async fn a_filing_whose_answer_was_lost_is_not_filed_again() {
    let lose = Arc::new(AtomicUsize::new(1));
    let losing = lose.clone();
    let site = Site::behind(move |line, answer| {
        // Stored, and then the connection to the VEN breaks.
        if line.starts_with("POST /o/reports") && losing.swap(0, SeqCst) == 1 {
            return StatusCode::BAD_GATEWAY.into_response();
        }
        answer
    })
    .await;
    let program = site.program("p").await;
    site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), TestMeter::default());
    ven.sync().await.unwrap();
    site.clock.advance(HOUR + 60);
    let filing = ven.submit_due_reports().await;
    assert_eq!((filing.filed.len(), filing.failed.len()), (0, 1));
    assert_eq!(file(&ven).await, 0);
    assert_eq!(site.reports().await, 1);
    // A restart that lost its state finds the same thing out.
    let amnesiac = site.ven(config(), TestMeter::default());
    amnesiac.sync().await.unwrap();
    assert_eq!(file(&amnesiac).await, 0);
    assert_eq!(site.reports().await, 1);
}

/// A report by exception is never looked up at the VTN, so filing one is no sign that the event's
/// other reports have been.
#[tokio::test]
async fn a_report_by_exception_does_not_stand_in_for_the_look_up() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let mut body = event(&program, "e", START, 1);
    body["reportDescriptors"] = json!([
        { "payloadType": "DEMAND", "readingType": "DIRECT_READ",
          "conditions": [{ "type": "DELTA_RELATIVE", "values": [0.05] }] },
        { "payloadType": "USAGE", "startInterval": 0, "numIntervals": 1, "frequency": 1, "repeat": 2 },
    ]);
    site.event(body).await;
    site.clock.advance(HOUR + 60);
    let filed = |ven: VenRuntime<TestMeter>| async move {
        ven.sync().await.unwrap();
        file(&ven).await
    };
    assert_eq!(
        filed(site.ven(config(), TestMeter::default())).await,
        2,
        "one of each"
    );
    // Restarted without its state, it files its baseline again, and nothing else.
    assert_eq!(filed(site.ven(config(), TestMeter::default())).await, 1);
}

#[tokio::test]
async fn two_filings_at_once_file_each_report_once() {
    let site = Site::new().await;
    let program = site.program("p").await;
    site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), TestMeter::default());
    ven.sync().await.unwrap();
    site.clock.advance(HOUR + 60);
    let (a, b) = tokio::join!(ven.submit_due_reports(), ven.submit_due_reports());
    assert_eq!(a.filed.len() + b.filed.len(), 1);
    assert_eq!(site.reports().await, 1);
}

// -- the schedule ----------------------------------------------------------

#[tokio::test]
async fn only_the_named_programmes_are_followed() {
    let site = Site::new().await;
    site.program("a").await;
    let other = site.program("b").await;
    site.event(event(&other, "e", START, 9)).await;
    for names in [&["a"][..], &["a", "nobody"], &["nobody"]] {
        let wanted = names.iter().map(|n| n.parse().unwrap());
        let ven = site.ven(config().with_programs(wanted), NoMeter);
        ven.sync().await.unwrap();
        assert!(ven.active_at(ven.now()).is_none(), "{names:?} follows b");
    }
    // A programme created later is found, although the events have not changed since.
    let ven = site.ven(config().with_programs(["c".parse().unwrap()]), NoMeter);
    ven.sync().await.unwrap();
    let late = site.program("c").await;
    site.event(event(&late, "f", START, 3)).await;
    assert_eq!(ven.sync().await.unwrap().added.len(), 1);
    assert!(ven.active_at(ven.now()).is_some());
}

#[tokio::test]
async fn two_edits_within_one_second_are_both_seen() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let id = site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), NoMeter);
    ven.sync().await.unwrap();
    site.bl(
        "PUT",
        &format!("/events/{id}"),
        event(&program, "e", START, 2),
    )
    .await;
    assert_eq!(ven.sync().await.unwrap().updated.len(), 1);
    let payloads = ven.active_at(ven.now()).unwrap().payloads;
    assert_eq!(payloads[0].payload.values, [Value::Integer(2)]);
}

#[tokio::test]
async fn a_tariff_stays_in_force_through_a_long_outage_and_a_restart() {
    let down = Arc::new(AtomicUsize::new(0));
    let is_down = down.clone();
    let site = Site::behind(move |_, answer| match is_down.load(SeqCst) {
        0 => answer,
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    })
    .await;
    let program = site.program("p").await;
    let mut tariff = event(&program, "e", START, 1);
    tariff["duration"] = json!("P9999Y");
    site.event(tariff).await;
    let saved = Saved::default();
    let ven = site
        .ven(config(), NoMeter)
        .with_state(saved.clone())
        .unwrap();
    ven.sync().await.unwrap();
    down.store(1, SeqCst);
    for hour in 1..=100 {
        site.clock.advance(HOUR);
        assert!(ven.sync().await.is_err());
        assert!(
            ven.active_at(ven.now()).is_some(),
            "gone after {hour} h of outage"
        );
    }
    let restarted = site.ven(config(), NoMeter).with_state(saved).unwrap();
    assert!(restarted.sync().await.is_err());
    assert!(
        restarted.active_at(restarted.now()).is_some(),
        "gone after a restart"
    );
}

#[tokio::test]
async fn a_schedule_saved_to_a_file_is_read_back_exactly() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let mut price = event(&program, "e", START, 1);
    price["intervals"][0]["payloads"][0]["values"] = json!([0.2098, "text", true]);
    site.event(price).await;
    // As every real clock does, this one stands between two seconds.
    {
        let mut now = site.clock.0.lock().unwrap();
        *now = now.checked_add(Duration::from_micros(123_456)).unwrap();
    }
    let path = std::env::temp_dir().join(format!("openadr-ven-{}.json", std::process::id()));
    let file = StateFile::new(&path);
    let ven = site
        .ven(config(), NoMeter)
        .with_state(file.clone())
        .unwrap();
    ven.sync().await.unwrap();
    let state = file.load().unwrap().expect("saved");
    std::fs::remove_file(&path).unwrap();
    assert_eq!(state.events.len(), 1);
    assert_eq!(state.events[0].event, ven.events()[0]);
    assert_eq!(state.programs.len(), 1);
}

#[tokio::test]
async fn an_event_that_a_shifting_listing_skipped_is_not_taken_for_cancelled() {
    // One event is hidden from one listing, as happens when another is deleted between two pages.
    let hide = Arc::new(AtomicUsize::new(0));
    let hiding = hide.clone();
    let site = Site::behind(move |line, answer| {
        if line.starts_with("GET /o/events?") && hiding.swap(0, SeqCst) == 1 {
            return axum::Json(json!([])).into_response();
        }
        answer
    })
    .await;
    let program = site.program("p").await;
    let hidden = site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), TestMeter::default());
    ven.sync().await.unwrap();
    hide.store(1, SeqCst);
    // Something changes, or the listing would be a 304.
    site.event(event(&program, "f", "2026-02-13T07:00:00Z", 1))
        .await;
    let outcome = ven.sync().await.unwrap();
    assert!(
        outcome.removed.is_empty() && outcome.ended.is_empty(),
        "{outcome:?}"
    );
    assert!(ven.active_at(ven.now()).is_some());
    // And when it is cancelled after all, that is noticed.
    site.bl("DELETE", &format!("/events/{hidden}"), Json::Null)
        .await;
    assert_eq!(ven.sync().await.unwrap().removed.len(), 1);
    assert!(ven.active_at(ven.now()).is_none());
}

#[tokio::test]
async fn an_ended_event_that_is_extended_returns_to_the_schedule() {
    let site = Site::new().await;
    let program = site.program("p").await;
    let id = site.event(event(&program, "e", START, 1)).await;
    let ven = site.ven(config(), TestMeter::default());
    ven.sync().await.unwrap();
    site.clock.advance(2 * HOUR + 60);
    assert_eq!(ven.sync().await.unwrap().ended.len(), 1);
    assert_eq!(file(&ven).await, 2);
    let mut longer = event(&program, "e", START, 1);
    longer["intervals"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": 2, "payloads": [{ "type": "PRICE", "values": [5] }] }));
    longer["reportDescriptors"][0]["repeat"] = json!(3);
    site.bl("PUT", &format!("/events/{id}"), longer).await;
    assert_eq!(ven.sync().await.unwrap().updated.len(), 1);
    assert_eq!(ven.active_at(ven.now()).unwrap().payloads[0].interval_id, 2);
    site.clock.advance(HOUR);
    assert_eq!(file(&ven).await, 1, "only the new window is owed");
}

// -- the whole loop --------------------------------------------------------

#[tokio::test]
async fn run_follows_the_schedule_through_an_outage_and_files_what_is_owed() {
    let down = Arc::new(AtomicUsize::new(0));
    let is_down = down.clone();
    let site = Site::behind(move |_, answer| match is_down.load(SeqCst) {
        0 => answer,
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    })
    .await;
    let program = site.program("p").await;
    site.event(event(&program, "e", START, 7)).await;
    let mut config = config().with_poll_interval(Duration::from_millis(20));
    config.push_spread = Duration::ZERO;
    let ven = Arc::new(site.ven(config, TestMeter::default()));
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    let running = tokio::spawn({
        let ven = ven.clone();
        async move {
            ven.run(move |in_force| {
                let _ = tell.send(
                    in_force
                        .iter()
                        .map(|s| s.payloads[0].interval_id)
                        .collect::<Vec<_>>(),
                );
            })
            .await
        }
    });
    let patience = Duration::from_secs(20);
    let next = tokio::time::timeout(patience, told.recv()).await.unwrap();
    assert_eq!(next, Some(vec![0]));

    down.store(1, SeqCst);
    tokio::time::sleep(Duration::from_millis(60)).await;
    site.clock.advance(2 * HOUR + 60);
    down.store(0, SeqCst);
    let next = tokio::time::timeout(patience, told.recv()).await.unwrap();
    assert_eq!(next, Some(vec![]), "the event is over");
    tokio::time::timeout(patience, async {
        while site.reports().await < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both reports are filed after the outage");
    assert!(!running.is_finished());
    running.abort();
}

/// The VTN comes back from an outage without this VEN: restored from a backup, or replaced.
#[tokio::test]
async fn run_enrols_again_at_a_vtn_that_lost_the_ven() {
    let down = Arc::new(AtomicUsize::new(0));
    let is_down = down.clone();
    let site = Site::behind(move |_, answer| match is_down.load(SeqCst) {
        0 => answer,
        _ => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    })
    .await;
    let config = config()
        .with_poll_interval(Duration::from_millis(20))
        .with_resources(["meter".parse().unwrap()]);
    let ven = Arc::new(site.ven(config, NoMeter));
    let running = tokio::spawn({
        let ven = ven.clone();
        async move { ven.run(|_| {}).await }
    });
    let enrolled = async || {
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let resources = site.bl("GET", "/resources", Json::Null).await;
                if let Some(made) = resources.as_array().unwrap().first() {
                    return made["venID"].as_str().unwrap().to_string();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the VEN and its resource are at the VTN")
    };
    let first = enrolled().await;
    down.store(1, SeqCst);
    site.bl("DELETE", &format!("/vens/{first}"), Json::Null)
        .await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    down.store(0, SeqCst);
    let second = enrolled().await;
    assert_ne!(first, second);
    assert_eq!(ven.ven_id().unwrap().as_str(), second);
    assert!(!running.is_finished());
    running.abort();
}

/// A VTN that a test can swap for another behind one address.
#[derive(Clone)]
struct Swapped(Arc<Mutex<Option<Router>>>);

impl Swapped {
    async fn serve(first: &Router) -> (Self, String) {
        let now = Arc::new(Mutex::new(Some(first.clone())));
        let swapped = Self(now.clone());
        let front = Router::new().fallback(move |request: Request| {
            let router = now.lock().unwrap().clone();
            async move {
                match router {
                    Some(router) => router.oneshot(request).await.unwrap(),
                    None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                }
            }
        });
        (swapped, format!("{}/o", serve(front).await))
    }

    async fn replace(&self, by: &Router) {
        *self.0.lock().unwrap() = None;
        tokio::time::sleep(Duration::from_millis(200)).await;
        *self.0.lock().unwrap() = Some(by.clone());
    }
}

fn tokens() -> Arc<StaticTokenAuth> {
    Arc::new(
        StaticTokenAuth::new("http://unused/auth/token")
            .with_business_logic("bl", ClientId::new("bl").unwrap())
            .with_ven("ven", ClientId::new("ven-client").unwrap()),
    )
}

/// The VTN comes back without the broker it had: reports go over REST, whether or not it still
/// knows this VEN, and whether or not it gives it the id it had.
#[tokio::test]
async fn run_leaves_a_broker_the_vtn_no_longer_has() {
    let vtn = |storage: Arc<dyn Storage>, uploads: bool, clock: Arc<HandClock>| {
        let mut builder = Vtn::builder()
            .storage(storage)
            .authenticator(tokens())
            .clock(clock)
            .config(VtnConfig {
                base_path: "/o".into(),
                ..Default::default()
            });
        if uploads {
            let nowhere = "mqtt://127.0.0.1:1";
            builder = builder
                .mqtt(MqttNotifierBinding {
                    upstream_supported: true,
                    uris: vec![nowhere.into()],
                    serialization: Serialization::Json,
                    authentication: MqttAuthentication::Anonymous,
                })
                .mqtt_uploads(MqttConfig::new(nowhere));
        }
        builder.build().router()
    };
    for same_store in [true, false] {
        let clock = Arc::new(HandClock(Mutex::new(START.parse().unwrap())));
        let store = MemoryStorage::shared();
        let first = vtn(store.clone(), true, clock.clone());
        let store = if same_store {
            store
        } else {
            MemoryStorage::shared()
        };
        let second = vtn(store, false, clock.clone());
        let (front, base) = Swapped::serve(&first).await;
        let site = Site {
            base,
            router: second.clone(),
            clock,
        };
        let config = config()
            .with_poll_interval(Duration::from_millis(20))
            .with_reports_over_mqtt();
        let ven = Arc::new(site.ven(config, TestMeter::default()));
        let running = tokio::spawn({
            let ven = ven.clone();
            async move { ven.run(|_| {}).await }
        });
        tokio::time::timeout(Duration::from_secs(20), async {
            while ven.ven_id().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("enrolled at the first VTN");
        tokio::time::sleep(Duration::from_millis(200)).await;
        front.replace(&second).await;
        let program = site.program("p").await;
        site.event(event(&program, "e", START, 1)).await;
        tokio::time::timeout(Duration::from_secs(20), async {
            while ven.events().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("reads the event at the second VTN");
        site.clock.advance(3 * HOUR);
        tokio::time::timeout(Duration::from_secs(20), async {
            while site.reports().await < 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("both reports over REST, same store: {same_store}"));
        assert!(!running.is_finished());
        running.abort();
    }
}

/// A replacement that starts counting where the first did gives this VEN the id it had, and knows
/// nothing of its subscription.
#[cfg(feature = "websocket")]
#[tokio::test]
async fn run_subscribes_again_at_a_vtn_that_gives_it_the_same_id() {
    let vtn = || {
        Vtn::builder()
            .storage(MemoryStorage::shared())
            .authenticator(tokens())
            .config(VtnConfig {
                base_path: "/o".into(),
                ..Default::default()
            })
            .websocket(openadr::vtn::WebSocketPolicy {
                require_tls: false,
                ..Default::default()
            })
            .build()
            .router()
    };
    let (first, second) = (vtn(), vtn());
    let (front, base) = Swapped::serve(&first).await;
    let client = Client::<VirtualEndNode>::builder(&base)
        .unwrap()
        .bearer_token("ven")
        .allow_insecure_websocket()
        .build()
        .unwrap();
    let config = config()
        .with_poll_interval(Duration::from_millis(20))
        .with_push(Push::WebSocket);
    let ven = Arc::new(VenRuntime::new(client, config));
    let running = tokio::spawn({
        let ven = ven.clone();
        async move { ven.run(|_| {}).await }
    });
    let mut ids = Vec::new();
    for router in [&first, &second] {
        let site = Site {
            base: base.clone(),
            router: router.clone(),
            clock: Arc::new(HandClock(Mutex::new(START.parse().unwrap()))),
        };
        if !ids.is_empty() {
            front.replace(router).await;
        }
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let held = site.bl("GET", "/subscriptions", Json::Null).await;
                if !held.as_array().unwrap().is_empty() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("subscribed");
        ids.push(ven.ven_id());
    }
    assert_eq!(ids[0], ids[1]);
    running.abort();
}

/// A captive portal, the first thing a device behind one hears.
#[tokio::test]
async fn run_waits_out_a_temporary_redirect() {
    let portal = Router::new().fallback(|| async {
        (
            StatusCode::FOUND,
            [(header::LOCATION, "http://portal.invalid/login")],
        )
    });
    let ven = VenRuntime::new(client_at(&serve(portal).await), config());
    let ended = tokio::time::timeout(Duration::from_secs(1), ven.run(|_| {})).await;
    assert!(ended.is_err(), "{ended:?}");
}

#[tokio::test]
async fn run_returns_when_the_credential_is_refused() {
    let site = Site::new().await;
    let client = Client::builder(&site.base)
        .unwrap()
        .bearer_token("wrong")
        .build()
        .unwrap();
    let ven = VenRuntime::new(client, config());
    let ended = tokio::time::timeout(Duration::from_secs(10), ven.run(|_| {})).await;
    let Err(VenError::Client(e)) = ended.expect("it does not retry a wrong token for ever") else {
        panic!("not a client error");
    };
    assert!(matches!(e.status(), Some(401 | 403)), "{e}");
}

// -- the client ------------------------------------------------------------

fn client_at(base: &str) -> Client<VirtualEndNode> {
    Client::builder(base)
        .unwrap()
        .bearer_token("t")
        .build()
        .unwrap()
}

#[tokio::test]
async fn next_links_that_form_a_ring_are_an_error() {
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let vtn = Router::new().fallback(move |request: Request| {
        count.fetch_add(1, SeqCst);
        let to = if request.uri().to_string().contains("x=1") {
            2
        } else {
            1
        };
        async move {
            Response::builder()
                .header(header::LINK, format!("</o/events?x={to}>; rel=\"next\""))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("[]"))
                .unwrap()
        }
    });
    let client = client_at(&format!("{}/o", serve(vtn).await));
    let listing = client.events();
    let query = Query::new();
    let all = tokio::time::timeout(Duration::from_secs(5), listing.list_all(&query)).await;
    assert!(all.expect("the walk ends").is_err());
    assert!(asked.load(SeqCst) <= 4, "{} requests", asked.load(SeqCst));
}

#[tokio::test]
async fn a_redirect_does_not_carry_the_secret_to_another_origin() {
    let received = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = received.clone();
    let other = serve(Router::new().fallback(move |body: String| {
        sink.lock().unwrap().push(body);
        async { StatusCode::BAD_REQUEST }
    }))
    .await;
    let token = serve(Router::new().fallback(move || {
        let to = format!("{other}/x");
        async move { (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, to)]) }
    }))
    .await;
    let credentials =
        Credentials::new("id", "S3CRET").with_token_url(format!("{token}/t").parse().unwrap());
    let client = Client::<VirtualEndNode>::builder("http://127.0.0.1:1/o")
        .unwrap()
        .credentials(credentials)
        .build()
        .unwrap();
    assert!(client.access_token().await.is_err());
    assert!(
        received.lock().unwrap().is_empty(),
        "the redirect was followed"
    );
}

#[tokio::test]
async fn concurrent_requests_share_a_token_and_a_revoked_one_is_replaced() {
    let minted = Arc::new(AtomicUsize::new(0));
    let oldest = Arc::new(AtomicUsize::new(0));
    let (mint, valid_from) = (minted.clone(), oldest.clone());
    let vtn = Router::new().fallback(move |request: Request| {
        let (mint, valid_from) = (mint.clone(), valid_from.clone());
        async move {
            if request.uri().path().ends_with("token") {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let n = mint.fetch_add(1, SeqCst) + 1;
                let body = json!({ "access_token": n.to_string(), "token_type": "Bearer", "expires_in": 3600 });
                return axum::Json(body).into_response();
            }
            let bearer = request.headers()[header::AUTHORIZATION].to_str().unwrap();
            let n: usize = bearer.trim_start_matches("Bearer ").parse().unwrap();
            match n > valid_from.load(SeqCst) {
                true => axum::Json(json!([])).into_response(),
                false => StatusCode::UNAUTHORIZED.into_response(),
            }
        }
    });
    let base = serve(vtn).await;
    let credentials =
        Credentials::new("id", "s").with_token_url(format!("{base}/token").parse().unwrap());
    let client = Client::<VirtualEndNode>::builder(&format!("{base}/o"))
        .unwrap()
        .credentials(credentials)
        .build()
        .unwrap();
    let burst = async |client: &Client<VirtualEndNode>| {
        let requests = (0..20).map(|_| {
            let client = client.clone();
            tokio::spawn(async move { client.events().list().await })
        });
        for request in requests.collect::<Vec<_>>() {
            request.await.unwrap().unwrap();
        }
    };
    burst(&client).await;
    assert_eq!(minted.load(SeqCst), 1);
    oldest.store(1, SeqCst);
    burst(&client).await;
    assert_eq!(
        minted.load(SeqCst),
        2,
        "one replacement for twenty refusals"
    );
}

#[tokio::test]
async fn a_credential_goes_to_the_configured_origin_only() {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let other = serve(Router::new().fallback(move || {
        count.fetch_add(1, SeqCst);
        async { axum::Json(json!([])) }
    }))
    .await;
    // A path that is a URL.
    let client = client_at("http://127.0.0.1:1/o");
    let answer = client
        .get_all_json::<Json>(&format!("{other}/x"), &Query::new())
        .await;
    assert!(answer.is_err());
    // A next link to elsewhere.
    let to = format!("<{other}/events>; rel=\"next\"");
    let vtn = Router::new().fallback(move || {
        let link = to.clone();
        async move { ([(header::LINK, link)], axum::Json(json!([]))) }
    });
    let client = client_at(&format!("{}/o", serve(vtn).await));
    assert!(client.events().list_all(&Query::new()).await.is_err());
    assert_eq!(seen.load(SeqCst), 0);
}

#[tokio::test]
async fn retry_after_is_read_and_a_refusal_is_told_from_an_outage() {
    for (status, value, seconds, retriable) in [
        (StatusCode::SERVICE_UNAVAILABLE, "7", Some(7), true),
        (StatusCode::TOO_MANY_REQUESTS, "1", Some(1), true),
        (StatusCode::BAD_GATEWAY, "", None, true),
        (StatusCode::FORBIDDEN, "", None, false),
    ] {
        let vtn =
            Router::new().fallback(move || async move { (status, [(header::RETRY_AFTER, value)]) });
        let error = client_at(&serve(vtn).await)
            .events()
            .list()
            .await
            .unwrap_err();
        assert_eq!(
            error.retry_after(),
            seconds.map(Duration::from_secs),
            "{status}"
        );
        assert_eq!(error.is_retriable(), retriable, "{status}");
    }
}

#[tokio::test]
async fn a_retry_is_not_earlier_than_the_vtn_asked() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let log = calls.clone();
    let vtn = Router::new().fallback(move || {
        log.lock().unwrap().push(std::time::Instant::now());
        async {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::RETRY_AFTER, "3")],
            )
        }
    });
    let ven = VenRuntime::new(client_at(&serve(vtn).await), config());
    let _ = tokio::time::timeout(Duration::from_millis(3_500), ven.run(|_| {})).await;
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2, "the first backoff alone would be a second");
    assert!(calls[1] - calls[0] >= Duration::from_secs(3));
}

// -- the broker connection -------------------------------------------------

async fn packet(stream: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
    let kind = stream.read_u8().await.ok()?;
    let (mut length, mut shift) = (0_usize, 0);
    loop {
        let byte = stream.read_u8().await.ok()?;
        length |= usize::from(byte & 127) << shift;
        shift += 7;
        if byte & 128 == 0 {
            break;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.ok()?;
    Some((kind, body))
}

const CONNACK: [u8; 4] = [0x20, 2, 0, 0];

async fn listen() -> (tokio::net::TcpListener, BrokerAddress) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("mqtt://{}", listener.local_addr().unwrap());
    (listener, BrokerAddress::parse(&url).unwrap())
}

fn quick() -> ConnectionConfig {
    ConnectionConfig {
        client_id: "x".into(),
        ack_timeout: Duration::from_millis(200),
        max_backoff: Duration::from_millis(100),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_broker_that_stops_answering_is_left() {
    // Accepts, then swallows everything: no SUBACK, no PINGRESP.
    for (filters, keep_alive) in [(vec!["t"], 30_000), (vec![], 50)] {
        let (listener, address) = listen().await;
        let config = ConnectionConfig {
            keep_alive: Duration::from_millis(keep_alive),
            ..quick()
        };
        let filters = filters
            .iter()
            .map(|f| (f.to_string(), QoS::AtLeastOnce))
            .collect();
        let (events, _keep) = tokio::sync::mpsc::channel(64);
        let _connection = Connection::open(address, config, filters, events);
        let twice = async {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    packet(&mut stream).await;
                    stream.write_all(&CONNACK).await.unwrap();
                    while packet(&mut stream).await.is_some() {}
                });
            }
        };
        tokio::time::timeout(Duration::from_secs(10), twice)
            .await
            .expect("the silent broker was never given up on");
    }
}

#[tokio::test]
async fn a_tls_peer_that_says_nothing_is_left() {
    let (listener, address) = listen().await;
    let url = format!("mqtts://localhost:{}", address.port());
    let (events, mut incoming) = tokio::sync::mpsc::channel(8);
    let _connection =
        Connection::open(BrokerAddress::parse(&url).unwrap(), quick(), vec![], events);
    let _peer = listener.accept().await.unwrap();
    let event = tokio::time::timeout(Duration::from_secs(10), incoming.recv()).await;
    assert!(
        matches!(event, Ok(Some(Incoming::Disconnected(_)))),
        "{event:?}"
    );
}

#[tokio::test]
async fn a_publish_nobody_waits_for_is_not_sent() {
    let (listener, address) = listen().await;
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let (events, _keep) = tokio::sync::mpsc::channel(64);
    let connection = Connection::open(address, quick(), vec![], events);
    for _ in 0..3 {
        let publish = connection.publish("t", b"R".to_vec(), QoS::AtLeastOnce, false);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), publish)
                .await
                .is_err()
        );
    }
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    let (mut stream, _) = listener.accept().await.unwrap();
    packet(&mut stream).await;
    stream.write_all(&CONNACK).await.unwrap();
    let wanted = tokio::spawn(async move {
        connection
            .publish("t", b"wanted".to_vec(), QoS::AtMostOnce, false)
            .await
    });
    let (kind, body) = tokio::time::timeout(Duration::from_secs(5), packet(&mut stream))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kind >> 4, 3);
    assert!(
        body.ends_with(b"wanted"),
        "an abandoned report was sent: {body:?}"
    );
    wanted.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_login_is_fetched_for_every_connect_and_told_when_it_was_refused() {
    let (listener, address) = listen().await;
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let credentials = BrokerCredentials::per_connect(move |refused| {
        log.lock().unwrap().push(refused);
        async move {
            Ok(Login {
                username: Some("u".into()),
                password: Some(if refused { "fresh" } else { "stale" }.into()),
            })
        }
    });
    let (events, _keep) = tokio::sync::mpsc::channel(64);
    let config = ConnectionConfig {
        credentials,
        ..quick()
    };
    let _connection = Connection::open(address, config, vec![], events);
    let (mut first, _) = listener.accept().await.unwrap();
    let (_, body) = packet(&mut first).await.unwrap();
    assert!(body.ends_with(b"stale"));
    first.write_all(&[0x20, 2, 0, 5]).await.unwrap(); // not authorized
    let (mut second, _) = listener.accept().await.unwrap();
    let (_, body) = packet(&mut second).await.unwrap();
    assert!(body.ends_with(b"fresh"));
    assert_eq!(*asked.lock().unwrap(), [false, true]);
}

#[tokio::test]
async fn a_broker_on_an_ipv6_literal_and_without_keep_alive_is_reached() {
    let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
        return; // no IPv6 on this host
    };
    let url = format!("mqtt://{}", listener.local_addr().unwrap());
    let config = ConnectionConfig {
        keep_alive: Duration::ZERO,
        ..quick()
    };
    let (events, mut incoming) = tokio::sync::mpsc::channel(8);
    let _connection = Connection::open(BrokerAddress::parse(&url).unwrap(), config, vec![], events);
    let (mut stream, _) = listener.accept().await.unwrap();
    packet(&mut stream).await;
    stream.write_all(&CONNACK).await.unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), incoming.recv()).await;
    assert!(
        matches!(event, Ok(Some(Incoming::Connected(_)))),
        "{event:?}"
    );
}

#[tokio::test]
async fn a_broker_whose_certificate_nobody_trusts_never_sees_the_login() {
    let signed = rcgen::generate_simple_self_signed(["localhost".to_string()]).unwrap();
    let certificate = signed.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(signed.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.clone()], key.into())
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    for (trusted_roots, reaches_it) in [(vec![], false), (vec![certificate], true)] {
        let (listener, address) = listen().await;
        let url = format!("mqtts://localhost:{}", address.port());
        let (events, _keep) = tokio::sync::mpsc::channel(8);
        let config = ConnectionConfig {
            trusted_roots,
            ack_timeout: Duration::from_secs(5),
            ..quick()
        };
        let _connection =
            Connection::open(BrokerAddress::parse(&url).unwrap(), config, vec![], events);
        let (stream, _) = listener.accept().await.unwrap();
        let first_byte = async {
            let mut stream = acceptor.accept(stream).await.ok()?;
            stream.read_u8().await.ok()
        };
        let seen = tokio::time::timeout(Duration::from_secs(5), first_byte)
            .await
            .unwrap();
        assert_eq!(
            seen,
            reaches_it.then_some(0x10),
            "CONNECT carries the login"
        );
    }
}
