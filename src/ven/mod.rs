//! The VEN runtime: registration, event synchronisation, a maintained timeline, and reporting.
//!
//! Built on the [`client`](crate::client) transport. Business logic stays with the user: meter
//! readings arrive through [`Meter`], and acting on the schedule is the caller's.
//!
//! ```no_run
//! use openadr::ven::{VenConfig, VenRuntime};
//! use openadr::client::{Client, VirtualEndNode};
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client = Client::<VirtualEndNode>::builder("https://vtn.example.com/openadr3/1.1.0")?
//!     .bearer_token("…")
//!     .build()?;
//!
//! let ven = VenRuntime::new(client, VenConfig::new("charge-point-42".parse()?));
//! ven.register().await?;
//!
//! loop {
//!     ven.sync().await?;
//!     if let Some(segment) = ven.active_at(ven.now()) {
//!         println!("in force until {:?}: {:?}", segment.end, segment.payloads);
//!     }
//!     ven.submit_due_reports().await?;
//!     ven.wait_for_work().await;
//! }
//! # }
//! ```
//!
//! ## Polling and push
//!
//! The loop polls, conditionally: [`VenRuntime::sync`] sends the previous `ETag`, so an unchanged
//! cycle costs a `304`. Push is only a hint on top: [`MqttPush`] calls [`Waker::wake`], which
//! shortens the wait in [`VenRuntime::wait_for_work`]; the payload is never read.
//!
//! ## State
//!
//! One [`Timeline`] per programme plus each event's report schedule, both derived from the VTN and
//! rebuilt on change. The only non-derivable state is which reports were already sent, exported by
//! [`VenRuntime::exported_state`] for persistence across restarts.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use async_trait::async_trait;

use crate::client::{Client, ClientError, Query, VirtualEndNode};
use crate::core::{
    Clock, Decision, ExceptionState, Exceptions, IntervalExpander, ReportSchedule, ScheduleOptions,
    Segment, StartJitter, SystemClock, Timeline,
};
use crate::model::{
    ClientName, Event, Interval, ObjectId, PayloadType, Program, ProgramName, Report,
    ReportPayloadDescriptor, ReportRequest, ReportResource, Resource, ResourceName,
    ResourceRequest, Timestamp, Unit, Ven, VenName, VenRequest,
};

#[cfg(feature = "mqtt")]
#[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
mod push;

#[cfg(feature = "mqtt")]
#[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
pub use push::{MqttPush, MqttPushConfig, MqttUpload};

#[cfg(feature = "websocket")]
#[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
mod ws;

#[cfg(feature = "websocket")]
#[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
pub use ws::WebSocketPush;

/// Why the runtime could not do something.
#[derive(Debug, thiserror::Error)]
pub enum VenError {
    /// The VTN refused, or could not be reached.
    #[error(transparent)]
    Client(#[from] ClientError),
    /// An operation needed a registration that has not happened.
    #[error("this VEN has not registered yet; call register() first")]
    NotRegistered,
    /// The VTN's clock and this one disagree by more than the configured tolerance.
    ///
    /// Fatal: intervals are absolute instants, so a wrong clock acts at the wrong time.
    #[error(
        "the VTN's clock is {skew_seconds}s away from ours, which exceeds the {tolerance}s tolerance"
    )]
    ClockSkew {
        /// Measured difference, VTN minus local.
        skew_seconds: i64,
        /// The configured tolerance.
        tolerance: u64,
    },
    /// A meter could not produce the readings a due report needs.
    #[error("could not read the meter: {0}")]
    Meter(String),
    /// The VTN answered, but with something the runtime cannot act on.
    #[error("the VTN's answer cannot be used: {0}")]
    Protocol(String),
}

/// What a VEN is, and how it behaves.
#[derive(Debug, Clone)]
pub struct VenConfig {
    /// The name this VEN registers under. Unique within the VTN.
    pub ven_name: VenName,
    /// The name reports are filed under. Defaults to the VEN name.
    pub client_name: ClientName,
    /// Resources to make sure exist under this VEN.
    ///
    /// Reconciled on [`VenRuntime::register`]: missing ones are created; extra ones are not
    /// deleted, since someone else may own them.
    pub resources: Vec<ResourceName>,
    /// Only follow these programmes. Empty means every programme the VEN can see.
    pub programs: Vec<ProgramName>,
    /// How long a quiet cycle waits before polling again.
    pub poll_interval: StdDuration,
    /// How far the VTN's clock may be from this one before the runtime refuses to act.
    pub max_clock_skew: StdDuration,
    /// Seed for `randomizeStart`.
    ///
    /// The offset is derived from this and the event's identity, so it is stable across restarts.
    /// Give each unit in a fleet a different seed, or they all randomize identically.
    pub randomization_seed: u64,
    /// The reading of the ambiguous corners of §7.5.
    pub schedule: ScheduleOptions,
    /// How far back a cycle looks for reports it owes.
    ///
    /// Only needs to cover downtime. Duplicates are prevented by [`VenState::reported`], which
    /// should be persisted across restarts.
    pub report_catchup: StdDuration,
}

impl VenConfig {
    /// A configuration for a VEN registering under a name.
    pub fn new(ven_name: VenName) -> Self {
        let client_name =
            ClientName::new(ven_name.as_str()).expect("a VEN name is a valid client name");
        Self {
            ven_name,
            client_name,
            resources: Vec::new(),
            programs: Vec::new(),
            poll_interval: StdDuration::from_secs(60),
            max_clock_skew: StdDuration::from_secs(30),
            randomization_seed: 0,
            schedule: ScheduleOptions::default(),
            report_catchup: StdDuration::from_secs(24 * 60 * 60),
        }
    }

    /// Register these resources.
    pub fn with_resources(mut self, names: impl IntoIterator<Item = ResourceName>) -> Self {
        self.resources = names.into_iter().collect();
        self
    }

    /// Follow only these programmes.
    pub fn with_programs(mut self, programs: impl IntoIterator<Item = ProgramName>) -> Self {
        self.programs = programs.into_iter().collect();
        self
    }

    /// Set the idle poll interval.
    pub fn with_poll_interval(mut self, interval: StdDuration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Set how far the VTN's clock may be from this one.
    pub fn with_max_clock_skew(mut self, tolerance: StdDuration) -> Self {
        self.max_clock_skew = tolerance;
        self
    }

    /// Set the randomization seed. Give every unit in a fleet a different one.
    pub fn with_randomization_seed(mut self, seed: u64) -> Self {
        self.randomization_seed = seed;
        self
    }
}

/// One report the VTN has asked for and the VEN now owes.
///
/// Everything a meter needs to answer, and nothing about how to answer it.
#[derive(Debug, Clone, PartialEq)]
pub struct DueReport {
    /// The event whose `reportDescriptor` asked for this.
    pub event_id: ObjectId,
    /// The programme that event belongs to.
    pub program_id: ObjectId,
    /// Which descriptor on that event, by position.
    pub descriptor: usize,
    /// Which report in that descriptor's sequence, counted from the event's first interval.
    pub sequence: u64,
    /// What to measure.
    pub payload_type: PayloadType,
    /// The descriptor's `payloadLabel` `[CL API-17]`, used as the payloads' `type` (see
    /// [`DueReport::wire_type`]). A meter may ignore it: payloads typed as
    /// [`payload_type`](Self::payload_type) are relabelled before filing.
    pub payload_label: Option<String>,
    /// Set when the descriptor reports by exception `[CL API-13]`.
    ///
    /// The report is then offered every cycle and filed only when a condition or the heartbeat
    /// fires. A meter need not look at it.
    pub exceptions: Option<Exceptions>,
    /// How to measure it, if the descriptor said.
    pub reading_type: Option<crate::model::ReadingType>,
    /// The unit, if the descriptor said.
    pub units: Option<Unit>,
    /// Report one aggregated series rather than one per resource `[UG §7.7]`.
    ///
    /// A [`Meter`] may ignore this: the runtime sums per-resource series into
    /// `AGGREGATED_REPORT`. Return a single series with that name to aggregate yourself.
    pub aggregate: bool,
    /// The interval ids to quote, empty when the VEN chooses its own.
    pub interval_ids: Vec<i32>,
    /// Start of the covered range.
    pub covers_from: Timestamp,
    /// End of the covered range, if bounded.
    pub covers_to: Option<Timestamp>,
}

impl DueReport {
    /// The `type` to put on this report's payloads: the descriptor's `payloadLabel` when it has
    /// one, else its `payloadType` `[CL API-17]`.
    pub fn wire_type(&self) -> PayloadType {
        self.payload_label
            .as_deref()
            .and_then(|label| PayloadType::new(label).ok())
            .unwrap_or_else(|| self.payload_type.clone())
    }

    /// The key under which this report is remembered as sent.
    fn key(&self) -> (ObjectId, usize, u64) {
        (self.event_id.clone(), self.descriptor, self.sequence)
    }
}

/// Where a report's numbers come from.
///
/// The runtime handles timing, coverage and de-duplication; this supplies the readings.
#[async_trait]
pub trait Meter: Send + Sync + 'static {
    /// Produce the resource series for one due report.
    ///
    /// An empty vector skips the report without marking it sent, so it is offered again next
    /// cycle.
    async fn read(&self, due: &DueReport) -> Result<Vec<ReportResource>, VenError>;
}

/// A meter with nothing to say.
///
/// The default, for a VEN that only follows a schedule and files no reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoMeter;

#[async_trait]
impl Meter for NoMeter {
    async fn read(&self, _due: &DueReport) -> Result<Vec<ReportResource>, VenError> {
        Ok(Vec::new())
    }
}

/// A report [`VenRuntime::submit_due_reports`] filed.
#[derive(Debug, Clone, PartialEq)]
pub enum FiledReport {
    /// Created over REST: the VTN's object, with its id.
    Created(Report),
    /// Published over MQTT `[Def §MQTT Upstream]` and acknowledged by the broker. There is no id,
    /// and a refusal by the VTN is not visible.
    Uploaded(ReportRequest),
}

impl FiledReport {
    /// The VTN's id for the report, when it said one.
    pub fn id(&self) -> Option<&ObjectId> {
        match self {
            FiledReport::Created(report) => Some(&report.id),
            FiledReport::Uploaded(_) => None,
        }
    }

    /// What was filed.
    pub fn request(&self) -> &ReportRequest {
        match self {
            FiledReport::Created(report) => &report.content,
            FiledReport::Uploaded(request) => request,
        }
    }
}

/// What one [`VenRuntime::sync`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Whether anything moved at all. `false` is the `304` case.
    pub changed: bool,
    /// Events that appeared.
    pub added: Vec<ObjectId>,
    /// Events whose `modificationDateTime` advanced.
    pub updated: Vec<ObjectId>,
    /// Events that are gone — cancelled, in OpenADR's vocabulary.
    pub removed: Vec<ObjectId>,
}

impl SyncOutcome {
    /// Whether the schedule this VEN is acting on has changed.
    pub fn is_quiet(&self) -> bool {
        !self.changed
    }
}

/// The part of a VEN's state that a restart would otherwise lose.
///
/// Everything else is re-derived from the VTN on the next sync. Persist this to avoid refiling
/// reports after a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VenState {
    /// The VEN object's id, once registered.
    pub ven_id: Option<ObjectId>,
    /// Reports already submitted, as `eventID:descriptor:sequence`.
    pub reported: BTreeSet<String>,
}

/// The runtime.
#[derive(Debug)]
pub struct VenRuntime<M = NoMeter> {
    client: Client<VirtualEndNode>,
    config: VenConfig,
    clock: Arc<dyn Clock>,
    meter: M,
    inner: RwLock<Inner>,
    /// Shortens the next wait when something tells the VEN not to bother sleeping.
    ///
    /// `Notify` holds one permit, so a hint arriving mid-sync is kept and repeated hints collapse.
    wake: Arc<tokio::sync::Notify>,
}

#[derive(Debug, Default)]
struct Inner {
    ven_id: Option<ObjectId>,
    /// The resources this VEN means to have.
    ///
    /// Seeded from [`VenConfig::resources`]; grows through [`VenRuntime::add_resource`].
    desired: Vec<ResourceName>,
    resources: BTreeMap<ResourceName, ObjectId>,
    events_etag: Option<String>,
    events: BTreeMap<ObjectId, Event>,
    /// The instant each event's `0001-01-01` start resolves to: when this version was first read.
    /// Fixed so that rebuilds do not slide a "now" event forward (see [`Timeline::build_with`]).
    anchors: BTreeMap<ObjectId, Timestamp>,
    programs: BTreeMap<ObjectId, Program>,
    timelines: BTreeMap<ObjectId, Timeline>,
    /// When the timelines were last built, which is what makes them expire.
    built_at: Option<Timestamp>,
    reported: BTreeSet<(ObjectId, usize, u64)>,
    /// What each resource last reported for each conditioned descriptor, which every condition is
    /// measured from. Not persisted: after a restart the first reading is a fresh baseline.
    exceptions: BTreeMap<(ObjectId, usize, ResourceName), ExceptionState>,
    /// How many reports each conditioned descriptor has filed, which numbers the next.
    exception_counts: BTreeMap<(ObjectId, usize), u64>,
    /// Files reports over MQTT instead of REST, once installed.
    #[cfg(feature = "mqtt")]
    uploader: Option<Arc<MqttUpload>>,
}

impl Inner {
    /// The expander to resolve one event against: anchored where it was first read.
    fn expander(&self, event_id: &ObjectId, fallback: Timestamp) -> IntervalExpander {
        IntervalExpander::at(self.anchors.get(event_id).copied().unwrap_or(fallback))
    }

    /// Whether the timelines no longer reach far enough ahead to act on.
    ///
    /// Timelines cover a fixed horizon from the last build, so an unchanging schedule (every poll
    /// a `304`) still needs periodic rebuilds.
    fn timelines_are_stale(&self, now: Timestamp) -> bool {
        match self.built_at {
            None => !self.events.is_empty(),
            Some(built) => now < built || now.as_second() - built.as_second() >= TIMELINE_REFRESH,
        }
    }

    /// Rebuild every programme's timeline against the current anchors.
    fn rebuild_timelines(&mut self, now: Timestamp, config: &VenConfig) {
        self.timelines = build_timelines(
            &self.events,
            &self.anchors,
            now,
            config.poll_interval,
            config.randomization_seed,
        );
        self.built_at = Some(now);
    }
}

/// Shortens a VEN's next wait.
///
/// Push sources only wake the VEN, which then re-reads from the VTN; message bodies are never
/// trusted, so a bad push source can at worst cause extra polls. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Waker(Arc<tokio::sync::Notify>);

impl Waker {
    /// Cut the current wait short.
    ///
    /// If nobody is waiting, one permit is stored for the next wait; further hints collapse into
    /// it.
    pub fn wake(&self) {
        self.0.notify_one();
    }
}

impl VenRuntime<NoMeter> {
    /// A runtime that follows a schedule and files no reports.
    pub fn new(client: Client<VirtualEndNode>, config: VenConfig) -> Self {
        Self::with_meter(client, config, NoMeter)
    }
}

impl<M: Meter> VenRuntime<M> {
    /// A runtime that reports what a meter reads.
    pub fn with_meter(client: Client<VirtualEndNode>, config: VenConfig, meter: M) -> Self {
        let inner = Inner {
            desired: config.resources.clone(),
            ..Inner::default()
        };
        Self {
            client,
            config,
            clock: Arc::new(SystemClock),
            meter,
            inner: RwLock::new(inner),
            wake: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Override the clock, for deterministic tests.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Restore the state a previous process exported.
    pub fn restore(&self, state: VenState) {
        let mut inner = self.write();
        inner.ven_id = state.ven_id;
        inner.reported = state
            .reported
            .iter()
            .filter_map(|key| {
                let mut parts = key.rsplitn(3, ':');
                let sequence = parts.next()?.parse().ok()?;
                let descriptor = parts.next()?.parse().ok()?;
                let event = ObjectId::new(parts.next()?).ok()?;
                Some((event, descriptor, sequence))
            })
            .collect();
    }

    /// The state worth persisting.
    pub fn exported_state(&self) -> VenState {
        let inner = self.read();
        VenState {
            ven_id: inner.ven_id.clone(),
            reported: inner
                .reported
                .iter()
                .map(|(event, descriptor, sequence)| format!("{event}:{descriptor}:{sequence}"))
                .collect(),
        }
    }

    /// This VEN's own clock.
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// The client this runtime talks to, for wiring a push subscriber or similar onto the same
    /// credentials.
    pub fn client(&self) -> &Client<VirtualEndNode> {
        &self.client
    }

    /// The VEN object's id, once [`VenRuntime::register`] has run.
    pub fn ven_id(&self) -> Option<ObjectId> {
        self.read().ven_id.clone()
    }

    // -- registration ------------------------------------------------------

    /// Make sure this VEN and its resources exist at the VTN.
    ///
    /// Idempotent: the VEN is looked up by its unique `venName` and created only if absent.
    /// Targets are never written; only business logic grants them `[Def §Object Privacy]`.
    pub async fn register(&self) -> Result<Ven, VenError> {
        self.check_clock().await?;

        let existing = self
            .client
            .vens()
            .list_with(&Query::new().ven_name(&self.config.ven_name))
            .await?
            .into_iter()
            .find(|v: &Ven| v.ven_name == self.config.ven_name);

        let ven = match existing {
            Some(ven) => ven,
            None => {
                self.client
                    .vens()
                    .create(&VenRequest::new(self.config.ven_name.clone()))
                    .await?
            }
        };

        self.write().ven_id = Some(ven.id.clone());
        self.reconcile_resources(&ven.id).await?;
        Ok(ven)
    }

    /// Add a resource this VEN should have, and create it at the VTN if it is missing.
    ///
    /// For a gateway that discovers appliances after registering. Idempotent.
    pub async fn add_resource(&self, name: ResourceName) -> Result<(), VenError> {
        {
            let mut inner = self.write();
            if !inner.desired.contains(&name) {
                inner.desired.push(name);
            }
        }
        self.sync_resources().await
    }

    /// Re-run resource reconciliation without re-reading the VEN object.
    ///
    /// Creates any wanted resource the VTN lacks. [`VenRuntime::add_resource`] grows the wanted
    /// set.
    pub async fn sync_resources(&self) -> Result<(), VenError> {
        let ven_id = self.read().ven_id.clone().ok_or(VenError::NotRegistered)?;
        self.reconcile_resources(&ven_id).await
    }

    /// The ids of the resources this runtime knows about, by name.
    pub fn resources(&self) -> BTreeMap<ResourceName, ObjectId> {
        self.read().resources.clone()
    }

    /// Create the wanted resources that do not exist yet.
    async fn reconcile_resources(&self, ven_id: &ObjectId) -> Result<(), VenError> {
        let desired = self.read().desired.clone();
        if desired.is_empty() {
            return Ok(());
        }
        let existing: Vec<Resource> = self
            .client
            .resources()
            .list_all(&Query::new().ven(ven_id))
            .await?;
        let mut by_name: BTreeMap<ResourceName, ObjectId> = existing
            .iter()
            .map(|r| (r.resource_name.clone(), r.id.clone()))
            .collect();

        for name in &desired {
            if by_name.contains_key(name) {
                continue;
            }
            let created = self
                .client
                .resources()
                // No `venID`: the VTN writes it, and a VEN that names it is refused `[CL API-02]`.
                .create(&ResourceRequest::new(name.clone()))
                .await?;
            by_name.insert(name.clone(), created.id);
        }
        self.write().resources = by_name;
        Ok(())
    }

    // -- synchronisation ---------------------------------------------------

    /// Re-read the schedule, conditionally.
    ///
    /// One `GET /events` with the previous `ETag`; an unchanged cycle is a `304`. Rebuilds the
    /// timelines when something changed or they are about to run out.
    pub async fn sync(&self) -> Result<SyncOutcome, VenError> {
        let etag = self.read().events_etag.clone();
        let query = self.event_query();

        let Some(page) = self
            .client
            .events()
            .list_if_changed(&query, etag.as_deref())
            .await?
        else {
            // Nothing changed, but the timelines' horizon still ages.
            let now = self.clock.now();
            let mut inner = self.write();
            if inner.timelines_are_stale(now) {
                inner.rebuild_timelines(now, &self.config);
            }
            return Ok(SyncOutcome::default());
        };

        // `list_if_changed` reads one page. If there may be more (a `next` link `[CL API-16]`, or
        // a full page), read them all and drop the `ETag`, which only covers the first page.
        let full_page = page.more || page.value.len() >= crate::model::MAX_PAGE_LIMIT;
        let events: Vec<Event> = if full_page {
            self.client.events().list_all(&query).await?
        } else {
            page.value
        };

        let mut inner = self.write();
        inner.events_etag = if full_page { None } else { page.etag };

        let incoming: BTreeMap<ObjectId, Event> =
            events.into_iter().map(|e| (e.id.clone(), e)).collect();
        let mut outcome = SyncOutcome::default();
        for (id, event) in &incoming {
            match inner.events.get(id) {
                None => outcome.added.push(id.clone()),
                Some(existing)
                    if existing.modification_date_time != event.modification_date_time =>
                {
                    outcome.updated.push(id.clone())
                }
                Some(_) => {}
            }
        }
        for id in inner.events.keys() {
            if !incoming.contains_key(id) {
                outcome.removed.push(id.clone());
            }
        }
        outcome.changed =
            !(outcome.added.is_empty() && outcome.updated.is_empty() && outcome.removed.is_empty());

        let now = self.clock.now();
        if outcome.changed {
            // Anchor new and changed events; unchanged ones keep their first-read anchor.
            for id in outcome.added.iter().chain(&outcome.updated) {
                inner.anchors.insert(id.clone(), now);
            }
            inner.events = incoming;
            let live: BTreeSet<ObjectId> = inner.events.keys().cloned().collect();
            inner.anchors.retain(|id, _| live.contains(id));
            inner.rebuild_timelines(now, &self.config);
            // Forget a cancelled event's reports so persisted state does not grow unbounded.
            for id in &outcome.removed {
                inner.reported.retain(|(event, _, _)| event != id);
            }
        } else if inner.timelines_are_stale(now) {
            inner.rebuild_timelines(now, &self.config);
        }
        Ok(outcome)
    }

    /// Re-read the programmes this VEN follows.
    ///
    /// Separate from [`VenRuntime::sync`] because programmes change far less often than events.
    pub async fn sync_programs(&self) -> Result<Vec<Program>, VenError> {
        let mut query = Query::new();
        if let [only] = self.config.programs.as_slice() {
            query = query.program_name(only);
        }
        let programs: Vec<Program> = self.client.programs().list_all(&query).await?;
        let wanted: Vec<&ProgramName> = self.config.programs.iter().collect();
        let programs: Vec<Program> = programs
            .into_iter()
            .filter(|p| wanted.is_empty() || wanted.contains(&&p.content.program_name))
            .collect();
        self.write().programs = programs.iter().map(|p| (p.id.clone(), p.clone())).collect();
        Ok(programs)
    }

    fn event_query(&self) -> Query {
        // No `targets`: the grant already decides what this VEN sees `[Def §Object Privacy]`.
        let mut query = Query::new().limit(crate::model::MAX_PAGE_LIMIT);
        // Let the VTN drop events whose intervals have all elapsed.
        query = query.active(true);
        if self.config.programs.len() == 1
            && let Some((id, _)) = self
                .read()
                .programs
                .iter()
                .find(|(_, p)| Some(&p.content.program_name) == self.config.programs.first())
        {
            query = query.program(id);
        }
        query
    }

    // -- the schedule ------------------------------------------------------

    /// The events currently held, as last synchronised.
    pub fn events(&self) -> Vec<Event> {
        self.read().events.values().cloned().collect()
    }

    /// The conflict-resolved timeline for one programme.
    pub fn timeline(&self, program_id: &ObjectId) -> Option<Timeline> {
        self.read().timelines.get(program_id).cloned()
    }

    /// What is in force at an instant, across every programme.
    ///
    /// The specification only resolves overlaps within a programme; across programmes this returns
    /// the highest-priority segment. [`VenRuntime::active_segments`] returns them all.
    pub fn active_at(&self, at: Timestamp) -> Option<Segment> {
        self.active_segments(at).into_iter().min_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.event_id.as_str().cmp(b.event_id.as_str()))
        })
    }

    /// Every programme's segment in force at an instant.
    pub fn active_segments(&self, at: Timestamp) -> Vec<Segment> {
        let inner = self.read();
        inner
            .timelines
            .values()
            .filter_map(|t| t.at(at).cloned())
            .collect()
    }

    /// When the schedule next changes, across every programme.
    pub fn next_change(&self, after: Timestamp) -> Option<Timestamp> {
        let inner = self.read();
        inner
            .timelines
            .values()
            .filter_map(|t| t.next_change(after))
            .min()
    }

    /// How long to sleep: until the schedule moves, or until the next poll, whichever is sooner.
    ///
    /// Measured to the nanosecond: rounding to whole seconds would either spin or act late.
    pub fn time_to_next_wakeup(&self) -> StdDuration {
        let now = self.clock.now();
        let until_change = self.next_change(now).map(|t| {
            let nanos = (t.as_nanosecond() - now.as_nanosecond()).max(0);
            StdDuration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
        });
        match until_change {
            Some(d) => d.min(self.config.poll_interval),
            None => self.config.poll_interval,
        }
    }

    /// Sleep until there is something to do.
    ///
    /// Sleeps for [`VenRuntime::time_to_next_wakeup`], ending early if a [`Waker`] fires.
    pub async fn wait_for_work(&self) {
        let delay = self.time_to_next_wakeup();
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = self.wake.notified() => {}
        }
    }

    /// A handle that shortens the next [`VenRuntime::wait_for_work`].
    ///
    /// For anything that learns of changes sooner than the poll would, such as [`MqttPush`].
    pub fn waker(&self) -> Waker {
        Waker(self.wake.clone())
    }

    // -- reporting ---------------------------------------------------------

    /// The reports that are due now and have not been filed.
    ///
    /// Pure: no network access and no state change. [`VenRuntime::submit_due_reports`] files them.
    pub fn due_reports(&self, at: Timestamp) -> Vec<DueReport> {
        let inner = self.read();
        let mut due = Vec::new();

        // How far back to look; only needs to cover downtime.
        let from = at
            .checked_sub(StdDuration::from_secs(self.config.report_catchup.as_secs()))
            .unwrap_or(Timestamp::MIN);

        for event in inner.events.values() {
            let Some(descriptors) = event.content.report_descriptors.as_ref() else {
                continue;
            };
            // The event's own anchor, so a `0001-01-01` start does not slide.
            let expander = inner.expander(&event.id, at);
            let Ok(sequence) = expander.sequence(&event.content) else {
                // Skip a malformed event without blocking the others.
                continue;
            };
            for (index, descriptor) in descriptors.iter().enumerate() {
                // Reporting by exception replaces the schedule. The heartbeat counts intervals,
                // so it needs an interval's length.
                let period_secs = sequence
                    .declared()
                    .first()
                    .and_then(|first| Some(first.end?.as_second() - first.start.as_second()));
                match Exceptions::for_descriptor(descriptor, period_secs) {
                    Ok(Some(rule)) => {
                        // Probed only while the event runs.
                        let ends = sequence.lifespan_end().or_else(|| {
                            (!sequence.repeats())
                                .then(|| sequence.declared().last().and_then(|i| i.end))
                                .flatten()
                        });
                        let running = sequence.start() <= at && ends.is_none_or(|end| at < end);
                        if running {
                            due.push(DueReport {
                                event_id: event.id.clone(),
                                program_id: event.content.program_id.clone(),
                                descriptor: index,
                                sequence: inner
                                    .exception_counts
                                    .get(&(event.id.clone(), index))
                                    .copied()
                                    .unwrap_or(0),
                                payload_type: descriptor.payload_type.clone(),
                                payload_label: descriptor.payload_label.clone(),
                                exceptions: Some(rule),
                                reading_type: descriptor.reading_type.clone(),
                                units: descriptor.units.clone(),
                                aggregate: descriptor.aggregate,
                                interval_ids: Vec::new(),
                                covers_from: period_secs
                                    .and_then(|secs| at.checked_add_seconds(-secs).ok())
                                    .unwrap_or(at),
                                covers_to: Some(at),
                            });
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        // Do not guess at conditions the VTN should have refused.
                        tracing::warn!(event = %event.id, descriptor = index, error = %e,
                            "report conditions this VEN cannot evaluate; descriptor skipped");
                        continue;
                    }
                }
                let schedule = ReportSchedule::compute_with(
                    descriptor,
                    &sequence,
                    from,
                    at,
                    self.config.schedule,
                );
                for report in schedule.overdue(at, false) {
                    let entry = DueReport {
                        event_id: event.id.clone(),
                        program_id: event.content.program_id.clone(),
                        descriptor: index,
                        sequence: report.sequence,
                        payload_type: descriptor.payload_type.clone(),
                        payload_label: descriptor.payload_label.clone(),
                        exceptions: None,
                        reading_type: descriptor.reading_type.clone(),
                        units: descriptor.units.clone(),
                        aggregate: descriptor.aggregate,
                        interval_ids: report.interval_ids.clone(),
                        covers_from: report.covers_from,
                        covers_to: report.covers_to,
                    };
                    if !inner.reported.contains(&entry.key()) {
                        due.push(entry);
                    }
                }
            }
        }
        due
    }

    /// File every due report the meter can answer.
    ///
    /// A report the meter returns empty stays due; a filed report is remembered so it is never
    /// filed twice.
    ///
    /// # Errors
    ///
    /// The first meter, aggregation or filing failure; reports filed before it stay recorded.
    pub async fn submit_due_reports(&self) -> Result<Vec<FiledReport>, VenError> {
        let now = self.clock.now();
        let mut filed = Vec::new();
        for due in self.due_reports(now) {
            let resources = self.meter.read(&due).await?;
            if resources.is_empty() {
                continue;
            }
            // `[UG §7.7]`: aggregation sums resources into one `AGGREGATED_REPORT` series. A
            // meter that already aggregated passes through untouched.
            let resources = if due.aggregate {
                crate::core::aggregate(resources).map_err(|e| VenError::Meter(e.to_string()))?
            } else {
                resources
            };
            // Payloads must carry the descriptor's label `[CL API-17]`.
            let resources = relabel(resources, &due.payload_type, &due.wire_type());
            // By exception: file only when some resource's reading fires, then reset every
            // resource's baseline.
            let readings = match &due.exceptions {
                Some(rule) => {
                    let readings = latest_readings(&resources, &due.wire_type());
                    let inner = self.read();
                    let fire = readings.iter().any(|(name, value)| {
                        let last = inner.exceptions.get(&(
                            due.event_id.clone(),
                            due.descriptor,
                            name.clone(),
                        ));
                        rule.decide(last, *value, now) != Decision::Hold
                    });
                    if !fire {
                        continue;
                    }
                    readings
                }
                None => Vec::new(),
            };
            let mut request = ReportRequest::new(
                due.event_id.clone(),
                self.config.client_name.clone(),
                resources,
            );
            request.report_name = Some(format!(
                "{}-{}-{}",
                due.wire_type().as_str(),
                due.descriptor,
                due.sequence
            ));
            // `[UG §7.6]`: reports carry payloadDescriptors so values have units.
            let mut descriptor = ReportPayloadDescriptor::new(due.payload_type.clone());
            descriptor.reading_type = due.reading_type.clone();
            descriptor.units = due.units.clone();
            // With a label, the payloads say the label and this descriptor says what it means.
            descriptor.payload_label = due.payload_label.clone();
            request.payload_descriptors = Some(vec![descriptor]);
            let report = self.file(request).await?;
            {
                let mut inner = self.write();
                if due.exceptions.is_some() {
                    for (name, value) in readings {
                        inner.exceptions.insert(
                            (due.event_id.clone(), due.descriptor, name),
                            ExceptionState { value, at: now },
                        );
                    }
                    *inner
                        .exception_counts
                        .entry((due.event_id.clone(), due.descriptor))
                        .or_default() += 1;
                } else {
                    inner.reported.insert(due.key());
                }
            }
            filed.push(report);
        }
        Ok(filed)
    }

    /// File one report: over MQTT when [`VenRuntime::upload_over`] installed an uploader, else
    /// over REST.
    async fn file(&self, request: ReportRequest) -> Result<FiledReport, VenError> {
        #[cfg(feature = "mqtt")]
        {
            // Cloned out first: the lock guard must not live across the publish.
            let uploader = self.read().uploader.clone();
            if let Some(uploader) = uploader {
                uploader.upload(&request).await?;
                return Ok(FiledReport::Uploaded(request));
            }
        }
        Ok(FiledReport::Created(
            self.client.reports().create(&request).await?,
        ))
    }

    /// File reports over the VTN's broker from now on `[Def §MQTT Upstream]`.
    ///
    /// ```no_run
    /// # async fn run(ven: &openadr::ven::VenRuntime) -> Result<(), openadr::ven::VenError> {
    /// // `None` on a VTN that takes no uploads: the runtime keeps using REST.
    /// if let Some(upload) = openadr::ven::MqttUpload::connect(ven).await? {
    ///     ven.upload_over(upload);
    /// }
    /// # Ok(()) }
    /// ```
    #[cfg(feature = "mqtt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
    pub fn upload_over(&self, upload: MqttUpload) {
        self.write().uploader = Some(Arc::new(upload));
    }

    /// Build the interval series a meter usually wants: one per covered interval, values supplied.
    ///
    /// Report intervals quote the event's interval ids so the VTN can correlate them `[UG §7.5]`.
    pub fn intervals_for(
        &self,
        due: &DueReport,
        mut values: impl FnMut(i32) -> Vec<crate::model::Value>,
    ) -> Vec<Interval> {
        due.interval_ids
            .iter()
            .map(|id| {
                Interval::new(
                    *id,
                    crate::std_shim::vec![crate::model::ValuesMap::new(
                        due.wire_type(),
                        values(*id),
                    )],
                )
            })
            .collect()
    }

    // -- the clock ---------------------------------------------------------

    /// Compare this VEN's clock with the VTN's.
    ///
    /// Uses the VTN's `Date` header and returns the skew in seconds (VTN minus local), or `0` when
    /// the VTN sends no `Date`.
    ///
    /// # Errors
    ///
    /// [`VenError::ClockSkew`] beyond [`VenConfig::max_clock_skew`], or a request failure.
    pub async fn check_clock(&self) -> Result<i64, VenError> {
        let Some(server) = self.client.server_time().await? else {
            // A proxy may strip `Date`; that is not an error.
            return Ok(0);
        };
        let skew = server.as_second() - self.clock.now().as_second();
        let tolerance = self.config.max_clock_skew.as_secs();
        if skew.unsigned_abs() > tolerance {
            return Err(VenError::ClockSkew {
                skew_seconds: skew,
                tolerance,
            });
        }
        Ok(skew)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }
}

/// Rename every payload typed `from` to `to`; nothing else is touched.
fn relabel(
    mut resources: Vec<ReportResource>,
    from: &PayloadType,
    to: &PayloadType,
) -> Vec<ReportResource> {
    if from != to {
        resources
            .iter_mut()
            .flat_map(|r| r.intervals.iter_mut())
            .flat_map(|i| i.payloads.iter_mut())
            .filter(|p| p.value_type == *from)
            .for_each(|p| p.value_type = to.clone());
    }
    resources
}

/// Each resource's latest numeric reading of `wire_type`: the first value of that payload in its
/// last interval that carries one. A resource with none is not measured.
fn latest_readings(
    resources: &[ReportResource],
    wire_type: &PayloadType,
) -> Vec<(ResourceName, rust_decimal::Decimal)> {
    resources
        .iter()
        .filter_map(|resource| {
            let value = resource.intervals.iter().rev().find_map(|interval| {
                interval
                    .payloads
                    .iter()
                    .find(|p| p.value_type == *wire_type)
                    .and_then(|p| p.values.first())
                    .and_then(crate::model::Value::as_decimal)
            })?;
            Some((resource.resource_name.clone(), value))
        })
        .collect()
}

/// How far ahead a timeline is built.
///
/// Far enough to schedule against, not so far that a repeating event expands for ever.
const TIMELINE_HORIZON: StdDuration = StdDuration::from_secs(48 * 60 * 60);

/// How much of that horizon may elapse before the timelines are rebuilt, in seconds.
///
/// Half of it, so a timeline always reaches at least a day ahead of the instant it is read at.
const TIMELINE_REFRESH: i64 = TIMELINE_HORIZON.as_secs() as i64 / 2;

/// One timeline per programme, over a window that reaches past the next poll.
///
/// The window gives [`Timeline::next_change`] something to sleep until. `anchors` resolves each
/// event's `0001-01-01` start; `seed` drives `randomizeStart`, applied during expansion so the
/// switch instant itself shifts.
fn build_timelines(
    events: &BTreeMap<ObjectId, Event>,
    anchors: &BTreeMap<ObjectId, Timestamp>,
    now: Timestamp,
    poll_interval: StdDuration,
    seed: u64,
) -> BTreeMap<ObjectId, Timeline> {
    let horizon = now.checked_add(TIMELINE_HORIZON).unwrap_or(Timestamp::MAX);
    // Start one poll back so an event already running is included.
    let from = now
        .checked_sub(StdDuration::from_secs(poll_interval.as_secs().max(1)))
        .unwrap_or(now);

    let mut by_program: BTreeMap<ObjectId, Vec<&Event>> = BTreeMap::new();
    for event in events.values() {
        by_program
            .entry(event.content.program_id.clone())
            .or_default()
            .push(event);
    }
    by_program
        .into_iter()
        .map(|(program_id, events)| {
            let timeline = Timeline::build_with(
                events.iter().map(|e| {
                    let anchor = anchors.get(&e.id).copied().unwrap_or(now);
                    let jitter = StartJitter::new(seed, e.id.as_str(), e.modification_date_time);
                    (
                        &e.id,
                        &e.content,
                        IntervalExpander::at(anchor).with_jitter(jitter),
                    )
                }),
                from,
                horizon,
            );
            (program_id, timeline)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The runtime's futures must be `Send`: a real VEN spawns its loop.
    ///
    /// A `std::sync::RwLock` guard held across an `await` would break this.
    #[allow(dead_code)]
    fn futures_are_send() {
        fn assert_send<T: Send>(_: T) {}
        fn check(runtime: VenRuntime) {
            assert_send(runtime.sync());
            assert_send(runtime.register());
            assert_send(runtime.submit_due_reports());
            assert_send(runtime.sync_programs());
            assert_send(runtime.check_clock());
        }
        let _ = check;
    }

    #[test]
    fn state_survives_a_round_trip_through_its_serialised_form() {
        let state = VenState {
            ven_id: Some("ven-1".parse().unwrap()),
            reported: ["evt-1:0:3".to_string(), "evt-2:1:0".to_string()]
                .into_iter()
                .collect(),
        };
        let json = serde_json::to_string(&state).unwrap();
        let back: VenState = serde_json::from_str(&json).unwrap();
        assert_eq!(state, back);
    }

    #[test]
    fn timelines_are_built_per_programme() {
        use crate::model::{EventRequest, IntervalPeriod, ObjectType, StartTime, Value, ValuesMap};
        let now: Timestamp = "2026-02-11T06:00:00Z".parse().unwrap();
        let make = |id: &str, program: &str| {
            let mut content = EventRequest::new(program.parse().unwrap());
            content.interval_period = Some(IntervalPeriod::new(
                StartTime::At(now),
                "PT1H".parse().unwrap(),
            ));
            content.intervals = Some(crate::std_shim::vec![Interval::new(
                0,
                crate::std_shim::vec![ValuesMap::single(
                    "PRICE".parse().unwrap(),
                    Value::Integer(1)
                )],
            )]);
            Event {
                id: id.parse().unwrap(),
                created_date_time: now,
                modification_date_time: now,
                object_type: ObjectType::Event,
                content,
            }
        };
        let events: BTreeMap<ObjectId, Event> = [make("evt-1", "prg-1"), make("evt-2", "prg-2")]
            .into_iter()
            .map(|e| (e.id.clone(), e))
            .collect();

        let timelines = build_timelines(
            &events,
            &BTreeMap::new(),
            now,
            StdDuration::from_secs(60),
            0,
        );
        assert_eq!(timelines.len(), 2, "one timeline per programme");
        for timeline in timelines.values() {
            assert_eq!(timeline.segments().len(), 1);
        }
    }

    // -- the wake-up ------------------------------------------------------

    fn runtime() -> VenRuntime {
        let client = Client::<VirtualEndNode>::builder("http://vtn.test/openadr3/1.1.0")
            .unwrap()
            .bearer_token("t")
            .build()
            .unwrap();
        VenRuntime::new(client, VenConfig::new("ven-1".parse().unwrap()))
    }

    /// A VEN wakes *at* the transition, not at the second boundary nearest it.
    ///
    /// Truncating to seconds would turn a 1 ms wait into a spin and a 999 ms wait into a late
    /// switch.
    #[test]
    fn the_wait_is_measured_to_the_transition_not_to_the_second() {
        use crate::core::FixedClock;
        use crate::model::{EventRequest, IntervalPeriod, ObjectType, StartTime, Value, ValuesMap};

        // A transition at :01 seen at :00.100 is 900 ms away.
        let now: Timestamp = "2026-02-11T06:00:00Z"
            .parse::<Timestamp>()
            .unwrap()
            .checked_add(core::time::Duration::from_millis(100))
            .unwrap();
        let starts_at: Timestamp = "2026-02-11T06:00:01Z".parse().unwrap();

        let mut content = EventRequest::new("prg-1".parse().unwrap());
        content.interval_period = Some(IntervalPeriod::new(
            StartTime::At(starts_at),
            "PT1H".parse().unwrap(),
        ));
        content.intervals = Some(crate::std_shim::vec![Interval::new(
            0,
            crate::std_shim::vec![ValuesMap::single(
                "PRICE".parse().unwrap(),
                Value::Integer(1)
            )],
        )]);
        let event = Event {
            id: "evt-1".parse().unwrap(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Event,
            content,
        };

        let ven = runtime().with_clock(Arc::new(FixedClock::new(now)));
        {
            let mut inner = ven.write();
            inner.events.insert(event.id.clone(), event);
            inner.rebuild_timelines(now, &ven.config);
        }

        assert_eq!(
            ven.next_change(now),
            Some(starts_at),
            "the transition should be the interval's start"
        );
        assert_eq!(
            ven.time_to_next_wakeup(),
            StdDuration::from_millis(900),
            "a sub-second transition became a wait of zero, which is a spin, or of a whole \
             second, which is late"
        );
    }

    /// `randomizeStart` moves the instant the VEN acts, not only the `start` it reports.
    ///
    /// For every seed, `next_change` must agree with `active_at`, and across seeds the instants
    /// must spread over the window.
    #[test]
    fn randomize_start_moves_the_switch_instant() {
        use crate::core::FixedClock;
        use crate::model::{EventRequest, IntervalPeriod, ObjectType, StartTime, Value, ValuesMap};

        let nominal: Timestamp = "2026-02-11T18:00:00Z".parse().unwrap();
        let now: Timestamp = "2026-02-11T17:45:00Z".parse().unwrap();
        let window = 600_i64;

        let mut content = EventRequest::new("prg-1".parse().unwrap());
        content.interval_period = Some(
            IntervalPeriod::new(StartTime::At(nominal), "PT1H".parse().unwrap())
                .with_randomize_start("PT10M".parse().unwrap()),
        );
        content.intervals = Some(crate::std_shim::vec![Interval::new(
            0,
            crate::std_shim::vec![ValuesMap::single(
                "PRICE".parse().unwrap(),
                Value::Integer(1)
            )],
        )]);
        let event = Event {
            id: "evt-1".parse().unwrap(),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Event,
            content,
        };

        let mut instants = BTreeSet::new();
        for seed in 0..64 {
            let mut config = VenConfig::new("ven-1".parse().unwrap()).with_randomization_seed(seed);
            config.poll_interval = StdDuration::from_secs(60);
            let client = Client::<VirtualEndNode>::builder("http://vtn.test/openadr3/1.1.0")
                .unwrap()
                .bearer_token("t")
                .build()
                .unwrap();
            let ven = VenRuntime::new(client, config).with_clock(Arc::new(FixedClock::new(now)));
            {
                let mut inner = ven.write();
                inner.events.insert(event.id.clone(), event.clone());
                inner.rebuild_timelines(now, &ven.config);
            }
            let switch = ven.next_change(now).expect("the event starts");
            let offset = switch.as_second() - nominal.as_second();
            assert!(
                (-window..=window).contains(&offset),
                "seed {seed}: switch {switch} is outside the window"
            );
            let before = switch.checked_sub(StdDuration::from_secs(1)).unwrap();
            assert!(
                ven.active_at(before).is_none(),
                "seed {seed}: the event is in force before its own switch instant"
            );
            let segment = ven.active_at(switch).expect("in force at the switch");
            assert_eq!(
                segment.start, switch,
                "seed {seed}: reported start ≠ switch"
            );
            assert_eq!(
                segment.end.map(|e| e.as_second() - switch.as_second()),
                Some(3600),
                "seed {seed}: the shift shortened or stretched the interval"
            );
            instants.insert(switch);
        }
        assert!(
            instants.len() > 48,
            "64 seeds switched at only {} distinct instants",
            instants.len()
        );
    }

    #[tokio::test]
    async fn a_hint_that_arrives_while_the_ven_is_busy_is_not_lost() {
        // A hint delivered before the wait (e.g. mid-sync) must still end it.
        let ven = runtime();
        ven.waker().wake();
        tokio::time::timeout(StdDuration::from_millis(50), ven.wait_for_work())
            .await
            .expect("a hint delivered before the wait should end it immediately");
    }

    #[tokio::test]
    async fn several_hints_collapse_into_one_sync() {
        // Two "something changed" signals are one sync, so the second wait sleeps.
        let ven = runtime();
        for _ in 0..5 {
            ven.waker().wake();
        }
        tokio::time::timeout(StdDuration::from_millis(50), ven.wait_for_work())
            .await
            .expect("the first wait is ended by the hint");
        assert!(
            tokio::time::timeout(StdDuration::from_millis(50), ven.wait_for_work())
                .await
                .is_err(),
            "five hints woke the VEN more than once"
        );
    }

    #[tokio::test]
    async fn a_hint_ends_a_wait_already_in_progress() {
        let ven = std::sync::Arc::new(runtime());
        let waker = ven.waker();
        let waiting = tokio::spawn({
            let ven = ven.clone();
            async move { tokio::time::timeout(StdDuration::from_secs(5), ven.wait_for_work()).await }
        });
        tokio::time::sleep(StdDuration::from_millis(20)).await;
        waker.wake();
        waiting
            .await
            .unwrap()
            .expect("the VEN slept through a hint delivered mid-wait");
    }
}
