//! The VEN runtime: registration, event synchronisation, a maintained timeline, and reporting.
//!
//! Built on the [`client`](crate::client) transport. Business logic stays with the user: meter
//! readings arrive through [`Meter`], and acting on the schedule is the caller's.
//!
//! ```no_run
//! use openadr::ven::{StateFile, VenConfig, VenRuntime};
//! use openadr::client::{Client, VirtualEndNode};
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let client = Client::<VirtualEndNode>::builder("https://vtn.example.com/openadr3/1.1.0")?
//!     .bearer_token("…")
//!     .build()?;
//!
//! let ven = VenRuntime::new(client, VenConfig::new("charge-point-42".parse()?))
//!     .with_state(StateFile::new("ven-state.json"))?;
//!
//! ven.run(|in_force| {
//!     for segment in in_force {
//!         println!("until {:?}: {:?}", segment.end, segment.payloads);
//!     }
//! })
//! .await?;
//! # Ok(()) }
//! ```
//!
//! ## Polling and push
//!
//! [`VenRuntime::run`] polls, conditionally: an unchanged cycle costs a `304`. Push
//! ([`VenConfig::push`]) is only a hint on top: it makes the next poll come sooner, and the message
//! body is never read.
//!
//! ## Without `run`
//!
//! [`VenRuntime::register`], [`VenRuntime::sync`] and [`VenRuntime::submit_due_reports`] are the
//! parts `run` is made of. A program with its own loop calls them itself, and owns the pacing.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use crate::client::{Client, ClientError, Collection, Query, VirtualEndNode};
use crate::core::{
    Activity, Clock, ExceptionState, IntervalExpander, ScheduleOptions, Segment, StartJitter,
    SystemClock, Timeline,
};
use crate::model::{
    ClientName, Event, EventPayloadDescriptor, ObjectId, Program, ProgramName, Resource,
    ResourceName, ResourceRequest, Timestamp, Ven, VenName, VenRequest,
};

mod reporting;
mod run;
mod state;

pub use reporting::{DueReport, FiledReport, Filing, Meter, NoMeter, ReportKey};
pub use state::{HeldEvent, StateFile, StateStore, VenState};

#[cfg(feature = "mqtt")]
mod push;

#[cfg(feature = "mqtt")]
#[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
pub use push::{MqttPush, MqttPushConfig, MqttUpload};

#[cfg(feature = "websocket")]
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
    /// Intervals are absolute instants, so a wrong clock acts at the wrong time.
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
    /// The MQTT broker could not be used.
    #[error("broker: {0}")]
    Broker(String),
    /// The VTN answered, but with something the runtime cannot act on.
    #[error("the VTN's answer cannot be used: {0}")]
    Protocol(String),
}

impl VenError {
    /// Whether waiting may be enough. False when someone has to change a setting or a grant.
    pub fn is_temporary(&self) -> bool {
        match self {
            // A captive portal or a restarting proxy answers with something that does not decode.
            VenError::Client(ClientError::Decode(_)) => true,
            // As does one that redirects, and this client follows no redirect. A permanent one says
            // that the URL is wrong.
            VenError::Client(e) => e.is_retriable() || matches!(e.status(), Some(302 | 303 | 307)),
            // A device without a battery-backed clock is wrong until its time service answers.
            VenError::ClockSkew { .. } | VenError::Meter(_) | VenError::Broker(_) => true,
            VenError::NotRegistered | VenError::Protocol(_) => false,
        }
    }

    /// Whether every other request would now fail the same way.
    fn concerns_every_request(&self) -> bool {
        match self {
            VenError::Broker(_) => true,
            // A `500` may be about one body; these are about the server or the credential.
            VenError::Client(e) => match e.status() {
                Some(401 | 429 | 502 | 503 | 504) => true,
                Some(_) => matches!(e, ClientError::TokenRefused { .. }),
                None => e.is_retriable() || matches!(e, ClientError::Auth(_)),
            },
            _ => false,
        }
    }
}

/// How [`VenRuntime::run`] hears of a change before its next poll.
///
/// Where the VTN does not offer the one chosen, the VEN polls.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Push {
    /// It does not; it polls.
    #[default]
    Off,
    /// Over the VTN's MQTT broker.
    #[cfg(feature = "mqtt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
    Mqtt,
    /// Over a WebSocket to the VTN.
    #[cfg(feature = "websocket")]
    #[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
    WebSocket,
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
    /// Missing ones are created by [`VenRuntime::register`]; extra ones are not deleted, since
    /// someone else may own them.
    pub resources: Vec<ResourceName>,
    /// Only follow these programmes. Empty means every programme the VEN can see.
    ///
    /// A name the VTN does not know, or does not show this VEN, matches nothing.
    pub programs: Vec<ProgramName>,
    /// How long between polls. Up to a tenth more is added, so that a fleet does not poll in step.
    pub poll_interval: StdDuration,
    /// How [`VenRuntime::run`] hears of changes sooner than the next poll.
    pub push: Push,
    /// The longest a push notification waits before the VEN reads the change.
    ///
    /// Each VEN waits its own part of it, so one notification does not bring a whole fleet to the
    /// VTN at once. Raise it with the size of the fleet.
    pub push_spread: StdDuration,
    /// Whether [`VenRuntime::run`] files reports over MQTT, where the VTN takes them there.
    #[cfg(feature = "mqtt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
    pub reports_over_mqtt: bool,
    /// How far the VTN's clock may be from this one before the runtime refuses to act.
    pub max_clock_skew: StdDuration,
    /// Seed for `randomizeStart`, and for spreading this VEN's requests.
    ///
    /// Derived from the VEN name, so two VENs differ and a restart changes nothing.
    pub randomization_seed: u64,
    /// The reading of the ambiguous corners of §7.5.
    pub schedule: ScheduleOptions,
    /// How long after its end an event may still be reported on.
    pub report_catchup: StdDuration,
}

impl VenConfig {
    /// A configuration for a VEN registering under a name.
    pub fn new(ven_name: VenName) -> Self {
        let client_name =
            ClientName::new(ven_name.as_str()).expect("a VEN name is a valid client name");
        Self {
            randomization_seed: crate::pace::seed_from(ven_name.as_str()),
            ven_name,
            client_name,
            resources: Vec::new(),
            programs: Vec::new(),
            poll_interval: StdDuration::from_secs(60),
            push: Push::Off,
            push_spread: StdDuration::from_secs(2),
            #[cfg(feature = "mqtt")]
            reports_over_mqtt: false,
            max_clock_skew: StdDuration::from_secs(30),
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

    /// Set the time between polls.
    pub fn with_poll_interval(mut self, interval: StdDuration) -> Self {
        self.poll_interval = interval;
        self
    }

    /// Hear of changes sooner than the next poll.
    pub fn with_push(mut self, push: Push) -> Self {
        self.push = push;
        self
    }

    /// Set the longest a push notification waits before the change is read.
    pub fn with_push_spread(mut self, spread: StdDuration) -> Self {
        self.push_spread = spread;
        self
    }

    /// File reports over MQTT where the VTN takes them there. See [`MqttUpload`].
    #[cfg(feature = "mqtt")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mqtt")))]
    pub fn with_reports_over_mqtt(mut self) -> Self {
        self.reports_over_mqtt = true;
        self
    }

    /// Set how far the VTN's clock may be from this one.
    pub fn with_max_clock_skew(mut self, tolerance: StdDuration) -> Self {
        self.max_clock_skew = tolerance;
        self
    }

    /// Set the randomization seed.
    pub fn with_randomization_seed(mut self, seed: u64) -> Self {
        self.randomization_seed = seed;
        self
    }
}

/// What one [`VenRuntime::sync`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Events that appeared.
    pub added: Vec<ObjectId>,
    /// Events that changed.
    pub updated: Vec<ObjectId>,
    /// Events the VTN no longer lists because they are over. Reports on them may still be owed.
    pub ended: Vec<ObjectId>,
    /// Events that are gone before their end: deleted, or no longer shown to this VEN.
    pub removed: Vec<ObjectId>,
}

impl SyncOutcome {
    /// Whether anything moved at all. `false` is the `304` case.
    pub fn changed(&self) -> bool {
        !(self.added.is_empty()
            && self.updated.is_empty()
            && self.ended.is_empty()
            && self.removed.is_empty())
    }
}

/// The runtime.
#[derive(Debug)]
pub struct VenRuntime<M = NoMeter> {
    client: Client<VirtualEndNode>,
    config: VenConfig,
    clock: Arc<dyn Clock>,
    meter: M,
    store: Option<Arc<dyn StateStore>>,
    inner: RwLock<Inner>,
    /// Held for a whole [`VenRuntime::sync`], so an older answer never replaces a newer one.
    syncing: tokio::sync::Mutex<()>,
    saving: std::sync::Mutex<()>,
    /// Held for a whole [`VenRuntime::submit_due_reports`], so no report is filed twice at once.
    filing: tokio::sync::Mutex<()>,
    /// Something at the VTN may have changed.
    wake: Arc<tokio::sync::Notify>,
    /// The timelines changed.
    rescheduled: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct Inner {
    ven_id: Option<ObjectId>,
    /// Counts the `ven` objects this VEN has been. A replaced VTN may hand out the same id again,
    /// so the id does not tell.
    standing: u64,
    /// The resources this VEN means to have.
    desired: Vec<ResourceName>,
    resources: BTreeMap<ResourceName, ObjectId>,
    /// Whether the schedule below comes from a VTN, now or before a restart.
    informed: bool,
    programs: BTreeMap<ObjectId, Program>,
    programs_etag: Option<String>,
    /// The programmes followed, `None` for all.
    followed: Option<BTreeSet<ObjectId>>,
    events: BTreeMap<ObjectId, Event>,
    events_etag: Option<String>,
    /// Events that are over and no longer listed, kept while a report may be owed.
    ended: BTreeMap<ObjectId, Event>,
    /// The instant each event's `0001-01-01` start resolves to: when this version was first read.
    anchors: BTreeMap<ObjectId, Timestamp>,
    timelines: BTreeMap<ObjectId, Timeline>,
    /// When the timelines were last built, which is what makes them expire.
    built_at: Option<Timestamp>,
    reported: BTreeSet<ReportKey>,
    /// The events whose filed reports have been compared with the VTN's.
    reconciled: BTreeSet<ObjectId>,
    /// What each resource last reported for each conditioned descriptor, which every condition is
    /// measured from. Not persisted: after a restart the first reading is a fresh baseline.
    exceptions: BTreeMap<(ObjectId, String, ResourceName), ExceptionState>,
    /// Files reports over MQTT instead of REST, once installed.
    #[cfg(feature = "mqtt")]
    uploader: Option<Arc<MqttUpload>>,
}

impl Inner {
    /// Every event kept, listed or over.
    fn known(&self) -> impl Iterator<Item = &Event> {
        self.events.values().chain(self.ended.values())
    }

    fn rebuild_timelines(&mut self, now: Timestamp, config: &VenConfig) {
        self.timelines = build_timelines(
            self.known(),
            &self.programs,
            &self.anchors,
            now,
            config.poll_interval,
            config.randomization_seed,
        );
        self.built_at = Some(now);
    }

    /// Drop everything kept for events that are no longer held.
    fn forget_strangers(&mut self) {
        let Self {
            events,
            ended,
            anchors,
            reported,
            reconciled,
            exceptions,
            ..
        } = self;
        let held = |id: &ObjectId| events.contains_key(id) || ended.contains_key(id);
        anchors.retain(|id, _| held(id));
        reported.retain(|key| held(&key.event_id));
        reconciled.retain(|id| held(id));
        exceptions.retain(|(id, _, _), _| held(id));
    }
}

/// Tells a VEN that something at the VTN may have changed.
///
/// It then re-reads from the VTN; message bodies are never trusted, so a bad push source can at
/// worst cause extra polls. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Waker(Arc<tokio::sync::Notify>);

impl Waker {
    /// Ask for a poll soon. Several hints before the next poll count as one.
    pub fn wake(&self) {
        self.0.notify_one();
    }

    /// Wait for a hint, or take the one that already came.
    ///
    /// For a program with its own loop; [`VenRuntime::run`] does this itself.
    pub async fn woken(&self) {
        self.0.notified().await;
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
            store: None,
            inner: RwLock::new(inner),
            syncing: tokio::sync::Mutex::new(()),
            saving: std::sync::Mutex::new(()),
            filing: tokio::sync::Mutex::new(()),
            wake: Arc::new(tokio::sync::Notify::new()),
            rescheduled: tokio::sync::Notify::new(),
        }
    }

    /// Override the clock, for deterministic tests.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Continue from saved state, and save after every change from now on.
    ///
    /// The saved schedule is in force at once, before the VTN has been reached.
    ///
    /// # Errors
    ///
    /// When something was saved and cannot be read. Starting without it would forget which reports
    /// were filed and which are owed.
    pub fn with_state(mut self, store: impl StateStore) -> std::io::Result<Self> {
        if let Some(state) = store.load()? {
            let mut inner = self.write();
            inner.ven_id = state.ven_id;
            inner.reported = state.reported;
            inner.programs = state
                .programs
                .into_iter()
                .map(|p| (p.id.clone(), p))
                .collect();
            for held in state.events {
                let id = held.event.id.clone();
                inner.anchors.insert(id.clone(), held.read_at);
                inner.events.insert(id, held.event);
            }
            inner.informed = true;
        }
        self.store = Some(Arc::new(store));
        Ok(self)
    }

    /// Save the state, if there is somewhere to. A failure is logged: a full disk is no reason to
    /// stop following the schedule.
    fn save(&self) {
        let Some(store) = &self.store else { return };
        // `sync` and `submit_due_reports` may save at once; the later state is written later.
        let _one_at_a_time = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        let state = {
            let inner = self.read();
            let mut state = VenState::default();
            state.ven_id = inner.ven_id.clone();
            state.events = inner
                .known()
                .filter_map(|event| {
                    Some(HeldEvent {
                        read_at: *inner.anchors.get(&event.id)?,
                        event: event.clone(),
                    })
                })
                .collect();
            state.programs = inner.programs.values().cloned().collect();
            state.reported = inner.reported.clone();
            state
        };
        if let Err(e) = store.save(&state) {
            tracing::error!(error = %e, "could not save this VEN's state; a restart may repeat work");
        }
    }

    /// This VEN's own clock.
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// The client this runtime talks to.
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
        self.enrol().await
    }

    /// [`VenRuntime::register`] whatever the clock says.
    async fn enrol(&self) -> Result<Ven, VenError> {
        let mut is_new = false;
        let ven = match self.find_ven().await? {
            Some(ven) => ven,
            None => {
                is_new = true;
                let request = VenRequest::new(self.config.ven_name.clone());
                match self.client.vens().create(&request).await {
                    // Created since we looked, by this VEN's other process or an unanswered try.
                    Err(e) if e.status() == Some(409) => self.find_ven().await?.ok_or(e)?,
                    created => created?,
                }
            }
        };
        {
            let mut inner = self.write();
            if inner.ven_id.replace(ven.id.clone()).as_ref() != Some(&ven.id) || is_new {
                inner.standing += 1;
                // Its topic is named after the `ven` object that is gone.
                #[cfg(feature = "mqtt")]
                {
                    inner.uploader = None;
                }
            }
        }
        self.create_missing_resources(&ven.id).await?;
        self.save();
        Ok(ven)
    }

    async fn find_ven(&self) -> Result<Option<Ven>, VenError> {
        let query = Query::new().ven_name(&self.config.ven_name);
        let vens: Vec<Ven> = self.client.vens().list_all(&query).await?;
        Ok(vens
            .into_iter()
            .find(|v| v.ven_name == self.config.ven_name))
    }

    /// Add a resource this VEN should have, and create it at the VTN if it is missing.
    ///
    /// For a gateway that discovers appliances after registering. Idempotent.
    pub async fn add_resource(&self, name: ResourceName) -> Result<(), VenError> {
        let ven_id = {
            let mut inner = self.write();
            if !inner.desired.contains(&name) {
                inner.desired.push(name);
            }
            inner.ven_id.clone().ok_or(VenError::NotRegistered)?
        };
        self.create_missing_resources(&ven_id).await
    }

    /// The ids of the resources this runtime knows about, by name.
    pub fn resources(&self) -> BTreeMap<ResourceName, ObjectId> {
        self.read().resources.clone()
    }

    async fn create_missing_resources(&self, ven_id: &ObjectId) -> Result<(), VenError> {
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
            .into_iter()
            .map(|r| (r.resource_name.clone(), r.id))
            .collect();
        for name in desired {
            if by_name.contains_key(&name) {
                continue;
            }
            let created = self
                .client
                .resources()
                // No `venID`: the VTN writes it, and a VEN that names it is refused `[CL API-02]`.
                .create(&ResourceRequest::new(name.clone()))
                .await?;
            by_name.insert(name, created.id);
        }
        self.write().resources = by_name;
        Ok(())
    }

    // -- synchronisation ---------------------------------------------------

    /// Re-read the programmes and the schedule, conditionally: an unchanged cycle is two `304`s.
    ///
    /// All or nothing: after an error the schedule held before is still in force.
    pub async fn sync(&self) -> Result<SyncOutcome, VenError> {
        let _one_at_a_time = self.syncing.lock().await;
        // Before the request, so that a VTN that stays away does not let the schedule run out.
        self.refresh_timelines(self.clock.now());

        let programs_etag = self.read().programs_etag.clone();
        let programs = self
            .read_collection(self.client.programs(), &Query::new(), programs_etag)
            .await?;
        let followed = match &programs {
            Some((programs, _)) => self.followed_among(programs),
            None => self.read().followed.clone(),
        };

        // No `targets`: the grant already decides what this VEN sees `[Def §Object Privacy]`.
        // `active` lets the VTN drop events whose intervals have all elapsed.
        let query = Query::new().active(true);
        let events_etag = {
            let inner = self.read();
            // Events passed over for one set of programmes may be wanted for another.
            (inner.followed == followed)
                .then(|| inner.events_etag.clone())
                .flatten()
        };
        let events = self
            .read_collection(self.client.events(), &query, events_etag)
            .await?;
        let events = match events {
            Some((listed, etag)) => Some((self.place(listed, &followed).await?, etag)),
            None => None,
        };

        let now = self.clock.now();
        let mut outcome = SyncOutcome::default();
        let mut programs_changed = false;
        {
            let mut inner = self.write();
            inner.informed = true;
            inner.followed = followed;
            if let Some((programs, etag)) = programs {
                let programs = programs.into_iter().map(|p| (p.id.clone(), p)).collect();
                programs_changed = inner.programs != programs;
                inner.programs = programs;
                inner.programs_etag = etag;
            }
            if let Some((placed, etag)) = events {
                // A `304` says nothing about an event the listing leaves out.
                inner.events_etag = etag.filter(|_| !placed.unlisted);
                outcome = placed.outcome;
                for id in outcome.added.iter().chain(&outcome.updated) {
                    // The wire and the saved state have whole seconds only `[CL API-04]`.
                    inner.anchors.insert(id.clone(), now.floor_second());
                }
                inner.ended.retain(|id, _| !placed.current.contains_key(id));
                inner.ended.extend(placed.ended);
                inner.events = placed.current;
            }
            inner.forget_strangers();
            if outcome.changed() || programs_changed {
                inner.rebuild_timelines(now, &self.config);
            }
        }
        if outcome.changed() || programs_changed {
            self.rescheduled.notify_one();
            self.save();
        }
        Ok(outcome)
    }

    /// A whole collection, or `None` if it has not changed since `etag`.
    async fn read_collection<T, Q>(
        &self,
        collection: Collection<'_, VirtualEndNode, T, Q>,
        query: &Query,
        etag: Option<String>,
    ) -> Result<Option<(Vec<T>, Option<String>)>, VenError>
    where
        T: serde::de::DeserializeOwned,
        Q: serde::Serialize,
    {
        let first = query.clone().limit(crate::model::MAX_PAGE_LIMIT);
        let Some(page) = collection.list_if_changed(&first, etag.as_deref()).await? else {
            return Ok(None);
        };
        // There may be more: a `next` link `[CL API-16]`, or a full page. The tag covers only the
        // first page, so it cannot be used next time.
        if page.more || page.value.len() >= crate::model::MAX_PAGE_LIMIT {
            return Ok(Some((collection.list_all(query).await?, None)));
        }
        Ok(Some((page.value, page.etag)))
    }

    /// The ids of the programmes the configuration names, `None` when it names none.
    fn followed_among(&self, programs: &[Program]) -> Option<BTreeSet<ObjectId>> {
        let wanted = &self.config.programs;
        if wanted.is_empty() {
            return None;
        }
        for name in wanted {
            if !programs.iter().any(|p| p.content.program_name == *name) {
                tracing::warn!(program = %name,
                    "the VTN shows this VEN no programme of that name; nothing is followed for it");
            }
        }
        Some(
            programs
                .iter()
                .filter(|p| wanted.contains(&p.content.program_name))
                .map(|p| p.id.clone())
                .collect(),
        )
    }

    /// Sort a fresh listing, and the events missing from it, into current, ended and removed.
    async fn place(
        &self,
        listed: Vec<Event>,
        followed: &Option<BTreeSet<ObjectId>>,
    ) -> Result<Placed, VenError> {
        let is_followed = |event: &Event| {
            followed
                .as_ref()
                .is_none_or(|ids| ids.contains(&event.content.program_id))
        };
        let (held, ended_before, anchors) = {
            let inner = self.read();
            (
                inner.events.clone(),
                inner.ended.clone(),
                inner.anchors.clone(),
            )
        };
        let mut placed = Placed {
            current: listed
                .into_iter()
                .filter(is_followed)
                .map(|e| (e.id.clone(), e))
                .collect(),
            ..Placed::default()
        };

        let now = self.clock.now();
        let is_over = |event: &Event| {
            let anchor = anchors.get(&event.id).copied().unwrap_or(now);
            activity(event, anchor).is_over(now)
        };
        for (id, event) in &held {
            if placed.current.contains_key(id) {
                continue;
            }
            if !is_followed(event) {
                placed.outcome.removed.push(id.clone());
            } else if is_over(event) {
                placed.ended.insert(id.clone(), event.clone());
                placed.outcome.ended.push(id.clone());
            } else {
                // Missing before its end. Deleted, or skipped because another event's deletion
                // moved the pages while they were read, or the VTN's clock is ahead. Only the VTN
                // knows which.
                match self.client.events().get(id).await {
                    Ok(event) if is_over(&event) => {
                        placed.outcome.ended.push(id.clone());
                        placed.ended.insert(id.clone(), event);
                    }
                    Ok(event) => {
                        placed.unlisted = true;
                        placed.current.insert(id.clone(), event);
                    }
                    Err(e) if matches!(e.status(), Some(403 | 404)) => {
                        placed.outcome.removed.push(id.clone());
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        for (id, event) in &placed.current {
            match held.get(id).or_else(|| ended_before.get(id)) {
                None => placed.outcome.added.push(id.clone()),
                // By content: two edits in one second share a `modificationDateTime`.
                Some(before) if before != event => placed.outcome.updated.push(id.clone()),
                Some(_) => {}
            }
        }
        Ok(placed)
    }

    /// Rebuild the timelines when they no longer reach far enough ahead, and drop what has aged
    /// out.
    fn refresh_timelines(&self, now: Timestamp) {
        let mut inner = self.write();
        let stale = match inner.built_at {
            None => true,
            Some(built) => now < built || now.as_second() - built.as_second() >= TIMELINE_REFRESH,
        };
        if !stale {
            return;
        }
        let horizon = self.report_horizon(now);
        let Inner { ended, anchors, .. } = &mut *inner;
        ended.retain(|id, event| {
            let anchor = anchors.get(id).copied().unwrap_or(now);
            !activity(event, anchor).is_over(horizon)
        });
        inner.forget_strangers();
        let offered = self.offered_reports(&inner, now);
        inner
            .reported
            .retain(|key| !key.is_before(horizon) || offered.contains(key));
        inner.rebuild_timelines(now, &self.config);
    }

    // -- the schedule ------------------------------------------------------

    /// The events currently held, as last synchronised. Ended ones are not among them.
    pub fn events(&self) -> Vec<Event> {
        self.read().events.values().cloned().collect()
    }

    /// The programmes this VEN can see, as last synchronised.
    pub fn programs(&self) -> Vec<Program> {
        self.read().programs.values().cloned().collect()
    }

    /// The conflict-resolved timeline for one programme.
    pub fn timeline(&self, program_id: &ObjectId) -> Option<Timeline> {
        self.read().timelines.get(program_id).cloned()
    }

    /// What is in force at an instant, across every programme.
    ///
    /// The specification only resolves overlaps within a programme; across programmes this returns
    /// the segment holding the highest-priority payload. [`VenRuntime::active_segments`] returns
    /// them all.
    pub fn active_at(&self, at: Timestamp) -> Option<Segment> {
        let rank = |s: &Segment| {
            s.payloads
                .iter()
                .map(|a| (a.priority, a.event_id.clone()))
                .min()
        };
        self.active_segments(at).into_iter().min_by_key(rank)
    }

    /// Every programme's segment in force at an instant.
    pub fn active_segments(&self, at: Timestamp) -> Vec<Segment> {
        let inner = self.read();
        inner.timelines.values().filter_map(|t| t.at(at)).collect()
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

    /// A handle that makes the next poll come sooner.
    pub fn waker(&self) -> Waker {
        Waker(self.wake.clone())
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

/// A fresh listing, sorted by [`VenRuntime::place`].
#[derive(Default)]
struct Placed {
    current: BTreeMap<ObjectId, Event>,
    ended: BTreeMap<ObjectId, Event>,
    outcome: SyncOutcome,
    /// `current` holds an event that was not listed.
    unlisted: bool,
}

/// When an event is in force. One that cannot be placed in time is never taken for over.
fn activity(event: &Event, anchor: Timestamp) -> Activity {
    Activity::of(&event.content, anchor).unwrap_or(Activity::Always)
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
fn build_timelines<'a>(
    events: impl Iterator<Item = &'a Event>,
    programs: &BTreeMap<ObjectId, Program>,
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
    for event in events {
        by_program
            .entry(event.content.program_id.clone())
            .or_default()
            .push(event);
    }
    by_program
        .into_iter()
        .map(|(program_id, events)| {
            // What an event's payload labels mean may be said by its programme `[UG §7.6]`.
            let descriptors: Arc<[EventPayloadDescriptor]> = programs
                .get(&program_id)
                .and_then(|p| p.content.event_payload_descriptors.as_deref())
                .unwrap_or_default()
                .into();
            let timeline = Timeline::build_with(
                events.iter().map(|e| {
                    let anchor = anchors.get(&e.id).copied().unwrap_or(now);
                    let jitter = StartJitter::new(seed, e.id.as_str(), e.modification_date_time);
                    let expander = IntervalExpander::at(anchor)
                        .with_jitter(jitter)
                        .with_descriptors(descriptors.clone());
                    (&e.id, &e.content, expander)
                }),
                from,
                horizon,
            );
            (program_id, timeline)
        })
        .collect()
}

#[cfg(test)]
mod tests;
