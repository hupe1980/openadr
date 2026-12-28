//! The in-memory backend.
//!
//! Complete and fully consistent, which makes it the right backend for tests, for a single-site
//! gateway that can rebuild its state on start, and for a public price server fed from an upstream
//! feed. It does not survive a restart.
//!
//! A write holds the one lock from its first look to its last notification, so it is a transaction
//! by construction. The steps are in the same order as the SQL backends' — find the object, read
//! who is to be told, change it, queue — because the order is what a client can observe.

use async_trait::async_trait;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, RwLock};

use super::outbox::support;
use super::{
    BreakerPolicy, COUNT_CEILING, Claim, DeadLetter, EventQuery, FailureOutcome, OutboxId,
    OutboxStats, OwnerKind, Position, Positioned, ProgramQuery, Queued, ReportQuery, ReportStats,
    ResourceQuery, ResourceUpdate, RetryPolicy, SharedStorage, Storage, StorageError, Subscriber,
    SubscriberHealth, SubscriptionQuery, VenQuery, VenUpdate, restamped, sequenced_id,
};
use crate::core::{Activity, Grant};
use crate::model::notification::AnyObject;
use crate::model::{
    ClientId, Event, EventRequest, ObjectId, ObjectType, Operation, Program, ProgramRequest,
    Report, ReportRequest, Resource, Subscription, SubscriptionRequest, Target, Targeting,
    Timestamp, Ven,
};
use crate::vtn::notify::{
    Audience, Channel, Delivery, DeliveryFailure, Fanout, Grants, Recipients, Route,
};

type Result<T> = core::result::Result<T, StorageError>;

/// An in-memory store.
///
/// Complete and fully consistent. It does not survive a restart, which is why the binary refuses to
/// pair it with a non-loopback bind address without an explicit acknowledgement.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    inner: RwLock<Inner>,
}

/// An event and when it is in force, resolved once at write time.
///
/// `?active=true` then costs a comparison instead of expanding every event on every read.
#[derive(Debug, Clone)]
struct StoredEvent {
    event: Event,
    activity: Activity,
}

impl StoredEvent {
    fn new(event: Event, now: Timestamp) -> Self {
        let activity = super::activity(&event.content, now);
        Self { event, activity }
    }

    fn is_active_at(&self, at: Timestamp) -> bool {
        !self.activity.is_over(at)
    }
}

impl Positioned for StoredEvent {
    fn position(&self) -> Position {
        self.event.position()
    }
}

/// A queued delivery and its attempt state.
#[derive(Debug, Clone)]
struct OutboxRow {
    delivery: Delivery,
    /// Whose concurrency it counts against: the subscriber's `clientID`, or empty for the broker.
    party: String,
    enqueued_at: Timestamp,
    attempts: u32,
    /// When it may next be attempted. `None` means abandoned.
    next_attempt_at: Option<Timestamp>,
    /// Who is delivering it, and until when.
    lease: Option<(String, Timestamp)>,
    last_error: Option<String>,
}

/// One destination's view of one object: rows that share it are delivered in id order.
type Lane<'a> = (Channel, &'a str, ObjectType, &'a ObjectId);

impl OutboxRow {
    fn lane(&self) -> Lane<'_> {
        let object = &self.delivery.notification.object;
        (
            self.delivery.channel(),
            self.delivery.route.line(),
            object.object_type(),
            object.id(),
        )
    }

    /// Whether a later message to the same subscriber about the same object makes this one stale.
    fn is_superseded_by(&self, later: &Self) -> bool {
        self.lane() == later.lane()
            && self.delivery.subscription_id == later.delivery.subscription_id
    }

    fn is_held(&self, now: Timestamp) -> bool {
        self.lease.as_ref().is_some_and(|(_, until)| *until > now)
    }

    fn is_held_by(&self, owner: &str) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|(holder, _)| holder == owner)
    }
}

#[derive(Debug, Default)]
struct Inner {
    outbox: BTreeMap<i64, OutboxRow>,
    outbox_seq: i64,
    /// One counter per object kind, as the SQL backends have.
    id_seq: BTreeMap<ObjectType, i64>,
    programs: BTreeMap<ObjectId, Program>,
    events: BTreeMap<ObjectId, StoredEvent>,
    reports: BTreeMap<ObjectId, Report>,
    subscriptions: BTreeMap<ObjectId, Subscription>,
    /// What kind of client created each subscription. Beside the object rather than on it,
    /// because `Subscription` is a wire type and the specification gives it nowhere to say so.
    subscription_owners: BTreeMap<ObjectId, OwnerKind>,
    vens: BTreeMap<ObjectId, Ven>,
    resources: BTreeMap<ObjectId, Resource>,
    /// Delivery health, keyed by subscription. Only the unhealthy have an entry.
    health: BTreeMap<ObjectId, SubscriberHealth>,
}

fn not_found(object_type: ObjectType, id: &ObjectId) -> StorageError {
    StorageError::NotFound {
        object_type,
        id: id.clone(),
    }
}

fn found<'a, T>(
    map: &'a BTreeMap<ObjectId, T>,
    object_type: ObjectType,
    id: &ObjectId,
) -> Result<&'a T> {
    map.get(id).ok_or_else(|| not_found(object_type, id))
}

fn conflict(object_type: ObjectType, field: &'static str, value: impl ToString) -> StorageError {
    StorageError::Conflict {
        object_type,
        field,
        value: value.to_string(),
    }
}

fn dangling(field: &'static str, value: &ObjectId) -> StorageError {
    StorageError::DanglingReference {
        field,
        value: value.to_string(),
    }
}

/// Whether an optional filter lets a value through.
fn wants<T: PartialEq>(filter: Option<&T>, value: &T) -> bool {
    filter.is_none_or(|wanted| wanted == value)
}

fn plain(targets: &[Target]) -> Targeting<'_> {
    Targeting {
        targets,
        nested: &[],
    }
}

/// What a cascade takes: everything `matches` picks, in creation order.
fn take<T: Positioned>(map: &mut BTreeMap<ObjectId, T>, matches: impl Fn(&T) -> bool) -> Vec<T> {
    let ids: Vec<ObjectId> = map
        .iter()
        .filter(|(_, object)| matches(object))
        .map(|(id, _)| id.clone())
        .collect();
    let mut taken: Vec<T> = ids.iter().filter_map(|id| map.remove(id)).collect();
    taken.sort_by_cached_key(Positioned::position);
    taken
}

impl Inner {
    /// Mint an identifier that sorts in creation order.
    fn next_id(&mut self, kind: ObjectType) -> ObjectId {
        let n = self.id_seq.entry(kind).or_default();
        *n += 1;
        sequenced_id(kind, *n)
    }

    /// Read who is to be told about a write to `written`, cascades included.
    fn audience(&self, fanout: &Fanout, written: ObjectType, audience: Audience<'_>) -> Recipients {
        if fanout.is_none() {
            return Recipients::none();
        }
        let types = written.announces();
        let mut watching: Vec<&Subscription> = self
            .subscriptions
            .values()
            .filter(|s| {
                let mut operations = s.content.object_operations.iter();
                operations.any(|op| op.objects.iter().any(|o| types.contains(o)))
            })
            .collect();
        if watching.is_empty() && fanout.topics().is_none() {
            return Recipients::none();
        }
        watching.sort_by_cached_key(|s| s.position());
        let subscribers = watching
            .into_iter()
            .map(|s| Subscriber {
                subscription: s.clone(),
                owner: self
                    .subscription_owners
                    .get(&s.id)
                    .copied()
                    .unwrap_or(OwnerKind::Ven),
            })
            .collect();
        let health: Vec<SubscriberHealth> = self.health.values().cloned().collect();
        Recipients::new(fanout, subscribers, &health, self.grants(audience))
    }

    fn grants(&self, audience: Audience<'_>) -> Grants {
        let one = |ven: &Ven| (ven.id.clone(), ven.client_id.clone(), Grant::empty());
        match audience {
            Audience::Owner(client) => {
                let mut vens = self.vens.values();
                vens.find(|v| &v.client_id == client)
                    .map(one)
                    .into_iter()
                    .collect()
            }
            Audience::OwnerOf(ven) => self.vens.get(ven).map(one).into_iter().collect(),
            Audience::Everyone => {
                let mut granted: BTreeMap<&ObjectId, Vec<Target>> = BTreeMap::new();
                for ven in self.vens.values() {
                    granted.insert(&ven.id, ven.targets.clone());
                }
                for resource in self.resources.values() {
                    if let Some(targets) = granted.get_mut(&resource.ven_id) {
                        targets.extend(resource.targets.iter().cloned());
                    }
                }
                self.vens
                    .values()
                    .map(|ven| {
                        let targets = granted.remove(&ven.id).unwrap_or_default();
                        let grant = Grant::from_targets(targets);
                        (ven.id.clone(), ven.client_id.clone(), grant)
                    })
                    .collect()
            }
        }
    }

    /// Queue what `changes` cause, within each subscription's bound.
    fn announce(
        &mut self,
        fanout: &Fanout,
        recipients: &Recipients,
        changes: impl IntoIterator<Item = (AnyObject, Operation)>,
    ) {
        let changes: Vec<_> = changes.into_iter().collect();
        let mut recipients = recipients.clone();
        for event in recipients.unplaced(&changes) {
            let event = self.events.iter().find(|(id, _)| id.as_str() == event);
            if let Some((id, stored)) = event {
                recipients.place(id.clone(), stored.event.content.program_id.clone());
            }
        }
        let deliveries: Vec<Delivery> = changes
            .into_iter()
            .flat_map(|(object, operation)| recipients.deliveries(object, operation))
            .collect();
        if deliveries.is_empty() {
            return;
        }
        let mut pending: BTreeMap<ObjectId, u64> = BTreeMap::new();
        for row in self.outbox.values().filter(|r| r.next_attempt_at.is_some()) {
            if let Some(id) = &row.delivery.subscription_id {
                *pending.entry(id.clone()).or_default() += 1;
            }
        }
        let admitted = recipients.admit(deliveries, &pending);
        for (subscription, dropped) in admitted.dropped {
            tracing::warn!(
                %subscription,
                dropped,
                "not queueing: this subscription already has as many undelivered notifications as \
                 it may"
            );
            if let Some(health) = self.health_of(&subscription) {
                health.dropped += dropped;
            }
        }
        for delivery in admitted.queue {
            self.push(delivery, fanout.now());
        }
    }

    /// Add one delivery to the queue.
    fn push(&mut self, delivery: Delivery, now: Timestamp) {
        self.outbox_seq += 1;
        let party = match (&delivery.route, &delivery.subscription_id) {
            (Route::Topic { .. }, _) => String::new(),
            (Route::Socket { client_id }, _) => client_id.to_string(),
            (Route::Webhook { .. }, Some(id)) => self
                .subscriptions
                .get(id)
                .map_or_else(|| id.to_string(), |s| s.client_id.to_string()),
            (Route::Webhook { callback_url, .. }, None) => callback_url.clone(),
        };
        self.outbox.insert(
            self.outbox_seq,
            OutboxRow {
                delivery,
                party,
                enqueued_at: now,
                attempts: 0,
                next_attempt_at: Some(now),
                lease: None,
                last_error: None,
            },
        );
    }

    /// The health entry of a subscription that exists.
    fn health_of(&mut self, id: &ObjectId) -> Option<&mut SubscriberHealth> {
        self.subscriptions.contains_key(id).then(|| {
            self.health
                .entry(id.clone())
                .or_insert_with(|| SubscriberHealth {
                    subscription_id: id.clone(),
                    consecutive_failures: 0,
                    cut_off_since: None,
                    retry_at: None,
                    last_error: None,
                    dropped: 0,
                })
        })
    }

    /// Forget everything kept about subscriptions that are gone, what they had queued included.
    fn forget_subscriptions<'a>(&mut self, gone: impl IntoIterator<Item = &'a ObjectId>) {
        let gone: BTreeSet<&ObjectId> = gone.into_iter().collect();
        for id in &gone {
            self.subscription_owners.remove(*id);
            self.health.remove(*id);
        }
        self.outbox.retain(|_, row| {
            let owner = row.delivery.subscription_id.as_ref();
            owner.is_none_or(|id| !gone.contains(id))
        });
    }

    fn check_ven(&self, ven: &Ven) -> Result<()> {
        for other in self.vens.values().filter(|other| other.id != ven.id) {
            if other.client_id == ven.client_id {
                return Err(conflict(ObjectType::Ven, "clientID", &ven.client_id));
            }
            if other.ven_name == ven.ven_name {
                return Err(conflict(ObjectType::Ven, "venName", &ven.ven_name));
            }
        }
        Ok(())
    }

    /// Give a resource its VEN's owner, and see that its name is free there.
    fn check_resource(&self, resource: &mut Resource) -> Result<()> {
        let Some(ven) = self.vens.get(&resource.ven_id) else {
            return Err(dangling("venID", &resource.ven_id));
        };
        resource.client_id = ven.client_id.clone();
        let mut others = self.resources.values().filter(|r| r.id != resource.id);
        if others.any(|r| r.ven_id == resource.ven_id && r.resource_name == resource.resource_name)
        {
            let name = &resource.resource_name;
            return Err(conflict(ObjectType::Resource, "resourceName", name));
        }
        Ok(())
    }

    fn check_program_name(&self, id: Option<&ObjectId>, request: &ProgramRequest) -> Result<()> {
        let name = &request.program_name;
        let mut others = self.programs.values().filter(|p| Some(&p.id) != id);
        if others.any(|p| &p.content.program_name == name) {
            return Err(conflict(ObjectType::Program, "programName", name));
        }
        Ok(())
    }

    fn check_program(&self, id: Option<&ObjectId>) -> Result<()> {
        match id {
            Some(id) if !self.programs.contains_key(id) => Err(dangling("programID", id)),
            _ => Ok(()),
        }
    }

    fn check_event(&self, id: &ObjectId) -> Result<()> {
        if self.events.contains_key(id) {
            Ok(())
        } else {
            Err(dangling("eventID", id))
        }
    }
}

impl MemoryStorage {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// A shared handle to an empty store.
    pub fn shared() -> SharedStorage {
        Arc::new(Self::new())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn healthy(&self) -> bool {
        true
    }

    // -- programs ----------------------------------------------------------

    async fn create_program(
        &self,
        request: ProgramRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Program> {
        let mut inner = self.write();
        inner.check_program_name(None, &request)?;
        let told = inner.audience(fanout, ObjectType::Program, Audience::Everyone);
        let program = Program {
            id: inner.next_id(ObjectType::Program),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Program,
            content: request,
        };
        inner.programs.insert(program.id.clone(), program.clone());
        let change = (AnyObject::Program(program.clone()), Operation::Create);
        inner.announce(fanout, &told, [change]);
        Ok(program)
    }

    async fn get_program(&self, id: &ObjectId) -> Result<Program> {
        found(&self.read().programs, ObjectType::Program, id).cloned()
    }

    async fn list_programs(&self, query: &ProgramQuery) -> Result<Vec<Program>> {
        let matched = self
            .read()
            .programs
            .values()
            .filter(|p| wants(query.program_name.as_ref(), &p.content.program_name))
            .filter(|p| query.access.admits(p.content.targeting()))
            .cloned()
            .collect();
        Ok(query.page.of(matched))
    }

    async fn update_program(
        &self,
        id: &ObjectId,
        request: ProgramRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Program> {
        let mut inner = self.write();
        let existing = found(&inner.programs, ObjectType::Program, id)?.clone();
        inner.check_program_name(Some(id), &request)?;
        let told = inner.audience(fanout, ObjectType::Program, Audience::Everyone);
        let program = Program {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing
        };
        inner.programs.insert(id.clone(), program.clone());
        let change = (AnyObject::Program(program.clone()), Operation::Update);
        inner.announce(fanout, &told, [change]);
        Ok(program)
    }

    async fn delete_program(&self, id: &ObjectId, fanout: &Fanout) -> Result<Program> {
        let mut inner = self.write();
        let program = found(&inner.programs, ObjectType::Program, id)?.clone();
        let told = inner.audience(fanout, ObjectType::Program, Audience::Everyone);

        inner.programs.remove(id);
        let events = take(&mut inner.events, |e| &e.event.content.program_id == id);
        let events: Vec<Event> = events.into_iter().map(|e| e.event).collect();
        let answered: BTreeSet<&ObjectId> = events.iter().map(|e| &e.id).collect();
        let reports = take(&mut inner.reports, |r| {
            answered.contains(&r.content.event_id)
        });
        // `programID` is a reference, and leaving one dangling would give its owner a subscription
        // that can never match anything.
        let subscriptions = take(&mut inner.subscriptions, |s| {
            s.content.program_id.as_ref() == Some(id)
        });
        inner.forget_subscriptions(subscriptions.iter().map(|s| &s.id));

        let gone = events
            .into_iter()
            .map(AnyObject::Event)
            .chain(reports.into_iter().map(AnyObject::Report))
            .chain(subscriptions.into_iter().map(AnyObject::Subscription))
            .chain([AnyObject::Program(program.clone())])
            .map(|object| (object, Operation::Delete));
        inner.announce(fanout, &told, gone);
        Ok(program)
    }

    // -- events ------------------------------------------------------------

    async fn create_event(
        &self,
        request: EventRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Event> {
        let mut inner = self.write();
        inner.check_program(Some(&request.program_id))?;
        let told = inner.audience(fanout, ObjectType::Event, Audience::Everyone);
        let event = Event {
            id: inner.next_id(ObjectType::Event),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Event,
            content: request,
        };
        let stored = StoredEvent::new(event.clone(), now);
        inner.events.insert(event.id.clone(), stored);
        let change = (AnyObject::Event(event.clone()), Operation::Create);
        inner.announce(fanout, &told, [change]);
        Ok(event)
    }

    async fn get_event(&self, id: &ObjectId) -> Result<Event> {
        found(&self.read().events, ObjectType::Event, id).map(|e| e.event.clone())
    }

    async fn list_events(&self, query: &EventQuery) -> Result<Vec<Event>> {
        let matched = self
            .read()
            .events
            .values()
            .filter(|e| wants(query.program_id.as_ref(), &e.event.content.program_id))
            .filter(|e| query.active_at.is_none_or(|at| e.is_active_at(at)))
            .filter(|e| query.access.admits(e.event.content.targeting()))
            .map(|e| e.event.clone())
            .collect();
        Ok(query.page.of(matched))
    }

    async fn update_event(
        &self,
        id: &ObjectId,
        request: EventRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Event> {
        let mut inner = self.write();
        let existing = found(&inner.events, ObjectType::Event, id)?.event.clone();
        inner.check_program(Some(&request.program_id))?;
        let told = inner.audience(fanout, ObjectType::Event, Audience::Everyone);
        let event = Event {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing
        };
        let stored = StoredEvent::new(event.clone(), now);
        inner.events.insert(id.clone(), stored);
        let change = (AnyObject::Event(event.clone()), Operation::Update);
        inner.announce(fanout, &told, [change]);
        Ok(event)
    }

    async fn delete_event(&self, id: &ObjectId, fanout: &Fanout) -> Result<Event> {
        let mut inner = self.write();
        let event = found(&inner.events, ObjectType::Event, id)?.event.clone();
        let told = inner.audience(fanout, ObjectType::Event, Audience::Everyone);
        inner.events.remove(id);
        let reports = take(&mut inner.reports, |r| &r.content.event_id == id);
        let gone = reports
            .into_iter()
            .map(AnyObject::Report)
            .chain([AnyObject::Event(event.clone())])
            .map(|object| (object, Operation::Delete));
        inner.announce(fanout, &told, gone);
        Ok(event)
    }

    // -- reports -----------------------------------------------------------

    async fn create_report(
        &self,
        request: ReportRequest,
        owner: ClientId,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Report> {
        let mut inner = self.write();
        inner.check_event(&request.event_id)?;
        let told = inner.audience(fanout, ObjectType::Report, Audience::Owner(&owner));
        let report = Report {
            id: inner.next_id(ObjectType::Report),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Report,
            client_id: owner,
            content: request,
        };
        inner.reports.insert(report.id.clone(), report.clone());
        let change = (AnyObject::Report(report.clone()), Operation::Create);
        inner.announce(fanout, &told, [change]);
        Ok(report)
    }

    async fn get_report(&self, id: &ObjectId) -> Result<Report> {
        found(&self.read().reports, ObjectType::Report, id).cloned()
    }

    async fn list_reports(&self, query: &ReportQuery) -> Result<Vec<Report>> {
        let inner = self.read();
        let answers = |program: &ObjectId, r: &Report| {
            let event = inner.events.get(&r.content.event_id);
            event.is_some_and(|e| &e.event.content.program_id == program)
        };
        let matched = inner
            .reports
            .values()
            .filter(|r| wants(query.event_id.as_ref(), &r.content.event_id))
            .filter(|r| wants(query.client_name.as_ref(), &r.content.client_name))
            .filter(|r| query.program_id.as_ref().is_none_or(|p| answers(p, r)))
            .filter(|r| query.access.owns(Some(&r.client_id)))
            .cloned()
            .collect();
        Ok(query.page.of(matched))
    }

    async fn update_report(
        &self,
        id: &ObjectId,
        request: ReportRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Report> {
        let mut inner = self.write();
        let existing = found(&inner.reports, ObjectType::Report, id)?.clone();
        inner.check_event(&request.event_id)?;
        let owner = Audience::Owner(&existing.client_id);
        let told = inner.audience(fanout, ObjectType::Report, owner);
        let report = Report {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing
        };
        inner.reports.insert(id.clone(), report.clone());
        let change = (AnyObject::Report(report.clone()), Operation::Update);
        inner.announce(fanout, &told, [change]);
        Ok(report)
    }

    async fn delete_report(&self, id: &ObjectId, fanout: &Fanout) -> Result<Report> {
        let mut inner = self.write();
        let report = found(&inner.reports, ObjectType::Report, id)?.clone();
        let owner = Audience::Owner(&report.client_id);
        let told = inner.audience(fanout, ObjectType::Report, owner);
        inner.reports.remove(id);
        let change = (AnyObject::Report(report.clone()), Operation::Delete);
        inner.announce(fanout, &told, [change]);
        Ok(report)
    }

    // -- subscriptions -----------------------------------------------------

    async fn create_subscription(
        &self,
        request: SubscriptionRequest,
        owner: ClientId,
        owner_kind: OwnerKind,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Subscription> {
        let mut inner = self.write();
        let limit = fanout.limits().subscriptions_per_client;
        let held = inner.subscriptions.values();
        if held.filter(|s| s.client_id == owner).count() >= limit {
            return Err(StorageError::LimitReached {
                object_type: ObjectType::Subscription,
                limit,
            });
        }
        inner.check_program(request.program_id.as_ref())?;
        let told = inner.audience(fanout, ObjectType::Subscription, Audience::Owner(&owner));
        let subscription = Subscription {
            id: inner.next_id(ObjectType::Subscription),
            created_date_time: now,
            modification_date_time: now,
            object_type: ObjectType::Subscription,
            client_id: owner,
            content: request,
        };
        let id = subscription.id.clone();
        inner.subscription_owners.insert(id.clone(), owner_kind);
        inner.subscriptions.insert(id, subscription.clone());
        let change = (
            AnyObject::Subscription(subscription.clone()),
            Operation::Create,
        );
        inner.announce(fanout, &told, [change]);
        Ok(subscription)
    }

    async fn get_subscription(&self, id: &ObjectId) -> Result<Subscription> {
        found(&self.read().subscriptions, ObjectType::Subscription, id).cloned()
    }

    async fn list_subscriptions(&self, query: &SubscriptionQuery) -> Result<Vec<Subscription>> {
        let watches = |s: &Subscription| {
            let mut operations = s.content.object_operations.iter();
            operations.any(|op| op.objects.iter().any(|o| query.objects.contains(o)))
        };
        let matched = self
            .read()
            .subscriptions
            .values()
            .filter(|s| {
                let program = query.program_id.as_ref();
                program.is_none_or(|p| s.content.program_id.as_ref() == Some(p))
            })
            .filter(|s| wants(query.client_name.as_ref(), &s.content.client_name))
            .filter(|s| query.objects.is_empty() || watches(s))
            .filter(|s| query.access.owns(Some(&s.client_id)))
            .cloned()
            .collect();
        Ok(query.page.of(matched))
    }

    async fn update_subscription(
        &self,
        id: &ObjectId,
        request: SubscriptionRequest,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Subscription> {
        let mut inner = self.write();
        let existing = found(&inner.subscriptions, ObjectType::Subscription, id)?.clone();
        inner.check_program(request.program_id.as_ref())?;
        let owner = Audience::Owner(&existing.client_id);
        let told = inner.audience(fanout, ObjectType::Subscription, owner);
        let subscription = Subscription {
            modification_date_time: restamped(
                existing.modification_date_time,
                existing.content == request,
                now,
            ),
            content: request,
            ..existing
        };
        inner.subscriptions.insert(id.clone(), subscription.clone());
        let change = (
            AnyObject::Subscription(subscription.clone()),
            Operation::Update,
        );
        inner.announce(fanout, &told, [change]);
        Ok(subscription)
    }

    async fn delete_subscription(&self, id: &ObjectId, fanout: &Fanout) -> Result<Subscription> {
        let mut inner = self.write();
        let subscription = found(&inner.subscriptions, ObjectType::Subscription, id)?.clone();
        let owner = Audience::Owner(&subscription.client_id);
        let told = inner.audience(fanout, ObjectType::Subscription, owner);
        inner.subscriptions.remove(id);
        inner.forget_subscriptions([id]);
        let change = (
            AnyObject::Subscription(subscription.clone()),
            Operation::Delete,
        );
        inner.announce(fanout, &told, [change]);
        Ok(subscription)
    }

    // -- vens --------------------------------------------------------------

    async fn create_ven(&self, mut ven: Ven, fanout: &Fanout) -> Result<Ven> {
        let mut inner = self.write();
        inner.check_ven(&ven)?;
        let owner = Audience::Owner(&ven.client_id);
        let told = inner.audience(fanout, ObjectType::Ven, owner);
        ven.id = inner.next_id(ObjectType::Ven);
        inner.vens.insert(ven.id.clone(), ven.clone());
        let change = (AnyObject::Ven(ven.clone()), Operation::Create);
        inner.announce(fanout, &told, [change]);
        Ok(ven)
    }

    async fn get_ven(&self, id: &ObjectId) -> Result<Ven> {
        found(&self.read().vens, ObjectType::Ven, id).cloned()
    }

    async fn get_ven_by_client(&self, client_id: &ClientId) -> Result<Option<Ven>> {
        let inner = self.read();
        let ven = inner.vens.values().find(|v| &v.client_id == client_id);
        Ok(ven.cloned())
    }

    async fn list_vens(&self, query: &VenQuery) -> Result<Vec<Ven>> {
        // `?targets=` on an owned collection is an ordinary additive filter, not the privacy rule:
        // `[Def §Object Privacy]` says target hiding is not performed on ven and resource objects.
        let requested = query.access.requested_filter();
        let matched = self
            .read()
            .vens
            .values()
            .filter(|v| wants(query.ven_name.as_ref(), &v.ven_name))
            .filter(|v| requested.admits(plain(&v.targets)))
            .filter(|v| query.access.owns(Some(&v.client_id)))
            .cloned()
            .collect();
        Ok(query.page.of(matched))
    }

    async fn update_ven(
        &self,
        id: &ObjectId,
        update: VenUpdate,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Ven> {
        let mut inner = self.write();
        let existing = found(&inner.vens, ObjectType::Ven, id)?;
        let mut ven = update.apply(existing);
        ven.modification_date_time =
            restamped(existing.modification_date_time, ven == *existing, now);
        inner.check_ven(&ven)?;
        let moved = ven.client_id != existing.client_id;
        inner.vens.insert(id.clone(), ven.clone());
        let mut changes = vec![(AnyObject::Ven(ven.clone()), Operation::Update)];
        if moved {
            // A resource states its VEN's owner, so it moves along.
            for resource in inner.resources.values_mut().filter(|r| &r.ven_id == id) {
                *resource = resource.clone().moved_to(&ven.client_id, now);
                changes.push((AnyObject::Resource(resource.clone()), Operation::Update));
            }
        }
        let owner = Audience::Owner(&ven.client_id);
        let told = inner.audience(fanout, ObjectType::Ven, owner);
        inner.announce(fanout, &told, changes);
        Ok(ven)
    }

    async fn delete_ven(&self, id: &ObjectId, fanout: &Fanout) -> Result<Ven> {
        let mut inner = self.write();
        let ven = found(&inner.vens, ObjectType::Ven, id)?.clone();
        let owner = Audience::Owner(&ven.client_id);
        let told = inner.audience(fanout, ObjectType::Ven, owner);
        inner.vens.remove(id);
        let resources = take(&mut inner.resources, |r| &r.ven_id == id);
        let gone = resources
            .into_iter()
            .map(AnyObject::Resource)
            .chain([AnyObject::Ven(ven.clone())])
            .map(|object| (object, Operation::Delete));
        inner.announce(fanout, &told, gone);
        Ok(ven)
    }

    // -- resources ---------------------------------------------------------

    async fn create_resource(&self, mut resource: Resource, fanout: &Fanout) -> Result<Resource> {
        let mut inner = self.write();
        inner.check_resource(&mut resource)?;
        let owner = Audience::OwnerOf(&resource.ven_id);
        let told = inner.audience(fanout, ObjectType::Resource, owner);
        resource.id = inner.next_id(ObjectType::Resource);
        let id = resource.id.clone();
        inner.resources.insert(id, resource.clone());
        let change = (AnyObject::Resource(resource.clone()), Operation::Create);
        inner.announce(fanout, &told, [change]);
        Ok(resource)
    }

    async fn get_resource(&self, id: &ObjectId) -> Result<Resource> {
        found(&self.read().resources, ObjectType::Resource, id).cloned()
    }

    async fn list_resources(&self, query: &ResourceQuery) -> Result<Vec<Resource>> {
        let requested = query.access.requested_filter();
        let inner = self.read();
        let matched = inner
            .resources
            .values()
            .filter(|r| wants(query.ven_id.as_ref(), &r.ven_id))
            .filter(|r| wants(query.resource_name.as_ref(), &r.resource_name))
            .filter(|r| requested.admits(plain(&r.targets)))
            .filter(|r| {
                let owner = inner.vens.get(&r.ven_id).map(|v| &v.client_id);
                query.access.owns(owner)
            })
            .cloned()
            .collect();
        Ok(query.page.of(matched))
    }

    async fn update_resource(
        &self,
        id: &ObjectId,
        update: ResourceUpdate,
        now: Timestamp,
        fanout: &Fanout,
    ) -> Result<Resource> {
        let mut inner = self.write();
        let existing = found(&inner.resources, ObjectType::Resource, id)?;
        let mut resource = update.apply(existing);
        inner.check_resource(&mut resource)?;
        resource.modification_date_time =
            restamped(existing.modification_date_time, resource == *existing, now);
        let owner = Audience::OwnerOf(&resource.ven_id);
        let told = inner.audience(fanout, ObjectType::Resource, owner);
        inner.resources.insert(id.clone(), resource.clone());
        let change = (AnyObject::Resource(resource.clone()), Operation::Update);
        inner.announce(fanout, &told, [change]);
        Ok(resource)
    }

    async fn delete_resource(&self, id: &ObjectId, fanout: &Fanout) -> Result<Resource> {
        let mut inner = self.write();
        let resource = found(&inner.resources, ObjectType::Resource, id)?.clone();
        let owner = Audience::OwnerOf(&resource.ven_id);
        let told = inner.audience(fanout, ObjectType::Resource, owner);
        inner.resources.remove(id);
        let change = (AnyObject::Resource(resource.clone()), Operation::Delete);
        inner.announce(fanout, &told, [change]);
        Ok(resource)
    }

    // -- privacy support ---------------------------------------------------

    async fn grant_for(&self, client_id: &ClientId) -> Result<Grant> {
        let inner = self.read();
        let mut grant = Grant::empty();
        for ven in inner.vens.values().filter(|v| &v.client_id == client_id) {
            grant.extend(ven.targets.iter().cloned());
            for resource in inner.resources.values().filter(|r| r.ven_id == ven.id) {
                grant.extend(resource.targets.iter().cloned());
            }
        }
        Ok(grant)
    }

    // -- outbox ------------------------------------------------------------

    async fn enqueue(&self, deliveries: Vec<Delivery>, now: Timestamp) -> Result<()> {
        let mut inner = self.write();
        for delivery in deliveries {
            inner.push(delivery, now);
        }
        Ok(())
    }

    async fn claim_due(&self, claim: &Claim<'_>) -> Result<Vec<Queued>> {
        // This backend's own clock is the caller's: it has one process and one caller.
        let now = claim.now;
        let mut inner = self.write();

        let mut in_flight: HashMap<&str, usize> = HashMap::new();
        for row in inner.outbox.values().filter(|row| row.is_held(now)) {
            *in_flight.entry(&row.party).or_default() += 1;
        }
        // A lane somebody is delivering in, or has an earlier entry waiting in, is closed.
        let held = inner.outbox.values().filter(|row| row.is_held(now));
        let mut lanes: HashSet<Lane<'_>> = held.map(|row| row.lane()).collect();
        let mut due: Vec<(Timestamp, i64, &str)> = Vec::new();
        for (id, row) in &inner.outbox {
            let Some(next) = row.next_attempt_at else {
                continue;
            };
            if row.delivery.channel() != claim.channel {
                continue;
            }
            let first_in_lane = lanes.insert(row.lane());
            let reachable = claim
                .sockets
                .is_none_or(|open| open.iter().any(|c| c.as_str() == row.party));
            if first_in_lane && next <= now && !row.is_held(now) && reachable {
                due.push((next, *id, &row.party));
            }
        }
        due.sort_unstable();
        // Everybody's first before anybody's second.
        let mut turns: Vec<(usize, Timestamp, i64)> = Vec::with_capacity(due.len());
        for (next, id, party) in due {
            let turn = in_flight.entry(party).or_default();
            *turn += 1;
            if *turn <= claim.per_client {
                turns.push((*turn, next, id));
            }
        }
        turns.sort_unstable();
        turns.truncate(claim.limit);
        let mut ids: Vec<i64> = turns.into_iter().map(|(_, _, id)| id).collect();
        ids.sort_unstable();

        let until = now
            .checked_add(core::time::Duration::from_secs(claim.lease.as_secs()))
            .unwrap_or(now);
        Ok(ids
            .into_iter()
            .filter_map(|id| {
                let row = inner.outbox.get_mut(&id)?;
                row.lease = Some((claim.owner.to_string(), until));
                Some(Queued {
                    id: OutboxId(id),
                    attempts: row.attempts,
                    delivery: row.delivery.clone(),
                })
            })
            .collect())
    }

    async fn complete(&self, id: OutboxId, owner: &str) -> Result<bool> {
        let mut inner = self.write();
        if !inner.outbox.get(&id.0).is_some_and(|r| r.is_held_by(owner)) {
            return Ok(false);
        }
        let Some(done) = inner.outbox.remove(&id.0) else {
            return Ok(false);
        };
        inner
            .outbox
            .retain(|&other, row| other > id.0 || !row.is_superseded_by(&done));
        Ok(true)
    }

    async fn record_failure(
        &self,
        id: OutboxId,
        owner: &str,
        failure: &DeliveryFailure,
        now: Timestamp,
        policy: &RetryPolicy,
    ) -> Result<FailureOutcome> {
        let mut inner = self.write();
        let Some(row) = inner.outbox.get_mut(&id.0) else {
            return Ok(FailureOutcome::LeaseLost);
        };
        if !row.is_held_by(owner) {
            return Ok(FailureOutcome::LeaseLost);
        }
        row.attempts = row.attempts.saturating_add(1);
        row.last_error = Some(failure.message.clone());
        row.lease = None;
        row.next_attempt_at = support::next_attempt(id, failure, now, row.attempts, policy);
        Ok(match row.next_attempt_at {
            Some(_) => FailureOutcome::Retrying,
            None => FailureOutcome::Abandoned,
        })
    }

    async fn expire_frames(&self, before: Timestamp) -> Result<u64> {
        let mut inner = self.write();
        let had = inner.outbox.len();
        inner.outbox.retain(|_, row| {
            row.delivery.channel() != Channel::WebSocket
                || row.is_held(before)
                || row.enqueued_at >= before
                || row.next_attempt_at.is_none_or(|next| next >= before)
        });
        Ok((had - inner.outbox.len()) as u64)
    }

    async fn outbox_stats(&self, now: Timestamp) -> Result<OutboxStats> {
        let inner = self.read();
        let waiting = || {
            inner
                .outbox
                .values()
                .filter(|r| r.next_attempt_at.is_some())
        };
        let pending = waiting().count() as u64;
        let dead = inner.outbox.len() as u64 - pending;
        let oldest = waiting().next().map(|r| r.enqueued_at);
        Ok(OutboxStats {
            pending: pending.min(COUNT_CEILING),
            dead: dead.min(COUNT_CEILING),
            oldest_pending_seconds: support::age_seconds(now, oldest),
        })
    }

    async fn dead_letters(&self, limit: usize) -> Result<Vec<DeadLetter>> {
        let inner = self.read();
        Ok(inner
            .outbox
            .iter()
            .rev()
            .filter(|(_, r)| r.next_attempt_at.is_none())
            .take(limit)
            .map(|(id, r)| {
                let destination = r.delivery.route.destination();
                DeadLetter {
                    id: *id,
                    enqueued_at: r.enqueued_at,
                    attempts: r.attempts,
                    last_error: r.last_error.clone(),
                    subscription_id: r.delivery.subscription_id.clone(),
                    object_type: r.delivery.notification.object.object_type(),
                    object_id: r.delivery.notification.object.id().clone(),
                    destination: match r.delivery.channel() {
                        Channel::WebSocket => format!("websocket:{destination}"),
                        _ => destination.to_string(),
                    },
                }
            })
            .collect())
    }

    async fn revive_dead(&self, now: Timestamp) -> Result<u64> {
        let mut inner = self.write();
        let mut revived = 0;
        for row in inner.outbox.values_mut() {
            if row.next_attempt_at.is_none() {
                row.next_attempt_at = Some(now);
                row.attempts = 0;
                revived += 1;
            }
        }
        Ok(revived)
    }

    async fn purge_dead_letters(&self, before: Timestamp, limit: usize) -> Result<u64> {
        let mut inner = self.write();
        let expired: Vec<i64> = inner
            .outbox
            .iter()
            .filter(|(_, r)| r.next_attempt_at.is_none() && r.enqueued_at < before)
            .map(|(id, _)| *id)
            .take(limit)
            .collect();
        for id in &expired {
            inner.outbox.remove(id);
        }
        Ok(expired.len() as u64)
    }

    // -- the subscriber circuit breaker ------------------------------------

    async fn note_delivery(
        &self,
        subscription: &ObjectId,
        abandoned: bool,
        now: Timestamp,
        policy: &BreakerPolicy,
        error: Option<&str>,
    ) -> Result<bool> {
        let mut inner = self.write();
        if !abandoned {
            // Health is the absence of an entry. What was dropped stays on record: the receiver
            // works again and has still missed it.
            if let Some(entry) = inner.health.get_mut(subscription) {
                entry.consecutive_failures = 0;
                entry.cut_off_since = None;
                entry.retry_at = None;
                entry.last_error = None;
                if entry.dropped == 0 {
                    inner.health.remove(subscription);
                }
            }
            return Ok(false);
        }
        let Some(entry) = inner.health_of(subscription) else {
            return Ok(false);
        };
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = error.map(ToOwned::to_owned);
        if !policy.trips(entry.consecutive_failures) {
            return Ok(false);
        }
        entry.retry_at = policy.retry_at(now);
        // The first opening stays on record: it is when the outage started.
        let opening = entry.cut_off_since.is_none();
        if opening {
            entry.cut_off_since = Some(now);
        }
        Ok(opening)
    }

    async fn subscriber_health(&self) -> Result<Vec<SubscriberHealth>> {
        let mut all: Vec<SubscriberHealth> = self.read().health.values().cloned().collect();
        let worst_first = |h: &SubscriberHealth| {
            let by = (h.consecutive_failures, h.dropped);
            (std::cmp::Reverse(by), h.subscription_id.clone())
        };
        all.sort_by_cached_key(worst_first);
        Ok(all)
    }

    async fn clear_subscriber_health(&self) -> Result<u64> {
        let mut inner = self.write();
        let cleared = inner.health.len() as u64;
        inner.health.clear();
        Ok(cleared)
    }

    // -- retention ---------------------------------------------------------

    async fn purge_reports(&self, before: Timestamp, limit: usize) -> Result<u64> {
        let mut inner = self.write();
        let mut expired: Vec<Position> = inner
            .reports
            .values()
            .filter(|r| r.created_date_time < before)
            .map(Positioned::position)
            .collect();
        expired.sort();
        expired.truncate(limit);
        for position in &expired {
            inner.reports.remove(&position.id);
        }
        Ok(expired.len() as u64)
    }

    async fn report_stats(&self, now: Timestamp) -> Result<ReportStats> {
        let inner = self.read();
        let oldest = inner.reports.values().map(|r| r.created_date_time).min();
        Ok(ReportStats {
            count: (inner.reports.len() as u64).min(COUNT_CEILING),
            oldest_seconds: support::age_seconds(now, oldest),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    super::super::suite::run_suite!(async { MemoryStorage::shared() });
}
