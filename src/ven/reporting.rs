//! Which reports are due, and filing each of them once.

use std::collections::BTreeSet;
#[cfg(feature = "mqtt")]
use std::sync::Arc;
use std::time::Duration as StdDuration;

use async_trait::async_trait;

use super::{Inner, VenError, VenRuntime};
use crate::client::Query;
use crate::core::{Decision, ExceptionState, Exceptions, IntervalExpander, ReportSchedule};
use crate::model::{
    Event, Interval, ObjectId, PayloadType, ReadingType, Report, ReportDescriptor,
    ReportPayloadDescriptor, ReportRequest, ReportResource, ResourceName, Timestamp, Unit, Value,
    ValuesMap,
};

/// What identifies a report: what is measured, over which window.
///
/// Not the descriptor's position or a counter. Those change when business logic edits the event,
/// and a moved event owes new reports.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "camelCase")]
pub struct ReportKey {
    /// The event that asked for it.
    pub event_id: ObjectId,
    /// What is measured and how: payload type, label, reading type, and whether it is aggregated.
    pub measures: String,
    /// Start of the window.
    pub covers_from: Timestamp,
    /// End of the window, if bounded.
    pub covers_to: Option<Timestamp>,
}

impl ReportKey {
    /// Whether this report is too old to be offered again.
    pub(super) fn is_before(&self, horizon: Timestamp) -> bool {
        self.covers_to
            .unwrap_or(self.covers_from)
            .max(self.covers_from)
            < horizon
    }

    /// The `reportName` it is filed under, the same on every attempt. It is how a VEN recognises
    /// a report whose filing was never answered.
    fn report_name(&self, wire_type: &PayloadType) -> String {
        // A type may be as long as a whole name may be.
        let short: String = wire_type.as_str().chars().take(48).collect();
        let to = self.covers_to.map(|t| t.to_string()).unwrap_or_default();
        let digest = crate::pace::seed_from(&self.measures) >> 32;
        format!("{short} {}/{to} {digest:08x}", self.covers_from)
    }
}

/// One report the VTN has asked for and the VEN now owes.
#[derive(Debug, Clone, PartialEq)]
pub struct DueReport {
    /// The event whose `reportDescriptor` asked for this.
    pub event_id: ObjectId,
    /// The programme that event belongs to.
    pub program_id: ObjectId,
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
    pub reading_type: Option<ReadingType>,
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
    fn new(
        event: &Event,
        descriptor: &ReportDescriptor,
        covers_from: Timestamp,
        covers_to: Option<Timestamp>,
    ) -> Self {
        Self {
            event_id: event.id.clone(),
            program_id: event.content.program_id.clone(),
            payload_type: descriptor.payload_type.clone(),
            payload_label: descriptor.payload_label.clone(),
            exceptions: None,
            reading_type: descriptor.reading_type.clone(),
            units: descriptor.units.clone(),
            aggregate: descriptor.aggregate,
            interval_ids: Vec::new(),
            covers_from,
            covers_to,
        }
    }

    /// The `type` to put on this report's payloads: the descriptor's `payloadLabel` when it has
    /// one, else its `payloadType` `[CL API-17]`.
    pub fn wire_type(&self) -> PayloadType {
        self.payload_label
            .as_deref()
            .and_then(|label| PayloadType::new(label).ok())
            .unwrap_or_else(|| self.payload_type.clone())
    }

    /// One interval per covered event interval, quoting its id `[UG §7.5]`, with the values you
    /// supply for it.
    pub fn intervals(&self, mut values: impl FnMut(i32) -> Vec<Value>) -> Vec<Interval> {
        self.interval_ids
            .iter()
            .map(|id| Interval::new(*id, vec![ValuesMap::new(self.wire_type(), values(*id))]))
            .collect()
    }

    /// The whole answer of a meter with one resource. See [`DueReport::intervals`].
    pub fn resource(
        &self,
        name: ResourceName,
        values: impl FnMut(i32) -> Vec<Value>,
    ) -> ReportResource {
        ReportResource {
            resource_name: name,
            interval_period: None,
            intervals: self.intervals(values),
        }
    }

    /// What identifies this report.
    pub fn key(&self) -> ReportKey {
        ReportKey {
            event_id: self.event_id.clone(),
            measures: self.measures(),
            covers_from: self.covers_from,
            covers_to: self.covers_to,
        }
    }

    fn measures(&self) -> String {
        let reading = self.reading_type.as_ref().map(ToString::to_string);
        // JSON, because a label may contain any separator.
        serde_json::json!([
            self.payload_type.as_str(),
            self.payload_label,
            reading,
            self.aggregate
        ])
        .to_string()
    }
}

/// Where a report's numbers come from.
///
/// The runtime handles timing, coverage and de-duplication; this supplies the readings.
#[async_trait]
pub trait Meter: Send + Sync + 'static {
    /// Produce the resource series for one due report. [`DueReport::resource`] builds one.
    ///
    /// An empty vector skips the report without marking it filed, so it is offered again next
    /// cycle.
    async fn read(&self, due: &DueReport) -> Result<Vec<ReportResource>, VenError>;
}

/// A meter with nothing to say, for a VEN that only follows a schedule.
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

/// What [`VenRuntime::submit_due_reports`] did.
#[derive(Debug, Default)]
#[must_use = "a report that could not be filed is named here and nowhere else"]
pub struct Filing {
    /// The reports filed.
    pub filed: Vec<FiledReport>,
    /// The reports that could not be, and why. They stay due.
    pub failed: Vec<(DueReport, VenError)>,
}

impl Filing {
    /// The filed reports, or the first failure.
    ///
    /// # Errors
    ///
    /// The first entry of [`Filing::failed`]. What was filed stays filed.
    pub fn into_result(self) -> Result<Vec<FiledReport>, VenError> {
        match self.failed.into_iter().next() {
            Some((_, error)) => Err(error),
            None => Ok(self.filed),
        }
    }
}

impl<M: Meter> VenRuntime<M> {
    /// The reports that are due now and have not been filed.
    ///
    /// Pure: no network access and no state change. [`VenRuntime::submit_due_reports`] files them.
    pub fn due_reports(&self, at: Timestamp) -> Vec<DueReport> {
        let inner = self.read();
        inner
            .known()
            .flat_map(|event| self.asked_for(&inner, event, at))
            .filter(|due| due.exceptions.is_some() || !inner.reported.contains(&due.key()))
            .collect()
    }

    /// The scheduled reports an event could still be asked about, filed or not.
    pub(super) fn offered_reports(&self, inner: &Inner, at: Timestamp) -> BTreeSet<ReportKey> {
        inner
            .known()
            .flat_map(|event| self.asked_for(inner, event, at))
            .filter(|due| due.exceptions.is_none())
            .map(|due| due.key())
            .collect()
    }

    /// What one event asks for at an instant, whether or not it has been filed.
    fn asked_for(&self, inner: &Inner, event: &Event, at: Timestamp) -> Vec<DueReport> {
        // A window ends up on the wire, which has whole seconds only `[CL API-04]`.
        let at = at.floor_second();
        let Some(descriptors) = event.content.report_descriptors.as_ref() else {
            return Vec::new();
        };
        let anchor = inner.anchors.get(&event.id).copied().unwrap_or(at);
        // A malformed event must not block the others.
        let Ok(sequence) = IntervalExpander::at(anchor).sequence(&event.content) else {
            return Vec::new();
        };
        let from = self.report_horizon(at);
        let mut due = Vec::new();
        for descriptor in descriptors {
            // The heartbeat counts intervals, so it needs an interval's length.
            let period = sequence
                .window(0)
                .and_then(|first| Some(first.end?.as_second() - first.start.as_second()));
            match Exceptions::for_descriptor(descriptor, period) {
                // Reporting by exception replaces the schedule: probed while the event runs.
                Ok(Some(rule)) => {
                    if sequence.activity().contains(at) {
                        let from = period
                            .and_then(|secs| at.checked_add_seconds(-secs).ok())
                            .unwrap_or(at);
                        let mut report = DueReport::new(event, descriptor, from, Some(at));
                        report.exceptions = Some(rule);
                        due.push(report);
                    }
                }
                Ok(None) => {
                    let schedule = ReportSchedule::compute_with(
                        descriptor,
                        &sequence,
                        from,
                        at,
                        self.config.schedule,
                    );
                    if schedule.is_truncated() {
                        tracing::warn!(event = %event.id, measures = descriptor.payload_type.as_str(),
                            "more reports are owed than ScheduleOptions::max_reports; the oldest \
                             are not filed");
                    }
                    due.extend(schedule.overdue(at).map(|owed| {
                        let mut report =
                            DueReport::new(event, descriptor, owed.covers_from, owed.covers_to);
                        report.interval_ids = owed.interval_ids().collect();
                        report
                    }));
                }
                // Do not guess at conditions the VTN should have refused.
                Err(e) => tracing::warn!(event = %event.id, error = %e,
                    "report conditions this VEN cannot evaluate; descriptor skipped"),
            }
        }
        due
    }

    /// File every due report the meter can answer, each once.
    ///
    /// One failing report does not stop the others, except when the VTN cannot be reached or
    /// refuses this client, which the rest would only repeat. A report that failed, or that the
    /// meter had no answer for, stays due.
    ///
    /// Safe to interrupt. A filing that was never answered is looked up at the VTN before it is
    /// tried again, and so are an event's reports the first time after a restart.
    pub async fn submit_due_reports(&self) -> Filing {
        let _one_at_a_time = self.filing.lock().await;
        let now = self.clock.now();
        let mut filing = Filing::default();
        for due in self.due_reports(now) {
            match self.submit(&due, now).await {
                Ok(Some(filed)) => {
                    filing.filed.push(filed);
                    self.save();
                }
                Ok(None) => {}
                Err(error) => {
                    let stop = error.concerns_every_request();
                    filing.failed.push((due, error));
                    if stop {
                        break;
                    }
                }
            }
        }
        filing
    }

    async fn submit(
        &self,
        due: &DueReport,
        now: Timestamp,
    ) -> Result<Option<FiledReport>, VenError> {
        let key = due.key();
        if due.exceptions.is_none() {
            self.reconcile(&due.event_id, now).await?;
            if self.read().reported.contains(&key) {
                return Ok(None);
            }
        }
        let resources = self.meter.read(due).await?;
        if resources.is_empty() {
            return Ok(None);
        }
        // `[UG §7.7]`: one summed `AGGREGATED_REPORT` series. A meter that already aggregated
        // passes through untouched.
        let resources = if due.aggregate {
            crate::core::aggregate(resources).map_err(|e| VenError::Meter(e.to_string()))?
        } else {
            resources
        };
        let resources = relabel(resources, &due.payload_type, &due.wire_type());
        let readings = match &due.exceptions {
            Some(rule) => {
                let readings = latest_readings(&resources, &due.wire_type());
                if !self.fires(due, rule, &readings, now) {
                    return Ok(None);
                }
                readings
            }
            None => Vec::new(),
        };
        let request = self.request(due, &key, resources);

        // Until there is an answer, whether this was filed is unknown. A report by exception is
        // never looked up, so it says nothing about the others.
        let looked_up = due.exceptions.is_none();
        if looked_up {
            self.write().reconciled.remove(&due.event_id);
        }
        let result = self.file(request).await;
        let answered = match &result {
            Ok(_) => true,
            Err(VenError::Client(e)) => e.status().is_some() && !e.is_retriable(),
            Err(_) => false,
        };
        let mut inner = self.write();
        if answered && looked_up {
            inner.reconciled.insert(due.event_id.clone());
        }
        if matches!(&result, Err(VenError::Client(e)) if e.status() == Some(404)) {
            // An ended event the VTN has since deleted: nobody is waiting for its reports.
            inner.ended.remove(&due.event_id);
        }
        let filed = result?;
        if due.exceptions.is_some() {
            // Every resource's next change is measured from what was just reported.
            for (name, value) in readings {
                inner.exceptions.insert(
                    (due.event_id.clone(), due.measures(), name),
                    ExceptionState { value, at: now },
                );
            }
        } else {
            inner.reported.insert(key);
        }
        Ok(Some(filed))
    }

    /// Learn from the VTN which of an event's due reports it already has.
    async fn reconcile(&self, event_id: &ObjectId, now: Timestamp) -> Result<(), VenError> {
        if self.read().reconciled.contains(event_id) {
            return Ok(());
        }
        let query = Query::new()
            .event(event_id)
            .client_name(&self.config.client_name);
        let stored: Vec<Report> = match self.client.reports().list_all(&query).await {
            Ok(stored) => stored,
            // A VTN that will not show a VEN its reports leaves only this VEN's own record.
            Err(e) if !e.is_retriable() && e.status().is_some_and(|s| s != 401) => {
                tracing::debug!(event = %event_id, error = %e, "cannot read back filed reports");
                Vec::new()
            }
            Err(e) => return Err(e.into()),
        };
        let already: Vec<ReportKey> = self
            .due_reports(now)
            .iter()
            .filter(|due| due.event_id == *event_id && due.exceptions.is_none())
            .filter(|due| {
                let name = due.key().report_name(&due.wire_type());
                stored
                    .iter()
                    .any(|r| r.content.report_name.as_deref() == Some(name.as_str()))
            })
            .map(DueReport::key)
            .collect();
        let mut inner = self.write();
        inner.reported.extend(already);
        inner.reconciled.insert(event_id.clone());
        Ok(())
    }

    /// By exception: whether some resource's reading has moved enough since it was last reported.
    fn fires(
        &self,
        due: &DueReport,
        rule: &Exceptions,
        readings: &[(ResourceName, rust_decimal::Decimal)],
        now: Timestamp,
    ) -> bool {
        let inner = self.read();
        readings.iter().any(|(name, value)| {
            let last = (due.event_id.clone(), due.measures(), name.clone());
            rule.decide(inner.exceptions.get(&last), *value, now) != Decision::Hold
        })
    }

    fn request(
        &self,
        due: &DueReport,
        key: &ReportKey,
        resources: Vec<ReportResource>,
    ) -> ReportRequest {
        let mut request = ReportRequest::new(
            due.event_id.clone(),
            self.config.client_name.clone(),
            resources,
        );
        request.report_name = Some(key.report_name(&due.wire_type()));
        // `[UG §7.6]`: reports carry payloadDescriptors so values have units, and so a label says
        // what it stands for.
        let mut descriptor = ReportPayloadDescriptor::new(due.payload_type.clone());
        descriptor.reading_type = due.reading_type.clone();
        descriptor.units = due.units.clone();
        descriptor.payload_label = due.payload_label.clone();
        request.payload_descriptors = Some(vec![descriptor]);
        request
    }

    /// Over MQTT when [`VenRuntime::upload_over`] installed an uploader, else over REST.
    async fn file(&self, request: ReportRequest) -> Result<FiledReport, VenError> {
        #[cfg(feature = "mqtt")]
        {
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

    /// File reports over the VTN's broker from now on `[Def §MQTT Upstream]`, until this VEN has to
    /// be created at the VTN anew: the topic belonged to the one that is gone.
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
    pub fn upload_over(&self, upload: super::MqttUpload) {
        self.write().uploader = Some(Arc::new(upload));
    }

    /// How far back a due report is still offered.
    pub(super) fn report_horizon(&self, at: Timestamp) -> Timestamp {
        at.checked_sub(StdDuration::from_secs(self.config.report_catchup.as_secs()))
            .unwrap_or(Timestamp::MIN)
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
                    .and_then(Value::as_decimal)
            })?;
            Some((resource.resource_name.clone(), value))
        })
        .collect()
}
