//! Resolving overlapping events into one schedule.
//!
//! A VEN enrolled in a programme may hold several concurrent events: a day-ahead price curve, a
//! short curtailment, an alert. `event.priority` settles a conflict: the lower number wins, and the
//! loser resumes when the winner ends `[UG §7.1]`. Events conflict when they set the same thing, so
//! this is settled for each payload type on its own: an alert does not switch the price off.
//!
//! ```text
//! prices (10)          |--- PRICE ------------------------------------------|
//! curtailment (0)            |--- IMPORT_CAPACITY_LIMIT, PRICE ---|
//!
//! PRICE                |-10--|--------------- 0 ------------------|---10----|
//! IMPORT_CAPACITY_LIMIT      |--------------- 0 ------------------|
//! ```

use alloc::sync::Arc;

use crate::model::{
    EventRequest, ObjectId, PayloadType, Priority, Timestamp, ValuesMap, objects::find_payload,
};
use crate::std_shim::{BTreeMap, Vec, vec};

use alloc::collections::BTreeSet;

use super::interval::{ExpandError, IntervalExpander};

/// A payload in force, and the event it comes from.
#[derive(Debug, Clone, PartialEq)]
pub struct Applied {
    /// The payload, with the values in force.
    pub payload: Arc<ValuesMap>,
    /// Its type. Differs from the payload's own `type` when that is a label `[UG §payloadLabel]`.
    pub payload_type: PayloadType,
    /// The event that set it.
    pub event_id: ObjectId,
    /// That event's priority.
    pub priority: Priority,
    /// The interval's id within the event, so a report can quote it.
    pub interval_id: i32,
}

/// As its payload reads.
impl core::fmt::Display for Applied {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.payload.fmt(f)
    }
}

/// A stretch of time over which the same payloads are in force.
#[derive(Debug, Clone, PartialEq)]
pub struct Segment {
    /// Start of the stretch.
    pub start: Timestamp,
    /// End of the stretch, or `None` if it runs indefinitely.
    pub end: Option<Timestamp>,
    /// What is in force, ordered by payload type. Never empty.
    pub payloads: Vec<Arc<Applied>>,
}

impl Segment {
    /// Whether an instant falls inside this stretch.
    pub fn contains(&self, at: Timestamp) -> bool {
        at >= self.start && self.end.is_none_or(|e| at < e)
    }

    /// The payload with this `type`, else the first of this payload type under a label.
    pub fn payload(&self, payload_type: impl AsRef<str>) -> Option<&ValuesMap> {
        let wanted = payload_type.as_ref();
        let by_type = || {
            let mut applied = self.payloads.iter();
            applied
                .find(|a| a.payload_type.as_str() == wanted)
                .map(|a| a.payload.as_ref())
        };
        find_payload(self.payloads.iter().map(|a| a.payload.as_ref()), wanted).or_else(by_type)
    }
}

/// A conflict-free schedule for one programme.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Timeline {
    tracks: Vec<Vec<Span>>,
    /// Every instant at which something in force changes, in order.
    changes: Vec<Timestamp>,
    skipped: Vec<(ObjectId, ExpandError)>,
    ties: Vec<(ObjectId, ObjectId)>,
}

/// A stretch of one payload type. More than one payload when an interval sets it under several
/// labels.
#[derive(Debug, Clone, PartialEq)]
struct Span {
    start: Timestamp,
    end: Option<Timestamp>,
    payloads: Vec<Arc<Applied>>,
}

/// What one interval of one event wants for one payload type.
struct Claim {
    span: Span,
    /// Position of the event, most important first.
    rank: u32,
    /// Position of the interval in the event's time order.
    order: u32,
}

impl Timeline {
    /// Build a timeline from a programme's events over a window, expanding them all with one
    /// [`IntervalExpander`].
    ///
    /// An event that cannot be expanded is recorded in [`Timeline::skipped`]; it does not hide the
    /// others.
    pub fn build<'a>(
        events: impl IntoIterator<Item = (&'a ObjectId, &'a EventRequest)>,
        expander: &IntervalExpander,
        from: Timestamp,
        to: Timestamp,
    ) -> Self {
        let own = |(id, event)| (id, event, expander.clone());
        Self::build_with(events.into_iter().map(own), from, to)
    }

    /// The same, with an [`IntervalExpander`] for each event.
    ///
    /// `0001-01-01` means "now from the reader's point of view" `[UG §7.3]`: the moment it first
    /// read the event. A caller that rebuilds a timeline must therefore expand each event at the
    /// instant it arrived, or a "do it now" event slides forward and never ends.
    pub fn build_with<'a>(
        events: impl IntoIterator<Item = (&'a ObjectId, &'a EventRequest, IntervalExpander)>,
        from: Timestamp,
        to: Timestamp,
    ) -> Self {
        let mut events: Vec<_> = events.into_iter().collect();
        // Most important first. The id breaks a tie, so the result is deterministic.
        events.sort_by(|a, b| (a.1.priority, a.0).cmp(&(b.1.priority, b.0)));

        let mut claims: BTreeMap<PayloadType, Vec<Claim>> = BTreeMap::new();
        let mut skipped = Vec::new();
        for (rank, (id, event, expander)) in events.iter().enumerate() {
            if let Err(e) = claim(&mut claims, rank as u32, id, event, expander, (from, to)) {
                skipped.push(((*id).clone(), e));
            }
        }

        let mut ties = BTreeSet::new();
        let tracks: Vec<Vec<Span>> = claims
            .into_values()
            .map(|claims| {
                resolve(claims, |winner, loser| {
                    if events[winner as usize].1.priority == events[loser as usize].1.priority {
                        ties.insert((winner, loser));
                    }
                })
            })
            .collect();
        let edges = tracks.iter().flatten().flat_map(|s| [Some(s.start), s.end]);
        let mut changes: Vec<Timestamp> = edges.flatten().collect();
        changes.sort_unstable();
        changes.dedup();
        let id = |rank: u32| events[rank as usize].0.clone();
        Self {
            tracks,
            changes,
            skipped,
            ties: ties.into_iter().map(|(a, b)| (id(a), id(b))).collect(),
        }
    }

    /// The stretches in time order. Gaps, in which nothing is in force, are left out.
    pub fn segments(&self) -> impl Iterator<Item = Segment> + '_ {
        self.changes.iter().filter_map(|start| self.at(*start))
    }

    /// Whether the timeline holds nothing.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Events that could not be expanded, with the reason.
    pub fn skipped(&self) -> &[(ObjectId, ExpandError)] {
        &self.skipped
    }

    /// Pairs of events, winner first, that wanted the same payload type at the same time and
    /// priority.
    ///
    /// The specification does not say which should win. The lower event id does, which is
    /// deterministic and probably not what was meant.
    pub fn overlaps_at_equal_priority(&self) -> &[(ObjectId, ObjectId)] {
        &self.ties
    }

    /// What is in force at an instant.
    pub fn at(&self, when: Timestamp) -> Option<Segment> {
        let next = self.changes.partition_point(|change| *change <= when);
        let start = *self.changes.get(next.checked_sub(1)?)?;
        let payloads: Vec<Arc<Applied>> = self
            .tracks
            .iter()
            .filter_map(|track| {
                let after = track.partition_point(|span| span.start <= when);
                let span = track.get(after.checked_sub(1)?)?;
                span.end
                    .is_none_or(|end| when < end)
                    .then_some(&span.payloads)
            })
            .flatten()
            .cloned()
            .collect();
        (!payloads.is_empty()).then(|| Segment {
            start,
            end: self.changes.get(next).copied(),
            payloads,
        })
    }

    /// The next instant at which the schedule changes.
    pub fn next_change(&self, after: Timestamp) -> Option<Timestamp> {
        let next = self.changes.partition_point(|change| *change <= after);
        self.changes.get(next).copied()
    }
}

/// Add what an event wants, by payload type.
///
/// An interval without payloads wants nothing: report-only events anchor reports `[UG §7.3]`.
fn claim(
    claims: &mut BTreeMap<PayloadType, Vec<Claim>>,
    rank: u32,
    id: &ObjectId,
    event: &EventRequest,
    expander: &IntervalExpander,
    (from, to): (Timestamp, Timestamp),
) -> Result<(), ExpandError> {
    let labels = expander.labels(event);
    let mut order = 0;
    let mut previous = None;
    for interval in expander.expand_window(event, from, to)? {
        let (start, end) = (interval.start, interval.end);
        if end == Some(start) {
            continue;
        }
        let current = Some((interval.occurrence, interval.index));
        order += u32::from(previous != current);
        previous = current;

        let mut by_type: BTreeMap<&PayloadType, Vec<Arc<Applied>>> = BTreeMap::new();
        for payload in &interval.payloads {
            let payload_type = labels.resolve(&payload.value_type);
            by_type
                .entry(payload_type)
                .or_default()
                .push(Arc::new(Applied {
                    payload: payload.clone(),
                    payload_type: payload_type.clone(),
                    event_id: id.clone(),
                    priority: event.priority,
                    interval_id: interval.id,
                }));
        }
        for (payload_type, payloads) in by_type {
            let span = Span {
                start,
                end,
                payloads,
            };
            let claim = Claim { span, rank, order };
            match claims.get_mut(payload_type) {
                Some(claims) => match claims.last_mut().filter(|last| last.continues_as(&claim)) {
                    Some(last) => last.span.end = end,
                    None => claims.push(claim),
                },
                None => {
                    claims.insert(payload_type.clone(), vec![claim]);
                }
            }
        }
    }
    Ok(())
}

impl Claim {
    /// Whether another payload type divided the interval here, and this one goes on.
    fn continues_as(&self, next: &Self) -> bool {
        let is_same = |(a, b): (&Arc<Applied>, &Arc<Applied>)| Arc::ptr_eq(&a.payload, &b.payload);
        (self.rank, self.order) == (next.rank, next.order)
            && self.span.end == Some(next.span.start)
            && self.span.payloads.len() == next.span.payloads.len()
            && self
                .span
                .payloads
                .iter()
                .zip(&next.span.payloads)
                .all(is_same)
    }
}

/// Sweep over the claims for one payload type: at every instant the lowest rank is in force, and of
/// one event's intervals the earlier. `contested` is told of each winner and its runner-up.
fn resolve(mut claims: Vec<Claim>, mut contested: impl FnMut(u32, u32)) -> Vec<Span> {
    claims.sort_by_key(|c| c.span.start);
    let mut edges: Vec<Timestamp> = claims
        .iter()
        .flat_map(|c| [Some(c.span.start), c.span.end])
        .flatten()
        .collect();
    edges.sort_unstable();
    edges.dedup();
    let mut ending: Vec<u32> = (0..claims.len() as u32).collect();
    ending.sort_by_key(|i| claims[*i as usize].span.end.unwrap_or(Timestamp::MAX));

    let mut spans: Vec<Span> = Vec::new();
    let mut in_force: Option<u32> = None;
    let mut active: BTreeSet<(u32, u32, u32)> = BTreeSet::new();
    let (mut started, mut ended) = (0, 0);
    for edge in edges {
        while let Some(claim) = claims.get(started).filter(|c| c.span.start <= edge) {
            active.insert((claim.rank, claim.order, started as u32));
            started += 1;
        }
        while let Some(i) = ending.get(ended)
            && let claim = &claims[*i as usize]
            && claim.span.end.is_some_and(|end| end <= edge)
        {
            active.remove(&(claim.rank, claim.order, *i));
            ended += 1;
        }
        let winner = active.first().copied();
        if let Some((rank, ..)) = winner
            && let Some((runner_up, ..)) = active.range((rank + 1, 0, 0)..).next()
        {
            contested(rank, *runner_up);
        }
        let winner = winner.map(|(.., i)| i);
        if winner == in_force {
            continue;
        }
        if in_force.is_some()
            && let Some(last) = spans.last_mut()
        {
            last.end = Some(edge);
        }
        if let Some(i) = winner {
            spans.push(Span {
                start: edge,
                end: None,
                payloads: claims[i as usize].span.payloads.clone(),
            });
        }
        in_force = winner;
    }
    spans
}

impl core::fmt::Display for Timeline {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for segment in self.segments() {
            match segment.end {
                Some(end) => writeln!(f, "{} .. {end}", segment.start)?,
                None => writeln!(f, "{} .. ∞", segment.start)?,
            }
            for a in &segment.payloads {
                write!(f, "  {}: {} (priority ", a.payload.value_type, a.event_id)?;
                match a.priority.value() {
                    Some(priority) => writeln!(f, "{priority})")?,
                    None => writeln!(f, "-)")?,
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Interval, IntervalPeriod, StartTime, Value};
    use rust_decimal::Decimal;

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    fn oid(s: &str) -> ObjectId {
        ObjectId::new(s).unwrap()
    }

    fn payload(kind: &str, v: i64) -> ValuesMap {
        ValuesMap::single(kind.parse().unwrap(), Value::Number(Decimal::from(v)))
    }

    fn event(start: &str, duration: &str, priority: Priority, value: i64) -> EventRequest {
        let mut e = EventRequest::new(oid("prog"));
        e.priority = priority;
        e.interval_period = Some(IntervalPeriod::new(
            StartTime::At(ts(start)),
            duration.parse().unwrap(),
        ));
        e.intervals = Some(vec![Interval::new(0, vec![payload("PRICE", value)])]);
        e
    }

    fn expander() -> IntervalExpander {
        IntervalExpander::at(ts("2026-01-01T00:00:00Z"))
    }

    #[test]
    fn a_high_priority_event_splits_a_low_priority_one() {
        let long = event("2026-01-01T00:00:00Z", "PT8H", Priority::new(10), 1);
        let short = event("2026-01-01T02:00:00Z", "PT2H", Priority::new(0), 2);
        let long_id = oid("long");
        let short_id = oid("short");

        let tl = Timeline::build(
            [(&long_id, &long), (&short_id, &short)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );

        let s: Vec<Segment> = tl.segments().collect();
        assert_eq!(
            s.len(),
            3,
            "the long event is split in two around the short one"
        );
        assert_eq!(s[0].payloads[0].event_id, long_id);
        assert_eq!(s[0].start, ts("2026-01-01T00:00:00Z"));
        assert_eq!(s[0].end, Some(ts("2026-01-01T02:00:00Z")));

        assert_eq!(s[1].payloads[0].event_id, short_id);
        assert_eq!(s[1].end, Some(ts("2026-01-01T04:00:00Z")));

        assert_eq!(
            s[2].payloads[0].event_id, long_id,
            "the long event resumes afterwards"
        );
        assert_eq!(s[2].start, ts("2026-01-01T04:00:00Z"));
        assert_eq!(s[2].end, Some(ts("2026-01-01T08:00:00Z")));
    }

    #[test]
    fn lookup_returns_the_winning_event() {
        let long = event("2026-01-01T00:00:00Z", "PT8H", Priority::new(10), 1);
        let short = event("2026-01-01T02:00:00Z", "PT2H", Priority::new(0), 2);
        let (l, s) = (oid("long"), oid("short"));
        let tl = Timeline::build(
            [(&l, &long), (&s, &short)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(
            tl.at(ts("2026-01-01T01:00:00Z")).unwrap().payloads[0].event_id,
            l
        );
        assert_eq!(
            tl.at(ts("2026-01-01T03:00:00Z")).unwrap().payloads[0].event_id,
            s
        );
        assert_eq!(
            tl.at(ts("2026-01-01T05:00:00Z")).unwrap().payloads[0].event_id,
            l
        );
        assert!(tl.at(ts("2026-01-01T09:00:00Z")).is_none());
    }

    #[test]
    fn segments_never_overlap() {
        let a = event("2026-01-01T00:00:00Z", "PT8H", Priority::new(10), 1);
        let b = event("2026-01-01T02:00:00Z", "PT2H", Priority::new(5), 2);
        let c = event("2026-01-01T03:00:00Z", "PT1H", Priority::new(0), 3);
        let (ia, ib, ic) = (oid("a"), oid("b"), oid("c"));
        let tl = Timeline::build(
            [(&ia, &a), (&ib, &b), (&ic, &c)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        let s: Vec<Segment> = tl.segments().collect();
        for w in s.windows(2) {
            assert!(
                w[0].end.unwrap() <= w[1].start,
                "segments {:?} and {:?} overlap",
                w[0].start,
                w[1].start
            );
        }
    }

    #[test]
    fn an_unprioritised_event_loses_to_a_prioritised_one() {
        let plain = event("2026-01-01T00:00:00Z", "PT4H", Priority::UNSPECIFIED, 1);
        let ranked = event("2026-01-01T00:00:00Z", "PT4H", Priority::new(99), 2);
        let (p, r) = (oid("plain"), oid("ranked"));
        let tl = Timeline::build(
            [(&p, &plain), (&r, &ranked)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(
            tl.at(ts("2026-01-01T01:00:00Z")).unwrap().payloads[0].event_id,
            r
        );
    }

    #[test]
    fn equal_priority_overlaps_are_reported_not_hidden() {
        let a = event("2026-01-01T00:00:00Z", "PT4H", Priority::new(1), 1);
        let b = event("2026-01-01T02:00:00Z", "PT4H", Priority::new(1), 2);
        let (ia, ib) = (oid("a"), oid("b"));
        let tl = Timeline::build(
            [(&ia, &a), (&ib, &b)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(tl.overlaps_at_equal_priority().len(), 1);
        // Still deterministic and still non-overlapping.
        for w in tl.segments().collect::<Vec<_>>().windows(2) {
            assert!(w[0].end.unwrap() <= w[1].start);
        }
    }

    #[test]
    fn a_malformed_event_is_skipped_not_fatal() {
        let good = event("2026-01-01T00:00:00Z", "PT1H", Priority::new(1), 1);
        let mut bad = EventRequest::new(oid("prog"));
        bad.intervals = Some(vec![Interval::new(0, vec![payload("PRICE", 9)])]); // no start anywhere
        let (g, b) = (oid("good"), oid("bad"));
        let tl = Timeline::build(
            [(&g, &good), (&b, &bad)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(tl.segments().count(), 1);
        assert_eq!(tl.skipped().len(), 1);
        assert_eq!(tl.skipped()[0].0, b);
    }

    #[test]
    fn next_change_finds_the_following_boundary() {
        let e = event("2026-01-01T00:00:00Z", "PT1H", Priority::new(1), 1);
        let id = oid("e");
        let tl = Timeline::build(
            [(&id, &e)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(
            tl.next_change(ts("2026-01-01T00:30:00Z")),
            Some(ts("2026-01-01T01:00:00Z"))
        );
        assert_eq!(tl.next_change(ts("2026-01-01T02:00:00Z")), None);
    }

    #[test]
    fn an_open_ended_event_is_interrupted_and_resumes() {
        let mut forever = event("2026-01-01T00:00:00Z", "P9999Y", Priority::new(10), 1);
        forever.duration = Some("P9999Y".parse().unwrap());
        let short = event("2026-01-01T02:00:00Z", "PT1H", Priority::new(0), 2);
        let (f, s) = (oid("forever"), oid("short"));
        let tl = Timeline::build(
            [(&f, &forever), (&s, &short)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(
            tl.at(ts("2026-01-01T01:00:00Z")).unwrap().payloads[0].event_id,
            f
        );
        assert_eq!(
            tl.at(ts("2026-01-01T02:30:00Z")).unwrap().payloads[0].event_id,
            s
        );
        assert_eq!(
            tl.at(ts("2026-01-01T04:00:00Z")).unwrap().payloads[0].event_id,
            f
        );
    }

    #[test]
    fn a_report_only_event_does_not_claim_the_schedule() {
        // A report-only event is written with `payloads: []` `[UG §7.3]`. It exists to anchor
        // reports; letting it win the timeline on priority would let a report request silently
        // mask the curtailment it is asking about.
        let mut anchor = event("2026-01-01T00:00:00Z", "PT4H", Priority::new(0), 0);
        anchor.intervals = Some(vec![Interval::new(0, Vec::new())]);
        let dispatch = event("2026-01-01T01:00:00Z", "PT1H", Priority::new(10), 5);

        let a = oid("evt-anchor");
        let d = oid("evt-dispatch");
        let tl = Timeline::build(
            [(&a, &anchor), (&d, &dispatch)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-01T06:00:00Z"),
        );
        let segment = tl
            .at(ts("2026-01-01T01:30:00Z"))
            .expect("the dispatch is in force");
        assert_eq!(segment.payloads[0].event_id, d);
        // And the anchor contributes nothing at all.
        assert!(tl.at(ts("2026-01-01T00:30:00Z")).is_none());
    }

    #[test]
    fn an_alert_does_not_switch_the_price_off() {
        let price = event("2026-01-01T00:00:00Z", "PT4H", Priority::new(10), 1);
        let mut alert = event("2026-01-01T01:00:00Z", "PT1H", Priority::new(0), 0);
        alert.intervals = Some(vec![Interval::new(0, vec![payload("ALERT_OTHER", 1)])]);
        let (p, a) = (oid("price"), oid("alert"));
        let tl = Timeline::build(
            [(&p, &price), (&a, &alert)],
            &expander(),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        assert_eq!(tl.segments().count(), 3);
        let both = tl.at(ts("2026-01-01T01:30:00Z")).unwrap();
        assert_eq!(
            both.payload("PRICE").unwrap().values,
            [Value::Number(1.into())]
        );
        assert!(both.payload("ALERT_OTHER").is_some());
        assert_eq!(both.end, Some(ts("2026-01-01T02:00:00Z")));
        assert!(tl.overlaps_at_equal_priority().is_empty());
    }

    /// Two labels of one type from one event stand side by side; from two events they conflict.
    #[test]
    fn labels_conflict_as_the_type_they_stand_for() {
        let descriptors: Vec<_> = ["import-price", "export-price"]
            .iter()
            .map(|label| {
                crate::model::EventPayloadDescriptor::new("PRICE".parse().unwrap())
                    .with_payload_label(*label)
            })
            .collect();
        let mut low = event("2026-01-01T00:00:00Z", "PT4H", Priority::new(10), 1);
        low.intervals = Some(vec![Interval::new(
            0,
            vec![payload("import-price", 1), payload("export-price", 2)],
        )]);
        let high = event("2026-01-01T01:00:00Z", "PT1H", Priority::new(0), 9);
        let (l, h) = (oid("low"), oid("high"));
        let tl = Timeline::build(
            [(&l, &low), (&h, &high)],
            &expander().with_descriptors(descriptors),
            ts("2026-01-01T00:00:00Z"),
            ts("2026-01-02T00:00:00Z"),
        );
        let before = tl.at(ts("2026-01-01T00:30:00Z")).unwrap();
        assert_eq!(before.payloads.len(), 2);
        assert_eq!(
            before.payload("export-price"),
            Some(&payload("export-price", 2))
        );
        assert_eq!(before.payload("PRICE"), Some(&payload("import-price", 1)));
        let during = tl.at(ts("2026-01-01T01:30:00Z")).unwrap();
        assert_eq!(during.payloads.len(), 1);
        assert_eq!(during.payloads[0].event_id, h);
    }
}
