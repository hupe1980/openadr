+++
title = "The domain core"
description = "Interval expansion, timelines and report scheduling: the deterministic, I/O-free layer that turns OpenADR's declarative timing into absolute windows."
weight = 80

[extra]
seo_title = "OpenADR 3 intervals, priorities and report schedules"
+++

`openadr::core` holds the specification's time semantics. It is pure: no I/O, no clock of its own,
no `std`. The caller says what time it is, so a schedule can be replayed exactly.

It is available without the server:

```console
$ cargo add openadr --no-default-features     # model + schema + core, no_std
```

## `IntervalExpander` — declared timing to absolute windows

An event states its timing in a compressed, inheriting form. `IntervalExpander` resolves it.

```rust
use openadr::core::IntervalExpander;

let expander = IntervalExpander::at(now);
let intervals = expander.expand(&event.content)?;      // one pass
```

Each `ExpandedInterval` carries an absolute `start`, an `end` (or `None` for open-ended), the
interval `id` the event gave it (so reports can quote it), and the payloads in force.

Rules applied:

- **Inheritance is per field.** `intervalPeriod` on the event is the default; an interval overrides
  individual fields of it. An interval stating only `duration` still inherits its start.
- **A missing start means "right after the previous interval".** An interval with no duration is
  closed by the next interval's explicit start. If the next one has none either, the event is
  refused.
- **`0001-01-01` is `StartTime::Now`**, resolved against the instant given to `at`.
- **`P9999Y` is `Duration::Forever`**, and yields an interval with `end: None`.
- **A scalar payload carrying several values subdivides its interval.** Three prices in a `PT3H`
  interval are three hourly sub-intervals, each carrying one price. Whether a payload type is scalar
  comes from the Alliance's enumeration files, compiled into `openadr::schema`. Payloads with
  different numbers of values each divide the interval on their own: two prices and three limits in
  an hour change at :20, :30 and :40.
- **A start of "now" without any duration is a cancellation** `[CL API-07]`, and so is `PT0S`
  `[UG §7.9]`. Nothing of the event is in force.

Boundaries are computed from the parent (`start + total·k/n`), not by accumulating a divided
duration, so an hour split three ways ends exactly on the hour. A property test covers every count
and duration.

Use `model::Timestamp` for absolute instants. Its Unix nanosecond accessors preserve precision
when exchanging timestamps with other libraries. Add elapsed time with `Timestamp::checked_add`.
For a calendar duration, `Duration::checked_add_to` resolves months and years in UTC. For example,
one month from 31 January 2024 ends on 29 February.

### Windows and repetition

```rust
let intervals = expander.expand_window(&event.content, from, to)?;
```

`event.duration` longer than the sum of the intervals **loops** the sequence; shorter **truncates**
it. Twenty-four hourly prices with `duration: P7D` is a week of that curve.

The window bounds the *result*, not the intervals: an interval straddling `to` comes back whole,
because only `event.duration` may shorten one.

A repeating event's relevant repetitions are found by division, not by walking from the start of
the sequence, so an event repeating every second since 2020 costs arithmetic, not two hundred
million iterations.

Every expansion is bounded by `IntervalExpander::DEFAULT_LIMIT` (10 000 intervals, configurable with
`with_limit`), checked *before* allocating.

### Reports

`expand_report` places a report resource's readings in time by the same rules. A resource may carry
its own `intervalPeriod`, or only the event's interval ids `[UG §7.6]`; for the second, pass the
event:

```rust
let readings = expander.expand_report(&resource, Some(&event.content))?;
```

An id takes its event interval's whole window, however the event subdivided it. Expansion refuses,
naming the interval, when the event is missing (`Uncorrelated`), lacks the id (`UnknownIntervalId`)
or repeats, giving one id many windows (`AmbiguousOccurrence`).

### Reading values

```rust
let unit = event.payload_descriptor_in(&program, "IMPORT_CAPACITY_LIMIT").and_then(|d| d.units.as_ref());
let limit = window.payload("IMPORT_CAPACITY_LIMIT").and_then(|p| p.values[0].as_decimal());
```

The specification names no default unit. A payload's unit is in the event's descriptor, else in its
programme's `[UG §7.6]`. `payload_descriptor_in` returns the event's whole descriptor, else the
programme's, and nothing for a programme the event does not belong to. `USAGE` is energy, `DEMAND`
power.

To refuse a payload in the specification's words, quote `schema::lookup(type)?.description`.

Values, `accuracy` included, are `Decimal` (`openadr::model::Decimal`). Building an event for a
VTN is one chain:

```rust
let event = EventRequest::new(program_id)
    .with_payload_descriptors(vec![EventPayloadDescriptor::new(cap.clone()).with_units(Unit::Kw)])
    .with_interval_period(IntervalPeriod::new(start, Duration::from_secs(900)?)) // PT15M
    .with_intervals(vec![Interval::new(0, vec![ValuesMap::single(cap, Decimal::new(756, 2))])]);
```

A value JSON cannot carry exactly fails to serialize rather than arriving rounded
([numeric precision](@/docs/spec-notes.md#numeric-precision)).

The [`openadr::core` API docs](https://docs.rs/openadr/latest/openadr/core/)
carry a compiled converter: capacity limits with units, and usage as a series.

## `Timeline` — many events, one schedule

A VEN may hold several concurrent events, e.g. a day-ahead price curve and a short emergency
curtailment. Two events conflict when they set the same payload type. `event.priority` then decides,
**lower wins**, and the loser resumes when the winner ends. What the winner does not set stays in
force: a curtailment that only limits import does not switch the price off.

```text
prices (priority 10)      |------ PRICE ---------------------------------------|
curtailment (priority 0)          |-- IMPORT_CAPACITY_LIMIT, PRICE --|

PRICE                     |--10---|---------------- 0 ---------------|---10----|
IMPORT_CAPACITY_LIMIT             |---------------- 0 ---------------|
```

```rust
use openadr::core::{IntervalExpander, Timeline};

let timeline = Timeline::build(
    events.iter().map(|e| (&e.id, &e.content)),
    &IntervalExpander::at(now),
    now,
    now.checked_add(std::time::Duration::from_secs(48 * 3600))?,
);

if let Some(segment) = timeline.at(now) {
    if let Some(price) = segment.payload("PRICE") {
        apply(&price.values);
    }
}
let wake_at = timeline.next_change(now);
```

A `Segment` is a stretch of time over which nothing changes. Each of its `payloads` names the event,
the interval and the priority it comes from. A payload whose `type` is a label is found by its label
or by the payload type behind it; give the expander the programme's descriptors with
`with_descriptors` if the label is explained there `[UG §7.6]`.

Sleep until `next_change`: a price change at 13:00 is then acted on at 13:00, not up to one poll
interval later.

Two diagnostics, neither a failure:

- **`skipped()`** lists events that could not be expanded, with the reason. One malformed event does
  not hide the others.
- **`overlaps_at_equal_priority()`** lists pairs that set the same payload type at the same priority. The
  specification does not say which wins, so the result is deterministic (lowest id) and reported.

Property tests state the invariants: segments never overlap, are never empty, cover only time some
event claimed, and for each payload type the highest-priority event wins at every probed instant.

## `IntervalSequence` — the intervals an event has, including the ones it does not list

Two kinds of event, both in the User Guide, do not list all their intervals:

* **A looping event.** `event.duration` longer than the intervals it lists repeats them — a
  twenty-four-hour tariff with `duration: P9999Y` is the canonical case (§7.3, *Looping intervals*).
* **An implied event.** No `intervals` at all, an `intervalPeriod` carrying a start and a tick, and
  report descriptors that count intervals the event never spells out — e.g. a forty-eight-hour
  capability forecast requested without forty-eight empty intervals (§7.3, §8.7, §8.8).

`IntervalSequence` serves all three shapes behind one index:

```rust
use openadr::core::IntervalExpander;

let sequence = IntervalExpander::at(now).sequence(&event.content)?;

sequence.declared_len();    // intervals in one repetition
sequence.repeats();         // does it continue past the list?
sequence.window(50_000);    // interval 50 000 in time order, if it exists
sequence.activity();        // Always, Never (cancelled) or a Window
```

Indexing is arithmetic: interval `n` is position `n % len` of repetition `n / len`, shifted by that
many periods. A loop whose length is whole months repeats in months, so a monthly tariff starts on
the same day every month. Truncation by the event's own `duration` happens here too, so the
timeline, the report schedule and the VTN's `?active=` window all see the same shortened last interval.

`expand_window` is this indexing plus a filter.

## `ReportSchedule` — when a VEN owes a report

A `reportDescriptor` (four integers with `-1` sentinels, a boolean and an enum) expresses historical
reports, forecasts, rolling windows, periodic batches, ad-hoc reports and endless repetition.
`ReportSchedule` resolves one against an `IntervalSequence` over a window:

```rust
use openadr::core::ReportSchedule;

let schedule = ReportSchedule::compute(&descriptor, &sequence, from, to);

for due in schedule.overdue(now) {
    let ids: Vec<i32> = due.interval_ids().collect();
    submit(due.covers_from, due.covers_to, &ids);
}
```

Each `ReportDue` carries the instant it becomes due, the range it covers, and the **event's own
interval ids**, so a measurement can be lined up against the price or limit it answers.

The window bounds the *result*, not the schedule. `due.sequence` counts from the event's first
interval and is the same whichever window found it, so a VEN can track what it has filed across
restarts and resyncs.

- `overdue(at)` lets a VEN that was offline catch up.
- `is_truncated()` says that more reports were due than `ScheduleOptions::max_reports` (10 000). The
  newest are kept.
- When an event ends between two batches, the last historical report covers what is left.
- `is_ad_hoc()` is true for `frequency: 0`, where the VEN decides, and for an event that places
  nothing in time.

### Two ambiguities, named

**`startInterval`.** User Guide §7.5 uses it two ways: as the first *covered* interval, and as the
*generation point* with `numIntervals` counted backwards from it. The generation-point reading is
implemented, because it makes both fully-specified examples work. There is no switch for the other.

**When a report is due.** §7.5's rolling timeline draws "generate report N" at the end of the range
each report covers, while §8.7 and §8.8 say a forecast is generated "when the first interval has
begun". The prose wins. A report is due at its **anchor interval's boundary**: the end of it when
reporting backwards, the start when reporting forwards. `startInterval: -1` means the far end *in
the direction of travel*: the last interval for a historical report, the first for a forecast.

The reasoning is in [Reading the specification](@/docs/spec-notes.md).

## Payload typing

`openadr::schema` is **all six** of the Alliance's enumeration files, generated by
`cargo xtask codegen` with a drift check in CI.

Four of the files describe a `valuesMap`, and become 75 typed specifications — value kinds,
cardinalities, numeric bounds, string lengths and string enumerations — grouped by where the value
may appear:

| `PayloadGroup` | Where | Count |
|---|---|---|
| `Event` | `event.intervals[].payloads` | 38 |
| `Report` | `report.resources[].intervals[].payloads` | 24 |
| `ProgramAttribute` | `program.attributes` | 8 |
| `VenAttribute` | `ven.attributes`, `resource.attributes` | 5 |

The group is what makes `USAGE` in an event interval a violation rather than a private extension.

```rust
use openadr::schema::{self, PayloadGroup};

match schema::validate(&payload, PayloadGroup::Event) {
    schema::Validity::Valid => {}
    schema::Validity::Unknown => {}                     // a private type; legal
    schema::Validity::Invalid(violations) => { /* … */ }
}
```

The other two files constrain a *descriptor field*, so they are string tables: `schema::units()`
(`eventPayloadDescriptor.units`) and `schema::reading_types()`
(`reportPayloadDescriptor.readingType`). `Unit` and `ReadingType` are open enums over them: a value
outside the list is preserved as `Private` (1 to 128 characters), because the Definitions permit
private strings. A test asserts their named variants are *exactly* those tables.

Validation is a policy, not a rule: the Definitions place content validation on the client and make
private payload types legal. An unknown type is `Unknown`, never an error.

## Determinism

Everything here takes its time from a `Clock`: `SystemClock` in the VTN, `FixedClock` in a test. With no
clock of its own and no I/O, `core` needs nothing but an allocator. See
[Embedding](@/docs/embedding.md).
