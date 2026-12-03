+++
title = "The VEN runtime"
description = "Registration, conditional event sync, a maintained timeline, report scheduling and MQTT or WebSocket push hints — the VEN loop, with only the meter left to write."
weight = 95
+++

```console
$ cargo add openadr --features ven
```

[The client](@/docs/client.md) is the transport. The runtime is the loop on top of it: everything a
VEN does that is not business logic. It uses the TLS provider and trust roots of the client you pass
to it; see [Configure TLS for an embedded VEN](@/docs/client.md#selecting-a-tls-provider).

```rust
use openadr::client::{Client, VirtualEndNode};
use openadr::ven::{VenConfig, VenRuntime};

let client = Client::<VirtualEndNode>::builder("https://vtn.example.com/openadr3/1.1.0")?
    .bearer_token(&token)
    .build()?;

let config = VenConfig::new("water-heater-7".parse()?)
    .with_resources(["water-heater".parse()?])
    .with_poll_interval(Duration::from_secs(60));

let ven = VenRuntime::with_meter(client, config, HouseMeter);
ven.register().await?;

loop {
    ven.sync().await?;
    if let Some(segment) = ven.active_at(ven.now()) {
        act_on(&segment.payloads);
    }
    ven.submit_due_reports().await?;
    ven.wait_for_work().await;
}
```

## Registration is idempotent

`venName` is unique per VTN, so a restarting VEN must neither create a second object nor fail
because the first exists.

`register()` looks the VEN up by name, creates it only if absent, and reconciles the configured
resources: missing ones are created, existing ones are left alone, and **extra ones are not
deleted**, since another operator may have created them.

It writes no targets, no `venID` and no `clientID`: a VEN that names any of them is refused with
`403` `[CL API-02]`, and the VTN fills them in. See [object privacy](@/docs/object-privacy.md).

There is no target setting. A VEN sees what business logic granted it: untargeted objects, and
targeted ones whose `targets` or a whole `nestedTargets` list it holds. `?targets=` could only narrow
that, so the runtime names none.

`register()` checks [the clock](#the-clock) first, so a VEN with a wrong one refuses before doing
anything else.

## Sync is conditional

```rust
let outcome = ven.sync().await?;
if outcome.changed {
    println!("+{} ~{} -{}", outcome.added.len(), outcome.updated.len(), outcome.removed.len());
}
```

One `GET /events` carrying the previous `ETag`. A cycle in which nothing changed is a **`304` with
no body**, so polling a 48-hour window every minute is cheap.

`SyncOutcome` reports `added`, `updated` (by `modificationDateTime`) and `removed`. **Deleting an
event is how OpenADR cancels one**, so `removed` is the one a VEN must not miss.

Timelines reach 48 hours ahead of the moment they were built. They are rebuilt when something
changed, and also once half their horizon has elapsed — on the `304` path too, from events already
held — so a looping tariff that never changes keeps a full timeline.

**A `0001-01-01` start is anchored where it was read.** "Now" in the User Guide means "now from the
reader's point of view". The runtime records the instant each event arrived, so a one-hour "do it
now" curtailment ends an hour after it arrived, not an hour after the last timeline rebuild.

**More events than fit in one page** are followed to the end. The VTN signals another page with a
`Link: <…>; rel="next"` header `[CL API-15]`; a short page is not proof of the end. When one page is
not enough the runtime follows the links and drops the `ETag`, because a tag belongs to the page it
came from.

`sync_programs()` is separate because programmes change far less often than events.

## The timeline answers the question a VEN actually asks

```rust
match ven.active_at(ven.now()) {
    Some(segment) => act_on(&segment.payloads),   // priority already resolved
    None => idle(),
}
```

`Timeline` merges a programme's concurrent events by priority and splits the loser *around* the
winner, so a long price curve resumes when a short curtailment ends — see
[the domain core](@/docs/domain-core.md).

A VEN enrolled in several programmes holds one timeline per programme; the specification does not
define how to choose between them. `active_at` returns the highest-priority segment across all of
them; `active_segments` returns them all.

### The wake-up is driven by the schedule

```rust
ven.wait_for_work().await;
```

`wait_for_work` sleeps until the next transition, bounded by the poll interval;
`time_to_next_wakeup()` is that duration. The transition bound acts on a 13:00 price change at
13:00, and the poll bound picks up events created in the meantime. A [push hint](#push-as-a-hint)
also ends the wait; a loop that awaits a bare sleep instead never notices one.

### `randomizeStart` is applied here, and applied deterministically

The specification puts `randomizeStart` on the VEN so that a fleet does not all switch on the same
second.

The offset moves **the instant the VEN acts**: it is applied while the event's intervals are
expanded, so `active_at`, `next_change` and the wake-up all see the shifted schedule.

- Contiguous intervals move together and keep their length.
- An interval that declares its own `randomizeStart` draws a new offset for itself and the intervals
  after it, as the User Guide says.
- An event that starts "now" is only ever moved later.
- Reports still quote the event's nominal intervals.

The offset is derived from `VenConfig::randomization_seed`, the event's id and its
`modificationDateTime`, **not drawn fresh**, so a VEN that restarts mid-event does not jump, and an
edited event gets a new draw. `openadr::core::StartJitter` is the same draw for anything else that
expands events.

Give every unit in a fleet a different seed; one image with one seed randomizes identically.

## Reporting

The runtime decides *when* a report is due and *which* intervals it covers. The readings come from
one trait:

```rust
#[async_trait]
impl Meter for HouseMeter {
    async fn read(&self, due: &DueReport) -> Result<Vec<ReportResource>, VenError> {
        Ok(vec![ReportResource {
            resource_name: "water-heater".parse().unwrap(),
            interval_period: None,
            intervals: due.interval_ids.iter()
                .map(|id| Interval::new(*id, vec![
                    ValuesMap::new(due.payload_type.clone(), vec![read_register(*id)])
                ]))
                .collect(),
        }])
    }
}
```

`DueReport` carries the event; the payload type, reading type and unit the descriptor asked for;
the interval ids to quote (the *event's* ids, so the VTN can correlate them); and the window covered.

**The `payloadDescriptor` is filled in for you.** Unit and reading type (§7.6) come from the
`reportDescriptor` that asked for the report, so a meter returns readings and nothing else.

**Returning an empty vector leaves the report due.** A briefly unavailable meter makes the report
late, not missing.

`NoMeter` is the default and reports nothing, for a VEN that only follows prices.

**A labelled descriptor is labelled for you.** A descriptor may carry a `payloadLabel` — two `USAGE`
series, `SITE` and `EV_CHARGER`, on one event — and the report's payloads then carry the label as
their `type` `[CL API-17]`. `due.payload_label` has it, and `due.wire_type()` is the label or,
without one, the payload type. Readings typed with plain `due.payload_type` are relabelled before
filing, and the report's `payloadDescriptor` carries both the label and the payload type.

`submit_due_reports` returns what it filed: `FiledReport::Created(report)`, with the VTN's id, or
`FiledReport::Uploaded(request)` when the report went [over MQTT](#reports-over-mqtt) and there is
no reply to carry one.

### Aggregate reports are summed for you

A descriptor with `aggregate: true` asks for **one** resource entry named `AGGREGATED_REPORT`, and
§7.7 says *"aggregation means the data from a set of resources are summed"*. Report per resource as
usual; the runtime sums the series interval by interval and payload by payload — exactly, because
`Value::Number` is a decimal, so a thousand meters at 0.1 kWh come to 100.

A payload with no defined sum, such as §7.8's `DATA_QUALITY` of `"MISSING"`, is carried through if
every resource reported the same value, and refused, naming the payload type, if they disagree.

Return a single series already named `AGGREGATED_REPORT` to aggregate it yourself — required
whenever the sum is not a sum of the numbers the VEN can see.

### Reports the event never spelled out

Two of the User Guide's scenarios ask for reports against intervals no event lists:

- **A looping tariff** — twenty-four hourly intervals with `duration: P9999Y` and `repeat: -1` —
  produces a report every day. `due.sequence` counts from the event's first interval, so the report
  owed on day 365 is number 364 whichever cycle finds it.
- **A capability forecast** (§8.7) — an `intervalPeriod` with a start and a tick, no `intervals`,
  and a descriptor asking for `numIntervals: 48` — produces an hourly rolling forty-eight-hour
  forecast. The interval structure is implied by the period; the descriptor supplies the count. The
  specification leaves the ids of implied intervals to the VEN, so `interval_ids` is empty.

A forecast becomes due when the window it covers **opens**, not when it closes. See
[the domain core](@/docs/domain-core.md#two-ambiguities-named).

`VenConfig::report_catchup` is how far back a cycle looks — 24 hours by default. It only has to
cover downtime; a report stays on offer until filed, and the filed-report memory below prevents a
refile.

### Reporting by exception

A `reportDescriptor` may ask to be told only on change: `conditions` holding a `DELTA_ABSOLUTE` or
`DELTA_RELATIVE` threshold, with `frequency` as a heartbeat `[CL API-13]`:

```json
{"payloadType": "USAGE", "readingType": "DIRECT_READ", "frequency": 4,
 "conditions": [{"type": "DELTA_RELATIVE", "values": [0.05]}]}
```

While the event runs, such a descriptor is offered to the meter every cycle as a *probe*
(`due.exceptions` is set; a meter need not look at it). The reading is filed only when:

- nothing has been reported yet, as the baseline;
- it differs from the **last reported** value by strictly more than the condition, so a 5 % rule
  holds on exactly 5 %. Relative change is measured against `|last|`; from zero, any change is
  reported;
- or `frequency` intervals have passed quietly, as a heartbeat.

Measuring from the last *reported* value catches slow drift: twenty 1 % steps are reported at the
sixth. With several resources, any one crossing files the report for all, and each resource's
baseline moves.

The decision is `core::Exceptions::decide` — pure, no clock, no I/O — so a simulated week of
readings is a loop in a test. The VTN refuses a descriptor whose conditions have no `readingType`
with a `400`. An unknown condition type is ignored rather than refused.

### Each window is filed once, across restarts

The VTN does not deduplicate reports, so the VEN remembers what it has sent:

```rust
// after each cycle
std::fs::write("ven-state.json", serde_json::to_vec(&ven.exported_state())?)?;

// on the next start, before register()
ven.restore(serde_json::from_str(&std::fs::read_to_string("ven-state.json")?)?);
```

`VenState` holds the VEN object's id and which reports have been filed. Events, timelines and the
schedule are re-derived from the VTN on the first sync.

### Reports over MQTT

A VTN that says `upstreamSupported` takes reports through its broker, for example high-frequency
telemetry from a VEN that already holds a broker connection `[Def §MQTT Upstream]`:

```rust
// None on a VTN that takes no uploads: the runtime keeps using REST.
if let Some(upload) = MqttUpload::connect(&ven).await? {
    ven.upload_over(upload);
}
```

`submit_due_reports` then publishes to the topic `GET /notifiers/mqtt/topics/upload/report` handed
out, instead of posting. **There is no reply**: a report the VTN refuses is dropped there and
counted. Use REST when a refusal must reach the VEN. Needs `features = ["ven", "mqtt"]`.

## Push, as a hint

A VEN behind a residential firewall cannot take a webhook, so the specification offers a broker or a
WebSocket instead. The runtime subscribes to either and treats what arrives as a *hint*, never as
data:

```rust
let push = MqttPush::connect(&ven, Default::default()).await?;   // None if the VTN has no broker
loop {
    ven.sync().await?;
    ven.submit_due_reports().await?;
    ven.wait_for_work().await;    // returns early when a notification arrives
}
```

`MqttPush` reads `GET /notifiers` for the broker and `/notifiers/mqtt/topics/vens/{venID}/…` for the
topic names, connects with the OpenADR access token as the broker password, and calls
`Waker::wake` on every message. **The payload is never deserialised**; the conditional sync re-reads
from the VTN.

- **The broker is a third party.** Re-reading takes instructions from the VTN over an authenticated
  channel; the worst a compromised broker achieves is a VEN that polls too often.
- **A missed message is not a missed event.** The poll loop still runs, so a broker that is down or
  absent costs latency, not correctness. `connect` returns `Ok(None)` when the VTN offers no broker.
- **A spurious hint costs a `304`**, because the sync is `ETag`-conditional.

`Waker` is a plain handle: anything that learns about a change sooner — your own webhook endpoint, a
building controller, a front-panel button — can call `wake()`.

Needs `features = ["ven", "mqtt"]`. `mqtt` does not pull in the server.

**Or over a WebSocket,** with no broker and one outbound HTTPS connection:

```rust
let push = WebSocketPush::connect(&ven).await?;   // None if GET /notifiers says WEBSOCKET: false
```

It finds or creates this VEN's `WEBSOCKET` subscription — events, programmes and its own VEN and
resource objects — opens the socket, and wakes the runtime on every frame, including one it cannot
decode. After a close it wakes once (there is no replay, so the next sync reads what was missed) and
reconnects with backoff from 250 ms to 30 s. On close code `4009` — another process holding this
`clientID` replaced the connection — it stops reconnecting and the poll loop carries on. Needs
`features = ["ven", "websocket"]`.

## The clock

Every interval in OpenADR is an **absolute instant**, so a VEN with a wrong clock curtails at the
wrong time. Fluvius' NetFlex profile requires NTP drift within five seconds.

`check_clock()` compares the VTN's `Date` header with the local clock and refuses beyond
`VenConfig::max_clock_skew`. `register()` calls it first.

A VTN behind a proxy that strips `Date` cannot be checked; that reads as "unknown", not as a
failure.

## What is deliberately not in it

**A webhook receiver.** A VEN that can accept inbound HTTP can be reached without a broker in the first place. `Waker` is
public, so wiring your own handler to it is three lines.

**Anything that acts on a notification's payload.** See [Push, as a hint](#push-as-a-hint).

**A customer-override state machine.** AHRI 1380 wants one, reporting `OPERATING_STATE`. It belongs
to the appliance and can be reported through `Meter`.

**Anything that decides what the load does.** That is business logic.
