+++
title = "What OpenADR is"
description = "What OpenADR 3 is and how it works: VTN and VEN, the six objects, targets, intervals and reports, and what changed from OpenADR 2.0b and 3.0."
weight = 20

[extra]
seo_title = "What is OpenADR 3? VTN, VEN, events and reports explained"
+++

**OpenADR 3 is an open standard for demand response**: a utility, grid operator or aggregator publishes
prices and limits as JSON over HTTP, and flexible loads such as chargers, batteries and heat pumps read
them, act, and report back. This page explains the protocol; it needs no Rust.

## The problem it solves

Electricity has to be generated at the instant it is used. With wind and solar not dispatchable and
peaks getting sharper, *demand* increasingly has to follow generation.

That means a utility, grid operator or aggregator telling a heat pump, a battery, a building, or ten
thousand car chargers something like *charge later*, *stay under 4 kW between five and eight*, or
*here is what electricity costs each hour tomorrow*. OpenADR is the standard message format and
protocol for that.

It is published by the [OpenADR Alliance](https://www.openadr.org/) and deployed at scale: Dutch
DSOs use it for grid-aware EV charging, Belgian Fluvius for large DER connections, California for
public tariff distribution.

## The two roles

**VTN** — *Virtual Top Node.* The server, run by a utility, DSO or aggregator. It publishes
programmes and events, and stores the reports that come back.

**VEN** — *Virtual End Node.* The client: a charge point operator's backend, a building management
system, a battery inverter, a home gateway. It reads the events that apply to it, acts, and reports
what it did.

**Business logic** (*BL*) is whatever inside the utility decides which events to publish.
OpenADR does not define it; it defines only how the resulting instruction reaches the VEN.

A VEN is an HTTP client: it makes the requests. Push notifications only say "something changed";
the VEN still fetches the object.

## The six objects

Everything on the wire is one of six things, each addressable at `/{collection}` and
`/{collection}/{id}`.

| Object | What it is |
|---|---|
| **program** | The container. A tariff, a flexibility product, a curtailment scheme. Has a name, unique per VTN. |
| **event** | An instruction or a price curve, belonging to exactly one programme. This is the payload of the protocol. |
| **report** | What a VEN did, or measured. Answers a specific event. |
| **subscription** | "Call this URL when something I care about changes." The webhook registration. |
| **ven** | A VEN's own record on the VTN: its name, and the targets business logic has granted it. |
| **resource** | A device behind a VEN — one charge point of a hundred, one battery of a fleet. |

Every object carries VTN-assigned metadata: `id`, `createdDateTime`, `modificationDateTime`,
`objectType`. A client never sets those, so this crate models requests and responses as different
types.

A collection comes in pages: `?limit=` defaults to 50, and a `Link` header names the next page. Filters
are additive.

## An event, in detail

A minimal event:

```json
{
  "programID": "prg-1",
  "eventName": "evening peak",
  "priority": 0,
  "targets": ["feeder-north"],
  "intervalPeriod": { "start": "2026-02-11T17:00:00Z", "duration": "PT1H" },
  "intervals": [
    { "id": 0, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [4.0] }] },
    { "id": 1, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [2.5] }] },
    { "id": 2, "payloads": [{ "type": "IMPORT_CAPACITY_LIMIT", "values": [4.0] }] }
  ]
}
```

Read as: on the northern feeder, from 17:00, hold import under 4 kW for an hour, 2.5 kW for the
next, 4 kW for the next.

Five rules turn that into absolute time:

- **Timing is inherited per field.** `intervalPeriod` on the event is the default; an interval may
  override any field of it. An interval that states only `duration` still inherits its start.
- **A missing start means "right after the previous interval".** So the three intervals above land
  at 17:00, 18:00 and 19:00.
- **Two magic values.** `start` of `0001-01-01` means *now*, resolved against the reader's clock (a
  "do it now" event). `duration` of `P9999Y` means *forever*.
- **`event.duration` loops or truncates.** Longer than the sum of the intervals, the sequence
  repeats — twenty-four hourly prices with `duration: P7D` is a week of that curve. Shorter, it is
  cut off.
- **A scalar payload carrying several values subdivides its interval.** Three prices in a `PT3H`
  interval are three hourly sub-intervals. The Alliance publishes an enumeration file stating which
  payload types are scalar.

`priority` resolves overlaps for each payload type: **lower wins**, and the loser resumes when the
winner ends. A short curtailment interrupts a long price curve only where it sets a price itself.

## Targets, and why they are a privacy feature

A `target` is a plain string: `feeder-north`, `871685900000000000` (a Dutch EAN18 connection code),
`BATTERY-*`. Programmes and events may carry them; so may `ven` and `resource` objects.

Targeting addresses a subset of VENs, and also **conceals**. A DSO's VTN serving eight competing
charge point operators may target an event at `cpo-a-sites` and `cpo-b-sites`; both must see it, and
neither may learn that the other is on it. The full target list is a competitor's dispatch schedule.

- Business logic *grants* targets to a VEN by writing them on that VEN's `ven` and `resource`
  objects; only business logic may write them there.
- A VEN reading `/events` sees an event when one of the event's `targets` is in its grant, or when
  every string of one of the event's `nestedTargets` lists is — without asking for anything. A
  `?targets=` query only narrows what it sees.
- The response shows **only what the grant covers**: `targets` trimmed to the grant, and only the
  `nestedTargets` lists the VEN holds entirely. This is *target hiding*.
- Objects with no targets are ungated: a public tariff is visible to everybody.

This crate implements the rule in one place, used by REST reads, webhook delivery and MQTT routing
alike — see [Object privacy](@/docs/object-privacy.md).

## Reports

A `reportDescriptor` on an event says what the VTN wants back and when:

- four integers with sentinels — `startInterval`, `numIntervals`, `frequency`, `repeat`;
- a boolean, `historical`;
- `reportIntervals`, which says whether the VEN may subdivide the event's intervals or choose its own.

Together they express historical reports, forecasts, rolling windows, periodic batches, ad-hoc
reports and endless repetition. `-1` means "the default for this field"; `frequency: 0` means the
VEN decides.

The VEN then `POST`s a `report` naming the `eventID` and reusing the event's interval `id`s, so a
measurement can be lined up against the price or limit it answers.

This crate resolves a descriptor into due times and covered intervals (`ReportSchedule`); see
[The domain core](@/docs/domain-core.md).

## Push, when polling is not enough

Three mechanisms. Every VTN supports webhooks; MQTT and WebSocket are optional. All only *announce*, and
the VEN still fetches.

**Webhooks.** A VEN creates a `subscription` naming a callback URL and the object types and
operations it cares about. The VTN `POST`s a `notification` there. Because the server fetches a
client-supplied URL, the specification's security chapter is mostly about server-side request
forgery.

**MQTT**, added in 3.1.0. `GET /notifiers` describes the broker; `/notifiers/mqtt/topics/…`
endpoints hand out topic names. *VEN-scoped* topics carry only what that VEN is entitled to, with
only its own targets. Since 1.1.0 a VEN may also *upload* reports through the broker, for
high-frequency telemetry.

**WebSocket**, added in 1.1.0. The VEN opens `GET /notifiers/ws` with its token and receives each
notification as a frame — push for a VEN behind a firewall, with no broker. A subscription entry
with `mechanism: WEBSOCKET` decides what arrives.

In practice **polling dominates**: the Netherlands re-reads a rolling 48-hour window, Belgium polls
its schedule, California polls hourly. This crate therefore treats HTTP caching as a first-class
feature.

## Authentication

OAuth2 client credentials. The scopes are also the role model: the specification never labels a
token "BL" or "VEN".

| Scope | Grants |
|---|---|
| `read_all` | Business logic's unrestricted read |
| `read_bl` | Listing the collection-wide MQTT topics |
| `read_targets` | A VEN reading targeted programmes and events |
| `read_ven_objects` | A VEN reading its own `ven`, `resource`, `report`, `subscription` objects; both roles reading `GET /notifiers` |
| `write_programs`, `write_events` | Business logic |
| `write_reports` | A VEN, on its own reports — business logic does not create reports |
| `delete_reports` | Deleting a report: business logic, or a VEN on its own |
| `write_subscriptions` | Managing one's own subscriptions |
| `write_vens` | Writing `ven` and `resource` objects |

A VTN publishing only public information may serve **anonymous** readers, as Californian price
servers do.

## What changed, and when

| Version | |
|---|---|
| **2.0b** | SOAP and XML. Still deployed, entirely different on the wire, and out of scope for this crate. |
| **3.0** (2024) | The REST/JSON redesign. Introduced `program`. |
| **3.1.0** (2025) | MQTT notifiers, object privacy, string targets (3.0 used key/value pairs), `/resources` promoted to a top-level collection, `/auth/server`, compact multi-value payloads. |
| **1.1.0** (2026-12-01) | The Alliance's next release, under a new version number (its drafts were called 3.1.1). Grant-based targeting with `nestedTargets`, one `venRequest` and one `resourceRequest` for both roles, split event and report payload descriptors on programmes, a strict timestamp form, `Link` pagination, the `delete_reports` scope, and a WebSocket notifier binding. Served at `/openadr3/1.1.0`. |

3.1.0 was not backwards compatible with 3.0, despite the specification's claim of semantic
versioning; 1.1.0 changes request bodies and the targeting rule again. This crate implements 1.1.0
only. Peers that bend the schema are handled by explicit adapters at the edge.

## Next

- [Getting started](@/docs/getting-started.md) — a VTN running, with a programme and an event on it.
- [Object privacy](@/docs/object-privacy.md) — the targeting rule in full.
- [Reading the specification](@/docs/spec-notes.md) — where this implementation chose between two
  defensible readings.
