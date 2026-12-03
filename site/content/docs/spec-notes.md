+++
title = "Reading the specification"
description = "Where the OpenADR 3 specification is ambiguous or self-contradictory, what this implementation chose, and its optional additions."
weight = 120
+++

Where the OpenADR 3 specification, release 1.1.0, is ambiguous or self-contradictory, and where this
implementation departs from it. Each entry gives the source, our choice, and the reason. For a VTN
built on this crate, these are the places where behaviour is a choice rather than a requirement.

How the crate handles each 1.1.0 Changelog item is in the [specification coverage](@/docs/spec-coverage.md).

Sources are the OpenADR Alliance's release package for **OpenADR 3 release 1.1.0** (2026-12-01):
the OpenAPI document (`spec/openadr3-v1.1.0.yaml`, normative), the Definition
(`Definition-v1.1.0.adoc`), the User Guide and the Changelog, pinned by SHA-256 in `spec.lock`.
Citations read `[CL API-NN]` for a Changelog entry, `[Def §Heading]` for a Definition section and
`[UG §N]` for the User Guide. The wire model implements 1.1.0 only; there is no 3.1.0 mode.

---

## Contradictions in the source

### `reportDescriptor.startInterval` means two different things

User Guide §7.5 uses the field two ways:

- *"Report on a subset of intervals"* (`startInterval = 1`, `numIntervals = 3`) covers intervals
  1–3: `startInterval` is the **first covered** interval.
- *"Report on a subset of intervals at a regular period"* (`startInterval = 1`, `numIntervals = 2`,
  `frequency = 2`, `repeat = 3`) has report 1 cover intervals 0–1, generated at the end of interval
  1: `startInterval` is the **generation point**, with `numIntervals` counted backwards because
  `historical` defaults to true. The rolling-forecast example agrees.

**We implement the generation-point reading**, which makes both fully-specified examples work. The
subset example, which states neither `frequency` nor `repeat`, therefore covers intervals 0–1 here
rather than 1–3.

### And `-1` points at a different end depending on direction

`startInterval = -1` is documented as "end of last interval". For a historical report that is the
last interval. For a forecast (`historical = false`, `numIntervals` running forwards), §7.5's
*"Forecast reporting"* example — all defaults but `historical = false` — shows the report covering
**all four** intervals, generated at the beginning of the first.

**We read `-1` as the far end in the direction of travel**: the last interval when reporting
backwards, the first when reporting forwards. A literal reading would make that example cover only
the last interval.

### When a forecast is generated

§7.5's rolling-report timeline draws "generate report N" at the *end* of each covered range, in both
directions. §8.7 and §8.8, the two complete forecast scenarios, say *"startInterval = 0 indicates
that a report should be generated when the first interval has begun (see historical = False)"*, and
§7.5's own forecast diagram agrees.

**We follow the prose.** A report is due at the boundary of the interval `startInterval` anchors on:
its **end** when reporting backwards, its **start** when reporting forwards. A forecast delivered at
the end of the period it forecasts would be a historical record.

### An event may imply intervals it does not list

An event with no `intervals` array, an `intervalPeriod` with a start and a duration, and one or more
`reportDescriptors` has an **implied** interval structure: one interval of that duration, repeating
from that start `[UG §7.3, §8.7, §8.8]`. A descriptor's `numIntervals` supplies the count, so a
forty-eight-hour forecast needs no forty-eight empty intervals.

**We resolve it.** Such an event is `active` from its `intervalPeriod.start` and, unless
`event.duration` says otherwise, never ends. Its intervals carry no payloads, so they place nothing
on a VEN's timeline — nor do the explicit `payloads: []` intervals of the other report-only form.
Priority resolves conflicting *instructions*; a report request is not one, and a `priority: 0`
report request must not silence a real curtailment.

The specification leaves the interval ids of an implied structure to the VEN, so a report against
one quotes the VEN's own.

### A report covering sub-intervals quotes the parent interval's id

A scalar payload carrying several values subdivides its interval, so three prices in a `PT3H`
interval are three hourly sub-intervals `[UG §7.3]`. Report intervals quote the **event's** interval
ids `[UG §7.5]`, and sub-intervals have no ids of their own.

**We quote the parent's id, once per sub-interval.** A report covering three sub-intervals of
interval `0` carries three intervals, all with `id: 0`, in time order. `ReportResource.intervalPeriod`
and each interval's own period say which sub-interval each reading belongs to.

A program that needs distinguishable ids can declare the sub-intervals explicitly instead; the two
forms are otherwise equivalent.

### Releases are not backwards compatible

3.1.0 was not backwards compatible with 3.0.1, and 1.1.0 changes the request bodies (one
`venRequest` and one `resourceRequest`, split programme payload descriptors) and the targeting rule
again.

**We implement 1.1.0 only.** There is no adapter or compatibility mode for a 3.1.0 peer. Profile
deviations are handled by adapters at the edge (`model::adapt`), not by weakening the model.

---

### Errata in the 1.1.0 package, and what this crate does meanwhile

Reported to the OpenADR Alliance.

- **`resource.clientID` is optional in the YAML**, while the Changelog (API-02, DEF-04) says the VTN
  writes it. This VTN always writes it; the client reads it as optional.
- **Cancellation has two spellings**: the Changelog (API-07) says a `0001-01-01T00:00:00Z` start
  "with no duration", the User Guide says that start with `PT0S`. Both cancel here: `core` expands
  the first to nothing, and the second is a zero-length window that is never in force. API-07's
  "Before" line also cites a `0000-00-00` that 3.1.0 never had.
- **`/auth/token`'s `401`** is declared with the `problem` schema, while the `authError` text says
  `invalid_client` is a `401`. This VTN answers a refused grant `400` with an `authError` body, as
  the path declares; the client accepts either status and decodes the body (`TokenRefused`).
- **`mqttUploadRequest.operation`** offers `PUT` and `DELETE` for a `reportRequest` that names no
  report. The upload ingest files a `POST` and drops the others, counted and logged.
- **The User Guide's "Ad hoc Report" example** puts `conditions` on a report descriptor without a
  `readingType`, leaving open whether the change is in a summed or a direct reading. This VTN refuses
  such a descriptor with a `400` naming it; add the `readingType` the deployment means.
- **Subscription `nestedTargets`** has a schema and no rule. It is stored and returned; delivery
  filters on the subscription's `targets` only.
- **ESP-2 and ESP-3** name no algorithm, format or key distribution, so nothing is built for them.
  ESP-1 is mutual TLS, which `openadr vtn --tls-client-ca` offers.
- **"3.1.1"**, 1.1.0's draft name, survives in the Definition, the User Guide and the YAML's `Link`
  example. This crate says 1.1.0 everywhere.

## Deliberate departures

### One VEN object per `clientID`

The specification states no cardinality. But neither a VEN's `venRequest` nor its `resourceRequest`
carries an identity — the VTN infers both from the token — so a second VEN object for the same
client makes `PUT /vens/{id}` and VEN-written resource creation ambiguous.

**We enforce one VEN per client**, returning `409` on the second. An aggregator uses one VEN with
many resources, or one credential per VEN.

### A hidden object reads as `404`, not `403`

The specification says a non-matching read returns an empty set, and is silent about single-object
reads.

**We return `404`**, because a `403` would confirm the object exists. VEN-scoped notifier topics
work the same way: asking for another VEN's topics gives `404`, so ids cannot be enumerated.

### A no-op `PUT` does not bump `modificationDateTime`

The specification does not say. Bumping on every `PUT` would wake every subscriber whenever a client
re-sent an unchanged object.

**We bump it only when the content changed.** The stamp then strictly advances — by a second past
the previous one if the clock has not moved on, since the wire carries whole seconds.

### Error bodies are `application/problem+json`

`openadr3.yaml` declares every error response as `application/json` carrying the `problem` schema.
RFC 9457 §3 defines `application/problem+json` for that body, as do the Zalando API guidelines the
`problem` shape comes from.

**We send `application/problem+json`.** The body is identical either way; only a client configured to
refuse an unlisted media type is affected. `openadr conformance` reports which type a peer uses as an
**extension** check — information, not non-conformance.

### An event whose intervals cannot be resolved is rejected

The specification places content validation on the client and says a VTN "may" ignore unknown
content. But an interval with no start and nothing to inherit one from cannot be placed in time by
any VEN — nor can one with no duration whose successor does not say when it begins.

**We return `400`**, so the publisher sees the error instead of a silent field failure.

### A target may not contain a comma

`[API target]` is `string`, `minLength: 1`, `maxLength: 128` — a comma is legal. This VTN refuses
one, with a `400` naming the field.

`?targets=a,b` is accepted as two targets (see [Additions](#additions-all-optional)), so a target
containing a comma would be one value on an object but two filter terms in a query: a VEN granted
`zone-a,north` and asking for it would match nothing. Other names (`venName`, `resourceName`,
`clientName`, `programName`) are unaffected, because none travels in a list parameter.

### A VEN's `?targets=` matches only targets it can see

`[Def §Targeted Objects]` has a VEN's `?targets=` select by stored targets, then hide the targets the
VEN was not granted. Read that way, a VEN granted `A` asking `?targets=B` receives an event targeted
`["A", "B"]`, trimmed to `["A"]` — and has learned that `B` is on it.

**For a VEN, `?targets=` matches only targets the VEN can see**: a granted `targets` string, or a
string of a wholly granted `nestedTargets` list. Business logic's `?targets=` matches the stored set
as written. Reported to the Alliance as an erratum. `openadr conformance` checks it at
*recommended* severity, since the text as written permits the probe.

### An event whose durations run backwards is rejected

The `duration` pattern is `^(-?)P…`, so `-PT1H` is well formed, but no OpenADR duration has a
backwards reading.

**We return `400`, naming the field.** The wire model still *parses* one, and
`Duration::is_negative` reports it, so a client reading another VTN can say what it received.

---

## Additions, all optional

None of these change a specified shape; a client that ignores them sees a conformant VTN.

| Addition | Why |
|---|---|
| `ETag` / `If-None-Match` on every `GET` | OpenADR has no delta sync; every deployment polls. Plain HTTP, invisible to clients that ignore it. |
| `targets=a,b` as well as `targets=a&targets=b` | Both forms occur in the field. The cost is [paid at the edge](#a-target-may-not-contain-a-comma). |
| Private-address check on webhook callbacks | The security chapter requires the HTTPS check and describes the server-side request forgery risk without mandating a check. |
| `problem.type` as a dereferenceable URI | The schema allows any URI. Each one resolves to [its entry](@/docs/problems.md). |
| `problem.instance` and `X-Request-Id` | The same id on both, so an operator can find the request in the log. An id supplied by a proxy is kept. |
| gzip and brotli response compression | "Support for a given compression format is optional for VTNs, although gzip is encouraged." |
| A request body size limit and a request timeout | The security chapter delegates rate limiting to an API gateway, which not every deployment has. |
| `X-OpenADR-Signature` on webhook deliveries | The security chapter recommends HMAC-signing payloads but defines no header. Ours is `v1=<hex>`: HMAC-SHA256 over `v1.<unix seconds>.<body>`, the instant in `X-OpenADR-Timestamp`. |
| `X-OpenADR-Attempt` on webhook deliveries | The dispatcher's durable attempt count, so a receiver can recognise a retry. |
| `POST /auth/token` | Optional in the specification, and `501` unless the VTN is configured to issue tokens. With `internal-auth` it is a real client-credentials grant. |
| `GET /health` | Outside the API's base path. Reports storage reachability and the notification backlog — pending, abandoned, and the age of the oldest undelivered entry. |
| `GET /metrics` | Prometheus exposition, outside the base path. Request rate and latency by matched route, delivery outcomes by channel, and the outbox gauges. |
| `GET /admin/outbox`, `POST /admin/outbox/retry` | Outside the base path, business logic's. How an operator acts on `dead: 4` from `/health`. Neither returns a notification body or a subscriber's `bearerToken`. |
| `POST /internal/mqtt/auth`, `/internal/mqtt/acl` | Outside the base path; a private contract between this VTN and its broker. The specification requires the VTN to stop one VEN subscribing to another's topics and leaves the mechanism out of scope; this is the mechanism, in the shape EMQX and `mosquitto-go-auth` call. |
| `GET /notifiers/mqtt/topics/vens/{venID}/reports` and `…/subscriptions` | 1.1.0 defines VEN-scoped topic endpoints for events, programmes and resources only. Reports and subscriptions are owned objects, published to per-VEN topics too; these endpoints make those topics discoverable. |

---

## Things the specification leaves to the implementation

**Identifier format.** `objectID` is `^[a-zA-Z0-9_-]{1,128}$`. We additionally refuse `null`,
`undefined`, `.` and `..`, which would be ambiguous in a path or in JSON.

**Ordering.** Every collection is returned oldest-first with the object id as a tie-breaker, so pages
are repeatable and an append-only collection never reshuffles pages already walked. Timestamps are
whole seconds; objects created in the same second are ordered by id, which the VTN assigns in
sequence.

**Filtering and pagination.** Every filter — targets, object privacy, `?active=` — is applied inside
the query, before the page is cut, so pages are never short because of filtering.

**What `?targets=` means.** It only narrows; what a VEN may see is decided by its grant
`[Def §Targeted Objects]`. Filters are additive (§Response Filtering), so a request naming a target
returns **only** objects carrying one of the named targets; untargeted objects are reached by naming
no target. For a VEN the match is on the targets it can see (see
[the departure above](#a-ven-s-targets-matches-only-targets-it-can-see)). On `/vens` and
`/resources` the parameter is *only* a filter: those collections are gated by ownership, and
§Object Privacy says target hiding is not performed on them, so a VEN reads its own objects with
their full targets.

**A subscription's `nestedTargets`.** A subscription's `targets` filter its notifications as a
query's would. Its `nestedTargets` are stored and returned but not filtered on.

<a id="numeric-precision"></a>
**Numeric precision.** Send prices, capacities and curve coordinates as JSON numbers. For example,
`7.56` decodes to decimal 7.56 and `{"x":1.5,"y":-2.25}` decodes to a point. Each point needs
one `x` and one `y`. Use signed 64-bit values for integer payloads. A top-level quoted
`"7.56"` is a string payload.

Fractional values cross as binary64; the crate is exact or it refuses. A value binary64 does not
carry exactly (more than about 15 significant digits, such as `9007199254740.993`) fails to
serialize, naming the value. A number read becomes the shortest decimal that rounds to the peer's
binary64, so `0.1` stays `0.1` and everything read writes back unchanged. Digits a peer sends beyond
binary64 are lost in its own parse and cannot be detected. The rule is the same when Cargo enables
`serde_json/arbitrary_precision` through another dependency, such as `cls-eedi`. Arithmetic on the
decoded value uses `Decimal`. In arbitrary-precision mode serde_json reserves the singleton object
with the key `$serde_json::private::Number`; avoid this spelling in extensions.

**MQTT topic names.** The specification defines the endpoints that publish topic names, not the
names. Ours are `{prefix}/{collection}/{operation}`, with
`{prefix}/{collection}/vens/{venID}/{operation}` for the VEN-scoped forms. The prefix is configurable
so one broker can serve several VTNs.

**Broker access control.** The specification says a VTN "MUST" enforce topic access "by any means
necessary" and leaves the mechanism out of scope. The broker must refuse cross-VEN subscriptions;
the VTN answers its authorization callbacks at `POST /internal/mqtt/auth` and `/internal/mqtt/acl`,
in the shape EMQX and `mosquitto-go-auth` call. Pointing the broker at them is deployment
configuration.

**Which objects a VEN's private topic carries.** `program` and `event` copies are filtered by
targeting and carry only that VEN's own targets — `targets` trimmed to its grant, and only the
`nestedTargets` lists it holds entirely. `ven`, `resource`, `report` and `subscription` are
filtered by *ownership*: a report carries no targets, so the targeting rule would admit every VEN.

**Webhook retry and abandonment.** The specification asks a VTN to "retry to some degree, but not
constantly and not forever", to back off, and to mark a persistently unreachable endpoint broken.
Our defaults, all configurable: eight attempts, exponential backoff from two seconds capped at five
minutes, and a `4xx` other than `408` or `429` never retried. An entry that exhausts its attempts is
*abandoned*, not deleted: it stays queryable and is counted by `GET /health`.

**When the recipients of a notification are decided.** At write time, inside the transaction. A
subscription created after an event is not told about that event, matching the specification's
framing that conditions are evaluated when the operation happens.

**Notifications are queued, not delivered inline.** A write records one row per entitled recipient
in the same transaction as the object, and a dispatcher delivers afterwards. A notification can
arrive slightly after the response that caused it, and survives a VTN restart. A refused change
announces nothing; an accepted change is always announced eventually — including objects a cascade
removes, so deleting a programme announces its events and reports too.

**Delivery is at least once.** A dispatcher can deliver and die before recording it, so an entry may
be delivered again. Every notification carries the object's identity and its
`modificationDateTime`, so a receiver can recognise a repeat; `X-OpenADR-Attempt` says which try
this is.

**Callback address checks.** Refused: plain HTTP, and any host that is or resolves to a loopback,
private, link-local, carrier-grade-NAT, multicast, reserved, IPv6 unique-local, IPv4-mapped-IPv6, NAT64 or `localhost` address. The
URL as written is checked when the subscription is created and again before each delivery; what a
*name* resolves to is checked inside the HTTP client's own resolver, so the inspected answer is the
one the socket connects to. A subscription is not created until its endpoint answers the echo
challenge.

**`GET /notifiers` reports what this VTN can actually deliver.** The specification expects
`WEBHOOK: true` from a conformant VTN; a VTN started without a webhook transport reports `false`, so
a subscriber is not left waiting for notifications that never come. The same VTN answers `501` to
`POST /subscriptions`. Configure a transport and both become `true` and `201`.

**Payload validation strictness.** The Definitions make content validation the client's business
and allow private payload types. We default to `warn`: unknown types pass silently, known types
that contradict their enumeration are logged. `strict` and `off` are configurable.

**Token issuance.** `POST /auth/token` is optional. A VTN configured to delegate answers `501` and
points at `GET /auth/server`. One configured with `internal-auth` runs the client-credentials grant
itself:

- secrets are stored Argon2id-hashed;
- an unknown `client_id` costs the same as a known one, so response time does not enumerate clients;
- a client may ask for fewer scopes than it holds, never more;
- errors are RFC 6749 `authError` bodies with a `400`, including `invalid_client`, because §5.2
  requires `401` only when the client authenticated through the `Authorization` header, and here the
  credentials are in the body.
