+++
title = "Embedding and no_std"
description = "Using the wire model and domain core without the server, building for a microcontroller or WebAssembly, and the Cargo feature matrix."
weight = 100
+++

The crate is one library sliced with Cargo features. The three lower layers — the wire model, the
payload schema and the domain core — are always present, have no I/O and no clock of their own, and
compile without `std`.

## The feature matrix

| Feature | Adds | Pulls in |
|---|---|---|
| *(none)* | `model`, `schema`, `core` | `serde`, `serde_json`, `jiff`, `rust_decimal`, `rust_decimal_macros`, `thiserror` |
| `std` *(default)* | `std` implementations, `SystemClock` | — |
| `tls-aws-lc-rs` *(default)* | installs aws-lc-rs, post-quantum hybrid first, when the application installed no provider | `rustls/aws_lc_rs` only when rustls is in use |
| `jiff` | `Timestamp` to and from `jiff::Timestamp`, `Duration` from `jiff::SignedDuration` — `no_std`-capable | — |
| `client` | the HTTP client | `reqwest`, `rustls`, `tokio`, `url` |
| `ven` | the VEN runtime loop, on top of `client` | `async-trait` |
| `conformance` | the black-box suite, on top of `client` | — |
| `vtn` | the server | `axum`, `tower`, `tower-http`, `tokio`, `uuid`, `sha2`, `base64` |
| `sqlite` | SQLite storage | `sqlx`, `aws-lc-rs` |
| `postgres` | PostgreSQL storage, TLS on aws-lc-rs | `sqlx`, `aws-lc-rs` |
| `internal-auth` | the VTN's own `/auth/token` | `jsonwebtoken`, `argon2`, `rand` |
| `external-auth` | JWT validation against a JWKS | `jsonwebtoken`, `reqwest`, `rustls` |
| `webhook` | webhook delivery | `reqwest`, `rustls`, `rand`, `hmac`, `sha2` |
| `webhook-signature` | verifying a delivery's signature — **`no_std`-capable**, builds for `thumbv7em-none-eabihf` | `hmac`, `sha2` |
| `mqtt` | standalone MQTT client; publisher and upload ingest with `vtn`; subscriber and uploader with `ven` | `tokio`, `rustls`, `tokio-rustls`, `webpki-roots` |
| `mdns` | advertising a local VTN (with `vtn`) and browsing for one (with `ven`) | `mdns-sd` |
| `websocket` | WebSocket notifications: `/notifiers/ws` with `vtn`, a stream with `client`, push with `ven` | `tokio-tungstenite`, `futures-util` |
| `tls` | the VTN's own TLS listener, and an optional client-certificate gate | `rustls`, `tokio-rustls`, `hyper`, `hyper-util` |

Every flag is read by a `cfg`. CI builds each feature separately as well as all features together.

Notable combinations:

- `ven` is the whole VEN side and pulls in no server.
- `vtn,client` is the command-line binary: `openadr get` uses the same client library.
- `conformance` depends on `client` and on nothing in `vtn`, so the suite cannot reach into the
  server it measures.

## Using the model alone

Parsing, validating and rendering OpenADR JSON needs no server and no client:

```console
$ cargo add openadr --no-default-features --features std
```

That build depends on the six crates in the first row and their own dependencies, and
`tests/footprint.rs` fails if anything else becomes reachable. It needs Rust 1.88.

```rust
use openadr::model::{Event, EventRequest};

let event: Event = serde_json::from_slice(&body)?;
let json = serde_json::to_vec(&event)?;
```

Beyond `serde` derives:

**Newtypes that cannot hold an illegal value.** `ObjectId` enforces the schema's
`^[a-zA-Z0-9_-]{1,128}$` and additionally refuses `null`, `undefined`, `.` and `..`, which would be
ambiguous in a path or in JSON. Same for `ClientId`, `Target`, `VenName`, `ResourceName`,
`ClientName`, `ProgramName`, `PayloadType`, `Unit`.

**Sentinels as variants.** `StartTime::{Now, At}` and `Duration::{Forever, Finite}`.

**Requests and responses as distinct types.** `ProgramRequest` has no `id` field, so a `POST` body
cannot name one.

**Decimal values.** `Value::Number` holds a `Decimal` (`openadr::model::Decimal`, no `rust_decimal`
dependency needed), serialised as a JSON *number*. A fractional value is written only if binary64
carries it exactly, and refused otherwise ([numeric precision](@/docs/spec-notes.md#numeric-precision)).
`Value` equality is semantic: `Integer(60)` equals `Number(60)`, because JSON has one number type.

**A duration parser that follows the schema, not ISO 8601.** The specification's pattern forbids
fractional hours and minutes and mutually excludes days and weeks, so `PT1.5H` is refused.

**Instants in whole seconds on the wire.** `Timestamp` holds nanoseconds, so a local wait to the
next transition is exact, but OpenADR carries whole seconds `[CL API-04]`. Serializing an instant
with a fraction fails, naming it; `floor_second()` is the explicit fix. A VTN's clock ticks in whole
seconds, and a `Storage` implementation is handed nothing else.

**Time from your own library.** With `jiff`, `jiff::Timestamp::from(window.start)` and back, with no
error to handle; the feature ties you to jiff 1. Otherwise, `as_nanosecond` and `from_nanosecond`.

**Programmes in the 1.1.0 shape only.** A programme carrying `payloadDescriptors` (1.1.0 split it
into `eventPayloadDescriptors` and `reportPayloadDescriptors`) or a 3.0 field 3.1.0 moved into
`attributes` (`retailerName`, `programType`, …) fails to decode, naming the 1.1.0 key. Other unknown
keys are ignored.

**Durations that read like the User Guide.** `Duration::from_secs(3600)` writes `PT1H` and
`from_nanos` writes `PT1H30M0.5S`. `TryFrom` takes a `core::time::Duration`, and with `jiff` a
`jiff::SignedDuration`.

`Duration` equality is *fieldwise*: `PT60M` and `PT1H` are different values, so a round trip is
lossless. Compare lengths with `as_secs` or `as_nanos`.

## `no_std`

```console
$ cargo add openadr --no-default-features
```

Verified in CI for `thumbv7em-none-eabihf` (Cortex-M4F) and `wasm32-unknown-unknown`.

**`no_std` here means no operating system, not no heap.** The wire model is `String`s and `Vec`s, so
the crate always uses `extern crate alloc`; there is no `alloc` feature.

That build parses and renders every object, expands an event's intervals into absolute windows,
resolves concurrent events into a timeline, computes report schedules, and evaluates the payload
enumerations. It has no HTTP and no `SystemClock` — supply the time yourself.

```rust
use openadr::core::{Clock, IntervalExpander};
use openadr::model::Timestamp;

#[derive(Debug)]
struct RtcClock;

impl Clock for RtcClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(rtc_seconds()).unwrap()
    }
}

let timeline = Timeline::build(events, &IntervalExpander::new(&RtcClock), from, to);
```

## Embedding the VTN

`Vtn::router()` returns an ordinary `axum::Router`, so the server mounts inside a larger service:

```rust
let vtn = Vtn::builder()
    .storage(PostgresStorage::shared(&url).await?)
    .authenticator(Arc::new(auth))
    .build();

let app = axum::Router::new()
    .nest("/openadr", vtn.router())
    .merge(my_own_routes());

// `Vtn::serve` spawns this. If you run the router yourself, you must too —
// otherwise nothing is ever delivered.
vtn.dispatcher().clone().spawn();
```

Calling a `Storage` method directly rather than through the API means supplying a
[`Fanout`](@/docs/notifications.md) — the snapshot of who should be told:

```rust
storage.create_program(request, now, &Fanout::none()).await?;
```

Use `Fanout::none()` when you do not want notifications. Every mutating method takes a `Fanout`
because the notification is queued in the *same transaction* as the change.

## Deterministic tests

Time and randomness are injected, so a schedule can be replayed exactly:

```rust
let notifier = RecordingNotifier::shared();
let vtn = Vtn::builder()
    .storage(MemoryStorage::shared())
    .clock(Arc::new(FixedClock::new("2026-02-11T06:00:00Z".parse()?)))
    .notifier(notifier.clone())
    .build();

// Drain the outbox instead of sleeping: `drain` runs until nothing is due, so
// retry counts are exact rather than timing-dependent.
vtn.dispatcher().drain().await;
assert_eq!(notifier.delivered().len(), 1);
```

## Versioning

Pre-1.0: breaking changes are possible on any release. There are no SQL migrations — a schema
change means recreating the database.

The crate implements OpenADR 3 release **1.1.0** (`openadr::SPEC_VERSION`) only; see
[Status](@/docs/status.md) for what that excludes. Profile deviations are handled by adapters at the
edge (`model::adapt`).
