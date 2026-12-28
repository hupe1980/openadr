# openadr

**OpenADR 3 (release 1.1.0) in Rust** — a VTN server, a VEN runtime, a typed client and an open conformance
suite, in one crate sliced with Cargo features and one binary.

[OpenADR](https://www.openadr.org/) is how utilities and grid operators ask flexible load to move:
dynamic prices, capacity limits, curtailment. A **VTN** publishes programmes and events; a **VEN** —
a charge point, a battery, a heat pump — reads them, acts, and reports back.

**[Documentation](https://hupe1980.github.io/openadr)** ·
[Getting started](https://hupe1980.github.io/openadr/docs/getting-started/) ·
[What OpenADR is](https://hupe1980.github.io/openadr/docs/what-is-openadr/) ·
[API reference](https://docs.rs/openadr)

## Quickstart

```console
$ brew install hupe1980/tap/openadr
$ openadr dev
  VTN        http://127.0.0.1:3000/openadr3/1.1.0   (in memory: gone when you stop it)
  Inspector  http://127.0.0.1:3000/_inspect#…
  Clients    bl-1   business logic
             ven-1  VEN
             ven-2  VEN
  Data       dynamic-price   a 24-hour price curve that moves every 15 minutes
             capacity-limit  an event in 2 minutes, and one for feeder-7, which ven-1 cannot see
```

In another terminal:

```console
$ source .openadr-dev.env
$ openadr get events
$ openadr watch events                      # what was added, changed or removed
$ openadr trigger event                     # a 5 kW limit within a minute; also cancel, report
$ openadr conformance --report report.html  # 76 checks, as a page you can send
$ cargo run --features ven --example ven    # a VEN reading the curve (from a checkout)
```

The inspector shows the timeline against *now*, which events the VEN can and cannot see (queried
with the VEN's own credential), and every delivery. Errors end with the `openadr explain` command
that describes them.

## Features

- **Object privacy holds on every path.** One `Access` value decides visibility for REST reads,
  webhook, WebSocket and MQTT delivery, inside the SQL query. On a broker the VTN answers the
  authorization callback, so one VEN cannot subscribe to another's topic.
- **Durable notifications.** Written to an outbox in the same transaction as the object, delivered
  by a leased dispatcher, with queryable, retryable dead letters and a circuit breaker for
  subscribers that stop answering.
- **A VEN you can leave running.** It follows its schedule through an outage, enrols again at a VTN that
  lost it, and files each report once. Push over MQTT or a WebSocket only wakes it, so a lost push costs
  latency, not correctness.
- **Interoperability is measured.** `openadr conformance` runs 76 black-box checks against any VTN,
  each citing the sentence it tests, and changes nothing it did not create. It writes an HTML report,
  runs in your CI as a GitHub Action, and runs weekly here against three other VTNs.
- **Hostile input is the test input.** Messages generated from the OpenAPI document must get the
  document's verdict from every wire type, and seed four fuzz targets that run on every change.
- **Exact or refused.** Prices use decimal arithmetic, and a value JSON cannot carry exactly is
  refused, never rounded.
- **All of OpenADR 3 1.1.0.** WebSocket notifications, report upload over MQTT, reporting by
  exception and payload labels are included and off by default.
- **Microcontroller to cloud.** The wire model, payload schema and domain core are `no_std` + alloc
  (`thumbv7em-none-eabihf`, `wasm32`). One binary on SQLite, or many on PostgreSQL.

## Install

```console
$ brew install hupe1980/tap/openadr                  # the binary (macOS arm64, Linux)
$ docker run --rm -p 127.0.0.1:3000:3000 ghcr.io/hupe1980/openadr dev --listen 0.0.0.0:3000 --ephemeral
$ cargo install openadr --features cli               # the same, built here

$ cargo add openadr --no-default-features -F std    # model + schema + core only
$ cargo add openadr --features vtn,postgres          # the server
$ cargo add openadr --features ven                   # the VEN loop, on top of the client
$ cargo add openadr --features conformance           # measure any VTN
```

Features: `std` and `tls-aws-lc-rs` (default) · `jiff` · `client` · `ven` · `conformance` · `vtn` · `sqlite` · `postgres` ·
`internal-auth` · `external-auth` · `webhook` · `webhook-signature` · `mqtt` · `websocket` · `mdns` · `tls` · `cli`. CI
builds each feature separately and tests the all-features configuration. See [Embedding and `no_std`](https://hupe1980.github.io/openadr/docs/embedding/).

Rust 1.88 or later; `sqlite`, `postgres` and the binary need 1.94. Without default features the crate depends
only on `serde`, `serde_json`, `jiff`, `rust_decimal` and `thiserror`. Drop `-F std` for
`no_std`.

TLS runs on aws-lc-rs with the post-quantum hybrid X25519MLKEM768 first; `openadr version` shows
what a handshake offers. To bring your own provider, see
[TLS provider](https://hupe1980.github.io/openadr/docs/client/#tls-provider).

## A durable VTN

```console
$ openadr vtn --database ./openadr.sqlite \
      --client-hashed "bl-1:$(openadr hash-secret "$BL_SECRET"):bl"
```

Every endpoint, an OAuth2 client-credentials grant with Argon2id-hashed secrets, object privacy, a
notification outbox, `GET /metrics` and `GET /openapi.json`. A `postgres://` URL makes it the
multi-instance deployment; `--tls-cert`/`--tls-key` serve HTTPS directly. See
[Running a VTN](https://hupe1980.github.io/openadr/docs/vtn/).

## A VEN

```rust,ignore
let ven = VenRuntime::with_meter(client, config, HouseMeter)
    .with_state(StateFile::new("ven-state.json"))?; // schedule and filed reports survive a restart

ven.run(|in_force| {                    // called on time, even while the VTN is away
    for segment in in_force {
        act_on(&segment.payloads);      // priority already resolved
    }
})
.await?;                                // returns only if the VTN refuses this VEN at the start
```

See [the VEN runtime](https://hupe1980.github.io/openadr/docs/ven-runtime/) and
[the domain core](https://hupe1980.github.io/openadr/docs/domain-core/).

## Layout

| Module | Feature | Contents |
|---|---|---|
| `model` | always (`no_std`) | wire types, validated newtypes, spec sentinels, profile adapters |
| `schema` | always (`no_std`) | the Alliance's six enumeration files, generated |
| `core` | always (`no_std`) | interval expansion, timelines, object privacy, report scheduling, reporting by exception |
| `webhook` | `webhook-signature` (`no_std`) | the webhook signature scheme — signing and verifying |
| `discovery` | always (socket behind `mdns`) | finding a local VTN over mDNS/DNS-SD |
| `client` | `client` | BL and VEN HTTP clients, role-checked at compile time |
| `ven` | `ven` | the VEN loop: registration, conditional sync, timeline, reports, push over MQTT or WebSocket |
| `mqtt` | `mqtt` | this crate's MQTT 3.1.1 client; with `vtn`, the publisher and upload ingest |
| — | `websocket` | `GET /notifiers/ws` with `vtn`, `Client::notifications` with `client`, `WebSocketPush` with `ven` |
| `conformance` | `conformance` | the black-box suite, its HTML report and badge |
| `vtn` | `vtn` | axum server: storage, auth, handlers, outbox, caching, metrics, inspector |
| `vtn::store` | `sqlite`, `postgres` | in-memory, SQLite and PostgreSQL behind one tested trait |

## Status

Pre-1.0 breaking changes are listed in [CHANGELOG.md](CHANGELOG.md). For the Rust API, Cargo
features, compiler floor and scriptable CLI, see [Compatibility](https://hupe1980.github.io/openadr/docs/compatibility/).

What is tested, and what is not included, is on the
[status page](https://hupe1980.github.io/openadr/docs/status/). The weekly
[Interop workflow](https://github.com/hupe1980/openadr/actions/workflows/interop.yml) publishes a dated
report for each VTN it measured.

## Specification

The wire model implements OpenADR 3 release **1.1.0** (OpenADR Alliance, 2026-12-01), mounted at
`/openadr3/1.1.0`. A 3.1.0 peer is not supported. Peers that bend the schema get explicit, tested
adapters (`ClientBuilder::adapter`) rather than looser types. Every ambiguity and departure is in
[Reading the specification](https://hupe1980.github.io/openadr/docs/spec-notes/).

The specification is published by the [OpenADR Alliance](https://www.openadr.org/specification),
free with registration. Its OpenAPI document and
[enumeration files](https://github.com/oadr3-org/openadr3-schemas) are Apache-2.0 and used here with
attribution; the Definition and User Guide are the Alliance's copyright and are not redistributed.
This project is independent of the Alliance.

## Contributing

Disagreements found by running `openadr conformance` against a real VTN are especially welcome —
see [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities: [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0 OR MIT, at your option.
