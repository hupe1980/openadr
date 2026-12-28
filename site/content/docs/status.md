+++
title = "Status"
description = "What openadr implements of OpenADR 3, how it is tested, what is not included, and the known limitations."
weight = 110
+++

## Built and tested

| Capability | Cargo feature |
|---|---|
| Wire model — OpenADR 3 release 1.1.0: six objects, request/response split, sentinels, adapters | always on |
| Payload schema — all six Alliance enumeration files, generated: 75 payload types, units, reading types | always on |
| Domain core — interval expansion, timelines, object privacy, report schedules | always on |
| VTN — every endpoint, scopes, object privacy, `problem` bodies, `ETag` | `vtn` |
| Storage — in-memory, SQLite, PostgreSQL | `sqlite`, `postgres` |
| Authentication — own token endpoint, JWKS, pre-shared, anonymous | `internal-auth`, `external-auth` |
| Notification outbox — transactional, leased, concurrent, capped backoff, a circuit breaker for dead subscribers | `vtn` |
| Report retention — bounded, oldest-first, off by default | `vtn` |
| Webhook delivery — echo challenge, SSRF guard, HMAC, no redirects | `webhook` |
| Client — role as a type parameter, conditional reads, pagination, adapters | `client` |
| MQTT — discovery, topic endpoints, per-VEN fan-out, QoS 1 publisher, broker ACL callbacks, VEN-side subscriber, report upload through the broker | `mqtt` |
| WebSocket notifications — `GET /notifiers/ws`, `wss` only, token-bound lifetime, client stream and VEN wake-up | `websocket` |
| Deployment — EMQX and Mosquitto configurations, Docker Compose and a broker integration test | — |
| Local discovery — `_openadr3._tcp` advertised by the VTN, browsed by `openadr discover` | `mdns` |
| VEN runtime — registration, conditional sync, timelines, reports, reporting by exception, payload labels, clock-skew guard, push hints | `ven` |
| Command line — `openadr vtn`, `dev`, `trigger`, `conformance`, `discover`, `explain`, `hash-secret`, `completions`, and `get`/`post`/`put`/`delete`/`watch` | `cli` |
| Inspector — timeline, who sees what, deliveries; `/_inspect` | `vtn` |
| Observability — `GET /metrics`, dead-letter and subscriber-health views, retry | `vtn` |
| Transport security — TLS 1.2+ with ALPN, and a client CA that gates the connection | `tls` |
| OpenAPI — `GET /openapi.json`, narrowed to what this deployment serves, named by the mDNS record | `vtn` |
| Conformance kit — black-box, 76 checks against any VTN, each citing its clause and each seen failing; HTML report, badge, GitHub Action | `conformance` |
| External auth — end-to-end against a real Keycloak: realm, client-credentials grant, token, write | `external-auth` |

CI exercises the HTTP API, VEN runtime, TLS providers, storage backends, MQTT broker and Keycloak.

## How it is checked

- **Every requirement is cited.** All 87 `MUST` and `SHALL` statements of the 1.1.0 Definition sit in a
  section that a test or a conformance check cites (`cargo xtask trace`).
- **The documentation runs.** Its commands run against a VTN, its Rust compiles, and its versions and
  counts are compared with the source (`cargo xtask check-docs`, `check-claims`).

### Generated messages and fuzzing

`cargo xtask check-messages` derives allowed and forbidden messages from every schema in the OpenAPI
document. Every wire type must give the document's verdict and write back what it read, and a VTN must
answer none of them with `5xx`. The same messages seed four fuzz targets that CI runs on every change.

## Not included

- **Certificate issuance, rate limiting, certificate-to-`clientID` mapping.** `--tls-client-ca`
  gates the connection; identity stays with the token.
- **OTLP export.** `GET /metrics` covers requests, deliveries and the outbox.
- **A webhook receiver on the VEN.** Push arrives over MQTT or WebSocket; `Waker` is public for
  anything else.
- **MQTT 5.** The binding recommends it; the client speaks the required MQTT 3.1.1.
- **Other OpenADR releases.** 1.1.0 only: no 3.1.0 mode and no 3.0 compatibility, so Dutch GAC 2.0
  (3.0) deployments are not served.

## Known limitations

**Interoperability is measured in one direction.** [The conformance suite](@/docs/conformance.md)
runs weekly against three other VTNs. No other project's VEN is run against this VTN on a schedule.

**Nothing is certified.** The Alliance's test tool is closed, and some behaviours it checks are
unspecified — list ordering, whether a no-op `PUT` bumps `modificationDateTime`, `problem.title`
strings. Each is an isolated change if a run disagrees.

**Delivery is at least once.** A receiver may see a notification twice, and can tell by the object's id
and `modificationDateTime`.

**Fan-out is linear in recipients.** Each entitled VEN gets its own outbox row and, on MQTT, its own
copy — that is what keeps object privacy on a shared broker. On PostgreSQL, `POST /events` takes
about 43 ms p50 with a thousand subscriptions and 72 ms with a thousand VENs on the broker path.
Measure with `cargo test --all-features --test load -- --ignored --nocapture`.

**Pre-1.0.** Breaking changes are possible on any release; there are no schema migrations.
