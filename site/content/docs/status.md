+++
title = "Status"
description = "What is built and tested in openadr, what it does not do, and where the specification is ambiguous."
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
| Command line — `openadr vtn`, `dev`, `trigger`, `conformance`, `discover`, `explain`, `hash-secret`, and `get`/`post`/`put`/`delete`/`watch` | `vtn`, `client`, `conformance`, `mdns`, `internal-auth` |
| Inspector — timeline, who sees what, deliveries; `/_inspect` | `vtn` |
| Observability — `GET /metrics`, dead-letter and subscriber-health views, retry | `vtn` |
| Transport security — TLS 1.2+ with ALPN, and a client CA that gates the connection | `tls` |
| OpenAPI — `GET /openapi.json`, narrowed to what this deployment serves, named by the mDNS record | `vtn` |
| Conformance kit — black-box, 62 clause-citing checks against any VTN, 61 proven able to fail; HTML report, badge, GitHub Action | `conformance` |
| External auth — end-to-end against a real Keycloak: realm, client-credentials grant, token, write | `external-auth` |

CI exercises the HTTP API, VEN runtime, TLS providers, storage backends, MQTT broker and Keycloak.

## Traceability

`cargo xtask trace` matches every `MUST`, `MUST NOT`, `SHALL` and `SHALL NOT` in the 1.1.0
Definition against the citations in tests and conformance checks. All 87 sit in a cited section,
and CI holds the number from falling.

## Generated messages and fuzzing

`cargo xtask check-messages` derives messages from every object schema in the OpenAPI document, each
known to be allowed or forbidden. Every wire type must give the document's verdict and write back
what it read; the few intended departures are listed with their reasons. Each request body is also
posted to a VTN, which must never answer `5xx`. The same messages seed four fuzz targets (messages,
event expansion, MQTT packets, webhooks), which CI runs on every change.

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

**Delivery is at least once.** A dispatcher that dies after delivering redelivers when its lease
expires. Notifications carry the object's id, `modificationDateTime` and `X-OpenADR-Attempt`, so a
receiver can be idempotent.

**Fan-out is linear in recipients.** Each entitled VEN gets its own outbox row and, on MQTT, its own
copy — that is what keeps object privacy on a shared broker. On PostgreSQL, `POST /events` takes
about 43 ms p50 with a thousand subscriptions and 72 ms with a thousand VENs on the broker path.
Measure with `cargo test --all-features --test load -- --ignored --nocapture`.

**Pre-1.0.** Breaking changes are possible on any release; there are no schema migrations.

## Where the specification is ambiguous

Each is resolved one way and documented. The ones most likely to matter:

- `reportDescriptor.startInterval` means two different things in two §7.5 examples.
- The specification is silent on single-object reads by a client that was granted nothing.
- `?targets=` only narrows; read literally, it would let a VEN probe for targets it was not granted.
- A subscription's `nestedTargets` has no filtering rule, so it is stored and not filtered on.

All of them, with the reasoning, are in [Reading the specification](@/docs/spec-notes.md).
