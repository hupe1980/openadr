+++
title = "Running a VTN"
description = "Configuration, the endpoint surface, HTTP caching, error bodies, health checks and deployment shapes for an OpenADR 3 VTN."
weight = 30

[extra]
seo_title = "How to run an OpenADR 3 VTN server"
+++

Run a VTN with the `openadr` binary or with `Vtn::builder()` inside your own service. The binary is
a thin argument parser over the builder.

## The binary

```console
$ openadr vtn [OPTIONS]
```

| Option | |
|---|---|
| `--listen <ADDR>` | Bind address. Default `0.0.0.0:3000`. |
| `--public-url <URL>` | How clients reach this VTN. Used for `GET /auth/server`. |
| `--base-path <PATH>` | Mount point. Default `/openadr3/1.1.0`. |
| `--database <TARGET>` | A `postgres://` URL, or a SQLite file path. |
| `--payload-validation <P>` | `off`, `warn` (default) or `strict`. |
| `--no-cache` | Turn off `ETag` / `If-None-Match`. |
| `--ephemeral` | Acknowledge in-memory storage on a public address. |
| `--inspector` | Serve the read-only inspector at `/_inspect`. Loopback only, unless `--ephemeral`. |
| `--webhook-key <SECRET>` | Sign the notifications sent to subscriber callbacks with HMAC. |
| `--no-webhooks` | Refuse webhook subscriptions. The specification requires every VTN to support them. |
| `--mqtt-broker <URL>` | Publish notifications to a broker. `mqtt://` or `mqtts://`. |
| `--mqtt-advertise <URL>` | What clients are told to connect to, when the VTN reaches the broker privately. |
| `--mqtt-username`, `--mqtt-password` | The VTN's own broker credentials. |
| `--mqtt-topic-prefix <P>` | So one broker can serve several VTNs. Default `openadr3/<version>`. |
| `--mqtt-retain` | Publish with the retain flag. Off by default. |
| `--mqtt-callback-secret <SECRET>` | Answer the broker's authorization callbacks, to a broker that presents this secret (16 or more letters and digits). Without it they are not served. |
| `--mqtt-bl-client <ID>` | A `clientID` allowed to subscribe to every topic under the prefix. Repeatable, empty by default. |
| `--mqtt-publisher-client <ID>` | The `clientID` the VTN's own publisher connects as, when the broker authenticates it through the callbacks. |
| `--breaker-threshold <N>`, `--breaker-cooldown <FOR>` | Cut a subscriber off after N abandoned notifications in a row (default 3, `0` disables), for this long (default `15m`). |
| `--mqtt-uploads` | Let VENs file reports through the broker; the binding then says `upstreamSupported`. Needs `--mqtt-publisher-client`. |
| `--websocket` | Serve notifications at `GET /notifiers/ws`. Over `wss` only: needs `--tls-cert`, or the next flag. |
| `--websocket-without-tls` | TLS ends at a proxy in front of the VTN; accept upgrades over plain HTTP. |
| `--report-retention <FOR>` | Delete reports older than this — `90d`, `12h`, `3600s`. Off by default. |
| `--tls-cert <PEM>`, `--tls-key <PEM>` | Serve HTTPS directly. TLS 1.2+, ALPN h2 and http/1.1. |
| `--tls-client-ca <PEM>` | Refuse a connection whose client certificate this CA did not issue. |
| `--tls-client-optional` | Ask for a client certificate but serve a peer that presents none. |
| `--mdns`, `--mdns-name`, `--mdns-host`, `--mdns-program` | Advertise on the local network. See [Discovery](@/docs/discovery.md). |

Authentication options are on their [own page](@/docs/authentication.md); storage on
[another](@/docs/storage.md). Secrets are better given
[in the environment](@/docs/cli.md#secrets).

`--listen` is a *bind* address; `--public-url` is what `/auth/server` advertises. Without
`--public-url` the binary advertises `localhost`, which is only right for development. With
`--tls-cert` the advertised scheme becomes `https`.

TLS and mutual TLS are on the [security page](@/docs/security.md#transport-security); the client
certificate is a *network* gate, not an identity.

## As a library

```rust
use openadr::vtn::{Vtn, VtnConfig, auth::StaticTokenAuth, store::SqliteStorage};

let vtn = Vtn::builder()
    .storage(SqliteStorage::shared("openadr.sqlite").await?)
    .authenticator(std::sync::Arc::new(auth))
    .config(VtnConfig {
        base_path: "/openadr3/1.1.0".into(),
        max_body_bytes: 8 * 1024 * 1024,
        ..Default::default()
    })
    .build();

vtn.serve("0.0.0.0:3000").await?;
```

`serve_on(listener)` takes a listener you bound yourself, for example to learn the port. To serve
`vtn.router()` with your own server, bring your own connection limits.

The builder is a typestate: `build()` exists only after `storage()` has been called, so a VTN
without a backing store is a compile error.

To mount the router inside a larger axum application, take `vtn.router()` instead of calling
`serve` — but then **spawn the dispatcher yourself**, or nothing will ever be delivered:

```rust
let app = my_app.nest("/openadr", vtn.router());
vtn.dispatcher().clone().spawn();
```

The optional transports are builder calls too, each off until named:

```rust
let vtn = Vtn::builder()
    .storage(storage)
    .websocket(WebSocketPolicy::default())        // wss only, 1 h maximum age, 64 queued frames
    .mqtt_uploads(MqttConfig::new(broker_url))    // reports through the broker
    .build();
```

`WebSocketPolicy::without_tls()` accepts plain-HTTP upgrades, for a VTN behind a TLS-terminating
proxy and for tests. A router you mount yourself serves the socket as it is; the upload ingest, like
the dispatcher, is yours to spawn: `vtn.uploads().cloned().map(|u| u.spawn())`.

`Vtn::serve` does that for you. In tests, `dispatcher().drain()` runs until nothing is due, so
assertions about retry counts are exact.

## The endpoint surface

Everything is mounted under `--base-path` *and* at the root, because the specification's enrollment
flow permits a client configured with a bare base URL.

**The six collections** — `/programs`, `/events`, `/reports`, `/subscriptions`, `/vens`,
`/resources` — each with `GET` and `POST`, and `GET`/`PUT`/`DELETE` on `/{id}`.

**Query parameters** follow the OpenAPI document:

| Collection | Parameters |
|---|---|
| `/programs` | `targets`, `skip`, `limit`, and `programName` <sup>†</sup> |
| `/events` | `programID`, `targets`, `active`, `skip`, `limit` |
| `/reports` | `programID`, `eventID`, `clientName`, `skip`, `limit` |
| `/subscriptions` | `programID`, `clientName`, `objects`, `skip`, `limit` |
| `/vens` | `venName`, `targets`, `skip`, `limit` |
| `/resources` | `venID`, `resourceName`, `targets`, `skip`, `limit` |

<sup>†</sup> `?programName=` `[CL API-19]` finds one programme without paging the collection.

List parameters are accepted as `?targets=a&targets=b` and `?targets=a,b`.

**Authentication** — `GET /auth/server` (required, unauthenticated) and `POST /auth/token`
(optional; `501` unless the VTN issues its own tokens).

**Notifiers** — `GET /notifiers`; `GET /notifiers/ws` when WebSocket is on; and thirteen
`/notifiers/mqtt/topics/…` paths from the document — the upload topic among them — plus two beyond
it. See [Notifications](@/docs/notifications.md).

**`GET /openapi.json`** — under the base path *and* at the root, unauthenticated. It is
`openadr3.yaml` narrowed to this deployment:

- `servers` names your base path;
- the MQTT topic paths are absent when you have no broker (they would answer `501`);
- endpoints and parameters beyond the document carry `x-openadr-extension`.

A local VTN's mDNS record names it in `openapi_url`.

```console
$ curl -s localhost:3000/openadr3/1.1.0/openapi.json | jq '.servers, (.paths | keys | length)'
```

**Off the OpenADR surface.** Operational endpoints, mounted at the root only so they are easy to
keep off a public listener:

| | |
|---|---|
| `GET /health` | Storage reachability, the notification backlog, and how many subscribers are cut off. |
| `GET /metrics` | Prometheus exposition. |
| `GET /admin/outbox` | The notifications that were given up on. Business logic's. |
| `GET /admin/subscribers` | The subscriptions whose deliveries are failing. Business logic's. |
| `POST /admin/outbox/retry` | Make them due again, and close every circuit breaker. Business logic's. |
| `POST /internal/mqtt/{auth,acl}`, `/internal/mosquitto/{auth,acl}` | The authorization callbacks for EMQX and Mosquitto. Present only with `--mqtt-callback-secret`. |

## Report retention

`report` is the only object that grows without bound: reports arrive from a fleet on a schedule. A
thousand resources on a quarter-hourly descriptor is roughly thirty-five million rows a year.

```console
$ openadr vtn --database ./openadr.sqlite --report-retention 90d
```

- **Off by default, and `0` is refused.** Reports are settlement data.
- **Permanent and silent.** No notification is queued for an expired report.
- **Oldest-first, in bounded batches**, so the first pass is many small transactions rather than one
  long lock. On PostgreSQL the claim is `FOR UPDATE SKIP LOCKED`, so several instances divide the
  work.
- **Export first.** `GET /reports` paginates and filters by `eventID` and `clientName`; there is no
  archival format built in.

`GET /health` and `GET /metrics` report how many reports are stored and the age of the oldest, which
shows whether the sweeper is running.

Notifications that were given up on are deleted after 30 days (`RetentionConfig::dead_letters`).

## Filtering, ordering, pagination — in that order

Every list request applies its filters, including object privacy, *inside* the storage query, then
orders, then cuts the page. Filtering after the cut would silently return short pages that a client
could mistake for the end of the list.

`limit` defaults to 50, and a larger one is capped rather than refused; a negative one is `400`
`[CL API-16]`. Every collection page that has more after it carries
`Link: </openadr3/1.1.0/events?…&cursor=…>; rel="next"` `[CL API-15]` — relative, and built from the
configured base path rather than the request's `Host` header. The absence of that header, not a
short page, is the end of a collection.

**Follow the link.** Its cursor names the last object of the page, so what is deleted or created
during a walk moves nothing past the reader, and `?active=true` keeps the instant the walk began
with. The cursor is this VTN's own; do not build one. `?skip=` works as the document describes, and
counts from the start each time: with it, a deletion during a walk makes the next page skip an object.

Collections are ordered oldest-first with the object id as a tie-breaker, so pages are repeatable and
new objects come last. Objects created within the same
second are ordered by id, which the VTN assigns in sequence.

## HTTP caching

Every `GET` carries an `ETag`, and `If-None-Match` produces a `304` with no body. `*`,
comma-separated lists and either form of the tag are all handled.

The tag is **weak** (`W/"…"`) because compression rewrites the body after it is computed (RFC 9110
§8.8.1); `If-None-Match` compares weakly (§13.1.2), so `304`s still happen.

The tag is computed over the **rendered, privacy-filtered** body, so two readers with different
visibility of the same URL get different tags.

Clients built on this crate use it through `list_if_changed` — see [The client](@/docs/client.md).

Every read also carries `Cache-Control: private, no-cache` and `Vary: Authorization`, and every token
response `Cache-Control: no-store` (RFC 6749 §5.1). `no-cache` means "revalidate", so the `304` still
happens on every poll.

## Errors

Every 4xx and 5xx carries a [problem](https://www.rfc-editor.org/rfc/rfc9457) body, which the
specification requires:

```json
{
  "type": "https://hupe1980.github.io/openadr/problems/missing-scope",
  "title": "Forbidden",
  "status": 403,
  "detail": "the write_events scope is required",
  "instance": "0f2f7d13-6b2f-4a5b-9f2e-2b2a6b1c9d40"
}
```

Each `type` resolves to [its entry in the registry](@/docs/problems.md); match on it. `instance` is
the request id, also sent as the `X-Request-Id` header and recorded as `request_id` on the tracing
span. An id supplied by an upstream proxy is kept.

**An object you may not see returns `404`, never `403`.**

Authentication failures are told apart `[CL API-09]`: no token is `401` with a plain
`WWW-Authenticate: Bearer realm="openadr"` challenge; an invalid or expired one is `401` with
`error="invalid_token"` added; and an authenticator that cannot be reached — a JWKS endpoint down,
say — is `503` with no challenge.

Problem bodies also cover errors no handler produced — an oversized body (`413`), a request past the
timeout (`504`), an unrouted method (`405`). The exception is `POST /auth/token`, whose errors are
RFC 6749 §5.2 `authError` bodies (`{"error": "invalid_client", …}`).

**A body must say it is JSON.** A write labelled anything but `application/json` or an RFC 6839
`+json` type is refused with `415`; a body with no `Content-Type` is read. `curl -d` labels its body
`application/x-www-form-urlencoded`, so add `-H 'content-type: application/json'`, or use the
`openadr` CLI. `POST /auth/token` reads both form encoding and JSON.

## The listener

One accept loop serves HTTP and HTTPS. It survives running out of file descriptors, and no peer can
hold it: `VtnConfig::listener` caps the connections served at once (1024; keep it below the open-file
limit) and sets deadlines for the TLS handshake (10 s), for a connection that starts no request
(60 s), and for requests in flight at shutdown (10 s).

## Middleware

Attached to the router:

- **Request id** — minted at the edge, propagated to the response and into the span.
- **Compression** — gzip and brotli.
- **Body limit** — 8 MB by default (`VtnConfig::max_body_bytes`).
- **Timeout** — 30 s by default, answering `504`.
- **Problem bodies** — outside the two above, so their answers become problem documents; inside
  compression, so it can stamp the request id on an error body.
- **Tracing spans** — method, path and request id.

## Health

```console
$ curl -s localhost:3000/health
{"status":"ok","outbox":{"pending":3,"dead":0,"oldestPendingSeconds":2},"subscribersCutOff":0,
 "reports":{"count":18432,"oldestSeconds":7775990}}
```

- `pending` — entries still to be delivered, including ones waiting on a retry.
- `dead` — entries that exhausted their attempts; kept, not deleted, so they can be inspected.
- `oldestPendingSeconds` — the number to alert on. A long but young queue is busy; a short but old
  one is stuck.
- `reports.oldestSeconds` — just under your retention period means the sweeper is working; climbing
  past it means it is not running.

A `503` from this endpoint means storage is unreachable.

## Metrics

```console
$ curl -s localhost:3000/metrics
openadr_http_requests_total{method="GET",route="/openadr3/1.1.0/events",status="200"} 1417
openadr_http_request_duration_seconds_bucket{method="GET",route="/openadr3/1.1.0/events",le="0.01"} 1390
openadr_notification_attempts_total{channel="webhook",outcome="delivered"} 902
openadr_notification_attempts_total{channel="mqtt",outcome="retrying"} 3
openadr_outbox_pending 3
openadr_outbox_dead 0
openadr_outbox_oldest_pending_seconds 2
openadr_subscribers_cut_off 0
openadr_reports_stored 18432
openadr_reports_oldest_seconds 7775990
openadr_reports_purged_total 96
```

Prometheus exposition with no scrape credentials — put it behind whatever protects your other
services.

- Route labels come from the **matched path** (`/events/{id}`), never the request URI, so label
  cardinality stays bounded.
- Outbox numbers are read from the store at scrape time, so they cover every VTN instance sharing the
  queue.

What to alert on:

| Metric | Why |
|---|---|
| `openadr_outbox_oldest_pending_seconds` | An undelivered notification produces no error anywhere; this is the only sign of a stuck queue. |
| `openadr_subscribers_cut_off` | A cut-off subscriber queues nothing, so an empty outbox alone does not mean everything was delivered. |
| `openadr_reports_oldest_seconds` | Above your retention period, the sweeper has stopped. |

## The inspector

```console
$ openadr vtn --inspector …          # or: openadr dev, which turns it on
```

A page at `/_inspect` for learning or debugging a VTN:

- **Timeline** — every event against *now*, intervals shaded by value.
- **Who sees what** — each event as business logic sees it and whether a VEN can read it, asked of
  the VTN with that VEN's own credential.
- **Deliveries** — outbox depth, dead letters, failing subscribers, and a retry button.

It is three static files compiled into the binary, adding no endpoint and no state. The page signs in
at `/auth/token` with credentials you give it (the `openadr dev` link carries them in the URL
fragment, which the browser never sends) and reads the same API any client reads. Its
Content-Security-Policy forbids inline script, foreign origins and framing, and it inserts what the
VTN returns as text only. Its only write is the retry below.

## Undelivered notifications

`GET /admin/outbox` lists the notifications that were given up on, `GET /admin/subscribers` the
subscriptions whose deliveries fail, and `POST /admin/outbox/retry` makes everything due again. See
[retry and abandonment](@/docs/notifications.md#retry-and-abandonment).

A client may hold 100 subscriptions, and each may have 1,000 undelivered notifications. Past that, new
ones are dropped and counted in `dropped` of `GET /admin/subscribers`
(`VtnConfig::subscriber_limits`).

## Payload validation

The specification places content validation on the client and permits privately agreed payload
types, so validation here is a *policy*:

| Policy | |
|---|---|
| `off` | Do not look. |
| `warn` (default) | Check against the Alliance's enumerations and log anything that contradicts one. Unknown types pass silently — private strings are legal. |
| `strict` | Reject a payload that contradicts its enumeration with a `400`. Unknown types still pass. |

It applies to an event's interval payloads, a report's, a `program`'s `attributes`, and a `ven`'s or
`resource`'s — on both `POST` and `PUT`. Under `strict` a `LOCATION` attribute carrying one
coordinate, or `BINDING_EVENTS` carrying a string, is a `400`.

## Deployment shapes

| Shape | Setup |
|---|---|
| **Site controller or single-tenant pilot** | One binary, SQLite, the VTN's own token endpoint. With `--mdns` a VEN on the same network [finds it by browsing](@/docs/discovery.md). |
| **Utility-scale VTN** | PostgreSQL, several instances behind a load balancer, JWTs from the utility's authorization server. `FOR UPDATE SKIP LOCKED` lets dispatchers scale, and `LISTEN`/`NOTIFY` wakes one when a write commits. |
| **Public tariff server** | No credentials. An anonymous principal holds no scopes, so the VTN is read-only. Put a CDN in front; the `ETag`s do the rest. |

Terminate TLS at a reverse proxy or load balancer, or serve it directly with `--tls-cert` and
`--tls-key` (feature `tls`).
