+++
title = "Notifications"
description = "Webhooks, MQTT topics, WebSocket and the transactional outbox: how a VTN notifies a VEN of changes without losing or leaking the message."
weight = 70

[extra]
seo_title = "OpenADR 3 notifications: webhooks, MQTT and WebSocket"
+++

Polling is the normal case in OpenADR; push shortens the delay. The VTN implements the
specification's three push mechanisms — webhooks, MQTT and WebSocket. All three only *announce*: the
notification carries the object, but a VEN that missed one recovers by re-reading.

## The message

The same JSON on every transport:

```json
{
  "objectType": "EVENT",
  "operation": "CREATE",
  "object": { "id": "evt-1", "programID": "prg-1", "targets": ["cpo-a-sites"], "…": "…" }
}
```

`operation` is `CREATE`, `UPDATE` or `DELETE`. There is no envelope `targets` field `[CL API-08]`.
The embedded object is subject to the same [target hiding](@/docs/object-privacy.md) as a read —
`targets` trimmed to the recipient's grant, `nestedTargets` keeping only the lists it holds entirely —
so a subscriber never learns of a group it was not granted. Business logic's subscriptions see the
full lists.

## Webhooks

A VEN registers a subscription:

```console
$ curl -X POST …/subscriptions -H "Authorization: Bearer $VEN_TOKEN" \
       -H 'Content-Type: application/json' -d '{
    "clientName": "cpo-a-backend",
    "programID": "prg-1",
    "targets": ["cpo-a-sites"],
    "objectOperations": [{
      "objects": ["EVENT"],
      "operations": ["CREATE", "UPDATE", "DELETE"],
      "callbackUrl": "https://cpo-a.example.com/openadr/hook",
      "bearerToken": "the-token-you-will-present-to-me"
    }]
  }'
```

Each `objectOperations` entry may name a `mechanism`: `WEBHOOK`, the default, or `WEBSOCKET` (see
[WebSocket](#websocket)). The subscription's `targets` filter its notifications as a query would; its
`nestedTargets` are stored and returned but not filtered on, because the Definition gives them no
rule.

The specification requires webhooks of every VTN, so the binary delivers them unless you say
`--no-webhooks`. Sign them with `--webhook-key`:

```console
$ openadr vtn --database ./openadr.sqlite --webhook-key $HMAC_SECRET
```

A delivery is a `POST` of the notification body carrying:

| Header | |
|---|---|
| `Authorization: Bearer …` | the `bearerToken` the subscription supplied, so the receiver can authenticate the VTN |
| `X-OpenADR-Signature` | `v1=<hex>` — HMAC-SHA256 over `v1.<timestamp>.<body>`, when a signing key is configured |
| `X-OpenADR-Timestamp` | when the delivery was signed, in Unix seconds — part of what is signed |
| `X-OpenADR-Attempt` | which try this is, so a receiver can recognise a redelivery |

The signature headers are this VTN's: the specification recommends HMAC-signing payloads but defines
no header. Signing the timestamp with the body lets a receiver reject a replayed delivery — the same
scheme Stripe, GitHub and the Standard Webhooks specification use.

### Verifying a delivery

The verifier ships with the crate behind the `webhook-signature` feature. It does not pull in `vtn`,
and it is `no_std` + alloc, so it builds for an appliance:

```rust
use openadr::model::Timestamp;
use openadr::webhook::{self, Signature, SignatureError};

fn check(headers: &HeaderMap, body: &[u8], key: &[u8]) -> Result<(), SignatureError> {
    let sent_at = webhook::parse_timestamp(header(headers, webhook::TIMESTAMP_HEADER))
        .ok_or(SignatureError::Malformed)?;
    Signature::parse(header(headers, webhook::SIGNATURE_HEADER))?
        // Constant-time, and it refuses a genuine signature on a delivery older than the tolerance.
        .verify(key, body, sent_at, Timestamp::now(), webhook::DEFAULT_TOLERANCE)
}
```

Verify over the **raw bytes**, not a re-serialised body: a parser round trip does not preserve key
order or number formatting.

### Answering the echo challenge

Before creating a subscription, a VTN sends a `GET` to the callback URL carrying an `echo`
parameter; the endpoint must answer `200` with that value as its body, or the subscription is never
created. The helper ships on the same terms — `no_std`, no HTTP stack, no `vtn`:

```rust
use openadr::webhook;

// The GET handler for your callback URL. `query` is everything after the `?`.
fn on_get(query: &str) -> (StatusCode, String) {
    match webhook::echo_challenge(query) {
        Some(challenge) => (StatusCode::OK, challenge),
        None => (StatusCode::NOT_FOUND, String::new()),
    }
}
```

Answer with **exactly** what it returns — no wrapping object, no extra content. The value is
percent-decoded, so it works against a VTN whose challenge alphabet needs encoding.

The same handler serves both methods: a `GET` is the challenge, a `POST` is a notification.

### Which addresses are called

A subscriber names a URL that the VTN then calls from inside the operator's network. The VTN calls only
public `https` addresses, checks what a name resolves to, follows no redirect, and creates no subscription
before the echo challenge is answered: see
[Security](@/docs/security.md#webhooks-the-threat-model-is-the-vtn-itself).
`CallbackPolicy::permissive()` turns the address rules off, for tests.

### Retry and abandonment

The specification asks a VTN to retry with backoff, but not forever, and to mark a persistently
unreachable endpoint broken. The defaults are configurable:

```rust
DispatchConfig {
    concurrency: 64,                             // deliveries in flight on each channel
    per_client: 4,                               // of those, for one client
    attempt_timeout: Duration::from_secs(15),    // one delivery's budget
    retry: RetryPolicy {
        max_attempts: 16,                        // about four hours in all
        base_delay: Duration::from_secs(5),      // doubling
        max_delay: Duration::from_secs(30 * 60), // capped
        ..Default::default()
    },
    ..Default::default()
}
```

- **A slow receiver delays itself.** A slot is refilled as soon as it is free, and one client gets at
  most `per_client` of them.
- **In order for each object.** A receiver gets the second change of an object after the first has
  arrived or been given up on. Different objects do not wait for each other.
- **No `lease` to set.** How long a claim is held before another dispatcher may take the entry is
  derived: `config.lease()` is twice `attempt_timeout`.
- **`attempt_timeout` is enforced by the dispatcher**, not the transport. An attempt that runs past
  it is a retriable failure.
- **A `4xx` other than `408` or `429` is never retried.** Everything else is.
- **An exhausted entry is abandoned, not deleted.** It stays queryable for 30 days and is counted by
  `GET /health`. A later success for the same object and receiver removes it: that receiver has newer
  news.

`GET /admin/outbox` lists abandoned entries with their subscriber, object and error:

```console
$ curl -s localhost:3000/admin/outbox -H "Authorization: Bearer $BL_TOKEN" | jq '.[0]'
{
  "id": 41,
  "enqueuedAt": "2026-02-11T12:00:03.914Z",
  "attempts": 16,
  "lastError": "callback returned 502",
  "subscriptionId": "sub-00000003",
  "objectType": "EVENT",
  "objectId": "evt-00000117",
  "destination": "https://cpo-a.example.com/openadr/hook"
}

# once the receiver is fixed:
$ curl -sX POST localhost:3000/admin/outbox/retry -H "Authorization: Bearer $BL_TOKEN"
{"revived":4,"subscribersRestored":1}
```

Reviving resets the entries' attempt counters. Neither endpoint returns the notification body or
the subscriber's `bearerToken`. Both require business logic and sit at the root, not under the
OpenADR base path, so they are easy to keep off a public listener.

## The transactional outbox

Delivery is not on the request path. Nothing in the protocol tells a VEN it missed a notification,
so the record that a notification must be sent is written in the **same transaction** as the object
that caused it:

```text
POST /events
  ├─ BEGIN
  │    INSERT INTO event …
  │    SELECT subscriptions and grants      who may hear of it
  │    INSERT INTO outbox …                 one row per entitled recipient
  │  COMMIT
  └─ 201 Created                            ← returns here

  … a dispatcher claims the entry under a lease, delivers, records the outcome
```

- **Latency.** A write costs one insert per entitled subscriber, not one HTTP round trip each.
- **Durability.** There is no window in which an event exists and nobody has been told.
- **Visibility.** Attempts, next-attempt times, the last error and abandoned entries are rows.

Running **more than one dispatcher is safe**: claiming an entry sets a lease in the same transaction
as the read, so two dispatchers never take the same one, and a dispatcher that dies mid-delivery
costs a lease of delay rather than a notification.

**Recipients are computed in the write's transaction**, so whoever was told that a subscription exists
hears of every later write, and a grant withdrawn before a write commits is not used for it. A
subscription that lists one operation twice for one receiver hears of a change once.

Each subscription records what *kind* of client (business logic or VEN) created it, because the
dispatcher has no credential to ask later. Business logic's subscriptions see every object; a VEN's
see what its grant allows.

**What is queued is delivered.** A notification says what a client was entitled to when the change was
made. A grant withdrawn afterwards does not call it back, as it could not call back one delivered a
second earlier. And an event moved to other targets is announced to those who may see it now: a VEN that
no longer may is not told, and finds it gone at its next poll. Delete the event instead if they have to
hear of it.

**A subscriber that stops answering is cut off.** The VTN counts **consecutive** abandonments per
subscription. After three in a row (by default), new notifications for it are not queued; after
fifteen minutes one is let through as a probe, and a successful delivery clears the record. A merely
flaky subscriber is never cut off.

Cutting a subscriber off **loses notifications**, so it is reported:

```console
$ curl -s localhost:3000/admin/subscribers -H "Authorization: Bearer $BL_TOKEN" | jq '.[0]'
{
  "subscriptionId": "sub-00000003",
  "consecutiveFailures": 3,
  "cutOffSince": "2026-02-11T09:14:02.000000000Z",
  "retryAt": "2026-02-11T09:29:02.000000000Z",
  "lastError": "callback returned 503"
}
```

`GET /health` reports `subscribersCutOff` and `/metrics` exposes `openadr_subscribers_cut_off`; a
cut-off subscriber **queues nothing**, so an empty outbox alone does not mean everything was
delivered. `POST /admin/outbox/retry` closes every breaker *and* revives the backlog.

Broker deliveries are exempt. `--breaker-threshold 0` switches the breaker off.

**Delivery is at least once.** A dispatcher can deliver and then die before recording it, so the
entry is delivered again. Every notification carries the object's identity and
`modificationDateTime`, and `X-OpenADR-Attempt` says which try this is, so a receiver can be
idempotent.

## MQTT

MQTT reaches a VEN that cannot accept an inbound `POST`, such as one behind a residential firewall:
the client opens the connection, and the VTN publishes.

```console
$ openadr vtn --database ./openadr.sqlite \
      --mqtt-broker mqtts://broker.internal:8883 \
      --mqtt-advertise mqtts://broker.example.com:8883 \
      --mqtt-bl-client bl-1
```

`--mqtt-broker` is what the VTN connects to; `--mqtt-advertise` is what clients are told to connect
to, when the two differ.

A client asks what the VTN offers:

```console
$ curl …/notifiers -H "Authorization: Bearer $TOKEN"
{"WEBHOOK":true,
 "MQTT":{"URIS":["mqtts://broker.example.com:8883"],
         "serialization":"JSON",
         "authentication":{"method":"OAUTH2_BEARER_TOKEN","username":"{clientID}"}}}
```

`GET /notifiers` asks for `read_ven_objects`, which business logic and VENs both hold
`[CL API-10]`.

Then it asks for topic names: thirteen endpoints from the document plus two additions.

| Endpoint | Scope | Topic |
|---|---|---|
| `mqtt/topics/programs` | `read_all` | `{prefix}/programs/{operation}` |
| `mqtt/topics/programs/{id}` | `read_all` | `{prefix}/programs/{id}/{operation}` |
| `mqtt/topics/programs/{id}/events` | `read_all` | `{prefix}/events/programs/{id}/{operation}` |
| `mqtt/topics/{events,reports,subscriptions,vens,resources}` | `read_bl` | `{prefix}/{collection}/{operation}` |
| `mqtt/topics/vens/{id}` | `read_ven_objects`, own VEN only | `{prefix}/vens/{id}/{operation}` |
| `mqtt/topics/vens/{id}/{events,programs,resources}` | `read_ven_objects`, own VEN only | `{prefix}/{collection}/vens/{id}/{operation}` |
| `mqtt/topics/vens/{id}/{reports,subscriptions}` † | `read_ven_objects`, own VEN only | `{prefix}/{collection}/vens/{id}/{operation}` |
| `mqtt/topics/upload/report` | `read_ven_objects`, a VEN only — business logic gets `403`; `501` unless uploads are on | `{prefix}/upload/reports/{venID}` — see [below](#reports-up-the-broker) |

† Beyond the document: the fan-out publishes a VEN's own reports and subscriptions to these topics,
and the document defines no endpoint that names them. See
[Reading the specification](@/docs/spec-notes.md).

Everything that is not VEN-scoped is **collection-wide**: it yields every object of that type with
its full target set, so even the programme-scoped endpoints are business logic's. A VEN reads its own
under `mqtt/topics/vens/{venID}/…`.

Asking for another VEN's topics answers `404`, not `403`. A caller that holds neither `read_all` nor
`read_bl` is refused without learning whether this VTN has a broker.

`read_bl` is a permission on those five rows, **not** the business-logic identity. A credential
carrying only `read_bl` is an ordinary identified client everywhere else, and object privacy applies
to it in full. See [Authentication](@/docs/authentication.md#scopes).

`mqtt_topic_prefix` is configurable so one broker can serve several VTNs.

### Per-VEN fan-out

For each entitled VEN the VTN publishes a **private copy** to that VEN's own topic, carrying only
that VEN's targets — the same `Access` the read path uses, so the two cannot disagree.

`program` and `event` copies are filtered by *targeting*; `ven`, `resource`, `report` and
`subscription` by *ownership*. A targeted write reads the fleet's grants; an owned one is a
single indexed lookup, so `POST /reports` costs the same whether the VTN has ten VENs or ten
thousand.

The topic a copy is published to comes from the **same function** the discovery endpoints render.

### Delivery is confirmed, not fired

The publisher uses QoS 1 and **waits for the broker's `PUBACK`** before completing the outbox entry,
not merely for the client library's internal queue. `MqttConfig::qos = AtMostOnce` trades that
guarantee for throughput.

**The round trips overlap**: only the hand-off to the client is serialised, and as many publishes are
outstanding at the broker as `DispatchConfig::concurrency` allows.

Retain is **off by default**: the specification tells clients to re-`GET` on reconnect, and a
retained *delete* on a per-VEN topic outlives the grant that put it there. `--mqtt-retain` turns it
on.

### The broker's half

The other half of object privacy on a broker is refusing a cross-VEN subscription. The
specification requires it but leaves the mechanism open:

> A VTN **MUST** prevent a VEN from subscribing to topics that would expose objects the VEN is not
> authorized to access.

The VTN answers the broker's own callbacks. They are served only when you set
`--mqtt-callback-secret`, and only to a broker that presents it:

| | Paths | Allowed | Refused |
|---|---|---|---|
| EMQX, HTTP backends | `POST /internal/mqtt/auth`, `/internal/mqtt/acl` | `200 {"result":"allow"}` | `200 {"result":"deny"}` |
| Mosquitto, `mosquitto-go-auth` | `POST /internal/mosquitto/auth`, `/internal/mosquitto/acl` | `200` | `403` |

They differ because the brokers do: EMQX reads any status but `200` as "no opinion" and goes on to
its next rule. The secret travels as a bearer token from EMQX and as an HTTP Basic password from
Mosquitto. A call without it gets the same refusal as every other, and the reason is in the VTN's
log only.

**`auth`** takes the OpenADR access token as the MQTT password and checks it as the REST API does, so
a revoked credential stops working on both at once. The username must be the `clientID` the token
proved.

**`acl`** decides from the username and the **topic**, so it needs no memory between instances:

- `…/vens/{venID}/…` is allowed when that VEN's `clientID` is the connecting username — a VEN can
  only subscribe to a topic it could have discovered.
- A wildcard where the `venID` belongs — `events/vens/+/create` — is refused.
- A `clientID` named in `--mqtt-bl-client` may subscribe to every topic under the prefix. The list is
  **empty by default**, and collection-wide topics are nobody else's.
- `…/upload/reports/{venID}` may be *published* by that VEN's `clientID` and nobody else, and
  *subscribed* only by the VTN's own publisher identity, through the one filter its ingest uses. A
  wildcard that would cover the topic — `{prefix}/#`, `+/upload/reports/+` — is refused to everyone
  else.
- Any other `publish` is refused for everyone but one configured identity (see below), so no client
  can forge a dispatch instruction.

### The VTN is a client of its own broker

A broker configured this way authenticates **everyone** through the VTN, including the VTN's own
publisher. Without the flags below, the fan-out is refused (`NotAuthorized`) and reconnects
indefinitely while notifications stay queued. Set both:

```
--mqtt-username=business-logic --mqtt-password=$BL_TOKEN   # a credential /auth accepts
--mqtt-publisher-client=business-logic                     # the one identity /acl lets publish
```

That identity may publish **only** under this VTN's own `--mqtt-topic-prefix`. Leave the last flag
off (the default) if your broker authenticates the VTN by its own user database or by mutual TLS.

### Working configurations

`deploy/` in the repository carries `emqx.conf`, `mosquitto.conf`, a `Dockerfile` and a
`compose.yaml` that runs a VTN and EMQX together. Against EMQX 5.8: a targeted event reaches only
the entitled VEN's private topic, another VEN's topic is refused, a VEN's forged publish reaches no
subscriber, and a wrong password is refused at connect. `mosquitto.conf` passes the same checks, but its
plug-in is unmaintained: prefer EMQX for a new site.
Replace the demonstration secret in both files: `openssl rand -hex 32`.

Keep `authorization.no_match = deny`. EMQX's default is `allow`, so an unreachable ACL endpoint would
otherwise hand every VEN every topic.

### Reports up the broker

A VTN can take reports over MQTT instead of `POST /reports` `[Def §MQTT Upstream]`. Off by default;
the binding says `upstreamSupported: true` exactly when it is on:

```console
$ openadr vtn --mqtt-broker mqtts://broker:8883 --mqtt-publisher-client business-logic --mqtt-uploads …
```

A VEN gets its topic from `GET /notifiers/mqtt/topics/upload/report` and publishes an
`mqttUploadRequest` there.

- **The topic is the identity.** The broker ACL lets only the topic's VEN publish, and the VTN takes
  the owner from the topic. Without the `acl` callback in front of the broker, anyone who can
  publish can file as any VEN.
- **It is `POST /reports`.** Same validation, same event-visibility check, same fan-out. Only `POST`
  is acted on; `PUT` and `DELETE` name no report.
- **It is acknowledged once it is stored or refused.** A VTN that stops, or whose database is away,
  is sent the report again. One report that alone cannot be stored is set aside, and does not hold up
  the others.
- **The VTN must have connected once.** From its first subscription on, the broker keeps uploads for
  it while it is away. A broker also acknowledges an upload that came before that, and nobody gets
  it. Wait for `upload ingest connected` in the VTN's log before pointing VENs at a new broker.
- **There is no reply.** Refused uploads are logged and counted in
  `openadr_mqtt_uploads_total{outcome}`. QoS 1 is at least once, and a redelivered report is stored
  twice: the specification defines no idempotency key.

The VEN side is [`MqttUpload`](@/docs/ven-runtime.md#reports-over-mqtt).

## WebSocket

Push with nothing extra to run: the client opens `GET /notifiers/ws` with its bearer token and
receives one text frame per notification — the webhook body, with the same target hiding
`[Def §Notifications > WebSocket]`. Off by default:

```console
$ openadr vtn --websocket …                          # wss, on --tls-cert/--tls-key
$ openadr vtn --websocket --websocket-without-tls …  # TLS ends at a proxy in front
```

`GET /notifiers` then says `"WEBSOCKET": true`, and a subscription entry may say
`"mechanism": "WEBSOCKET"` — without `callbackUrl` or `bearerToken`, or it is a `400`. A connection
receives its `clientID`'s `WEBSOCKET` subscriptions.

- **`wss` only.** The token rides the upgrade, so an upgrade that did not arrive over the VTN's own
  TLS listener is a `400`, unless the operator says TLS ends in front of it.
- **Bounded by its token.** A connection closes at the policy's maximum age (1 h) or when its token
  expires, whichever is sooner.
- **One per `clientID`** on each VTN instance, taken from the token. No replay: a frame waits ten
  seconds for its client to reconnect (`DispatchConfig::socket_ttl`) and is then dropped. A client
  re-reads over REST after connecting.

| Close code | Meaning | Client should |
|---|---|---|
| `4009` | Replaced by a newer connection with the same `clientID` | Not reconnect |
| `1013` | Fell behind; its queue (64 frames) filled | Reconnect and re-read |
| `1000` | Maximum age or token expiry | Reconnect with a fresh token |

Delivery goes through the [outbox](#the-transactional-outbox); with several VTN instances, the one that
holds the client's connection sends it. The client side is
[`Client::notifications`](@/docs/client.md#notifications-over-a-websocket); the VEN side is
[`WebSocketPush`](@/docs/ven-runtime.md#push-as-a-hint).

## Several transports, one queue

A VTN can offer all three. `Notifiers` holds them and routes each queued entry by its channel:

```rust
use openadr::vtn::notify::{MqttConfig, MqttNotifier, Notifiers, WebhookConfig, WebhookNotifier};

let transports = Notifiers::new()
    .with(WebhookNotifier::shared(WebhookConfig { signing_key: Some(key), ..Default::default() })?)
    .with(MqttNotifier::connect(MqttConfig::new("mqtts://broker.example.com:8883"))?);

let vtn = Vtn::builder().storage(storage).notifier(transports.shared()).build();
```

Every `Delivery` carries exactly one `Route` — `Webhook { callback_url, bearer_token }`,
`Topic { topic }` or `Socket { client_id }` — and every route names a `Channel`. A delivery **no**
transport claims fails permanently and is counted as dead.

## Subscribing, from the VEN

`openadr::ven::MqttPush` discovers the binding and this VEN's own topics from the VTN, subscribes,
and shortens the runtime's next sleep — see [the VEN runtime](@/docs/ven-runtime.md#push-as-a-hint).
It never deserialises a payload; the object comes from the conditional read that follows.

```console
$ cargo add openadr --features ven,mqtt
```

`mqtt` implies no role: with `vtn` it is the publisher and the broker callbacks; with `ven` it is
the subscriber.

## Writing a transport

`Notifier` is one attempt and no state:

```rust
#[async_trait]
pub trait Notifier: Send + Sync + 'static {
    fn handles(&self, channel: Channel) -> bool;
    async fn deliver(&self, delivery: &Delivery, attempt: u32) -> Result<(), DeliveryFailure>;
    async fn verify_callback(&self, url: &str) -> Result<(), DeliveryFailure> { Ok(()) }
    fn name(&self) -> &'static str;
}
```

- `handles` has no default: a transport must state which channels it can send on.
- `DeliveryFailure` carries a message and one flag, `retriable` — the dispatcher's only decision is
  whether to try again.
- Do **not** retry inside `deliver`. The attempt count and schedule belong to the dispatcher; an
  internal loop would hold the outbox lease through the backoff and lose its count on restart.

Two implementations ship for testing: `RecordingNotifier` keeps deliveries in memory, and
`NullNotifier` drops them. Neither is the default. The default is an empty `Notifiers`, so a VTN with
no push configured reports `WEBHOOK: false` from `GET /notifiers` and answers `501` to
`POST /subscriptions`.
