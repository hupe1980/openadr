+++
title = "The client"
description = "A typed OpenADR 3 client whose role is a type parameter: token handling, conditional reads, pagination and profile adapters."
weight = 90
+++

```console
$ cargo add openadr --features client
```

```rust
use openadr::client::{BusinessLogic, Client, Credentials};

let bl = Client::<BusinessLogic>::builder("https://vtn.example.com/openadr3/1.1.0")?
    .credentials(Credentials::new("bl-1", &secret))
    .build()?;

let programs = bl.programs().list().await?;
```

## Selecting a TLS provider

A normal installation uses ring. To run a VEN with AWS-LC as its only rustls provider, configure the embedding application:

```toml
[dependencies]
openadr = { version = "0.12", default-features = false, features = ["ven"] }
rustls = { version = "0.23", default-features = false, features = ["std", "aws_lc_rs"] }
```

Install the provider once in application startup, before building any HTTP clients or TLS listeners:

```rust
use openadr::client::{Client, VirtualEndNode};
use openadr::ven::VenRuntime;

rustls::crypto::aws_lc_rs::default_provider()
    .install_default()
    .expect("install AWS-LC before initializing TLS");

let client = Client::<VirtualEndNode>::builder(vtn_url)?
    .bearer_token(token)
    .build()?;
let runtime = VenRuntime::new(client, config);
```

For a VTN with a private CA, call `.trust_root_pem(ca_pem)?` on the builder. This adds the CA to the platform trust roots and verifies the VTN hostname. A missing provider returns a construction error even for an HTTP base URL because the client initializes its transport eagerly.

Run `cargo tree -e features,no-dev -i rustls` in the consuming application with its deployment features. For an AWS-LC-only VEN the output should include `aws_lc_rs` and omit `ring`. Cargo unifies features across dependencies; OpenADR's optional `postgres` feature selects SQLx's ring-based TLS backend.

## The role is a type parameter

```rust
let ven = Client::<VirtualEndNode>::builder(url)?.build()?;
ven.events().create(&request);   // ← does not compile
```

`Client<VirtualEndNode>` has no `events().create()`. The specification's scope model is enforced by
the compiler rather than by a `403` at runtime.

| | `BusinessLogic` | `VirtualEndNode` |
|---|---|---|
| `programs()`, `events()` | read, create, update, delete | read only |
| `reports()` | read, **delete** | read, create, update, delete |
| `subscriptions()` | read | read, create, update, delete |
| `vens()`, `resources()` | read, create, update, delete | read, create, update, delete |

Business logic deletes reports through the `delete_reports` scope `[CL API-05]`; only VENs create
them.

## Credentials

```rust
// The OAuth2 client-credentials grant. The token endpoint is discovered from
// GET /auth/server unless you pin it.
.credentials(Credentials::new("client-id", &secret))
.credentials(Credentials::new("client-id", &secret).with_token_url(url))
.credentials(Credentials::new("client-id", &secret).with_scopes("read_targets"))

// Or a pre-shared token: a gateway that already authenticated you, or a
// deployment that authenticates with mutual TLS and issues no tokens.
.bearer_token(token)
```

Tokens are cached and refreshed at 90 % of the stated lifetime. `Credentials` redacts the secret in
its `Debug` output.

`auth_server()` bypasses token acquisition, because the endpoint is unauthenticated: it is how a
client learns where to get a token.

`access_token()` returns the current token, and `client_id()` the identity it was minted for. The
MQTT binding uses both: the access token as the broker password, the username for authorization
`[Def §Notifier Constants]`. Taking them from here means the *same* token, so revoking a credential
closes both surfaces. `client_id()` is `None` for a pre-shared bearer token, whose identity this
client never reads.

## Reading

```rust
// One page (`limit` defaults to 50; a VTN may serve fewer).
let events = bl.events().list().await?;
let events = bl.events().list_with(&query).await?;

// Every page, followed to the end.
let all = bl.events().list_all(&query).await?;

// One object. `try_get` turns 404 into None — which is also what a targeted
// object you may not see returns, deliberately.
let event = bl.events().get(&id).await?;
let maybe = bl.events().try_get(&id).await?;
```

`list_all` fetches pages sequentially, following the VTN's `Link: <…>; rel="next"` header
`[CL API-15]`. A link is followed only to the VTN's own origin — the request carries the bearer
token — and only if it moves on. The end of a collection is the absence of a `next` link.

**A short page is not the end.** `limit` defaults to 50, and a VTN caps a larger one rather than
refusing it `[CL API-16]`, so a page of any size may have a successor. Paging by hand with
`list_with` means reading the `Link` header yourself; `list_all`, `get_all_json` and the VEN
runtime's sync do it for you.

### Conditional reads

```rust
let mut etag: Option<String> = None;

loop {
    match ven.events().list_if_changed(&query, etag.as_deref()).await? {
        Some(fresh) => {
            etag = fresh.etag;
            rebuild_timeline(&fresh.value);
        }
        None => { /* 304 — no body crossed the wire */ }
    }
    sleep(interval).await;
}
```

`None` means the VTN answered `304`, so a polling VEN does not re-fetch the whole collection every
cycle. `get_if_changed` does the same for one object. A VTN with caching switched off never answers
`304`, so the code path is the same either way.

## Filters

```rust
use openadr::client::Query;

Query::new()
    .program(&program_id)          // programID=
    .targets(&[gold, silver])      // targets=gold&targets=silver
    .active(true)                  // active=true — drop elapsed events
    .limit(20)
    .skip(40);

Query::new().program_name(&name);       // GET /programs
Query::new().ven_name(&name);           // GET /vens
Query::new().ven(&ven_id).resource_name(&name);   // GET /resources
Query::new().event(&event_id).client_name(&name); // GET /reports
Query::new().watching(ObjectType::Event);         // GET /subscriptions
Query::new().param("x-vendor-flag", "1");         // anything else
```

A VEN does not need `.targets(…)` to see what it has been granted; the VTN decides that from its
grant `[Def §Targeted Objects]`. `.targets(…)` only narrows: naming a target returns **only**
objects carrying it, and untargeted objects are reached by naming none. For a VEN it matches only
targets the VEN can see. See [Object privacy](@/docs/object-privacy.md).

## Errors

```rust
match ven.events().get(&id).await {
    Ok(event) => …,
    Err(ClientError::Api { status, problem }) => {
        eprintln!("{status}: {}", problem.detail.as_deref().unwrap_or("no detail"));
        // problem.instance is the request id — quote it to the VTN's operator.
    }
    Err(ClientError::TokenRefused { status, error }) => …, // the token endpoint said no, and why
    Err(ClientError::Auth(why)) => …,     // the token exchange failed some other way
    Err(ClientError::Transport(e)) => …,  // it never reached the VTN
    Err(e) => …,
}
```

- `ClientError::Api` carries the full `problem` body; a peer that returns something else gets a
  synthetic one.
- `ClientError::TokenRefused` carries the token endpoint's RFC 6749 `authError` body and its status.
  `invalid_client` means a wrong id or secret — reconfigure rather than retry.
- `ClientError::Auth` is a token exchange that failed without such a body.
- `ClientError::Encode` means the request was never sent: the body holds a value JSON cannot carry
  exactly ([numeric precision](@/docs/spec-notes.md#numeric-precision)). Retrying won't help.

## Profile adapters

Deployed profiles bend the schema. Fluvius' NetFlex NL.2.4 sent `reportDescriptor.frequency` as an
ISO duration where the schema says integer, and added a `required` boolean the schema does not
define (NL.2.5 dropped both). Such deviations are handled by an adapter at the edge rather than by
widening the model:

```rust
let client = Client::<VirtualEndNode>::builder(url)?
    .bearer_token(token)
    .adapter(openadr::model::adapt::Fluvius)
    .build()?;
```

An adapter rewrites the JSON before parsing and after serialising. Non-schema values are parked under
a preserved key and restored on the way out, so a round trip is exact; the canonical field falls back
to its schema default.

Adapters apply in the order added on the way out and in reverse on the way in. A client with none
pays nothing.

## Notifications over a WebSocket

A VTN that says `"WEBSOCKET": true` on `GET /notifiers` pushes notifications down a socket the
client opens `[Def §Notifications > WebSocket]`. What arrives is decided by this client's
subscriptions with `mechanism: WEBSOCKET`, so create one first:

```rust
use futures_util::StreamExt;
use openadr::model::{ObjectOperation, ObjectType, Operation, SubscriptionRequest};

let request = SubscriptionRequest::new(
    "ven-7".parse()?,
    vec![ObjectOperation::websocket(
        vec![ObjectType::Event],
        vec![Operation::Create, Operation::Update, Operation::Delete],
    )],
);
ven.subscriptions().create(&request).await?;

let mut notifications = ven.notifications().await?;
while let Some(notification) = notifications.next().await {
    let notification = notification?;   // the webhook body, decoded through the adapters
}
if let Some(close) = notifications.close_frame() {
    // 4009: another connection with this clientID replaced this one — do not reconnect.
    // 1013 (fell behind) or 1000 (maximum age, token expiry): reconnect and re-read over REST.
}
```

The socket is the REST client's own connection, upgraded: same TLS provider, trusted roots, user
agent and token. The client checks `Sec-WebSocket-Accept`, so a proxy replaying another `101` is
refused. It refuses an `http://` base, because the bearer token rides the upgrade, unless the builder
said `allow_insecure_websocket()` (for a VTN on `localhost`). A refused upgrade is
`ClientError::Api`; a broken socket is `ClientError::WebSocket`.

There is no replay: re-read over REST after reconnecting, or let
[`WebSocketPush`](@/docs/ven-runtime.md#push-as-a-hint) do it. Needs
`features = ["client", "websocket"]`.

## A VEN loop

The shape of a VEN, written by hand:

```rust
let mut etag = None;
let mut timeline = Timeline::default();

loop {
    let now = Timestamp::now();
    let query = Query::new().program(&program.id).active(true);

    if let Some(fresh) = client.events().list_if_changed(&query, etag.as_deref()).await? {
        etag = fresh.etag;
        timeline = Timeline::build(
            fresh.value.iter().map(|e| (&e.id, &e.content)),
            &IntervalExpander::at(now),
            now,
            now.checked_add(std::time::Duration::from_hours(48))?,
        );
        for (id, why) in timeline.skipped() {
            eprintln!("skipped event {id}: {why}");
        }
    }

    match timeline.at(now) {
        Some(segment) => apply(&segment.payloads),
        None => release(),
    }

    // Wake when the schedule changes, not on a fixed timer — capped, because the
    // VTN may publish a new event before then.
    let sleep = timeline.next_change(now)
        .and_then(|next| Duration::try_from(next - now).ok())
        .unwrap_or(MAX_SLEEP)
        .min(MAX_SLEEP);
    tokio::time::sleep(sleep).await;
}
```

Run it against the bundled server:

```console
$ cargo run --features vtn --example vtn
$ cargo run --features ven --example ven
```

Idempotent registration, resource reconciliation, report scheduling, `randomizeStart`, a clock-skew
guard and restart-safe state are provided by **[the VEN runtime](@/docs/ven-runtime.md)**, which
`examples/ven` uses. Write the loop by hand only for something the runtime does not do.

## Talking to a VTN this crate does not model

Three escape hatches under the typed collections, for a VTN extension or a tool that wants the VTN's
JSON rather than this crate's model:

```rust
let raw: serde_json::Value = client.get_json("events", &Query::new().active(true)).await?;
let created: serde_json::Value = client.send_json("POST", "programs", Some(&body)).await?;
let polled = client.list_json_if_changed::<Value>("events", &query, etag).await?;
```

All three decode through the same function as the typed methods, so the adapter chain applies,
including on the conditional read.

`client.server_time()` reads the VTN's `Date` header — the protocol's only clock reference, and what
[the VEN runtime](@/docs/ven-runtime.md) checks its own clock against.
