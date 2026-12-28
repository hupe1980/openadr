+++
title = "The client"
description = "A typed OpenADR 3 client whose role is a type parameter: token handling, conditional reads, pagination and profile adapters."
weight = 90

[extra]
seo_title = "OpenADR 3 client for Rust"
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

## TLS provider

Every TLS connection — HTTP, WebSocket, MQTT, the VTN listener, PostgreSQL — runs on aws-lc-rs and
offers the post-quantum hybrid X25519MLKEM768 first, falling back to X25519 for a peer without it.
Nothing to configure; `openadr version` prints what a handshake offers.

A provider your application installs at startup wins and is never replaced. Turn off default
features so the crate installs none of its own:

```toml
[dependencies]
openadr = { version = "0.16", default-features = false, features = ["ven"] }
rustls = { version = "0.23", default-features = false, features = ["std", "aws_lc_rs"] }
```

```rust
rustls::crypto::CryptoProvider {
    kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768], // post-quantum only
    ..rustls::crypto::aws_lc_rs::default_provider()
}
.install_default()
.expect("installed once, before any TLS role");
```

Without a provider, building a client fails with `MissingCryptoProvider` before any connection. ring
is not a dependency; `cargo tree -i ring` in your application shows whether something else brings it.

For a VTN with a private CA, call `.trust_root_pem(ca_pem)?` on the builder: the CA is added to the
platform roots and the hostname is still verified. The MQTT connections of [the VEN
runtime](@/docs/ven-runtime.md#push-as-a-hint) trust the same roots.

## The role is a type parameter

```rust,compile_fail
let ven = Client::<VirtualEndNode>::builder(url)?.build()?;
ven.events().create(&request);   // ← does not compile
```

`Client<VirtualEndNode>` has no `events().create()`. The specification's scope model is enforced by
the compiler rather than by a `403` at runtime.

| | `BusinessLogic` | `VirtualEndNode` |
|---|---|---|
| `programs()`, `events()` | read, create, update, delete | read only |
| `reports()` | read, **delete** | read, create, update, delete |
| `subscriptions()` | read, create, update, delete | read, create, update, delete |
| `vens()`, `resources()` | read, create, update, delete | read, create, update, delete |

Business logic deletes reports through the `delete_reports` scope `[CL API-05]`; only VENs create
them.

## Credentials

```rust
// The OAuth2 client-credentials grant.
let credentials = Credentials::new("client-id", &secret);
let bl = Client::<BusinessLogic>::builder(url)?.credentials(credentials).build()?;
```

The token endpoint is the one `GET /auth/server` names; `with_token_url` pins another, and
`with_scopes` asks for particular scopes.

```rust
// Or a pre-shared token: a gateway that already authenticated you, or a
// deployment that authenticates with mutual TLS and issues no tokens.
let bl = Client::<BusinessLogic>::builder(url)?.bearer_token(token).build()?;
```

Tokens are cached and refreshed at 90 % of the stated lifetime. Requests that need one at the same time
share one token request. A token the VTN refuses with `401`, because it was revoked or the VTN's key
changed, is replaced and the request sent once more. `Credentials` redacts the secret in its `Debug`
output.

**A credential goes only where you sent it.** The client follows no redirects and refuses a path or a
`next` link to another origin. If an `https` VTN names an `http` token server, it refuses to send the
secret there; `with_token_url` overrides that.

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
`[CL API-15]`. The end of a collection is the absence of a `next` link. The answer is the whole
collection or an error: an unreadable link, one to another origin, a ring, more than 10,000 pages or
a body over 64 MiB fails the call.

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

Query::new().program_name(&program_name); // GET /programs
Query::new().ven_name(&ven_name);       // GET /vens
Query::new().ven(&ven_id).resource_name(&resource_name); // GET /resources
Query::new().event(&event_id).client_name(&client_name); // GET /reports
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
    Ok(event) => apply(&event),
    Err(ClientError::Api { status, problem, .. }) => {
        eprintln!("{status}: {}", problem.detail.as_deref().unwrap_or("no detail"));
        // problem.instance is the request id — quote it to the VTN's operator.
    }
    // The token endpoint said no, and why.
    Err(ClientError::TokenRefused { status, error }) => eprintln!("{status}: {error:?}"),
    Err(ClientError::Transport(e)) => eprintln!("the VTN did not answer: {e}"),
    Err(e) => eprintln!("{e}"),
}
```

- `error.is_retriable()` says whether waiting may help: the VTN was unreachable, overloaded or failing.
  `error.retry_after()` is the time it asked for.
- `ClientError::Api` carries the full `problem` body; a peer that returns something else gets a
  synthetic one.
- `ClientError::TokenRefused` carries the token endpoint's RFC 6749 `authError` body and its status.
  `invalid_client` means a wrong id or secret — reconfigure rather than retry.
- `ClientError::Auth` is a token exchange that failed without such a body.
- `ClientError::Encode` means the request was never sent: the body holds a value JSON cannot carry
  exactly ([numeric precision](@/docs/spec-notes.md#numeric-precision)), or an instant with a
  fraction of a second (`floor_second()` it). Retrying won't help.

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

A connection that has been silent for 45 seconds is pinged, and ends with an error if nothing comes back
in another 45.

There is no replay: re-read over REST after reconnecting, or let
[`WebSocketPush`](@/docs/ven-runtime.md#push-as-a-hint) do it. Needs
`features = ["client", "websocket"]`.

## A VEN loop

A VEN that polls, follows a schedule, files reports and survives an outage is
**[the VEN runtime](@/docs/ven-runtime.md)**: one call, `run`. Write a loop on this client only for
something the runtime does not do; `list_if_changed` and [the timeline](@/docs/domain-core.md) are the
parts to start from.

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
