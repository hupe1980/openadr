+++
title = "Security model"
description = "The threat model behind an OpenADR 3 VTN: what a VEN cannot do, how secrets are held, and the webhook and MQTT attack surfaces."
weight = 55

[extra]
seo_title = "OpenADR 3 VTN security model"
+++

An OpenADR VTN dispatches load. The worst outcomes are *an attacker curtails a fleet* and *one
participant learns another's dispatch schedule*. This page covers what the implementation does about
each, and what it leaves to you.

## What a VEN structurally cannot do

- **A VEN cannot grant itself a target.** A `ven` or `resource` body from a VEN that names non-empty
  `targets` is refused with `403` `[CL API-02]`, and a VEN updating its own `ven` object keeps the
  targets business logic granted. Otherwise a VEN could read any event aimed at anyone.
- **A VEN cannot claim someone else's identity.** `clientID` — and on a resource, `venID` — is
  written by the VTN from the credential. A VEN that sends either is refused with `403` rather than
  having it silently overwritten.
- **The typed client makes the same split a compile error.** `Client<VirtualEndNode>` has no
  `events().create()`.

## Object privacy is the confidentiality boundary

The full target list on an event is commercially sensitive: it is a competitor's dispatch schedule.
One `Access` value decides visibility for REST reads, webhook delivery *and* MQTT topic routing, so
the three cannot disagree, and it reaches the database as a `WHERE` clause.

A hidden object answers **`404`, never `403`** — a `403` confirms the object exists.

See [Object privacy](@/docs/object-privacy.md) for the whole mechanism; read it before a pilot.

## Authentication

Three backends: the VTN's own OAuth2 client-credentials grant, JWT validation against an external
JWKS, or a pre-shared token behind a gateway. See [Authentication](@/docs/authentication.md).

The JWKS path refuses five common JWT mistakes:

- the algorithm comes from the **key**, never the token;
- a symmetric key in a published key set is refused;
- a key marked for *encryption* is not used to verify signatures;
- `nbf` is validated;
- a configured `aud` or `iss` is **required**, not merely matched — common JWT libraries let an
  audience-*less* token pass an audience check. See
  [Authentication](@/docs/authentication.md#an-external-authorization-server).

Key rotation is handled on a cache miss, rate limited so a stream of nonsense tokens cannot be aimed
at it.

**Secrets.** Client secrets are stored Argon2id-hashed, and an unknown `client_id` costs the same
verification as a known one so response time does not enumerate clients. Use `openadr hash-secret`
and `--client-hashed` rather than `--client`, which puts a plaintext secret in the process table.

An unauthenticated request to `/auth/token` therefore always pays a full Argon2id verification —
19 MiB and tens of milliseconds. Verification runs on a blocking thread behind a semaphore whose
permit count is the memory ceiling (the machine's parallelism, capped at eight;
`max_concurrent_verifications` changes it). Beyond it a caller queues until the request timeout and
gets a `503`, meaning the VTN could not check, not that the secret was wrong. This keeps token
requests from occupying the worker threads that deliver dispatch instructions.

**Anonymous mode is read-only by construction**: an anonymous principal holds no scopes and every
write requires one.

## Webhooks: the threat model is the VTN itself

A subscriber names a URL, and the VTN then makes requests to it from inside your network —
server-side request forgery by design. The defences:

- **The echo challenge runs before the subscription exists**, so one aimed at a third party is never
  created.
- **HTTPS only, public addresses only.** Loopback, RFC 1918, link-local, carrier-grade NAT,
  multicast, reserved, IPv6 unique-local, IPv4-mapped IPv6, NAT64 and `localhost` are refused — at
  subscription time and again before every delivery.
- **Name resolution is checked inside the HTTP client's own resolver**, so the address inspected is
  the address connected to (no DNS rebinding). A name with both a public and a private address is
  refused.
- **Redirects are not followed.**
- **Payloads are signed over an instant as well as a body** — `v1.<unix seconds>.<body>`, HMAC-SHA256,
  with the instant in `X-OpenADR-Timestamp` — so a receiver can reject forged and *replayed*
  notifications. The verifier ships as `openadr::webhook` behind the `webhook-signature` feature,
  without the server. See [Notifications](@/docs/notifications.md#verifying-a-delivery).

## MQTT: the broker enforces half of it

Per-VEN topics separate the *messages*, not the *subscribers*: a broker with no access control hands
any connected client any topic it names.

The VTN answers the authorization callbacks of EMQX and Mosquitto, to a broker that presents
`--mqtt-callback-secret`:

- Authentication is the OpenADR token as the MQTT password, checked by the same authenticator as the
  REST API.
- Authorization is derived from the topic, so a VEN can only subscribe to a topic it could have
  discovered.
- Publishing is refused for every client except the VTN. When uploads are on, a VEN may publish on
  its own upload topic, and only the VTN may subscribe to any of them. An MQTT message carries no
  identity, so that ACL rule is the *whole* identity check for an uploaded report.

> **Set the secret and point your broker at the callbacks.** Without them the topic layout is a
> convention rather than a boundary. [Notifications](@/docs/notifications.md#the-broker-s-half) has
> the paths for each broker.

## WebSocket: the token rides the upgrade

A WebSocket client sends its bearer token on the upgrade `GET`, so `[Def §Security > WebSocket]`
asks for `wss`, and this VTN enforces it: an upgrade that did not arrive over the VTN's own TLS
listener is a `400`. The listener marks each request it decrypted; a client-written
`X-Forwarded-Proto` is never consulted. Behind a TLS-terminating proxy, pass
`--websocket-without-tls`.

Every connection closes at the policy's maximum age (an hour by default) or when its token's `exp`
passes, whichever is sooner, so revoking a token revokes the socket. A connection is registered under
the token's `clientID`, never anything the client sends, and receives only that client's `WEBSOCKET`
subscriptions, target-hidden like a webhook body.

## Transport security

`--tls-cert` and `--tls-key` serve the API over TLS 1.2+ with ALPN offering h2 and http/1.1, with no
reverse proxy needed. The certificate is validated before the port opens. Key exchange prefers the
post-quantum hybrid X25519MLKEM768 on every connection, including PostgreSQL; `openadr version`
names it, and [the TLS provider](@/docs/client.md#tls-provider) can be your own.

`--tls-client-ca` refuses any connection whose client certificate that CA did not issue, during the
handshake. It is a **network gate, not an identity**: who the caller *is* stays with the credential.
The peer's chain reaches your application as a `PeerCertificates` request extension in DER; parsing
a subject is up to you.

A mutual-TLS deployment combines the two: client certificates at the edge, a pre-shared token behind
it, no OAuth2.

```console
$ openadr vtn \
      --tls-cert /etc/openadr/fullchain.pem \
      --tls-key /etc/openadr/privkey.pem \
      --tls-client-ca /etc/openadr/clients-ca.pem \
      --database /var/lib/openadr/openadr.sqlite \
      --bl-token "$BL_TOKEN"
```

With TLS on, `GET /auth/server` and the mDNS record advertise `https://` rather than `http://`.

## Credentials the VTN holds for somebody else

A subscription's `bearerToken` is the credential the **subscriber** wants presented when the VTN
calls their endpoint. The plaintext has to come back, so it is encrypted rather than hashed:

```console
$ export OPENADR_VTN_STORAGE_KEY=$(openssl rand -hex 32)   # keep it
$ openadr vtn --database ./openadr.sqlite
```

The key is 32 bytes, hex or base64. The token is sealed with AES-256-GCM and a per-value nonce in
**both** places it reaches disk: the subscription row and the notification queue. A sealed value opens
only in the row it was written to. Without a key it is stored as given, and the binary warns at
start-up. No notification carries it, on any transport.

| | |
|---|---|
| **Turning it on later** | Safe, no migration. Existing rows are sealed at start-up. |
| **Changing the key** | Start with `--storage-key NEW --storage-key OLD`. The first seals, all of them open, and every row is sealed again at start-up; the next start needs only the new one. |
| **Changing it with several instances** | Restart all of them three times: with `OLD NEW`, then `NEW OLD`, then `NEW`. Each can then always read what the others write. |
| **Turning it off later** | Refused. A sealed row with no key is an error, never a pass-through. |
| **Losing the key** | The subscriptions survive; their tokens do not. Re-create them. |
| **In-memory storage** | Seals nothing — there is nothing at rest. |

This does not replace full-disk encryption: disk encryption protects a stolen disk; this protects a
backup, a read replica, and a support dump.

## Caching is a confidentiality question here

Object privacy makes a response depend on the *reader*, so every read carries
`Cache-Control: private, no-cache` and `Vary: Authorization`, and every `POST /auth/token` response
`Cache-Control: no-store` (RFC 6749 §5.1). `no-cache` means "revalidate", so the `ETag` still saves
the poll.

## Malformed input

Every byte a peer sends is read by safe Rust (`#![forbid(unsafe_code)]`) into types that refuse what
the specification forbids. Four fuzz targets cover messages, event expansion, MQTT packets and
webhook verification on every change; a panic, a hang or a value changed by a round trip fails CI.
See [Status](@/docs/status.md#generated-messages-and-fuzzing).

## Denial of service

- A request body limit (8 MB by default) and a request timeout answering `504`.
- Interval expansion refuses before allocating, and a repeating event's relevant repetitions are
  found by arithmetic rather than by walking the sequence.
- A client may hold 100 subscriptions with 1,000 undelivered notifications each, and gets a bounded
  share of the deliveries in flight, so its slow endpoint delays only itself.
- Each WebSocket gets a bounded queue (64 frames). A client that stops reading is closed with `1013`,
  and one `clientID` holds one connection: a second replaces the first.

Rate limiting is not implemented; the specification's security chapter assigns it to an API gateway.

## Left to the deployment

- **Certificate issuance and renewal.** The listener reads PEM files; ACME is not built in.
- **Mapping a client certificate to a `clientID`.** The connection gate exists; the identity half
  needs an X.509 parser and is yours.
- **Rate limiting.**
- **Broker ACLs** must be pointed at the callback endpoints; the VTN answers them but cannot install
  them.
- **A key-management service.** `--storage-key` takes the key; its source and access are yours.
- **Certification.** Nothing here has been through the Alliance test tool.
  [Status](@/docs/status.md) is the full list.

## Reporting a vulnerability

Report privately through
[GitHub security advisories](https://github.com/hupe1980/openadr/security/advisories/new), not a
public issue. Reports about object privacy or the notification outbox are the most valuable, because
both fail silently.
