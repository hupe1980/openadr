# Deploying a VTN and its broker

Run a local VTN and EMQX broker with Docker Compose.

```console
$ docker compose -f deploy/compose.yaml up --build
```

This starts a VTN on `localhost:3000` with SQLite storage, and EMQX on `localhost:1883` using the
VTN for authentication and authorization.

| File | |
|---|---|
| `emqx.conf` | EMQX 5, HTTP authentication and authorization pointed at the VTN |
| `mosquitto.conf` | Mosquitto with `mosquitto-go-auth`, pointed at the VTN the same way |
| `Dockerfile` | the VTN as one binary in a distroless image |
| `compose.yaml` | both, wired together — a demonstration, not a production template |

## The image on its own

```console
$ docker run --rm -p 127.0.0.1:3000:3000 ghcr.io/hupe1980/openadr \
      dev --listen 0.0.0.0:3000 --ephemeral
```

`dev` prints its credentials and the inspector link. Binding `0.0.0.0` inside the container needs
`--ephemeral`; publishing on `127.0.0.1` keeps the port local.

A VTN with known clients, for an interoperability harness:

```console
$ docker run --rm -p 127.0.0.1:3000:3000 ghcr.io/hupe1980/openadr vtn --listen 0.0.0.0:3000 --ephemeral \
      --client bl-1:bl-secret:bl --client ven-1:ven-secret:ven --client ven-2:ven2-secret:ven \
      --webhook-key a-shared-secret
$ openadr conformance --url http://localhost:3000/openadr3/1.1.0 \
      --bl-client bl-1:bl-secret --ven-client ven-1:ven-secret --ven2-client ven-2:ven2-secret
```

## What the broker asks the VTN, and why it has to

The broker must refuse one VEN a subscription to another's topics. The specification requires the
VTN to arrange that without saying how `[Def §Security > MQTT]`; only the VTN knows which VEN a
`clientID` belongs to.

Every call carries the VTN's `--mqtt-callback-secret`, as a `Bearer` token from EMQX and as an HTTP
Basic password from Mosquitto. Without that option the callbacks are not served at all. Replace the
demonstration secret in both files with your own: `openssl rand -hex 32`.

EMQX and Mosquitto read a refusal differently, so each has its own pair of paths:

| | Paths | Allowed | Refused |
|---|---|---|---|
| EMQX | `/internal/mqtt/{auth,acl}` | `200 {"result":"allow"}` | `200 {"result":"deny"}` |
| Mosquitto | `/internal/mosquitto/{auth,acl}` | `200` | `403` |

A refusal never says why; the VTN logs the reason.

**Authentication** — `auth`. The OpenADR access token is the MQTT *password*
`[Def §Notifier Constants]`, and the *username* must be the caller's own `clientID`. It uses the same
authenticator as the REST API, so a revoked credential stops working on both at once.

**Authorization** — `acl`. The broker sends a username and a topic, no token. Business logic's
clients, named with `--mqtt-bl-client`, read every topic under the prefix; a VEN reads
`…/vens/{venID}/…` if that VEN's `clientID` is its username.

The callbacks are not part of the OpenADR API, so they are mounted at the root and never under the
base path. Expose them to the broker only.

## The VTN is a client of its own broker

The broker authenticates *everyone* through the VTN, including the VTN's own publisher. Without
these two flags the publisher reconnects indefinitely against `NotAuthorized`:

```
--mqtt-username=business-logic --mqtt-password=$BL_TOKEN   # a credential the callback accepts
--mqtt-publisher-client=business-logic                     # the one identity /acl lets publish
```

`acl` refuses every publish except from `--mqtt-publisher-client`, and that client
may publish only under this VTN's `--mqtt-topic-prefix`, so it cannot reach another deployment's
topics on a shared broker.

If your broker authenticates the VTN another way (its own user database, or mutual TLS), omit that
flag and all publishes are refused.

## Test broker authorization

```console
$ cargo test --all-features --test broker -- --ignored --nocapture
```

The tests run both configurations against the real brokers and check private delivery, cross-VEN
subscription denial, publish denial and rejection of invalid credentials. Keep
`authorization.no_match = deny` in `emqx.conf`, so that a request is denied also when the VTN is
unreachable.

## Not a production template

Pre-shared tokens, no TLS, storage in a volume. For a real deployment: `--client-hashed` or an
external authorization server, `--tls-cert`/`--tls-key` (no reverse proxy is
required), `mqtts://` with certificates the broker trusts, PostgreSQL, and
`/internal/*` reachable only from the broker.
