+++
title = "Authentication"
description = "OAuth2 scopes, the VTN's own token endpoint, JWT validation against a JWKS, pre-shared tokens and anonymous mode — and how to choose between them."
weight = 40
+++

Deployments differ: Belgian Fluvius' NetFlex profile authenticates through Microsoft Entra ID with a
certificate credential, Californian price servers are anonymous, and Dutch grid-aware charging uses
Keycloak.

So authentication is a trait. `Authenticator` resolves a credential to a `Principal` — a client id
and a set of scopes — and nothing else in the VTN depends on how.

## Choosing a backend

| | For | Feature |
|---|---|---|
| **[Its own token endpoint](#its-own-token-endpoint)** | A site controller or single-tenant pilot: one binary, no authorization server beside it | `internal-auth` |
| **[An external one](#an-external-authorization-server)** | The common production case: Keycloak, Auth0, Entra, an in-house server | `external-auth` |
| **[Pre-shared tokens](#pre-shared-tokens)** | Development, and a gateway that has already authenticated the caller | `vtn` |
| **[Anonymous](#anonymous)** | A public tariff server | `vtn` |
| **Something else** | mTLS, an internal SSO, a database of API keys | implement the trait |

## Scopes

The specification never labels a token "business logic" or "VEN"; the role follows from the scopes.
This crate treats any of `read_all`, `write_programs` or `write_events` as business logic.

`read_bl` is **not** in that list. It grants only the five collection-wide MQTT topic listings; a
token carrying only it is an ordinary identified client elsewhere, with object privacy in full.

| Scope | Grants |
|---|---|
| `read_all` | Unrestricted read; also the MQTT programme topic endpoints |
| `read_bl` | The collection-wide MQTT topic endpoints, and only those |
| `read_targets` | Reading programmes and events, targeted ones as far as the grant covers them |
| `read_ven_objects` | Reading one's own `ven`, `resource`, `report`, `subscription` objects, and `GET /notifiers` |
| `write_programs`, `write_events` | Business logic |
| `write_reports` | Creating and updating one's own reports — a VEN's; business logic does not hold it |
| `delete_reports` | `DELETE /reports/{id}`: business logic, or a VEN on its own reports `[CL API-05]` |
| `write_subscriptions` | Managing one's own subscriptions |
| `write_vens` | Writing `ven` and `resource` objects |

Unknown scopes are ignored, not rejected, so a shared authorization server works.

Refusals `[CL API-09]`:

| Situation | Response |
|---|---|
| No token | `401`, `WWW-Authenticate: Bearer realm="openadr"` |
| Invalid or expired token | `401`, with `error="invalid_token"` in the challenge |
| Authenticator cannot check (e.g. key set unreachable) | `503`, no challenge |

## Its own token endpoint

`POST /auth/token` is optional in the specification. A VTN that delegates answers `501` and points
at `GET /auth/server`. One built with `internal-auth` runs the client-credentials grant itself.

```console
$ openadr vtn --database ./openadr.sqlite \
      --client bl-1:$BL_SECRET:bl \
      --client ven-1:$VEN_SECRET:ven \
      --token-key $SIGNING_KEY \
      --token-ttl 3600
```

```rust
use openadr::vtn::auth::{InternalAuth, Scope, Scopes};

let auth = InternalAuth::builder("https://vtn.example.com/openadr3/1.1.0/auth/token")
    .client("bl-1", &bl_secret, Scopes::new(Scope::BUSINESS_LOGIC))?
    .client_hashed("ven-1", &stored_argon2_hash, Scopes::new(Scope::VEN))
    .signing_key(signing_key)? // at least 32 bytes
    .ttl(std::time::Duration::from_secs(3600))
    .build();
```

- **Secrets are stored Argon2id-hashed**, as PHC strings. `InternalAuth::hash_secret` produces one;
  `client_hashed` takes it.
- **An unknown `client_id` costs the same as a known one.** Verification runs against a fixed decoy
  hash when no client matches, so response time does not enumerate clients. Because an
  unauthenticated request pays a full Argon2id verification, the work runs on a blocking thread
  behind a bound — `max_concurrent_verifications`, defaulting to the machine's parallelism capped at
  eight — and a caller beyond it queues and eventually gets a `503`. See
  [the security model](@/docs/security.md).
- **A client may ask for fewer scopes than it holds, never more.** Requesting only scopes it does
  not hold is `invalid_scope`, not a token with an empty grant.
- **Tokens are signed JWTs**, so several VTN instances sharing `--token-key` accept each other's
  tokens with no shared session store.

`--token-key` must be at least 32 bytes (RFC 7518 §3.2). Without it each process generates a random key, so a restart invalidates outstanding
tokens and clients fetch new ones. The binary warns.

Errors are RFC 6749 bodies with a `400`, except a `503`, which means the VTN could not attempt the
check:

```json
{ "error": "invalid_client", "error_description": "unknown client, or the secret does not match" }
```

`invalid_client` is a `400` too: §5.2 requires `401` only when the client authenticated through the
`Authorization` header, and here the credentials are in the body, matching the OpenAPI document's
`badRequestOAuth`.

### Keep the secret out of the process table

```console
$ HASH=$(openadr hash-secret "$SECRET")          # or: openadr hash-secret -   (reads stdin)
$ openadr vtn --client-hashed "bl-1:$HASH:bl"
```

`--client id:secret:role` exposes the plaintext in the process table and shell history.
`--client-hashed` takes the Argon2id PHC string instead, which is safe to store because it cannot be
used as the secret.

Both flags are repeatable and can be mixed. Prefer the hashed one anywhere but development.

## An external authorization server

```console
$ openadr vtn --database postgres://… \
      --jwks-url https://sso.example.com/realms/openadr/protocol/openid-connect/certs \
      --token-url https://sso.example.com/realms/openadr/protocol/openid-connect/token \
      --issuer   https://sso.example.com/realms/openadr \
      --audience openadr-vtn
```

```rust
use openadr::vtn::auth::{JwtAuthenticator, JwtConfig};

let auth = JwtAuthenticator::new(
    JwtConfig::new(jwks_url, token_url)
        .with_issuer("https://sso.example.com/realms/openadr")
        .with_audiences(["openadr-vtn"])
        .with_client_id_claims(["azp", "client_id", "sub"]),
)?;
```

Validation rules:

- **The algorithm comes from the key, never from the token.** This prevents the `alg: HS256`
  confusion attack against a JWKS of RSA public keys. The accepted algorithm is derived from the
  JWK's `alg`, or from its key material when it has none. A symmetric key published in a JWKS is
  refused outright.
- **Encryption keys are not used for verification.** A key stating `use: "enc"`, or a `key_ops`
  without `verify`, is skipped (RFC 7517 §4.2, §4.3). A key stating neither is accepted, because
  most authorization servers publish a signing-only set without saying so.
- **`nbf` is checked**: a token valid from tomorrow is refused today. Clock-skew leeway still
  applies.
- **Rotation is a cache miss, not a timer.** An unknown `kid` refetches the key set, rate-limited so
  tokens naming random key ids cannot turn the VTN into a load generator against your authorization
  server. The cache also expires, which bounds how long a *withdrawn* key keeps working.
  - Revocation runs from the last *successful* fetch; the rate limit from the last **attempt**, so
    the limit holds while the authorization server is down.
  - While the key set cannot be refreshed, a token whose key the VTN holds is accepted; one whose
    key it does not hold is a `503`, not a `401`, because the VTN cannot tell whether it is good.
- **`clientID` is a configurable claim.** Keycloak puts it in `azp`, many servers in `client_id`,
  some only in `sub`; the specification says the VTN discovers it "by means not specified here".
  The default order is `azp`, `client_id`, `sub`. A token with no recognisable client identity
  yields a principal with none, which owns nothing.

Scopes are read from `scope` (a space-separated string) or `scp` (an array).

> **Configure an audience.** Without one, any token that server issued for any application is
> accepted here. The binary warns.

`--audience` makes the claim **required**: a token carrying no `aud` is refused. Keycloak puts no
`aud` on a `client_credentials` token until you add an audience mapper (*Clients → your client →
Client scopes → dedicated → Add mapper → Audience*); without it, `--audience` refuses every token.

Tests mint real tokens with a real key against a real JWKS — a forged signature, the wrong issuer,
the wrong audience, *no* issuer, *no* audience, a missing `exp`, an `nbf` in the future, an
encryption key, a symmetric key, and twenty-five unknown key ids producing one fetch — and one test
runs end to end against a real Keycloak.

## Pre-shared tokens

```console
$ openadr vtn --bl-token $BL --ven-token $VEN
```

A fixed table, compared in constant time; not an OAuth2 grant. Use it for:

- **Development.** No authorization server to stand up.
- **A gateway that already authenticated the caller** — e.g. a TLS-terminating proxy that maps a
  client certificate to a token, for a deployment using mutual TLS rather than OAuth2.

## Anonymous

```console
$ openadr vtn --anonymous --database ./tariffs.sqlite
```

The specification permits a VTN that publishes only public information to serve unauthenticated
readers; `GET /auth/server` must still exist.

**It is read-only by construction.** An anonymous principal holds no scopes, and every write
requires one; there is no flag that enables anonymous writes.

Anonymous readers see no targeted object, because an empty grant covers no target, so a public VTN
can carry private events beside public tariffs.

## Writing your own

```rust
use async_trait::async_trait;
use openadr::vtn::auth::{AuthError, Authenticator, Principal, Scope, Scopes};

#[derive(Debug)]
struct MyAuth { /* … */ }

#[async_trait]
impl Authenticator for MyAuth {
    async fn authenticate(&self, bearer: Option<&str>) -> Result<Principal, AuthError> {
        let token = bearer.ok_or(AuthError::Missing)?;
        let record = self.lookup(token).await.ok_or(AuthError::Invalid)?;
        Ok(Principal {
            client_id: Some(record.client_id),
            scopes: Scopes::new(Scope::VEN),
            // When the credential ends, if it does. A WebSocket opened with it closes then.
            expires_at: Some(record.expires_at),
        })
    }

    fn token_url(&self) -> String {
        "https://sso.example.com/token".into()
    }
}
```

For a working `/auth/token`, implement the optional `issues_tokens` and `issue_token`. The defaults
answer `501`, which is correct for a delegating VTN.

Object privacy, ownership and scope checks work from the `Principal` alone.

## What the VTN does with the identity

The `clientID` is the key of the privacy model. It is **stamped from the token** onto every
VEN-created object and matched on read; a VEN's request body can never set it. A VEN that sends a
`clientID` — or a `venID` on a resource — is refused with `403` `[CL API-02]`.

See [Object privacy](@/docs/object-privacy.md).
