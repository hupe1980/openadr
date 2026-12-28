+++
title = "Finding a local VTN"
description = "mDNS/DNS-SD discovery: a VTN on a customer site advertises _openadr3._tcp, and a VEN on the same network finds it without being told a URL."
weight = 75

[extra]
seo_title = "Find a local OpenADR 3 VTN with mDNS"
+++

```console
$ cargo add openadr --features vtn,mdns     # to advertise
$ cargo add openadr --features ven,mdns     # to find one
```

A VEN inside a customer site — a heat pump, a charge point, a battery — **should** be able to find
a VTN on the same network without being given a URL, and a VTN meant for that site **should**
advertise itself `[Def §Discovery and Configuration of Local VTNs]`. Combined with
[SQLite](@/docs/storage.md), this gives a single-binary site deployment.

```console
$ openadr vtn --database ./vtn.db --mdns --mdns-name site-gateway \
      --mdns-program local-tariff --client ven-1:secret:ven
# add --tls-cert/--tls-key and the record advertises https://, which is what the
# specification's own worked example writes

# on any other machine on the network
$ openadr discover
http://site-gateway.local:3000/openadr3/1.1.0
  instance      site-gateway
  version       1.1.0
  requires auth yes
  programmes    local-tariff
  openapi       http://site-gateway.local:3000/openadr3/1.1.0/openapi.json
```

`--json` gives the same thing machine-readably. Nothing found is **not** an error.

## What is advertised

The service type is `_openadr3._tcp`. The TXT record carries the specification's six keys:

| Key | Value |
|---|---|
| `version` | the OpenADR release served, e.g. `1.1.0` |
| `base_path` | the prefix before the endpoints, e.g. `openadr3/1.1.0` |
| `local_url` | `http(s)://{hostname}.local:{port}/{base_path}` |
| `program_names` | comma-separated `programName`s a local VEN should follow |
| `requires_auth` | `True` or `False` |
| `openapi_url` | where the OpenAPI document is, when the VTN serves one — for `openadr vtn`, `{local_url}/openapi.json`, which it does |

`local_url` names the **`.local` hostname, not an address**: a DHCP lease changes and a name does
not, and the specification says a VEN should prefer the name.

`openapi_url` is *omitted* rather than empty when there is none. It is derived from `local_url`, so
scheme, host, port and base path always match, and it points at a document the VTN serves.

```console
$ openadr discover --json | jq -r '.[0].openapiUrl'
https://site-gateway.local:3000/openadr3/1.1.0/openapi.json
```

## Reading somebody else's record is more forgiving than writing one

Writing is exact; reading tolerates other implementations:

- keys are matched case-insensitively;
- a missing `base_path` is derived from `local_url` rather than from this crate's default — which
  that peer may not serve;
- an absent `requires_auth` reads as **yes**, so the VEN asks for a credential rather than
  collecting `401`s;
- a record with no `local_url` is skipped without abandoning the browse, so one malformed
  advertisement does not hide the others.

## `discover` returns everything

Not the first answer, and not a "best" one: which local VTN to enrol with is a decision about the
site. `local_url()` is the URL the VTN advertised.

**The answers are not authenticated.** Anything on the network can advertise a VTN. Use `https`, and
enrol only with a VTN whose certificate you trust.

```rust
use openadr::discovery::discover;
use std::time::Duration;

for vtn in discover(Duration::from_secs(3)).await? {
    println!("{} — auth: {}", vtn.local_url(), vtn.requires_auth);
}
```

## The record is a value; the socket is a detail

`openadr::discovery::VtnService` is always compiled and has no network in it. It renders and
parses the TXT record, and every rule on this page lives there. The `mdns` feature adds only the
responder and the browser.

The TXT spellings are pinned by a unit test against the specification's worked example. A
responder-to-browser round trip alone would not catch a misspelling, since both ends share the same
constants.

## Withdrawal

The advertisement is withdrawn when the `Advertisement` handle is dropped; `openadr vtn` holds it
for as long as it serves. Without unregistering, an mDNS record would outlive the process for its
TTL.

## What it does not change

Discovery happens **before** any OpenADR communication and changes nothing about the protocol. A VEN
given a URL does not need it. Enrollment — the `clientID` and `clientSecret` — remains out of band
`[Def §VEN Enrollment]`.
