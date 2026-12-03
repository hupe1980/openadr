+++
title = "The command line"
description = "One binary: run a VTN, and talk to one. Reading, writing and watching any OpenADR 3 VTN from a shell, with output that pipes into jq."
weight = 25
+++

```console
$ brew install hupe1980/tap/openadr
```

One binary. `openadr vtn` and `openadr dev` run a Virtual Top Node; `openadr get`, `post`, `put`,
`delete`, `watch` and `trigger` talk to any VTN. The client commands are built on the crate's own
client library.

## A development VTN

```console
$ openadr dev
$ source .openadr-dev.env
```

`openadr vtn` with presets: loopback, two generated clients (`bl-1`, `ven-1`), a per-run token key,
the inspector at `/_inspect`, and seeded data — a 24-hour price curve rolled forward every quarter
hour, a capacity event two minutes out, and one for `feeder-7` the VEN cannot see. The credentials
are printed and written to `.openadr-dev.env` (mode `0600`). `--database` makes it durable;
`--env-file` moves the file. Other server flags pass through to the VTN; the dev command supplies the
clients and static tokens itself. A non-loopback `--listen` needs `--ephemeral`, because the
credentials are on screen.

```console
$ openadr trigger event      # a 5 kW capacity limit, one minute out, for 30 minutes
$ openadr trigger cancel     # delete the most recent triggered event
$ openadr trigger report     # the VEN files a usage report against the price curve
```

## Connecting

Flags, or the environment. With client credentials set, the commands do the OAuth2 grant themselves:

```console
$ export OPENADR_URL=http://localhost:3000/openadr3/1.1.0
$ export OPENADR_CLIENT_ID=bl-1 OPENADR_CLIENT_SECRET=$SECRET
```

| | |
|---|---|
| `--url`, `OPENADR_URL` | the base URL, including the base path |
| `--token`, `OPENADR_TOKEN` | a pre-shared bearer token |
| `--client-id` / `--client-secret`, `OPENADR_CLIENT_ID` / `OPENADR_CLIENT_SECRET` | OAuth2 client credentials, exchanged at the token endpoint the VTN advertises |
| `OPENADR_VEN_CLIENT_ID` / `OPENADR_VEN_CLIENT_SECRET` | the VEN, for `conformance` and `trigger report` |

With none of them the request goes out unauthenticated, as a public tariff server expects.

## Reading

```console
$ openadr get programs
$ openadr get programs prg-00000001
$ openadr get events --program prg-00000001 --active
$ openadr get events --targets group1,group2
$ openadr get reports --event evt-00000004 --client-name cpo-a
$ openadr get vens --name charge-point-42
$ openadr get resources --ven ven-00000001 --all
$ openadr get notifiers
```

The filters are the specification's query parameters under shorter names. `--name` resolves to
`programName`, `venName` or `resourceName` depending on the collection.

`--skip` and `--limit` fetch one page (`limit` defaults to 50; a VTN caps a larger one rather than
refusing it). `--all` follows the VTN's `Link: rel="next"` header to the end, same origin only,
fetching pages in sequence.

Output is the VTN's JSON, **unaltered**. It pipes into `jq`, and comparing two implementations is a
`diff`:

```console
$ openadr get events --url $MINE   > mine.json
$ openadr get events --url $THEIRS > theirs.json
$ diff <(jq -S . mine.json) <(jq -S . theirs.json)
```

## Writing

```console
$ openadr post programs --data '{"programName":"grid-aware-charging"}'
$ openadr post events --file event.json
$ cat event.json | openadr post events --file -
$ openadr put events evt-00000004 --file amended.json
$ openadr delete events evt-00000004
```

Errors show the VTN's `problem` body, rendered for a human, with the request id that also appears in
the server log:

```console
$ openadr get programs prg-nope
error: 404 Not Found: PROGRAM prg-nope not found (request 5b82306a-c47b-4f22-adb0-07a01ed38206)
```

## Watching

```console
$ openadr watch events --targets group1 --interval 10
watching events every 10s; ^C to stop
```

A conditional poll that prints **only when something changes**. It holds the `ETag`, so a cycle
that finds nothing new costs a `304` with no body. A transient failure is reported and the watch
continues, so it survives a VTN restart.

## Measuring a VTN

```console
$ openadr conformance --url http://localhost:3000/openadr3/1.1.0 \
      --bl-token $BL --ven-token $VEN --ven-client-id ven-1 --report report.html
```

62 black-box checks against any VTN, each citing the sentence of the specification it tests. With
the environment above it needs no flags. `--report` writes a page to share, `--badge` a shields.io
badge, `--json` a matrix row; `--strict` makes any failure non-zero. Exit `2` means nothing required
could be attempted. It **writes** — see **[measuring a VTN](@/docs/conformance.md)**.

## Finding a local VTN

```console
$ openadr discover
http://site-gateway.local:3000/openadr3/1.1.0
  instance      site-gateway
  version       1.1.0
  requires auth yes
  programmes    local-tariff
  openapi       http://site-gateway.local:3000/openadr3/1.1.0/openapi.json
```

Browses the local network for VTNs advertising `_openadr3._tcp` and prints every one that answered;
choosing one is left to you. Options: `--timeout <SECONDS>` and `--json`. Nothing found is not an
error. See
**[finding a local VTN](@/docs/discovery.md)**; `openadr vtn --mdns` is the other end.

## Explaining an error

```console
$ openadr get events nope-0000000
error: 404 Not Found: EVENT nope-0000000 not found (request b8e3…)
  → openadr explain not-found

$ openadr explain not-found
$ openadr explain ven-cannot-change-a-foreign-ven
```

Every error that carries one of this VTN's [problem types](@/docs/problems.md) ends with the command
that explains it. `explain` also takes a conformance check id, a full `type` URI, or nothing (the
list). The text is compiled in, so it works offline.

## Hashing a client secret

```console
$ openadr vtn --client-hashed "bl-1:$(openadr hash-secret "$SECRET"):bl"
```

`--client id:secret:role` puts a plaintext secret in the process table; `--client-hashed` does not.
`openadr hash-secret -` reads from stdin, keeping the secret out of shell history too.

## Running a VTN

```console
$ openadr vtn --database ./openadr.sqlite \
      --client bl-1:$BL_SECRET:bl \
      --client ven-1:$VEN_SECRET:ven \
      --webhooks --webhook-key $HMAC_SECRET
2026-02-11T09:00:00Z  INFO openadr::vtn: VTN listening addr=0.0.0.0:3000 base_path=/openadr3/1.1.0
```

`--tls-cert`/`--tls-key` serve HTTPS directly; `--tls-client-ca` additionally refuses any
connection whose client certificate that CA did not issue. `--websocket` adds the WebSocket notifier on that TLS listener; behind a proxy that ends TLS,
say so with `--websocket-without-tls`. `--mqtt-uploads` lets VENs file reports through the broker.
`openadr dev` turns WebSocket on for you when it listens on loopback.

`openadr vtn --help` lists everything. See also
[the VTN](@/docs/vtn.md), [authentication](@/docs/authentication.md),
[storage](@/docs/storage.md), [notifications](@/docs/notifications.md),
[transport security](@/docs/security.md#transport-security) and
[local discovery](@/docs/discovery.md).

Three defaults to know:

- Binding a non-loopback address with in-memory storage needs `--ephemeral`.
- `--listen 0.0.0.0:3000` is a *bind* address, not a URL: the VTN advertises `localhost:3000` from
  `/auth/server`. Pass `--public-url` for the real one.
- A webhook callback on a loopback or private address is refused (server-side request forgery).
  Local development uses `--webhook-allow-private`, which warns at start-up.
