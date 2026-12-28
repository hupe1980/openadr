+++
title = "The command line"
description = "One binary: run a VTN, and talk to one. Reading, writing and watching any OpenADR 3 VTN from a shell, with output that pipes into jq."
weight = 25

[extra]
seo_title = "OpenADR 3 command line: query and watch any VTN"
+++

```console
$ brew install hupe1980/tap/openadr
```

One binary. `openadr dev` and `openadr vtn` run a Virtual Top Node; `get`, `post`, `put`, `delete` and
`watch` talk to any VTN; `conformance` measures one. `openadr <command> --help` describes every
option.

## A development VTN

```console
$ openadr dev
$ source .openadr-dev.env
```

`openadr vtn` with presets: loopback, three generated clients (`bl-1`, `ven-1`, `ven-2`), webhooks,
WebSocket, the inspector at `/_inspect`, and seeded data — a 24-hour price curve that moves every
quarter hour, a capacity event two minutes out, and one for `feeder-7` that `ven-1` cannot see.

The credentials go to `.openadr-dev.env` (mode `0600`), once the VTN runs; `--env-file` moves the file.
`--database` keeps the data. A `--listen` address that others can reach needs `--ephemeral`, because
the credentials are on the screen. TLS and other clients are for `openadr vtn`.

```console
$ openadr trigger event      # a 5 kW capacity limit within a minute, for 30 minutes
$ openadr trigger report     # the VEN files a usage report on the price curve
$ openadr trigger cancel     # delete the latest triggered event
```

## Connecting

Options, or the environment. An option wins, and an empty variable counts as unset. With client
credentials the commands do the OAuth2 grant themselves:

```console
$ export OPENADR_URL=http://localhost:3000/openadr3/1.1.0
$ export OPENADR_CLIENT_ID=bl-1 OPENADR_CLIENT_SECRET=$SECRET
```

| | |
|---|---|
| `--url`, `OPENADR_URL` | the base URL, including the base path |
| `--token`, `OPENADR_TOKEN` | a pre-shared bearer token |
| `--client-id` / `--client-secret`, `OPENADR_CLIENT_ID` / `OPENADR_CLIENT_SECRET` | OAuth2 client credentials, exchanged at the token endpoint the VTN advertises |
| `OPENADR_VEN_CLIENT_ID` / `OPENADR_VEN_CLIENT_SECRET` | a VEN, for `conformance` and `trigger report` |
| `OPENADR_VEN2_CLIENT_ID` / `OPENADR_VEN2_CLIENT_SECRET` | a second VEN, for `conformance` |

With none of them the request goes out unauthenticated, as a public tariff server expects.

## Reading

```console
$ openadr get programs
$ openadr get programs prg-00000001
$ openadr get events --program prg-00000001 --active
$ openadr get events --targets group1,group2
$ openadr get reports --event evt-00000001 --client-name cpo-a
$ openadr get vens --name charge-point-42
$ openadr get resources --ven ven-00000001 --all
$ openadr get notifiers
```

The filters are the specification's query parameters under shorter names. `--name` is
`programName`, `venName` or `resourceName`, depending on the collection. A filter that the
specification does not define for a collection is refused, rather than ignored by the VTN.

**A page is not the collection.** A VTN returns 50 objects unless asked for fewer or more; when there
are more pages, `get` says so on standard error. `--all` follows the VTN's `Link: rel="next"` header to
the end, to the VTN's own origin only. `--skip` and `--limit` choose one page.

Output is the VTN's JSON, **unaltered**. It pipes into `jq`, and comparing two implementations is a
`diff`:

```console
$ diff <(openadr get events --url $MINE | jq -S .) <(openadr get events --url $THEIRS | jq -S .)
```

## Writing

```console
$ openadr post programs --data '{"programName":"grid-aware-charging"}'
$ openadr post events --file event.json
$ cat event.json | openadr post events --file -
$ openadr put events evt-00000005 --file amended.json
$ openadr delete events evt-00000005
```

An error shows what the VTN said, with the request id that is also in the server's log, and the
command that explains it:

```console
$ openadr get programs prg-nope
error: the VTN answered 404: PROGRAM prg-nope not found (request 5b82306a-c47b-4f22-adb0-07a01ed38206)
  see: openadr explain not-found
```

Exit status: `0` for success, `1` for a refusal or a failure, `2` for a command line that makes no
sense, naming the option.

## Watching

```console
$ openadr watch events --interval 10s
watching events every 10s; Ctrl-C to stop
2026-02-11T09:00:00Z  present  evt-00000001  "day-ahead-price"
2026-02-11T09:00:00Z  present  evt-00000002  "capacity-limit-seeded"
```

It prints what is there, then one line for each object that was `added`, `changed` (with the members
that changed) or `removed`. `--json` prints a JSON object per line, with the whole object. The filters
of `get` apply.

A poll that finds nothing new costs a `304` without a body, as long as the collection fits on one
page. A VTN that is away is asked again. One that refuses the credential or the request ends the
watch with status `1`, because asking again would not help.

## Measuring a VTN

```console
$ openadr conformance --report report.html
```

76 black-box checks against any VTN, each citing the sentence of the specification it tests. It
takes the VTN, business logic and two VENs from the environment above, or from `--url`,
`--bl-client`, `--ven-client` and `--ven2-client`. `--report` writes a page to share, `--badge` a
shields.io badge, `--json` prints the result; `--strict` makes any failure non-zero. It creates
objects and deletes them again: see **[measuring a VTN](@/docs/conformance.md)**.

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

Listens on the local network for VTNs that advertise `_openadr3._tcp` and prints every one that
answered; choosing one is left to you. Options: `--timeout 3s` and `--json`. Nothing found is not an
error. See
**[finding a local VTN](@/docs/discovery.md)**; `openadr vtn --mdns` is the other end.

## Explaining an error

```console
$ openadr explain not-found
$ openadr explain ven-cannot-change-a-foreign-ven
```

`explain` takes a [problem type](@/docs/problems.md), as a name or as the URI in a problem's `type`, a
conformance check id, or nothing (the list). The text is compiled in, so it works offline.

## Running a VTN

```console
$ openadr vtn --database ./openadr.sqlite \
      --client bl-1:$BL_SECRET:bl \
      --client ven-1:$VEN_SECRET:ven \
      --webhook-key $HMAC_SECRET
2026-02-11T09:00:00Z  INFO openadr::vtn: VTN listening addr=0.0.0.0:3000 base_path=/openadr3/1.1.0
```

`--tls-cert`/`--tls-key` serve HTTPS directly; `--tls-client-ca` additionally refuses any
connection whose client certificate that CA did not issue. `--websocket` adds the WebSocket notifier on
that TLS listener; behind a proxy that ends TLS, say so with `--websocket-without-tls` as well.
`--mqtt-uploads` lets VENs file reports through the broker.

Durations, such as `--token-ttl` or `--report-retention`, are written `90d`, `12h`, `30m` or `45s`. An
option that would have no effect without another one is refused, naming the other.

### Secrets

Every user of a host can read its process table, and a command line is in it. The options that take a
secret have a variable; an option wins over its variable, and an empty variable is no variable.

| Variable | Option |
|---|---|
| `OPENADR_VTN_DATABASE` | `--database`, whose URL may carry a password |
| `OPENADR_VTN_STORAGE_KEY` | `--storage-key`; several keys are separated by commas |
| `OPENADR_VTN_TOKEN_KEY` | `--token-key` |
| `OPENADR_VTN_WEBHOOK_KEY` | `--webhook-key` |
| `OPENADR_VTN_MQTT_PASSWORD` | `--mqtt-password` |
| `OPENADR_VTN_MQTT_CALLBACK_SECRET` | `--mqtt-callback-secret` |

`openadr dev` reads none of them, so that it cannot fill a real database with its example data.

See also [the VTN](@/docs/vtn.md), [authentication](@/docs/authentication.md),
[storage](@/docs/storage.md), [notifications](@/docs/notifications.md),
[transport security](@/docs/security.md#transport-security) and
[local discovery](@/docs/discovery.md).

Four defaults to know:

- **Webhooks are on**, because the specification requires them of every VTN. `--no-webhooks` refuses
  them, and the conformance suite then fails `webhooks-are-supported`.
- Binding a non-loopback address with in-memory storage needs `--ephemeral`.
- `--listen 0.0.0.0:3000` is a *bind* address, not a URL: the VTN advertises `localhost:3000` from
  `/auth/server`. Pass `--public-url` for the real one.
- A webhook callback on a loopback or private address is refused (server-side request forgery).
  Local development uses `--webhook-allow-private`, which warns at start-up.

### Hashing a client secret

```console
$ openadr vtn --ephemeral --client-hashed "bl-1:$(openadr hash-secret "$SECRET"):bl"
```

`--client id:secret:role` puts a plaintext secret in the process table; `--client-hashed` does not.
`openadr hash-secret -` reads from stdin, keeping the secret out of shell history too.

## Completions

```console
$ openadr completions zsh > _openadr      # also bash, fish, elvish and powershell
```

Put the file where your shell looks for completions. Homebrew does it for you.
