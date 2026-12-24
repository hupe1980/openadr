+++
title = "Measuring a VTN"
description = "A black-box conformance suite that runs against any OpenADR 3 VTN, cites the clause behind every check, and never counts a skip as a pass."
weight = 105
+++

```console
$ openadr conformance --url https://vtn.example.com/openadr3/1.1.0 \
      --bl-token $BL --ven-token $VEN --ven-client-id ven-client-1
```

The conformance suite measures interoperability, not self-consistency. It speaks only HTTP, imports
nothing from the server module, and runs against any VTN: the Alliance's reference VTN, another Rust
one, one written in Go, or this one.

## What a result means

```text
pass  create-stamps-metadata        [API objectMetadata]      POST answers 201 and the VTN stamps id, …
FAIL  target-hiding-on-reads        [Def §Object Privacy]     a granted VEN sees only its own target …
      → the response carried "group2", a target this VEN was not granted. The full target list on
        an event is a competitor's dispatch schedule, and target hiding exists to conceal it
skip  mqtt-binding-shape            [Def §Notifications > MQTT]          the MQTT binding names URIS, …
      ~ this VTN offers no MQTT notifier binding, which is optional

required 26 passed, 1 failed, 4 skipped
recommended 2 passed, 0 failed, 0 skipped
extension 3 passed, 0 failed, 0 skipped

NOT CONFORMANT: 1 required check(s) failed.
```

| | |
|---|---|
| **pass** | The VTN did what the cited clause requires. |
| **FAIL** | It did something else. The message says what was expected and what arrived. |
| **skip** | The check could not be *attempted*, and says why. |

**A skip is never counted as a pass**, nor dropped from the denominator. The checks a suite drops
are exactly the ones a peer has not implemented.

Exit codes:

- A measured **required** failure exits 1. With `--strict`, any measured failure exits 1.
- Setup errors, output errors and a run with zero attempted required checks exit 2.

## Three severities

| | |
|---|---|
| **required** | The specification says **SHALL** or **MUST**. A failure is non-conformance. |
| **recommended** | It says **SHOULD**, or leaves the choice open while naming a preference. A failure is a disagreement worth having. |
| **extension** | Not in the specification at all — something this project adds, checked so a report can say whether a peer happens to support it. A failure is *information*. |

A VTN without `ETag` support is not broken; it is a VTN whose pollers pay for every cycle.

## Every check cites a sentence

`[Def §Object Privacy]`, `[API eventRequest]`, `[UG §7.3]`, `[Def §Targeted Objects]`.

A failure names the clause and the evidence: "*a VTN will only include requested targets in a
response*, and yours returned `group2` to a VEN granted only `group1`".

A check that cannot name a sentence is marked `extension`; a test enforces that, so an opinion
cannot be filed as a requirement.

## It writes

Conformance is not observable from reads alone: whether `id` in a request body is ignored, whether a
duplicate `programName` is refused, whether a cascade removes an event, whether a VEN can grant
itself a target.

So the suite creates programmes, events and VEN objects under names prefixed `oadr-conformance-`, and
deletes them afterwards in reverse order, **including when a check failed**.

> **Do not point it at a VTN whose data matters.**

Tests assert that nothing with the prefix survives a run, and that the suite can run twice against
the same VTN without tripping over the first run's uniqueness constraints.

## What it needs

| | |
|---|---|
| `--url` | The base URL, including the base path. Everything below is optional; without any credentials only the two unauthenticated checks run. |
| `--bl-token` / `--bl-client id:secret` | Business logic. Runs most of the suite. |
| `--ven-token` / `--ven-client id:secret`, and `--ven-client-id` | A VEN, **and** the `clientID` that credential authenticates as. |

The `clientID` cannot be discovered: a VTN maps a token to one "by means not specified here"
`[Def §VEN Created Object Privacy]`. Without it the object-privacy checks skip, and the report says
so on every line.

## What it checks

Sixty-two checks, in the order they run. Discovery runs first, because a VTN that fails it fails
everything else for the same reason.

- **Discovery** — `/auth/server` answers without credentials; `/notifiers` carries the `WEBHOOK`
  key; an unauthenticated write is refused; a `WEBSOCKET` subscription is accepted exactly when
  `/notifiers` says `WEBSOCKET: true`, never with a `callbackUrl`, and refused otherwise.
- **Object lifecycle** — the VTN stamps `id` and the timestamps and ignores a client's; `PUT`
  advances `modificationDateTime` and leaves `createdDateTime` alone; a missing object is a `404`
  with a `problem` body; a duplicate `programName` is a `409`; an event naming a programme that does
  not exist is refused; deleting a programme leaves no event naming it.
- **Collections** — a `limit` above the VTN's page size is served, capped, rather than refused;
  `Link: rel="next"` walks a collection exactly once and is absent on the last page; `skip`/`limit`
  walks the collection once with no gap or repeat; filters narrow together; both `?targets=` forms
  work; `?programName=` finds one programme without paging.
- **Time and values** — `P9999Y` and `0001-01-01T00:00:00Z` survive a round trip *as sentinels*;
  intervals and payloads come back byte-identical; a price of `0.1` comes back as `0.1` rather than
  as `0.09999999999999999`; timestamps are written with `T`, `Z` and whole seconds, and other
  timestamp forms and non-ISO 8601 durations are a `400`.
- **Object privacy**
  - A VEN cannot write programmes or grant itself targets.
  - Untargeted objects are visible; ungranted ones are not; a granted one is, *without the VEN
    naming the target*.
  - A granted VEN sees only its own targets on the object; a `nestedTargets` list matches only when
    every string of it is granted.
  - A VEN's `?targets=` matches only targets it can see, so it cannot probe for others
    (recommended — the Definition's text permits the probe, and that is reported to the Alliance as
    an erratum).
  - A hidden object is a `404` rather than a `403`.
  - A VEN reads only its own VENs, its own subscriptions, the reports it filed, and the resources
    under the VENs it owns.
  - A VEN cannot write targets onto a resource, nor name a `clientID` on a ven or a `venID` on a
    resource — each is a `403` `[CL API-02]`.
  - A VEN can neither replace nor delete another client's VEN object, resource or subscription.
    Each is read back through business logic afterwards, so a refusal that deletes anyway still
    fails; the refusal should be a `404` too.
- **Reports**
  - A report a VEN files comes back with its resources, its interval ids, its decimal values and its
    `payloadDescriptors` intact.
  - Its `clientID` is stamped from the credential rather than copied from the body.
  - `?eventID=` returns that event's reports and no others; a report naming an event that does not
    exist is refused.
  - An event whose report descriptor carries `DELTA_ABSOLUTE` or `DELTA_RELATIVE` without a
    `readingType` is refused, because the condition has nothing to compare `[CL API-13]`.
  - A payload typed by its descriptor's `payloadLabel` — `DAY_AHEAD` and `INTRADAY` prices on one
    event — is accepted and comes back with the label `[CL API-17]`.
- **The MQTT binding** — the shape of the binding, that collection-wide topics are business logic's,
  that a VEN gets its own, and that it cannot get another VEN's; and, where the VTN says
  `upstreamSupported`, that a VEN gets a report-upload topic and business logic does not
  `[Def §MQTT Upstream]`. All skip when the VTN offers no broker, because MQTT is optional.
- **Query semantics** — `?active=true` drops an event whose intervals have all elapsed and
  *keeps* one scheduled for next week, because "active" is "has not transpired".
- **The HTTP contract**
  - A `401` carries `WWW-Authenticate` (RFC 9110 §11.6.1), and a rejected token says
    `error="invalid_token"` `[CL API-09]`.
  - The token endpoint answers `Cache-Control: no-store`, which RFC 6749 §5.1 requires of anything
    that may carry a token.
  - A body labelled with a media type the endpoint does not declare answers `415`. This is
    *recommended*: the OpenADR documents say nothing about media-type negotiation.
- **Extensions** — `ETag`/`304`, `problem.instance` matching the request-id header, whether error
  bodies use RFC 9457's `application/problem+json` media type or the document's plain
  `application/json`, whether a read says how it may be cached (which matters because object privacy
  makes the body depend on who asked).

## A suite that cannot fail is not a suite

The suite is also run against **deliberately broken** VTNs: a table of faults — a switch on the VTN,
or a proxy rewriting the request, status, headers or JSON body — each naming exactly the checks that
must catch it. A check missing from a fault's list did not notice its defect; a check listed on an
unrelated fault fails for reasons its title does not describe.

> **61 of 62 checks have been observed failing.**

The exception is `auth-server-unauthenticated`: the suite discovers the token endpoint through
`GET /auth/server`, so a fault there breaks the run rather than the check.

Every check also seeds the state it is about, so it never passes on empty data:
`targets-accept-both-forms` creates two differently-targeted events, and the ownership checks plant
an object belonging to somebody else.

## Sharing the result

```console
$ openadr conformance … --report report.html --badge badge.json
```

`--report` writes one self-contained HTML page: the verdict, the three severities counted
separately, then every check — failures first and expanded, each with the clause it tests, what the
VTN did, and the `openadr explain` command for it. It works offline, prints cleanly, and runs no
script: text the VTN sent back is escaped, and the page's Content-Security-Policy forbids scripts.

`--badge` writes a [shields.io endpoint](https://shields.io/badges/endpoint-badge) document —
`OpenADR 3 1.1 · 53/53 required` — to commit or publish and point a badge at.

A run that attempted no required check (no credentials, or a VTN that could not be reached) is
reported as *not measured* and exits `2`. A connection that fails is a skip, never a failure.

### In CI

{% raw %}
```yaml
- uses: hupe1980/openadr@v0.15.0
  with:
    version: v0.15.0
    url: http://localhost:3000/openadr3/1.1.0
    bl-client: bl-1:${{ secrets.BL_SECRET }}
    ven-client: ven-1:${{ secrets.VEN_SECRET }}
    ven-client-id: ven-1
```
{% endraw %}

The action:

- downloads the released binary for the runner (Linux x64/arm64, macOS arm64) and checks it against
  the release's SHA-256;
- runs the suite and writes a job summary;
- uploads `report.html`, `badge.json` and `report.json` as the `openadr-conformance` artifact;
- fails the step when a required check fails. `strict: true` fails it on any failure; `version`
  pins a release.

## As a library

```rust
use openadr::conformance::{Credential, Runner, Target};

let target = Target::new("https://vtn.example.com/openadr3/1.1.0")
    .with_business_logic(Credential::Token(bl_token))
    .with_ven(Credential::Token(ven_token), "ven-client-1");

let report = Runner::new(target)?.run().await;
if !report.is_conformant() {
    for finding in report.failures() {
        eprintln!("{}: {}", finding.check.clause, finding.check.title);
    }
}
println!("{}", report.to_json());
```

`--json`, or `Report::to_json`, is what a published interoperability matrix is built from.

## Against other implementations

The [Interop workflow](https://github.com/hupe1980/openadr/actions/workflows/interop.yml) runs the
suite every week against three VTNs:

| Report | Peer | Version |
|---|---|---|
| `openleadr` | OpenLEADR | its current image |
| `cbsigma` | cB-Sigma | the [interop harness](https://github.com/otfabric/openadr-interop) release pinned in `inputs.lock` |
| `openleadr-3.0.1` | OpenLEADR for OpenADR 3.0.1 | the same harness release |

A run's summary lists the results by severity, and its artifact holds an HTML and a JSON report per
peer, each naming the image. Expect the 3.0.1 peer to fail the checks for what 3.1 and 1.1.0 added.

A failed check is a result. A peer that did not start, or was barely measured, fails the job.

To run it yourself, with Docker:

```console
$ OPENADR_INTEROP_DIR=readings cargo test --locked --all-features --test interop -- --ignored --nocapture
```

`OPENADR_PEER_IMAGE` replaces the OpenLEADR image, for example with the digest from a report. Without
`OPENADR_INTEROP_DIR` the findings are only printed.

Typical disagreements: a `GET /notifiers` with no `WEBHOOK` key, the `P9999Y` infinity sentinel
returned with a different wire spelling, an `intervalPeriod` without `start` refused, a token
endpoint without `Cache-Control: no-store`.

## If you run it

Please report disagreements, including ones that turn out to be this suite's fault.
