+++
title = "Object privacy"
description = "How OpenADR 3 keeps one VEN from seeing another's dispatch: ownership, target grants, target hiding, and how the rule reaches SQL and the push transports."
weight = 50
+++

The confidentiality question in demand response is: **can a charge point operator learn which other
groups its competitor is dispatched into?** The full target list on an event is a competitor's
dispatch schedule, and OpenADR 3 conceals it. This page describes the mechanism as release 1.1.0
defines it, and how this crate implements it. Read it before a pilot.

## Two gates, not one

Each object is protected by exactly one of two rules.

**Ownership** protects `ven`, `resource`, `report` and `subscription`. A VEN sees only the objects
whose `clientID` is its own; business logic sees all of them. On anything a VEN writes, the
`clientID` is stamped from the token; a VEN that sends one is refused.

**Targeting** protects `program` and `event`. A VEN sees one when its grant covers it, and sees only
the part of the object's targets its grant covers.

Target hiding is *not* performed on ownership-gated objects, "as these objects are read-able only by
a specific VEN". A VEN reads its own `ven` object with its full target list — its own grant.

## How targeting works

**1. Business logic grants targets to a VEN**, by writing them on that VEN's `ven` object and on the
`resource` objects belonging to it. Only business logic may write targets there.

```console
$ curl -X POST …/vens -H "Authorization: Bearer $BL_TOKEN" \
       -H 'Content-Type: application/json' -d '{
    "clientID": "cpo-a",
    "venName": "cpo-a-backend",
    "targets": ["cpo-a-sites", "region-north"]
  }'
```

The VEN's *grant* is the union of the targets on its `ven` object and on all its resources.

**2. Business logic targets an event.**

```json
{ "programID": "prg-1", "targets": ["cpo-a-sites", "cpo-b-sites"], "intervals": [ … ] }
```

**3. The VEN reads.** It names nothing:

```console
$ curl "…/events" -H "Authorization: Bearer $VEN_TOKEN"
```

It sees an event when `[Def §Targeted Objects]`

- the event carries no `targets` and no `nestedTargets`, or
- one of the event's `targets` is in its grant, or
- every string of one of the event's `nestedTargets` lists is in its grant.

and the response carries **only what the grant covers**:

```json
{ "id": "evt-1", "programID": "prg-1", "targets": ["cpo-a-sites"], "intervals": [ … ] }
```

`cpo-b-sites` is removed from the object; the reader cannot tell it exists. That is *target
hiding*. A `nestedTargets` list is shown only if the reader holds every string in it.

## `nestedTargets`: all of a list, not any of it

`targets` is an *or*: any one granted string admits the object. `nestedTargets` is a list of lists,
and each inner list is an *and*:

```json
{ "programID": "prg-1", "nestedTargets": [["region-north", "cpo-a-sites"], ["cpo-b-sites"]] }
```

A VEN granted `region-north` and `cpo-a-sites` sees this event, with only the first list on it. A
VEN granted `region-north` alone does not see it. Programmes, events, report descriptors and
subscriptions all carry the field.

## A VEN cannot grant itself anything

Business logic and a VEN send the same `venRequest` and `resourceRequest`, but may fill different
fields `[CL API-02]`:

| Field | Business logic | VEN |
|---|---|---|
| `targets` | may write | `403` if non-empty |
| `clientID` | names the client | `403` if present — the VTN writes it from the token |
| `venID` on a resource | required | `403` if present — the VTN writes it from the token |

A VEN sending `{"venName": "x", "targets": ["gold"]}` is refused with `403` citing `[CL API-02]`,
not silently stripped, so a VEN never believes it holds a target it does not. A VEN that updates its
own `ven` object keeps the targets business logic granted; its body cannot name them, so it cannot
remove them.

## `?targets=` only narrows

The grant decides what a VEN may see; `?targets=` only narrows that. Naming a target returns
**only** objects carrying one of the named targets — "include only those objects that include target
terms found in the query", and filters are additive `[Def §Response Filtering]`. An untargeted object
does not match; reach it by naming no target.

For a VEN, the parameter matches only targets the VEN can see — a granted `targets` string, or a
string in a wholly granted `nestedTargets` list. Otherwise `?targets=cpo-b-sites` from a VEN granted
only `cpo-a-sites` would return the event above and reveal that `cpo-b-sites` is on it. The
Definition's text reads the other way; this crate treats that as an erratum and has reported it to
the Alliance.

On `/vens` and `/resources` the parameter is *only* a filter, because those collections are gated
by ownership.

A **subscription's** `targets` filter its notifications the same way a query's filter a read. Its
`nestedTargets` are stored and returned, but not filtered on: the Definition gives them no rule.

## A hidden object is `404`, never `403`

A `403` would confirm that the object exists. So:

- `GET /events/{id}` for an event you may not see → `404`.
- `GET /reports/{id}` belonging to another VEN → `404`.
- `GET /notifiers/mqtt/topics/vens/{id}/…` for another VEN → `404`, so ids cannot be enumerated.

The specification addresses only list reads (an empty set); this is the consistent extension. A
read by id applies the same grant as a list read, so a VEN can fetch an object named in a
notification, and guessing ids reveals nothing.

## `ETag`s are computed after filtering

The tag covers the rendered, privacy-filtered body, so two readers with different visibility of the
same URL get different tags. One reader cannot use `If-None-Match` to validate another's view.

## How it is implemented, and why that matters

The rule must hold identically on REST reads, webhook delivery and MQTT routing, and a leak is
silent. So there is one type. `Access` is built once per request by one of three constructors —
`list`, `by_id`, `push`: a read with its `?targets=`, a read by id, and a delivery with the
subscription's `targets` — and answers two questions:

```rust
access.admits(targeting)   // may this be seen at all, and does it pass the filter?
access.visible(targeting)  // which targets and nested lists may be shown?
```

- **`visible` is derived from `admits`.** There is one predicate, so the two cannot drift.
- **The predicate reaches SQL as data.** `Access::target_filter` reduces the rule to a small enum a
  `WHERE` clause renders mechanically, so a storage backend never re-derives it, and the filter runs
  *inside* the query rather than over an already-cut page. This is a correctness property:

  > A VEN granted `group1` that asks for `?targets=group1,group2` matches either target at the storage
  > layer. A privacy filter applied afterwards drops every `group2` object from the page it was
  > handed. With sixty `group2` events ahead of four `group1` ones, the first page of fifty comes back
  > holding **one** of the VEN's four events — and a client that stops on a short page takes that as
  > the end of the list.

- **The push paths choose the gate once.** `Fanout::deliveries` resolves who owns an object before
  consulting `Access`, so the targeting rule is never applied to a `report`, which carries no targets
  and would be admitted to everybody.

The same choice decides what a write reads before announcing itself: for a targeted object the
snapshot covers the fleet; for an owned one it is one indexed lookup of the owner.

## Verifying it

- **Property tests** bound what `Access` can leak for *any* input: visible targets are always a
  subset of the object and of the grant, and a nested list appears only whole; a VEN never out-sees
  business logic; visibility is monotone in the grant.
- **A conformance suite** of 61 behaviours runs against all three storage backends.
- **End-to-end HTTP tests** drive the real router: a VEN in `group1` reading an event targeted at
  `group1` and `group2` sees only `group1`; a VEN cannot list another's subscriptions or the tokens
  in them; a partly-granted request still fills the first page.
- **A test against a real broker** publishes an event targeted at `group1` over a socket and checks
  the topics it reached: `group1`'s VEN got a copy carrying only `group1`, and `group2`'s VEN topic
  is empty. A report reaches its owner's topic and no other VEN's.

## MQTT: both halves

**The VTN publishes a private per-VEN copy** of each object to that VEN's own topic, carrying only
that VEN's targets. The topic name comes from the same function the discovery endpoints render.

**The broker refuses a cross-VEN subscription**, by asking the VTN. The specification requires the
VTN to enforce topic access "by any means necessary" and leaves the mechanism out of scope;
`POST /internal/mqtt/auth` and `/internal/mqtt/acl` are that mechanism, in the shape EMQX's HTTP
backends and `mosquitto-go-auth` call.

The answer is derived from the topic:

- `…/vens/{venID}/…` is allowed when that VEN's `clientID` is the connecting username.
- A wildcard where the `venID` belongs is not a VEN-scoped topic.
- A collection-wide topic needs a `clientID` the operator named.
- Publishing is refused for everyone; the VTN is the only publisher.

Point the broker at those two endpoints. Without them, a broker with no access control hands any
connected client any topic it names.

See [Notifications](@/docs/notifications.md) for the topic layout and the request shapes.
