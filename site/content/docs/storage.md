+++
title = "Storage"
description = "Choosing between in-memory, SQLite and PostgreSQL for an OpenADR VTN, the schema shape, and the conformance suite that keeps the three interchangeable."
weight = 60
+++

Three backends behind one trait. Pick by deployment.

| | In-memory | SQLite | PostgreSQL |
|---|---|---|---|
| **For** | tests, development, a feed rebuilt on start | a site controller, a single-tenant pilot, a home gateway | multi-tenant, utility-scale, more than one server instance |
| **Survives a restart** | no | yes | yes |
| **Concurrent writers** | one process | one writer, database-wide | many |
| **Notification queue** | in process | lease columns, poll interval | `FOR UPDATE SKIP LOCKED`, `LISTEN`/`NOTIFY` |
| **Costs** | nothing | nothing — one file | a database to run |
| **Feature** | `vtn` | `sqlite` | `postgres` |

```console
$ openadr vtn --database ./openadr.sqlite
$ openadr vtn --database postgres://openadr:secret@db.internal/openadr
```

Anything that is not a `postgres://` or `postgresql://` URL is a SQLite file path.

## Choosing

**SQLite** is the single-binary deployment: one binary, one file, no cluster. A VEN on the same
network can find it without being told a URL — see [Finding a local VTN](@/docs/discovery.md).

**PostgreSQL** is for utility scale. SQLite takes a database-wide write lock: one `POST /events` to
a thousand subscribers is one transaction with a thousand rows, then roughly two thousand more write
transactions as the dispatcher claims and completes them. Add VENs posting reports on a schedule and
that lock is the ceiling well before the HTTP layer is. PostgreSQL uses two primitives SQLite lacks:

- **`SELECT … FOR UPDATE SKIP LOCKED`** claims outbox entries, so N dispatchers take N disjoint
  batches. On SQLite the lease columns are the claiming mechanism and dispatchers contend on one
  write lock.
- **`LISTEN`/`NOTIFY`** wakes a dispatcher when a write commits, so notification latency is a commit
  rather than a poll interval.

**In-memory** passes the same conformance suite but loses everything on restart, and a VEN cannot
tell: it reads an empty collection and stands down. The binary refuses to bind a non-loopback
address with in-memory storage unless you pass `--ephemeral`.

## Schema shape

Both SQL backends use **one table per object**: the client-provided request body as JSON plus the
columns the API queries.

```sql
CREATE TABLE event (
    id           TEXT PRIMARY KEY,
    created_at   TEXT NOT NULL,
    modified_at  TEXT NOT NULL,
    program_id   TEXT NOT NULL REFERENCES program(id) ON DELETE CASCADE,
    active_from  TEXT,          -- the window the event is live over, resolved at write time
    active_to    TEXT,
    doc          TEXT NOT NULL  -- the request body, verbatim
);
```

The document keeps the wire model authoritative, so a new specification field needs no column.
Columns keep queries indexable. Cascades and uniqueness live in the schema.

**`active_from`/`active_to` are resolved when the event is written.** `?active=true` depends on the
interval expansion, not a stored field; answering it at read time would expand every event on every
request.

**Timestamps are stored in their wire form**: whole seconds, UTC, always 20 characters
(`2026-01-20T01:01:00Z`), so text order is time order. The VTN's clock ticks in whole seconds, so
what it stores is what it serves. Collections are ordered by `(created_at, id)` for repeatable
offset pagination.

## Referential integrity

Deleting a programme removes its events, their reports, and any subscription scoped to it. Deleting
a VEN removes its resources.

**A cascade announces what it removed.** Within the same transaction, and only when something is
subscribed, a `DELETE` reads the objects the cascade will remove and queues their notifications, so
a subscribed VEN is not left holding an event that no longer exists.

**One table the cascade cannot reach.** Targets for every kind of object live in a single
`object_target` table, which makes the object-privacy predicate one join. That table can hold no
foreign key, so each cascade clears its target rows explicitly. Both SQL backends assert that no
target row outlives its object; this is unobservable through the storage API, so it is not a
conformance behaviour.

Uniqueness constraints: programme name per VTN, VEN name per VTN, resource name per VEN, and one
`ven` object per `clientID`.

The last is not in the specification. `VEN_VEN_REQUEST` carries no identity, so the VTN infers the
VEN from the token; two `ven` objects for one client would make `PUT /vens/{id}` and VEN-written
resource creation ambiguous. An aggregator uses one VEN with many resources, or one credential per
VEN.

Conflicts are classified by SQLSTATE, not message text, so `409` does not depend on the database's
`lc_messages` locale.

## Migrations

There are none. The schema is applied on connect; a change to it is a change to the file format, so
recreate the database.

The database records which schema version wrote it. A binary that writes a different one refuses to
start:

```text
this database was written with schema version 2 and this binary writes 1. There are no
migrations: the schema is authoritative rather than historical. Point --database at a fresh
one, or run the release that wrote it.
```

A database carrying no version at all is adopted.

On PostgreSQL the script runs under a transaction-scoped advisory lock, so several instances may
start at once (a rolling deploy). `CREATE TABLE IF NOT EXISTS` alone is not safe under concurrency:
two sessions can both decide to create a table and the loser fails.

## What is encrypted

One field: a subscription's `bearerToken`, which belongs to the subscriber rather than to the VTN.
`--storage-key` seals it with AES-256-GCM in both places it reaches disk — the `subscription` row's
document and the `outbox` row derived from it. Everything else is stored as written; object privacy
is enforced on the read path.

See [Security](@/docs/security.md#credentials-the-vtn-holds-for-somebody-else).

## One suite, three backends

Backend behaviour is stated once — 61 behaviours over `&dyn Storage` — and every backend runs all of
them. The list is explicit, so adding a behaviour fails to compile until every backend runs it.
`cargo xtask check-suite` fails if a trait method has no behaviour, or if a behaviour is missing
from the list.

Three of them cover methods the OpenADR API never calls: `subscribers()`, the fan-out's query,
which returns each subscription with the kind of client that created it; and the two behind the
[subscriber circuit breaker](@/docs/notifications.md) — the failure counter and the reset behind
`POST /admin/outbox/retry`.

The PostgreSQL run starts its own container when no server is configured, so `cargo test` exercises
all three backends. `OPENADR_TEST_POSTGRES` points it at an existing server, as CI does. Each test
creates its own database:

```console
$ docker run -d --rm --name pg -e POSTGRES_PASSWORD=openadr -e POSTGRES_USER=openadr \
      -e POSTGRES_DB=openadr -p 5432:5432 postgres:17-alpine
$ OPENADR_TEST_POSTGRES=postgres://openadr:openadr@localhost:5432/openadr \
      cargo test --all-features
```

Queries are runtime-checked rather than macro-checked, so a clean checkout builds with no database
and no offline cache. The suite runs every query against a real database instead.

## Writing your own backend

Implement `Storage`: typed CRUD per object, two privacy queries (`grant_for`, `all_grants`), and the
outbox operations. Every object is a document with a few indexed attributes.

The conformance suite enforces three rules:

1. **Filter, order, paginate — in that order.** Every list method takes the caller's `Access` and
   must apply it as part of the predicate. Filtering after the page is cut drops records.
2. **Queue notifications in the write's own transaction.** Every mutating method takes a `Fanout`;
   call `fanout.deliveries(&object, operation)` — pure and synchronous, so it works inside a
   transaction — and insert the rows before committing. Pass `Fanout::none()` to skip
   notifications when calling storage directly.
3. **Order by `(created_at, id)`.** Every `now` a backend is handed is whole seconds, so objects
   created in the same second are ordered by `id`.

Then run the suite against it.
