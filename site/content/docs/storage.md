+++
title = "Storage"
description = "Choosing between in-memory, SQLite and PostgreSQL for an OpenADR VTN, the schema shape, and the conformance suite that keeps the three interchangeable."
weight = 60

[extra]
seo_title = "OpenADR 3 VTN storage: SQLite, PostgreSQL or in-memory"
+++

Three backends behind one trait. Pick by deployment.

| | In-memory | SQLite | PostgreSQL |
|---|---|---|---|
| **For** | tests, development, a feed rebuilt on start | a site controller, a single-tenant pilot, a home gateway | multi-tenant, utility-scale, more than one server instance |
| **Survives a restart** | no | yes | yes |
| **Concurrent writers** | one process | one writer, database-wide | many |
| **Notification queue** | in process | polled | woken by `LISTEN`/`NOTIFY` |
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
a thousand subscribers is one transaction with a thousand rows, then a write for each delivery that
is claimed or completed. Add VENs posting reports on a schedule and that lock is the ceiling well
before the HTTP layer is. PostgreSQL takes reports from many VENs at once, and `LISTEN`/`NOTIFY`
wakes a dispatcher when a write commits, so a notification waits for a commit rather than for a poll
interval.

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
what it stores is what it serves. Collections are ordered by `(created_at, id)`, which each has an
index for; a `next` link continues after such a pair.

**The two databases run the same SQL**, written once in `src/vtn/store/relational.rs`. What differs is
how each opens a write: PostgreSQL holds an advisory lock while a write and a change of subscriptions
or grants could miss each other, and SQLite has one writer.

## Referential integrity

Deleting a programme removes its events, their reports, and any subscription scoped to it. Deleting
a VEN removes its resources.

**A cascade announces what it removed.** Within the same transaction, and only when something is
subscribed, a `DELETE` reads the objects the cascade will remove and queues their notifications, so
a subscribed VEN is not left holding an event that no longer exists.

**One table the cascade cannot reach.** Targets for every kind of object live in a single
`object_target` table, which makes the object-privacy predicate one join. That table can hold no
foreign key, so each cascade clears its target rows explicitly.

Uniqueness constraints: programme name per VTN, VEN name per VTN, resource name per VEN, and one
`ven` object per `clientID`.

The specification requires all four `[Def §Object Names]` `[CL DEF-05]`. An aggregator uses one VEN
with many resources, or one credential per VEN.

Conflicts are classified by SQLSTATE, not message text, so `409` does not depend on the database's
`lc_messages` locale.

## Migrations

There are none. The schema is applied on connect; a change to it is a change to the file format, so
recreate the database.

The database records which schema version wrote it. A binary that writes a different one refuses to
start:

```text
this database was written with schema version 4 and this binary writes 5. There are no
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
is enforced on the read path. How to set and change keys is in
[Security](@/docs/security.md#credentials-the-vtn-holds-for-somebody-else).

## One suite, three backends

Every backend runs the same list of behaviours, against a real database. How to run it is in
[CONTRIBUTING](https://github.com/hupe1980/openadr/blob/main/CONTRIBUTING.md).

## Another backend

`Storage` is public so that you can call it, and wrap one of the three to count or trace calls. A
backend for another database belongs in this crate: who hears about a write is decided inside its
transaction by code that is not public, and the suite that proves a backend runs only here. A
relational database is mostly a dialect of `src/vtn/store/relational.rs`;
[open an issue](https://github.com/hupe1980/openadr/issues) first.
