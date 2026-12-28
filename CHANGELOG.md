# Changelog

## [0.16.0] — 2026-12-28

A VEN can be left running, a schedule is exact, and a stranger can
neither stop the server nor question it.

### Security

- A VTN with TLS stopped for good when it ran out of file descriptors; 50 idle connections were
  enough. Both listeners now share one accept loop with a cap on connections and deadlines for the
  handshake, idle connections and shutdown (`ListenerPolicy`).
- The broker callbacks answered anybody, and so told a stranger which client owns which VEN. They
  need a secret now, and are not served without one.
- A token that could only *write* events could read every VEN's reports. Only `read_all` lifts object
  privacy, also on a WebSocket.
- A VEN could learn that a hidden event exists by naming it in a report or a subscription. The answer
  is now the one for an event that does not exist.
- One report with a malformed start made `GET /reports` answer 500 to everybody. An instant is
  accepted only in the documented form, and only if it can be written back.
- The client sent its bearer token along when a `next` link or a redirect led to another origin.
- A notification about a subscription carried its `bearerToken` to every business-logic subscriber and
  to the broker. No notification carries it now.
- One client could fill the database: it may hold 100 subscriptions with 1 000 undelivered
  notifications each, and abandoned notifications are deleted after 30 days.
- The binary reads its secrets from the environment (`OPENADR_VTN_…`), which keeps them out of the
  process table.
- Answers with a 5xx status no longer say what failed. The log does.
- The VEN runtime sent its access token to an `mqtt://` broker in the clear, and to the first broker
  listed even if a later one had TLS. It takes the first with TLS and refuses any other
  (`ClientBuilder::allow_insecure_broker` for tests).
- A VEN given to another client left its resources, and what they grant, with the old one.
- A failed webhook's address, which may hold a secret, was in the log and in `GET /admin/outbox`.
- A `randomizeStart` of years on a short loop kept a VEN computing for ever.
- Webhooks ignore the proxy variables of the environment, which led past the address check.

### Breaking

- **VEN.** `VenRuntime::run` does everything: it registers, synchronises, reports, and tells the
  callback at the instant something changes. `sync_programs`, `sync_resources`, `wait_for_work`,
  `time_to_next_wakeup`, `restore` and `exported_state` are gone. State is kept by a `StateStore`
  such as `StateFile` (`with_state`). `submit_due_reports` returns a `Filing` with what was filed and
  what was not. `intervals_for` is `DueReport::intervals`.
- **Core.** `Timeline` settles priority for each payload type. A `Segment` holds `Applied` payloads,
  each with its event, interval and priority; `Segment::payload("PRICE")` finds one. `Timeline::at`
  returns the segment by value. `active_window` is `Activity`. `IntervalSequence::get` and `declared`
  are `window` and `declared_len`. `ReportDue::interval_ids` is an iterator. `overdue` lost its flag,
  and `next_after` is gone. `IntervalExpander::new` is gone: use `at`. `model::adapt::Canonical` is
  gone.
- **VTN.** The broker callbacks moved to `/internal/mqtt/{auth,acl}` for EMQX and
  `/internal/mosquitto/{auth,acl}` for Mosquitto, and need `--mqtt-callback-secret`. The files in
  `deploy/` show both. `WebSocketHub::new` takes the storage, `connected` returns the clients, and
  `is_connected` is gone.
- **MQTT.** `ConnectionConfig` takes `BrokerCredentials` and trusted roots. Broker certificates are
  judged by the platform's store instead of a built-in list.
- **Storage.** The schema version is 5; start with a new database. `Fanout` names no recipients:
  storage reads them inside the write's transaction, and `subscribers` and `all_grants` are gone.
  `with_encryption_keys` takes several keys. `DispatchConfig` lost `batch` and gained `per_client`
  and `socket_ttl`, and `dispatch_once` is gone. `core::GrantIndex` is gone.
  `ResourceUpdate::grant` names no `clientID`: storage takes it from the VEN.
- **Binary.** Install it with `--features cli`. Webhooks are on, as the specification requires;
  `--webhooks` is now `--no-webhooks`. An option that has no effect without another is refused, an
  option wins over the environment, and an empty variable is no variable. Durations are written
  `90d`, `12h`, `30m` or `45s`.
- **Conformance.** Five checks have new names: `webhooks-are-supported`,
  `programme-delete-takes-its-children`, `prices-are-not-rounded`, `foreign-objects-look-missing` and
  `report-is-stamped`. `Outcome` has `NotApplicable`, `Needs` has `TwoVens`, and
  `Report::left_behind` lists what a run could not delete.
- `discover` is `async`. `Page::next_link` returns a `Result`.
- `MqttPush::broker` returns a `BrokerAddress`.
- A string value over 8000 characters is refused, and an event that divides into more than 10 000
  intervals. A subscription may name 32 operations.

### Added

- `VenConfig::with_programs` limits what a VEN follows. `with_push` takes notifications over MQTT or
  WebSocket, and `with_reports_over_mqtt` files reports over the broker.
- `ClientError::is_retriable` and `retry_after`. The client gets a new token when one is refused.
- `Vtn::serve_on` serves on a listener the caller bound.
- `IntervalExpander::with_descriptors` explains labels through the programme's descriptors.
- `Location` on every `201`.
- `openadr conformance` runs 76 checks, up from 62, some with a second VEN (`--ven2-client`).
- `openadr completions`, `get --all`, `watch --json`, and `--help` on every command.
- `--storage-key` may be repeated to change keys. Everything is sealed again at start-up.

### Faster

- On PostgreSQL, 16 VENs that report at once file more than twice as many reports a second. A VEN
  reads its few events among 100 000 in about 30 ms instead of 210.

### Fixed

- A VEN keeps an event that ended until its reports are filed, files each report once across edits and
  restarts, and follows its schedule through an outage, an expired token and a dead broker.
- An alert no longer switches the price off. Payloads with different numbers of values divide an
  interval independently. A daily loop with `randomizeStart` no longer drifts, and a monthly tariff
  starts on the same day every month.
- `openadr conformance` no longer panics after a run without credentials that could create something.
- A cancelled event is never active, in either spelling, and asks for no report.
- `repeat: -1` on an event that ends no longer asks for the same report again and again. The rest
  after the last full batch is reported when the event ends.
- Aggregation keeps readings that share an interval id apart, and refuses resources that disagree
  about time.
- `openadr::core` takes milliseconds for events that took up to 45 seconds.
- Many requests with a new key share one fetch of the key set. A key that was withdrawn is trusted for
  an hour at most.
- `VenRuntime::run` enrols again at a VTN that lost the VEN, connects anew to the broker or WebSocket
  the VTN names after an outage, waits no longer than an hour whatever
  `Retry-After` says, and waits out a captive portal at start-up.
- A WebSocket whose other end vanished is noticed within 90 seconds.
- A subscription to one programme's reports hears of them.
- U+0000 in a body or a query is a 400 on every backend; PostgreSQL failed on it. So is a resource for a
  VEN that does not exist, which was a 404.
- The GitHub Action writes its report and summary when a check fails.
- A page's `ETag` changes when a further page appears.
- A VTN is back at its broker within five seconds of the broker's return. It took up to 30, and a
  report uploaded before the VTN's first subscription was lost.
- Notifications about one object arrive in order. A slow receiver delays only its own.
- A subscription confirmed before a write always hears of that write.
- Simultaneous writes no longer fail on SQLite, lose an update, or delete one object twice.
- A `next` link skips nothing when objects are deleted or events end during the walk.
- With several VTN instances, a WebSocket notification reaches its client on whichever holds the
  connection.
- A storage outage is answered with 503 instead of 500.
- `openadr conformance` writes only to objects it created, so it can run against a VTN in use.
- `openadr watch` and `get` no longer miss what is beyond the first page, and `watch` goes on after the
  VTN restarted.
- `openadr dev` no longer overwrites the credentials of a VTN that is running.
- `1.0` is accepted where an integer is asked for.

## [0.15.0] — 2026-12-24

Every message is judged as the OpenAPI document judges it.

### Security

- `serde_json` 1.0.157 is the floor (RUSTSEC-2026-0649, -0650, -0659).

### Breaking

- `Unit::Private` and `ReadingType::Private` hold a `PrivateString` of 1 to 128 characters. Both
  enums parse with `FromStr`; `From<&str>` is gone.
- `Report.client_id` is a `ClientId`, not an `Option`; `Storage::create_report` takes the owner.
  A report without `clientID` is refused.
- The SQL schema version is 4. A database written by an earlier release is refused; there is no
  migration.
- `intervalPeriod: []` and a programme description `URL` outside 2 to 8000 characters are refused.

### Fixed

- Length limits count characters, not bytes: a 128-character name with umlauts is accepted.

### Added

- `cargo xtask check-messages` generates allowed and forbidden messages from the OpenAPI document,
  compares every wire type's verdict with the document's and posts the bodies to a VTN.
- Four fuzz targets (`fuzz/`), seeded from the same messages, run on every change.
- The weekly interoperability run measures three VTNs: OpenLEADR, cB-Sigma, and OpenLEADR's last
  release for OpenADR 3.0.1.

### Changed

- `rust_decimal_macros` is no longer a dependency, so the default build has no second `syn`.

## [0.14.1] — 2026-12-05

### Fixed

- An MQTT subscriber that the broker refused once stayed connected and received nothing, for good.
  EMQX refuses (`0x80`) while its authorization source is still starting, so a VTN started before
  its broker could miss every report upload, and a VEN every push. The connection now subscribes on
  every connect, not only when the broker restored no session, and a refused subscription ends the
  session and is retried with backoff; the disconnect reason names the refused filter.

## [0.14.0] — 2026-12-05

Nothing written is silently moved, nothing read is silently dropped.

### Breaking

- Serializing a `Timestamp` with a fraction of a second fails (`TimeError::SubSecond`, naming the
  instant and `Timestamp::floor_second`); the client reports it as `ClientError::Encode` before
  sending. It used to be floored, so a start of 16:00:00.5 went out as 16:00:00.
- `Timestamp`'s `Display` writes the instant exactly, fraction included.
- A programme carrying a key 1.1.0 retired — `payloadDescriptors`, or a 3.0 field 3.1.0 moved into
  `attributes` (`retailerName`, `programType`, …) — is refused with its 1.1.0 name; the VTN answers
  `400`. It used to be ignored, so a 3.0-era programme lost its units. Other unknown keys are still
  ignored. `ProgramRequest` gains a private field: build it with `new`.
- A VTN reads its clock in whole seconds; `Storage` implementations receive whole seconds only.

### Fixed

- The in-memory store kept the clock's nanoseconds in the outbox and breaker state, so the three
  backends served different times for the same write.
- A body that is valid JSON but does not match the schema says so; "malformed request body" was
  the wording for both cases. The registry text of `bad-request` and `invalid-payload` now matches
  what the VTN sends.

## [0.13.0] — 2026-12-03

Post-quantum TLS by default, on one crypto provider: aws-lc-rs.

### Breaking

- `tls-ring` is gone; the default feature is `tls-aws-lc-rs`. It installs aws-lc-rs, with the
  hybrid X25519MLKEM768 first, only when the application installed no provider. ring is no longer
  a dependency of any feature.
- `InternalAuthBuilder::signing_key` returns `Result` and refuses keys shorter than 32 bytes
  (`WeakSigningKey`, RFC 7518 §3.2); so does `--token-key`.

### Changed

- PostgreSQL TLS, credential sealing and JWT signing and validation run on aws-lc-rs
  (jsonwebtoken 12). Values sealed by earlier releases still open.
- `openadr version` prints the TLS provider, key exchange groups, protocol versions and FIPS mode;
  the TLS listener logs its preferred key exchange at start and the negotiated one per connection
  at debug level.

## [0.12.0] — 2026-12-03

OpenADR 3 **1.1.0** (Alliance release of 2026-12-01), as a hard cut: there is no 3.1.0 mode.
Every Changelog item and what this crate did with it:
[specification coverage](https://hupe1980.github.io/openadr/docs/spec-coverage/).

### Breaking

- `SPEC_VERSION = "1.1.0"`, base path `/openadr3/1.1.0`; mDNS advertises `1.1.0`.
- **Targeting:** a VEN sees untargeted objects, objects carrying a granted target, and objects with
  a `nestedTargets` list it is wholly granted. `?targets=` only narrows, and for a VEN matches only
  targets it can see. `core::TargetFilter` is `Any | Granted | Carries | GrantedCarries`;
  `Access::visible` replaces `visible_targets`.
- **One request schema per object:** `VenRequest` and `ResourceRequest` are structs (`new`,
  `for_client`, `for_ven`); the `Bl*`/`Ven*` request variants are gone. A VEN naming `targets`,
  `clientID` or a resource's `venID` gets `403`. `Resource` carries `client_id` and requires
  `ven_id`.
- `ProgramRequest` has `event_payload_descriptors` and `report_payload_descriptors`; the
  `PayloadDescriptor` enum is gone.
- Timestamps are exactly `YYYY-MM-DDTHH:MM:SSZ` or a non-`-00:00` offset, written to the second.
- `Scope::DeleteReports` guards `DELETE /reports`; business logic no longer holds `write_reports`.
  `GET /notifiers` needs `read_ven_objects`.
- `Notification.targets`, `VenConfig::with_targets`, `Duration: Default` and
  `VtnConfig::program_name_lookup` are gone.
- `ClientError::TokenRefused { status, error }` carries the RFC 6749 `authError`.
- `VenRuntime::submit_due_reports` returns `Vec<FiledReport>` (`Created` or `Uploaded`).
- `Principal::expires_at`, set by an `Authenticator` from the credential's expiry.
- Storage schema version 3 (outbox socket routes). No migrations: recreate the database.
- Subscriptions are validated per entry: `WEBSOCKET` where it is not served, or with a
  `callbackUrl`/`bearerToken`, is `400`; `WEBHOOK` without webhook delivery is `501`.

### Added

- **WebSocket notifications** (feature `websocket`): `GET /notifiers/ws`, `wss` only, one
  connection per `clientID`, closed at `max_age` or token expiry. `VtnBuilder::websocket`,
  `openadr vtn --websocket [--websocket-without-tls]`; `Client::notifications()`;
  `ven::WebSocketPush`.
- **Report upload over MQTT:** `VtnBuilder::mqtt_uploads` / `--mqtt-uploads`, the upload topic
  endpoint, broker ACL rules, `openadr_mqtt_uploads_total{outcome}`; `ven::MqttUpload` and
  `VenRuntime::upload_over`.
- **Reporting by exception:** `ReportDescriptor::conditions()`, `core::Exceptions`; the VEN runtime
  files only when a condition trips or the heartbeat is due. The VTN refuses conditions without a
  `readingType`.
- **Payload labels:** label-first descriptor lookup; the VEN labels its report payloads.
  `DueReport::payload_label`, `DueReport::wire_type()`.
- **Pagination:** `limit` defaults to 50 and is capped, not refused; collection reads send
  `Link: rel="next"`, followed by `Client::get_all_json`, `Collection::list_all`,
  `openadr query --all` and the VEN runtime.
- New 1.1.0 fields stored and returned: `nestedTargets`, `payloadLabel`, `curveUnits`,
  `conditions`, event `attributes`, `mechanism`, `upstreamSupported`.
- `SubscriptionRequest::new`, `ObjectOperation::websocket`,
  `Report::payload_descriptor_in(&event, &program, type)`.
- A rejected token answers `401` with `error="invalid_token"`; an authenticator outage `503`.
- Conformance: 62 checks (13 new), 61 proven able to fail.

### Fixed

- **Privacy:** notifications carried every target of a programme or event; the embedded object is
  now target-hidden like a read.
- **Privacy:** a VEN could report on an event it cannot see, and so learn it exists.
- `randomizeStart` moved only the label, so a fleet still switched on the same second. The offset
  now applies during expansion (`core::StartJitter`, `IntervalExpander::with_jitter`).
- A VTN that pages smaller than asked no longer truncates a VEN's schedule.

## [0.11.1] — 2026-11-29

- **Fixed:** a peer's number could read as a neighbouring decimal (`122412415864951.39` as `…951.4`):
  `serde_json`'s default float parser is not correctly rounded. `serde_json/float_roundtrip` is now
  enabled, which Cargo enables for your build too.
- `sha2` 0.11 and `hmac` 0.13. A build on the current RustCrypto line, or with `sqlite`/`postgres`,
  compiles one copy of each. Signatures and `ETag`s are unchanged, pinned by known-answer tests.

## [0.11.0] — 2026-11-29

- **Breaking:** decimals are exact or refused. Writing one that binary64 does not carry exactly
  (over ~15 significant digits) fails, naming the value, instead of rounding. Reading yields the
  shortest decimal for the peer's binary64, so whatever is read writes back. A quoted coordinate
  binary64 cannot carry, or one above `i64::MAX`, is refused. The client reports a refused body as
  `ClientError::Encode`, before sending.
- **Breaking:** `Duration::from_secs` and `from_nanos` write `PT1H` and `PT1H30M0.5S`, not `PT3600S`
  and `PT5400.5S`. Adds `TryFrom<core::time::Duration>` and, with `jiff`, `TryFrom<jiff::SignedDuration>`.
- `openadr::model::Decimal` (also in the prelude): no `rust_decimal` dependency of your own.
- `EventRequest::with_event_name`, `with_duration`, `with_payload_descriptors`,
  `with_report_descriptors`; `ProgramRequest::with_interval_period`, `with_payload_descriptors`;
  `From` both descriptor flavours into `PayloadDescriptor`.

## [0.10.0] — 2026-11-29

- `Event::payload_descriptor_in(&program, type)` applies the programme's descriptors as defaults
  `[UG §7.6]`: the event's own descriptor wins whole; a programme with another id contributes nothing.
- `ProgramRequest::event_payload_descriptor` and `report_payload_descriptor` look up by payload type.
- The `jiff` feature adds `From` both ways between `model::Timestamp` and `jiff::Timestamp`. It adds
  no crate and builds without `std`.
- **Breaking:** `PayloadSpec` adds `description`, the definition's text from the Alliance's
  enumeration files (Apache-2.0).

## [0.9.0] — 2026-11-29

- The minimum Rust version is 1.88, down from 1.96. `sqlite` and `postgres` need 1.94 (`sqlx`).
  CI builds each floor against a lockfile resolved for it.
- Without default features the crate depends on `serde`, `serde_json`, `jiff`, `rust_decimal`,
  `rust_decimal_macros` and `thiserror` only. A test fails if that grows.
- `IntervalExpander::expand_report` places a report resource's readings in time, from its own
  `intervalPeriod` or from the event's interval ids.
- `Interval::payload`, `ExpandedInterval::payload`, `EventRequest::payload_descriptor` and
  `ReportRequest::payload_descriptor` look up by payload type.
- **Breaking:** `ReportPayloadDescriptor::accuracy` is `Option<Decimal>`.
- **Breaking:** `ExpandError` adds `Uncorrelated`, `UnknownIntervalId` and `AmbiguousOccurrence`.

## [0.8.0] — 2026-11-28

- **Breaking:** `model::Timestamp`, `Duration::Finite` and `Duration::span` use OpenADR types.
  Jiff 1 is internal. Use `Timestamp::{as_nanosecond, from_nanosecond}` to exchange instants
  with other libraries and `Duration::checked_add_to` for calendar arithmetic.

## [0.7.0] — 2026-11-24

- Fractional payloads and curve coordinates decode when another dependency enables
  `serde_json/arbitrary_precision`. This includes values inside event responses.
- **Breaking:** Payload points with duplicate coordinates are rejected.
- **Breaking:** `openadr conformance` exits with status 2 on setup or output errors. Status 1
  indicates a measured failure. For each role, the last explicit credential option wins.
- Added a public compatibility policy and release checks for the Rust API, Cargo features and
  minimum supported compiler.

## [0.6.0] — 2026-11-23

- Weekly interop readings include HTML and JSON, the UTC measurement time and the peer image digest.
  Infrastructure failures now fail the job before publication. A JSON report with zero attempted
  required checks returns `conformant: false`.
- The typed client and VEN can use an application-installed rustls provider, including AWS-LC.
  Default installations use the new `tls-ring` fallback. With default features disabled, install
  a provider at startup or explicitly enable `tls-ring`.
- **Breaking:** `install_crypto_provider()` returns a result when no provider is available.
- The `mqtt` feature exposes the shared broker transport when used on its own.
- Client and builder debug output omits credentials, cached tokens and URL paths.
- `ClientBuilder::trust_root_pem` adds a private CA. `Vtn::serve_tls_on` serves a pre-bound TLS listener.

## [0.5.1] — 2026-11-21

### Fixed

- **The GitHub Action** looked for `<archive>.tar.gz.sha256`; releases publish `<archive>.sha256`.
  `uses: hupe1980/openadr@v0.5.1` installs, verifies and runs. (`@v0.5.0` does not.)
- **The Homebrew formula** was not published for 0.5.0, for the same reason; 0.5.1 publishes it.

## [0.5.0] — 2026-11-21

The first five minutes. **Breaking**, deliberately — pre-1.0 changes are made in place.

### Added

- **`openadr dev`.** A VTN on loopback with a business-logic and a VEN client, a per-run token key,
  the inspector, and seeded data that moves: a 24-hour price curve rolled forward every quarter hour,
  a capacity event two minutes out, and one for a feeder the VEN cannot see. Credentials are printed
  and written to `.openadr-dev.env` (mode `0600`), which every command reads. A non-loopback
  `--listen` needs `--ephemeral`.
- **`openadr trigger event | cancel | report`** — make something happen on a dev VTN.
- **The inspector** (`openadr vtn --inspector`, on in `dev`): `/_inspect` shows a timeline of every
  event against *now*, which events a VEN can and cannot see — asked of the VTN with the VEN's own
  credential — and deliveries with a retry button. Three static files, no new endpoint, a strict
  Content-Security-Policy. `VtnConfig::inspector`.
- **`openadr explain <problem-type | check-id>`**, offline. Every CLI error carrying one of this
  VTN's problem types ends with the command to run.
- **A conformance report to share.** `--report report.html` (one page, failures first with their
  clause; no script; light, dark and print) and `--badge badge.json` (shields.io endpoint);
  `Report::to_html` and `Report::badge`.
- **A GitHub Action**: `uses: hupe1980/openadr@<tag>` runs the suite against your VTN in CI with
  a checksum-verified binary, a job summary and the report as an artifact.
- **Write-side privacy checks**: a VEN can neither replace nor delete another client's VEN object,
  resource or subscription (required), and the refusal is a `404` (recommended). 52 checks; 51 proven
  able to fail.
- **Homebrew**: `brew install hupe1980/tap/openadr`.
- `Display` for `Value` and `ValuesMap` (`PRICE 0.1785`).

### Changed

- **Breaking:** `model::problem::PROBLEM_TYPES` is replaced by `PROBLEMS`, carrying each type's
  status and meaning; `problem_type()` and `slug_of()` look one up. The published registry is held
  to the same text.
- `openadr conformance` reads `OPENADR_CLIENT_ID`/`_SECRET` and `OPENADR_VEN_CLIENT_ID`/`_SECRET`
  when no credential flag is given; `examples/ven` reads `OPENADR_URL` and the VEN credentials.
- **Fluvius NetFlex NL.2.5** moved the profile to OAuth2 through Entra ID and standard report
  payloads; `adapt::Fluvius` is documented as the NL.2.4 adapter it is.
- **The specification is pinned** (contributor tooling): `spec.lock` names the mirror commit that
  every drift check, `codegen` and `trace` read, and they refuse any other. `cargo xtask spec-sync`
  reaches it from any clean state — including the history the mirror rewrote on 2026-09-30 — and
  `--update` moves it, printing what changed. `cargo xtask inputs` reports weekly which external
  inputs have moved.
- **The licence statement is scoped**: only the specification's OpenAPI document is Apache-2.0,
  and it is the only part served or committed here.

### Fixed

- **An unreachable VTN is not a non-conformant one.** A request that never arrived is a skip; a run
  in which no required check could be attempted says *not measured* and exits `2`.

## [0.4.0] — 2026-09-14

The MQTT transport is this crate's own, and a sixth audit's findings. **Breaking**, deliberately.

### Added

- **`--storage-key`: subscriber credentials are encrypted at rest.** A subscription's `bearerToken`
  belongs to the subscriber; with a 32-byte key (hex or base64) it is sealed with AES-256-GCM and a
  per-value nonce, in the subscription row **and** in the notification queue derived from it.
  Without a key it is stored as given and the binary warns. Turning it on against an existing
  database needs no migration. `SqliteStorage::with_encryption_key` and
  `PostgresStorage::with_encryption_key` are the library form (D-145).
- **A `schema_version` stamp.** A database written by another release is refused at start-up, by
  name, instead of half loading — `CREATE TABLE IF NOT EXISTS` adds a missing table and never
  alters a present one, so a changed column used to produce a database half one shape and half
  another. Still no migrations: there is no released version to migrate from (D-146).
- **`openadr::mqtt` — an MQTT 3.1.1 client.** `codec` is packet encoding and decoding with no
  sockets and no runtime, tested against every truncation of every packet and every malformed
  length; `conn` owns one connection per task. A QoS 1 publish allocates its own identifier and
  resolves on the `PUBACK` (D-057), so correlation is a map lookup and any number of publishes are
  outstanding at once (D-133, D-141).
- **`VenRuntime::add_resource`.** A gateway that discovers an appliance after registering can now
  say so. `sync_resources` documented exactly that case and could not reach it: the wanted set lived
  in a configuration consumed at construction, so there was no way to name a resource the runtime
  did not start with (D-144).

### Changed

- **`MqttConfig::qos` is `openadr::mqtt::QoS`**, not a third party's. `MqttConfig::queue_capacity`
  and `MqttPushConfig::{reconnect_delay, queue_capacity}` are replaced by `max_backoff`.
- **`jsonwebtoken` stays at 9.x, on purpose.** From 10.0 its crypto backend is a choice between the
  provider `[bans]` refuses and a third implementation carrying a live RSA advisory. The upgrade was
  made and reverted on that evidence (D-142).
- `axum`, `tower-http`, `argon2`, `sqlx`, `reqwest`, `mdns-sd`, `jiff` and `uuid` are current.

### Removed

- **`rumqttc`.** With it went five `deny.toml` advisory exceptions — four against `rustls-webpki
  0.102`, one against the archived `rustls-pemfile` — every one of which named the same exit
  condition against a crate that had not released since November 2025 (R-019). `cargo deny` now
  passes advisories, licences, banned crates and registries with an **empty** ignore list.
- **`QoS::ExactlyOnce`.** It was settable because the enum was a third party's, and nothing here
  speaks QoS 2's handshake, so choosing it produced publishes that could only ever time out.
- **`ScheduleOptions::start_interval_is_first_covered`.** A flag offering the other reading of
  §7.5's `startInterval`, set by nothing but its own unit test, forking the three hardest branches
  in `core::report`. A specification's ambiguity is resolved once, in writing, by whoever read both
  examples — not deferred to a caller with less information (D-143).
- **`IntervalExpander::without_subdivision`** — public, no caller, no test, and it could not be
  right: `[UG §7.3]` makes a multi-value scalar payload *mean* that many sub-intervals, so turning
  it off produced windows the specification does not describe. Also `Decision::is_allowed` and the
  conformance binary's `SEVERITIES`, both dead behind an `#[allow(dead_code)]` (D-144).

### Fixed

- **A VEN stopped receiving notifications for ever after a broker restart.** Nothing read
  `session_present` `[MQTT 3.1.1 §3.2.2.2]`: the subscriber connected with `cleanSession = 0`,
  subscribed once and assumed the broker held its subscriptions. It is the silent failure per-VEN
  topics exist to prevent, arriving through the transport. The connection now holds its filters and
  re-sends them whenever the broker reports no restored session (D-141).
- `MqttConfig::url`'s documentation offered `ws://` and `wss://`; the URL parser one function away
  had always refused them. It refuses them by name, and a test says so.

## [0.3.1] — 2026-09-06

A release-pipeline fix. 0.3.0 shipped without its `aarch64-unknown-linux-musl` binary — the one the
single-binary site-controller deployment is for — because that job failed.

### Removed

- The `x86_64-apple-darwin` binary. GitHub has retired the Intel macOS runners, so building it would
  be the release matrix's only cross-compile, and macOS is Apple Silicon now. `cargo install openadr`
  still builds it from source.

### Fixed

- The `aarch64-unknown-linux-musl` binary builds. `upload-rust-binary-action` reaches for `cross`
  whenever the target triple differs from the host's, without asking whether only the *libc* differs;
  cross's last release assumes an x86_64 Linux host, so on the arm64 runner it tried to install an
  amd64 toolchain and rustup refused. Every target in the matrix is the runner's own architecture and
  now builds with plain cargo against the musl C compiler `musl-dev` provides.

## [0.3.0] — 2026-09-06

Pre-1.0: this release breaks. There is no migration path and none is needed — the schema is applied
on connect, and a change to it is a change to the file format.

### Breaking

- A `target` may no longer contain a comma. `?targets=a,b` is accepted as two targets — a leniency
  both forms of which occur in the field — so a target carrying one was a single value on the way in
  and two filter terms on the way out, in the one place where that difference decides who sees whose
  dispatch schedule. Narrower than the schema by one character, and refused at the edge with an error
  that names the field (D-132).
- `DispatchConfig::lease` is gone; `DispatchConfig::attempt_timeout` replaces it and the lease is
  derived. The two were bounds on one quantity, and with the shipped defaults they were exactly
  equal — so any scheduling jitter put a second dispatcher onto entries the first was still
  delivering (D-134).

### Added

- **Reports carry a `payloadDescriptor`.** `[UG §7.6]`: a payload is deliberately just a type and
  values, and the descriptor is what supplies the unit and reading type needed to interpret them.
  The VEN runtime filed reports without one, so every series it sent was bare numbers whose unit a
  consumer had to assume — while this project's own conformance suite fails a *peer* for dropping
  them. Everything the descriptor needs came from the `reportDescriptor` that asked for the report
  (D-140).
- **Aggregate reports.** A `reportDescriptor` with `aggregate: true` asks for one resource entry
  named `AGGREGATED_REPORT`, and `[UG §7.7]` defines aggregation as a sum. The VEN runtime now
  performs it: a meter reports per resource as it always did, and the runtime sums the series
  interval by interval and payload by payload on exact decimals, then names the result. A meter that
  must aggregate differently returns the reserved name itself and is left alone; a payload addition
  is not defined on is a refusal naming the type. `core::aggregate` and `core::AggregateError` are
  public, so a VEN not built on this runtime can use the same rule (D-139).
- `webhook::echo_challenge` and `webhook::ECHO_PARAM` — the receiver's half of the proof-of-control
  challenge, on the same terms as the signature verifier: `no_std`, no HTTP stack, no `vtn`. It is
  the first thing a subscriber has to answer and the only one that decides whether a subscription is
  created at all, and the crate shipped only the asking half of it (D-135).
- `model::MAX_PAGE_LIMIT` — the schema's cap on `limit`, in the wire model, with the three callers
  that each used to write it out for themselves (D-131).
- A fault table for the conformance suite: thirty-nine deliberately broken VTNs, each naming exactly
  the checks that must catch it, replacing seven hand-written weakenings. **47 of the 48 checks are
  now proven able to fail**, against 7 before anybody counted; the one that is not is named with its
  reason. Building it found four checks that could not fail — `targets-accept-both-forms` compared
  two empty lists with each other, and two ownership checks asserted that nothing foreign appeared in
  a collection holding nothing foreign — all three now seed the state they are about (D-138).
- Six tests for requirements that were covered only by a doc comment: the listener offers TLS 1.2 and
  1.3 and is asserted against a client pinned to each; the MQTT protocol level is read off the
  CONNECT packet rather than taken from a dependency's default; the mTLS notifier binding's key
  spellings are pinned against the binding document's worked example; a `POST` is asserted to stamp
  `id` and both timestamps *and* to ignore the ones a client sends; and a VEN enrols over a real
  socket from a URL, a `clientID` and a `clientSecret` and nothing else — the client's half of the
  client-credentials grant, which had never run outside the router (D-136).
- `cargo xtask trace` grades each citation by where it is written — a conformance check, a test, or a
  doc comment — and reports how many requirements are named by something that *runs*. 34 of 34, with
  a ratchet CI enforces (D-136).

### Fixed

- Three conformance checks could not fail. `targets-accept-both-forms` compared two unfiltered reads
  to each other and agreed with itself against a VTN that ignored `?targets=` entirely;
  `ven-reads-only-its-own-resources` and `ven-reads-only-its-own-subscriptions` asserted that no
  foreign object appeared without ever creating one. A run against a VTN that reads every credential
  as business logic now trips all three (D-138).
- The VEN runtime no longer stops at a peer's page boundary. `sync` decided it held every event by
  comparing one page's length against 50 — the schema's *maximum* for `limit`, which has no default —
  while sending no `limit` at all. Against a VTN that pages at twenty it saw twenty events, concluded
  that was the collection, and followed a truncated schedule indefinitely with a `200` at both ends.
  The limit is now named on the request and the comparison is against what was asked for (D-131).
- The MQTT publisher overlaps its broker round trips. Its lock covered the whole publish-to-`PUBACK`
  round trip rather than the queue-to-write step correlation actually needs, so exactly one broker
  notification was in flight at a time — which made the time to clear a batch the sum of its publish
  timeouts and reinstated, invisibly, the failure `DispatchConfig::concurrency` exists to prevent
  (D-133).
- A delivery attempt is bounded by the dispatcher rather than only by the transport, so a transport
  with a longer timeout — or none — cannot hold an outbox entry past its lease (D-134).
- A JWKS that is failing is fetched once per `min_refresh_interval` rather than once per request. The
  window was measured from the last *successful* fetch, so while the authorization server was down
  there was no successful fetch to be too soon after and the limit never applied — every incoming
  token opened another request to a server already in trouble. A token that cannot be checked because
  the key set could not be refreshed now answers `Unavailable` rather than `Invalid`, so an operator
  is not sent hunting for a credential problem (D-137).
- A refusal of a malformed body names its position once rather than twice, and names the value it
  refused rather than reciting it: `serde_json` already ends its own message with "at line L column
  C", and a 200-character `programName` used to come back in full.
- The release workflow creates the GitHub Release before uploading binaries into it. The job that
  created it depended on the jobs that upload to it, so every target built and then failed with
  `release not found`, and no release ever carried a binary.
- Documentation no longer claims the tree has no C in it. `ring` and, under the `sqlite` feature,
  SQLite are vendored C that cargo builds; the property that actually holds — and the one that makes
  cross-compilation ordinary — is that no C *library* has to be installed.

## [0.2.0] — 2026-09-06

### Security

- A credential carrying only the `read_bl` scope no longer resolves to the business-logic role.
  `read_bl` gates five endpoints — the collection-wide MQTT topic listings — and read as an identity
  it granted unrestricted reads of every VEN's reports and every targeted event, because business
  logic is the role object privacy does not apply to. It now passes the read gate as an ordinary
  identified client and confers nothing else (D-121).
- The `/notifiers/mqtt/topics/…` handlers check the caller's scope before they check whether a broker
  is configured, so an unauthorised caller no longer learns the deployment's shape (D-121).

### Breaking

- `problem.type` URIs move from `https://openadr.dev/problems/` to
  `https://hupe1980.github.io/openadr/problems/`, a domain this project publishes, and each one now
  resolves to documentation of that type. A client matching on the literal URI must be updated
  (D-119).
- `vtn::api::fanout` splits into `fanout` for `program` and `event` and `fanout_owned` for `ven`,
  `resource`, `report` and `subscription`. Only an embedder that calls the API module directly is
  affected; the router is unchanged (D-124).
- `Scopes::is_business_logic` no longer returns `true` for `read_bl` alone (D-121).
- `POST`/`PUT /events` reject a body whose `duration`, `intervalPeriod.duration` or `randomizeStart`
  is negative. The schema's pattern permits a leading `-`; nothing OpenADR uses a duration for has a
  backwards reading, and such an event was accepted and then inert for ever (D-126).

### Added

- `Duration::is_negative`, so a client can report what a peer sent without the model refusing it
  (D-126).
- `cargo xtask trace` — every `MUST` and `SHALL` in the Definitions and the notifier binding document
  is matched against the clause citations in the source. 34 of 34, nothing exempted, and CI fails
  when a release adds a requirement nobody places (D-130).
- `cargo xtask check-suite` — fails if a `Storage` method has no behaviour in the shared conformance
  suite, or if a behaviour is written and left out of the run list (D-129).
- `cargo xtask check-problems` — fails if a `problem.type` URI would resolve to nothing (D-119).
- Five storage conformance behaviours, taking the suite from 52 to 57: the owner lookup including its
  absent case, update and delete across every collection, backend liveness, and that waiting for work
  returns inside its budget. Four of the six collections had no update or delete behaviour, so the
  SQL backends' write paths for them were exercised only in memory (D-129).

### Fixed

- `Vtn::serve_tls` starts the retention sweeper, which only `Vtn::serve` did. A VTN configured to age
  reports out and served over TLS aged nothing out — on the deployment `--tls-cert` exists for
  (D-128).
- `VenRuntime::time_to_next_wakeup` measures to the nanosecond rather than to the whole second. A
  transition 999 ms away rounded to a second late; one 1 ms away rounded to zero, and the loop then
  synced in a tight circle until the second turned over (D-122).
- Deleting a programme clears the target rows of the subscriptions its cascade removes. `object_target`
  is polymorphic and carries no foreign key, so nothing cascades into it; both SQL backends leaked
  rows for every programme-scoped subscription ever deleted (D-123).
- The PostgreSQL schema is applied under an advisory lock. `CREATE TABLE IF NOT EXISTS` is not safe to
  run concurrently, so two instances starting at once — a rolling deploy — could fail with an error
  naming an internal catalogue index (D-125).
- The JWKS key cache serves a key it already holds when the cache is stale and the refresh is
  rate-limited. Setting `refresh_after` below `min_refresh_interval` put every request in the gap
  between the two and refused every token (D-127).
- `POST /reports` no longer sweeps every VEN's grant when a broker is configured. It reaches exactly
  one VEN topic, and the snapshot is now one indexed lookup: 9.58 ms → 0.56 ms p50 at a thousand VENs
  on SQLite, with the dependence on fleet size gone rather than reduced (D-124).
- Prometheus label values escape a newline as well as a quote and a backslash.

### Changed

- `cargo test` runs in parallel again. Each PostgreSQL test creates a database of its own, so
  `--test-threads=1` is no longer needed to keep them from deadlocking on `TRUNCATE … CASCADE`
  (D-125).
- `tests/load.rs` builds a clean backend per row and serialises its four cases. Rows had been
  inheriting each other's data, and the cases had been racing for one machine and one SQLite file.
  Report ingest is now measured with and without a broker, which is the configuration that hid
  D-124.
- `cargo xtask` exits non-zero on an unrecognised command instead of printing usage and succeeding.

## [0.1.0] — 2026-09-06

Initial implementation: the wire model, the payload schema, the domain core, the VTN server with
three storage backends, the typed client, the VEN runtime, webhook and MQTT transports, mDNS
discovery, TLS, and the black-box conformance kit.

[0.16.0]: https://github.com/hupe1980/openadr/releases/tag/v0.16.0
[0.15.0]: https://github.com/hupe1980/openadr/releases/tag/v0.15.0
[0.14.1]: https://github.com/hupe1980/openadr/releases/tag/v0.14.1
[0.14.0]: https://github.com/hupe1980/openadr/releases/tag/v0.14.0
[0.13.0]: https://github.com/hupe1980/openadr/releases/tag/v0.13.0
[0.12.0]: https://github.com/hupe1980/openadr/releases/tag/v0.12.0
[0.11.1]: https://github.com/hupe1980/openadr/releases/tag/v0.11.1
[0.11.0]: https://github.com/hupe1980/openadr/releases/tag/v0.11.0
[0.10.0]: https://github.com/hupe1980/openadr/releases/tag/v0.10.0
[0.9.0]: https://github.com/hupe1980/openadr/releases/tag/v0.9.0
[0.8.0]: https://github.com/hupe1980/openadr/releases/tag/v0.8.0
[0.7.0]: https://github.com/hupe1980/openadr/releases/tag/v0.7.0
[0.6.0]: https://github.com/hupe1980/openadr/releases/tag/v0.6.0
[0.5.1]: https://github.com/hupe1980/openadr/releases/tag/v0.5.1
[0.5.0]: https://github.com/hupe1980/openadr/releases/tag/v0.5.0
[0.4.0]: https://github.com/hupe1980/openadr/releases/tag/v0.4.0
[0.3.1]: https://github.com/hupe1980/openadr/releases/tag/v0.3.1
[0.3.0]: https://github.com/hupe1980/openadr/releases/tag/v0.3.0
[0.2.0]: https://github.com/hupe1980/openadr/releases/tag/v0.2.0
[0.1.0]: https://github.com/hupe1980/openadr/releases/tag/v0.1.0
