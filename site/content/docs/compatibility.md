+++
title = "Compatibility"
description = "What an openadr upgrade can change for a Rust application, a VEN appliance or a scripted VTN, and what 1.0 will promise."
weight = 111
+++

## Choosing an upgrade

In 0.x, an upgrade can require changes to your code, commands or database; read the release
changelog first. The crate version and OpenADR wire version are independent.
`openadr version` prints both, and Rust applications can read `openadr::SPEC_VERSION`.

From 1.0 onward, adopting a new OpenADR specification release requires a new major crate version.
A fix that brings behavior into line with the supported specification can ship in a patch. The
current wire model implements OpenADR 3 release 1.1.0, and only that release: a 3.1.0 peer is not
supported. [Reading the specification](@/docs/spec-notes.md) and
[Specification coverage](@/docs/spec-coverage.md) have the details.

## What 1.0 covers

| Surface | Upgrade policy |
| --- | --- |
| Rust library | Documented public paths, reexports, fields, variants, traits and their implementations are API, including paths outside the prelude. Breaking a supported use requires a major release. Private items, `#[doc(hidden)]` helpers, example source and contributor tools are internal. |
| Cargo features | Public feature names, capabilities and default membership are supported. Removing, renaming or weakening a feature, or changing the defaults, requires a major release. New opt-in capabilities can ship in a minor. |
| Rust compiler | The manifest declares the minimum supported Rust version, currently 1.88. `sqlite`, `postgres` and `cli` need 1.94, which `sqlx` requires. CI builds each floor against a lockfile resolved for it. A minor release may raise a floor with a changelog entry. Patch releases retain it. |
| Embedded builds | The model, schema and core support `no_std` with an allocator on `thumbv7em-none-eabihf` and `wasm32-unknown-unknown`. Dropping either target or requiring `std` for these layers requires a major release. |
| CLI automation | Documented command names, flags, environment variables, exit statuses and machine-readable output fields retain their meanings for the same enabled features. Removing or changing one incompatibly requires a major release. JSON readers should accept additional fields. Human-readable help, logs and table layouts may evolve. |

For example, `openadr conformance --json` returns status **0** for a passing measurement, **1** for
a measured failure, **2** when the command cannot complete a measurement or produce its requested
output, and **130** when it was interrupted. With `--strict`, any failed check counts. An option wins
over its environment variable, and an empty variable counts as unset.
[Conformance command](@/docs/conformance.md)

CI compares the public API, the features and the compiler floor with a
[checked-in inventory](https://raw.githubusercontent.com/hupe1980/openadr/main/.github/compatibility/public-api.txt)
on every change.

A durable VTN should also check the [storage schema version](@/docs/storage.md#migrations) before an
upgrade.
