+++
title = "Documentation"
description = "Everything needed to run an OpenADR 3 VTN, write a VEN against one, or embed the wire model and domain core in something else."
sort_by = "weight"
template = "section.html"
+++

`openadr` implements [OpenADR 3](https://www.openadr.org/specification), release 1.1.0, in Rust:
the wire model, a deterministic domain core, a VTN server, a VEN runtime and a typed client, in one
crate sliced with Cargo features.

- New to the protocol: **[What OpenADR is](@/docs/what-is-openadr.md)**
- Run a VTN: **[Getting started](@/docs/getting-started.md)**
- Query a VTN from a shell: **[the command line](@/docs/cli.md)**
- Write a VEN: **[the VEN runtime](@/docs/ven-runtime.md)**
- Test any VTN against the specification: **[measuring a VTN](@/docs/conformance.md)**
- Deploy: **[the security model](@/docs/security.md)**
- Where this crate interprets an ambiguity: **[Reading the specification](@/docs/spec-notes.md)**
- Upgrades: **[the compatibility contract](@/docs/compatibility.md)**

API reference is on [docs.rs](https://docs.rs/openadr).
