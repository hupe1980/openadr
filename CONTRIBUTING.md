# Contributing

This is a pre-1.0 implementation of a grid-control protocol; the most valuable contributions find
where it is wrong.

## The single most useful thing

**Run it against your VTN, or your VEN, and report what disagrees.**

```console
$ cargo run --features cli -- conformance \
      --url https://your-vtn.example.com/openadr3/1.1.0 \
      --bl-token "$BL" --ven-token "$VEN" --ven-client-id your-ven-client
```

The suite runs black-box over HTTP against any OpenADR 3 (1.1.0) VTN and cites the specification
sentence behind every check. A failure may be your VTN's or the suite's; report both.

`cargo test --all-features --test interop -- --ignored --nocapture` runs it against three
other VTNs in containers it starts itself.

## Building and testing

```console
$ cargo test --workspace --all-features
$ cargo clippy --workspace --all-features --all-targets -- -D warnings
$ cargo fmt --all
$ cargo xtask check-drift          # fails if the Alliance's payload enumerations changed
$ cargo xtask check-model          # fails if the wire model and openadr3.yaml disagree
$ cargo xtask check-messages       # fails if a type judges a generated message unlike the document
$ cargo xtask check-paths          # fails if a declared endpoint is unrouted or wrongly scoped
$ cargo xtask check-problems       # fails if a problem.type URI would resolve to nothing
$ cargo xtask check-suite          # fails if a Storage method or a written behaviour goes unrun
$ cargo xtask trace                # fails if a MUST or SHALL sits in a section nothing cites
```

The PostgreSQL storage tests start their own container when no server is configured, so
`cargo test` exercises all three backends. Without Docker they fail; `OPENADR_TEST_POSTGRES=off`
skips them, and any other value is the URL of an existing server, as in CI. Each test creates its own database, so tests run in parallel:

```console
$ docker run -d --rm --name pg -e POSTGRES_PASSWORD=openadr -e POSTGRES_USER=openadr \
      -e POSTGRES_DB=openadr -p 5432:5432 postgres:17-alpine
$ OPENADR_TEST_POSTGRES=postgres://openadr:openadr@localhost:5432/openadr \
      cargo test --all-features
```

```console
$ cargo test --all-features --test broker -- --ignored --nocapture
```

Brings up `deploy/compose.yaml` (the shipped image and `emqx.conf`, a real EMQX) and asserts four
things about what arrives on the broker, including that one VEN cannot read another's topic. Run it
for any change to MQTT or object privacy. `OPENADR_VTN_URL` and `OPENADR_BROKER` point it at an
existing stack.

Fuzzing needs a nightly toolchain and `cargo install cargo-fuzz`. The targets are `message`, `event`,
`mqtt` and `webhook`; a crash is written to `fuzz/artifacts/`:

```console
$ cargo xtask fuzz-seeds           # corpus and dictionary, from the OpenAPI document
$ cargo +nightly fuzz run message -- -max_total_time=60 -dict=fuzz/message.dict
```

The specification inputs are pinned in `spec.lock`. The OpenAPI document is vendored as
`spec/openadr3-v<version>.yaml` and verified against its digest before anything reads it.
- `cargo xtask spec-sync` puts the Alliance's public enumeration schemas at the pinned commit in a
  git-ignored reference directory (`OPENADR_REFERENCE` chooses it); the payload-table generator and
  `check-drift` need it. `--update` moves the pin to the schemas' head and prints what changed —
  commit that diff on its own.
- The Definition is not redistributable. `cargo xtask trace` reads it from
  `OpenADR-3-specification-v<version>/` in the reference directory when you have the release
  package, otherwise from the checked-in section index `spec/definition-v<version>.sections`
  (headings and counts only), which `cargo xtask trace --update` rewrites. Never commit the
  Definition or User Guide.
- `cargo xtask inputs` reports which other inputs — peer releases, profile validators, the Fluvius
  PDF — have moved since `inputs.lock` recorded them; CI runs it weekly and files an issue.

## Reviewing a public interface change

Run the same read-only check as release CI. The first command also installs the pinned tools:

```sh
python3 .github/compatibility/check.py --install-tools
python3 .github/compatibility/check.py
```

A diff lists the affected signatures, features or compiler floor. For an intentional change, run
`python3 .github/compatibility/check.py --update`, inspect the diff in
`.github/compatibility/public-api.txt`, and describe the consumer impact in the changelog.
CI uses Linux. The inventory covers the all-features library, omitting blanket implementations
and keeping derived and auto-trait ones. [Compatibility policy](https://hupe1980.github.io/openadr/docs/compatibility/)

## Cutting a release

Update the changelog, workspace version and lockfile. Commit the release, then push the matching
`v<version>` tag. The release workflow checks the tagged commit, publishes the crate through
crates.io Trusted Publishing, and distributes CLI binaries, checksums, a CycloneDX SBOM, a signed
container image and a Homebrew formula. The Homebrew job uses a GitHub App scoped to the tap.

## What a change should come with

- **A test that fails without it.**
- **A comment on *why*, not what** — including the alternative rejected.
- **A storage behaviour, if it touches storage.** The backends are interchangeable only as far as
  `src/vtn/store/suite.rs` says. The list is written by hand, so adding one fails to compile until
  every backend runs it.
- **A conformance check, if it is a specification rule**, citing the clause it tests. A check that
  cannot cite a sentence belongs at `Severity::Extension`.

## Things that will come up in review

- **Filter, then order, then paginate** — in the query, never after.
- **Sentinels are types.** `P9999Y` and `0001-01-01` never travel as ordinary values.
- **Money is `Decimal`,** never `f64`.
- **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
- **`model`, `schema` and `core` must build with `--no-default-features`** for
  `thumbv7em-none-eabihf` and `wasm32-unknown-unknown`. CI checks it.
- **No unused feature flags** (every flag is read by a `cfg`), and no functions without a caller.

## Licence

By contributing you agree that your work is licensed under Apache-2.0 OR MIT, matching the project.
