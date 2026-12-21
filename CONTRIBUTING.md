# Contributing

Thanks for taking a look. This project values small, verifiable changes.

## Setup

```sh
git clone <repo> && cd subd
cargo build
cp config.example.json config.json
```

You need an `xray` binary on `PATH` (or `test.xray_bin` in the config) for the
`check` command; `build` and `serve` work without it.

## Before you open a PR

All of these must pass:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same. A change without a test is a change without proof: add one
that fails before and passes after.

## What belongs where

| You want to... | Touch |
|---|---|
| support a new link scheme | `src/parse.rs` (+ tests) |
| support a new client format | `src/format.rs` (+ tests) |
| change how nodes are probed | `src/xray.rs`, `src/check.rs` |
| change the HTTP surface | `src/server.rs`, `docs/ARCHITECTURE.md` |
| change persisted data | `src/registry.rs` + a migration + a fixture test |

## Rules

- Keep dependencies few. Justify a new crate in the PR description.
- Never print or log node UUIDs, passwords or the share token.
- Data-format changes need a schema bump and a migration path
  (see ARCHITECTURE.md, *Versioning and migration policy*).
- Commit messages: short imperative subject, body explains the *why*.

## Reporting bugs

Use the issue template. Redact credentials from any logs or config you paste
(replace UUIDs/passwords with `...`).
