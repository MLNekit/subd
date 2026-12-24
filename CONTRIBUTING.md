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

Three checks go further and need Docker (CI's docker job runs only the first;
the other two download their client, so they stay manual and should be run
after touching `src/xray.rs`, `src/format.rs` or the publish path):

```sh
docker build -t subd-e2e . && pwsh scripts/docker-e2e.ps1     # HTTP surface + clean stop
# the whole local journey against a real Xray (downloads it; see the header):
docker run --rm -v "$PWD:/src" -v subd-e2e-target:/target -w /src \
  -e CARGO_TARGET_DIR=/target rust:alpine sh -c \
  "apk add --no-cache curl unzip ca-certificates python3 >/dev/null && \
   cargo build -q --bin subd && sh scripts/e2e-local.sh /target/debug/subd"
# the Clash and sing-box outputs checked by the real mihomo and sing-box
# (glibc: the published sing-box build needs it):
docker run --rm -v "$PWD:/src:ro" -v subd-e2e-target:/target:ro debian:trixie-slim sh -c \
  "apt-get update >/dev/null && apt-get install -y curl ca-certificates tar gzip >/dev/null && \
   sh /src/scripts/formats-e2e.sh /target/debug/subd"
```

The second one is how the outbound generation is checked against the current
Xray-core (which removed the nested settings and `allowInsecure`) and how the
whole journey - source, probe, publish, all four formats, history, rollback,
backup, restore - is exercised together. The third one parses our Clash YAML
and sing-box JSON with the real clients.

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
