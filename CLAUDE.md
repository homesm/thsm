# CLAUDE.md

thsm: HomeSM's Thread border router in Rust. A host Thread stack on an OpenThread radio
co-processor (Spinel), border routing, SRP, DNS-SD, commissioning; standalone with its own
web UI, JSON API, OTBR-compatible REST API and MQTT (with Home Assistant discovery), and
HomeSM's `thread` module. Read `docs/architecture.md` first.

## Priorities, in order

1. Stability
2. Least RAM
3. Least CPU

The acceptance criterion is a fully working solution: a person forms or restores a Thread
network, and Matter (or other) Thread devices commissioned by a controller work through it.

## Build and check

- Everything builds in the builder image, which `sh homesm-kit/packaging/build-image.sh` makes
  once: `sh tools/cargo.sh <command>`, e.g.
  `sh tools/cargo.sh cargo test --workspace`. The target directory is the Docker volume
  `thsm-target`; parallel builds use `THSM_TARGET=thsm-target-<n>`.
- `sh tools/cargo.sh sh tools/check.sh` must pass before a change is done: format, clippy with
  warnings as errors with and without `homesm-module`, tests, the UI build.
- The module role: `--features homesm-module`.
- `homesm-kit/` is a copy of what is needed of HomeSM (crates, builder image, module build): never
  edit it here; HomeSM's `node tools/module-kit.mjs <this checkout>` writes it anew.
- On GitHub `.github/workflows/check.yml` runs `tools/check.sh`, and `release.yml` releases the
  module after each merge.
- SMHUB build: `cargo zigbuild --profile module --target riscv64gc-unknown-linux-musl`.

## Rules

- No `unwrap`, `expect`, `panic!` or `unsafe` outside tests (the lints refuse them).
- Every queue, table, buffer, cache and connection count has a limit, written next to it and
  in `docs/architecture.md` (Limits).
- Nothing polls: inputs are pushed, timers are exact (`Node::next_timeout`).
- The engine crates (`thsm-proto`, `thsm-crypto`, `thsm-dns`, `thsm-stack`) do no I/O and read
  no clock; time is passed in as milliseconds.
- A new direct dependency needs a row in `docs/dependencies.md` with its reason; versions
  follow HomeSM's workspace where both use a crate.
- Documents are final, not a diary: they describe the system as it is.
- References: OpenThread and ot-br-posix (BSD-3-Clause) are read for protocol behaviour; the
  code here is written for this project. `third_party/licenses/` keeps their notices.
