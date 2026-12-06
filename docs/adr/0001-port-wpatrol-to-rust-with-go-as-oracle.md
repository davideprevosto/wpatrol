# 0001 · wpatrol is ported to Rust on feature/rust, with the Go binary as the behavioural oracle

Status: accepted (2026-12-06) · Contracts: all of `docs/contracts/` · Epic: see the epics labelled `epic` on GitHub

## Context

wpatrol is a single static binary (Go, `CGO_ENABLED=0`, Linux amd64 and arm64) that finds every WordPress installation on a server and checks it from the outside: files read as text, databases read-only, alerts by email and Discord, events for SIEMs, signed self-update. About 21,000 lines in 17 packages under `internal/`, with tests next to the code.

The maintainer wants to try a port to Rust, as an experiment that must not disturb the Go releases, and has no Rust experience: the work is done by agents and has to be verifiable without reading Rust.

## Decision

Decided by the maintainer on 2026-12-06.

1. **The port lives on the `feature/rust` branch** of the fork. `main` and the Go releases are untouched; task branches start from `feature/rust` and merge back into it.
2. **Rust code lives in `rust/`**, next to the Go code, which stays in place until the port is complete. Nothing in the Go tree is changed by the port except shared test fixtures (`dev/`), and then only additively.
3. **The Go binary is the oracle.** The Rust binary must behave like the Go binary of the same commit: same commands and flags, same exit codes, same JSON output, same text output (colors and emoji included), same files written, same notifications and events. Where the two differ, Go is right unless an ADR says otherwise.
4. **"Ported" is measurable**: an area is ported when every rule of its contract (ADR 0003) has a passing test against the Rust binary, and the parity tests that run both binaries on the same fixtures agree.
5. **Intentional differences need an ADR** (a bug in Go not reproduced, a Go-only detail such as `internal/memlimit`). Without one, a difference is a bug of the port.
6. **The Go principles stay principles**: the port never runs the code of the sites, only reads databases, and reports what it could not check (README, "Principles").

## Consequences

- The Go tree is the specification of record until the port ends; a fix made in Go on `main` during the port must be merged into `feature/rust` and its contract updated.
- Parity tests need both toolchains in CI (Go and Rust).
- Release, signing and installer stay Go-only until a later ADR decides how the Rust binary is released.
- Whether `rust/` replaces the Go tree, and when, is left to a later ADR.

## Rejected

- Rewriting with a new design: nothing to compare against, and a maintainer without Rust experience could not tell whether it works.
- Porting in place, package by package, mixing Go and Rust in one binary: FFI between Go and Rust gives up the static, CGO-free binary.
