# 0005 · The port goes on only if Rust is clearly faster on real checks

Status: proposed · Contracts: none · Epic: "Go/no-go: benchmark Rust against Go on real checks" on GitHub

## Context

The maintainer expects a Rust wpatrol to be clearly faster than the Go one, and wants to stop the port if it is not (2026-12-06). The port is large (about 21,000 lines, 19 contract areas), so the question must be answered before the contracts and the port start.

Most of a scan is spent reading files of the sites and matching them: malware signatures and PHP content patterns (`internal/checks/signatures.go`, `phpcontent.go`, `uploads.go`, about 30 regular expressions over every PHP and JavaScript file) and core integrity (`internal/checks/core.go`, an MD5 of every core file compared with the official checksums). Database and network checks wait on servers, where the language matters little.

Go's `regexp` and Rust's `regex` both guarantee linear time (RE2 family, no backtracking), so the same patterns can be compared fairly; Rust's engine is usually much faster on large inputs. Hashing and directory walking are bound by the disk and the kernel as much as by the language, so the gain there may be small.

## Decision

Proposed on 2026-12-06; the maintainer sets the thresholds before the numbers exist and decides on the report.

1. **The benchmark comes first.** Every other task of the port is blocked by its report.
2. **What is measured**: the Go binary against a minimal plain-Rust prototype of the hot checks (malware and PHP content signatures, core integrity), on the same corpus, inside a Linux container on the same machine, native architecture only. The framework of ADR 0002 is irrelevant to these code paths and is not used.
3. **Same work, proven**: the prototype applies the same file selection rules (extensions, size caps, excluded directories) and the same patterns as Go, and must report the same matches on the corpus; otherwise the numbers are not comparable and are not used.
4. **Measures**: wall time (median of 10 runs, warm and cold page cache), CPU time, peak memory; for the whole hot-check run and for each check alone.
5. **Thresholds, confirmed by the maintainer on 2026-12-06, before any measurement:**
   - **go on** if the Rust prototype is at least **2×** faster in median wall time on the warm-cache whole run, with equal findings;
   - **maintainer decides** between **1.3×** and 2×, weighing memory and the other results;
   - **stop** below 1.3×: the port is closed, the issues of the other epics are closed as not planned, and `feature/rust` stays as a record.

## Consequences

- The contracts, the spike and the harness wait for the report, a few days at most.
- The prototype is throw-away code in `rust/bench/`; if the port goes on, its matching code may be reused by the malware and integrity port tasks, after their contracts.
- A gain measured on the hot checks is an upper bound for a whole scan: database and network time do not shrink.

## Rejected

- Benchmarking after the port: the cost of the port would be spent before knowing whether it is worth it.
- Micro-benchmarks of single functions only: they overstate gains that the disk and the walk then hide.
