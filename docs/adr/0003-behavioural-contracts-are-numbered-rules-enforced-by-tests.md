# 0003 · Behavioural contracts are numbered rules, each enforced by a test that carries its ID

Status: accepted (2026-12-06) · Contracts: `docs/contracts/README.md` · Epic: "Behaviour inventory and contracts" on GitHub

## Context

The port has to reproduce the behaviour of the Go binary (ADR 0001), and the work is spread over many agents that each see one issue. They need a short, stable statement of what to reproduce, and the maintainer needs to know it is reproduced without reading Rust.

A rule written only in prose drifts from the code; a rule written only in a test is hard to find and to review. The two are joined by an ID.

## Decision

Decided on 2026-12-06 (the maintainer left the form to the orchestrating agent).

1. **One contract file per area** in `docs/contracts/<area>.md`, with the rules numbered `AREA-NNN` (for example `SCAN-007`). Areas and format are in `docs/contracts/README.md`.
2. **A rule is observable behaviour** at the boundary of the program or of a module: input, output, exit code, file written, message sent, query run. Not how the code is written.
3. **Each rule names its source** in the Go code (file and function) or in the README section it comes from.
4. **Each rule is enforced by at least one test whose name contains its ID** in lower case with an underscore (`scan_007_...`). Parity tests run the Go and the Rust binaries; unit tests may enforce rules internal to a module.
5. **A coverage check fails CI** when a rule has no test, or a test names an ID that does not exist.
6. **The ID never changes and is never reused.** A rule that no longer holds is marked `withdrawn` with the ADR that withdrew it.
7. **Contracts are written from the Go code first**, before the Rust code of the area, and reviewed by the maintainer like any pull request.

## Consequences

- Contracts describe Go as it is, bugs included; a bug found while writing one is recorded as an issue, not silently fixed in the rule.
- Issues and ADRs cite IDs and do not restate rules: the contract is the only place a rule is written.
- Writing contracts for about 21,000 lines of Go is a large part of the work and comes before the port of each area.

## Rejected

- Rules only in the code (tests as the sole specification): an agent working on one issue cannot find the rules of an area without reading every test.
- Rules only in documents: nothing proves the Rust code obeys them.
- Gherkin with a BDD runner: another tool and syntax to learn for no gain over named tests.
