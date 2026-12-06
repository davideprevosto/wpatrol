# Decisions (ADR)

Each file is one project decision: what was chosen, why, and what follows from it. The format is Michael Nygard's Architecture Decision Record: Context, Decision, Consequences.

## Rules

1. **One decision per file**, numbered in order of arrival: `NNNN-short-title.md`. A number is never reused.
2. **Write it when the decision is taken** (by the maintainer, or proposed by an agent and confirmed by the maintainer), even before the code exists. The status says where it stands.
3. **Statuses:** `proposed` (waiting for a decision or for a spike), `accepted (date)`, `superseded by NNNN`, `rejected (date)`. An agent may write a `proposed` ADR; only the maintainer moves it to `accepted`.
4. **An accepted ADR is not rewritten.** If the decision changes, a new ADR explains what changes and why; in the old one only the status line changes. Typos and links can be fixed.
5. **Known limits are snapshots**, with their date: they describe the code of that day. A limit that is solved is removed; the commit that solves it is the record.
6. **No diary**: commits, test counts and who did what belong to git and to the issues, not here.
7. **Behaviour lives in the contracts, not in ADRs.** Rules an implementation must obey are numbered in `docs/contracts/` and enforced by tests that carry their ID (ADR 0003). An ADR cites rule IDs; it never restates them.
8. **Work lives in GitHub issues** (ADR 0004). An ADR may name the epic that implements it; plans and checklists go in the issues, not here.

## Template

```markdown
# NNNN · Title stating the decision

Status: proposed | accepted (YYYY-MM-DD) · Contracts: `docs/contracts/<area>.md` or none · Epic: #N or none

## Context

The problem and its constraints; the alternatives considered.

## Decision

What is done, as numbered points when there is more than one. Who decided, if not obvious.

## Consequences

What follows, what is given up, known limits with their date, what is left out.

## Rejected

- Alternative: one line with the reason. (Optional section.)
```

The title states the decision ("Rust code lives in rust/ next to the Go code"), not the topic ("Code layout").

## Index

| # | Decision | Status |
| - | -------- | ------ |
| [0001](0001-port-wpatrol-to-rust-with-go-as-oracle.md) | wpatrol is ported to Rust on `feature/rust`, with the Go binary as the behavioural oracle | accepted |
| [0002](0002-laravel-rust-chosen-after-a-fit-spike.md) | Laravel Rust is the framework if a spike proves it fits a static, server-less CLI | proposed |
| [0003](0003-behavioural-contracts-are-numbered-rules-enforced-by-tests.md) | Behavioural contracts are numbered rules, each enforced by a test that carries its ID | accepted |
| [0004](0004-every-task-is-a-github-issue-worked-by-agents.md) | Every task is a self-contained GitHub issue, grouped in epics and worked by agents | accepted |
| [0005](0005-the-port-goes-on-only-if-rust-is-clearly-faster.md) | The port goes on only if Rust is clearly faster on real checks | proposed |
