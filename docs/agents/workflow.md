# How an agent works a task

1. **Read the issue** (`gh issue view <n> --comments`) and everything under "Read first". Check that every issue under "Blocked by" is closed; if not, stop and say so.
2. **Branch** from the latest `feature/rust`: `git switch feature/rust && git pull && git switch -c rust/<n>-<slug>`.
3. **Stay in scope.** Change only the files the issue lists under "Scope". Never change the Go code under `cmd/`, `internal/`, `tools/` (ADR 0001): it is the oracle. If the task cannot be done without going out of scope, stop and comment on the issue.
4. **Don't guess.** If the issue, the contract and the Go code disagree, or something is ambiguous, comment on the issue with the question and stop. A wrong guess costs more than a question.
5. **Contracts first.** Code obeys `docs/contracts/`; a test enforcing a rule carries its ID in its name (ADR 0003). Don't change a rule to make the code pass: if the rule is wrong, say so on the issue.
6. **Prove it.** Run every command under "Verification" and paste its outcome in the pull request. All must pass.
7. **Commit** in small steps with messages that say what changes and why. Open the pull request into `feature/rust` with `Closes #<n>` and the verification output. The maintainer merges.

## Commands

From the repository root:

```sh
make build                     # Go oracle: ./bin/wpatrol
make test                      # Go tests
dev/fixtures.sh                # real WordPress fixtures in dev/sites

cd rust
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                     # or cargo nextest run
cd .. && scripts/contract-coverage.sh   # rules without a test (once it exists)
```

The Rust toolchain is pinned by `rust/rust-toolchain.toml` once the scaffold exists.

## Rust for this project

- Follow the framework decided by ADR 0002 and its guide. When ADR 0002 picks Laravel Rust, read the docs bundled with the crate (see its `AGENTS.md`) rather than relying on memory.
- No `unsafe`. No `unwrap()`/`expect()` outside tests, except on invariants stated in a comment.
- Files of the sites are untrusted input: parse them as text, never execute or evaluate them, cap sizes as the Go code does.
- New dependencies need a line in the pull request saying why; prefer the ones already in `Cargo.toml`.
