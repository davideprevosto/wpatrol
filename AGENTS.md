# Agents

This branch (`feature/rust`) ports wpatrol from Go to Rust. Before any work:

1. `docs/adr/README.md` and the ADRs it lists: what was decided and why.
2. `docs/agents/workflow.md`: how to work a task, step by step.
3. `docs/agents/issue-tracker.md`: labels and `gh` commands.
4. `docs/contracts/README.md`: the behavioural contracts the Rust code must obey.

Work only from a GitHub issue. The Go code under `cmd/`, `internal/` and `tools/` is the behavioural oracle and is not changed by the port. Write in English.
