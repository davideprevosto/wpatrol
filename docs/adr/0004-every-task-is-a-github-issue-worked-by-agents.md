# 0004 · Every task is a self-contained GitHub issue, grouped in epics and worked by agents

Status: accepted (2026-12-06) · Contracts: none · Epic: none

## Context

The port is carried out by agents orchestrated by Claude Code, with the maintainer reviewing. An agent starts from an issue and nothing else, so the issue must tell it exactly what to do and how to prove it is done.

## Decision

Decided by the maintainer on 2026-12-06.

1. **Every activity is a GitHub issue** on `davideprevosto/wpatrol`, written in English with the template in `.github/ISSUE_TEMPLATE/task.md`: goal, inputs to read, scope (files to create or change, files not to touch), steps, acceptance criteria, verification commands, dependencies.
2. **Related tasks are grouped in an epic**: an issue labelled `epic`, with the tasks attached as GitHub sub-issues. The epic says the outcome and the order; it holds no work of its own.
3. **Dependencies are explicit**: a task lists the issues it is blocked by; an agent does not start a task with an open blocker.
4. **Labels** say kind (`epic`, `task`, `spike`, `contract`, `adr`), area (`area:*`) and state (`ready-for-agent`, `blocked`, `needs-human`). The list is in `docs/agents/issue-tracker.md`.
5. **One task, one branch, one pull request** into `feature/rust`: branch `rust/<issue>-<slug>`, PR body `Closes #<issue>`. The maintainer merges.
6. **The orchestrator** (Claude Code in the maintainer's session) picks `ready-for-agent` tasks whose blockers are closed, hands each to one agent, reviews the result against the acceptance criteria and opens the pull request.
7. **An agent that finds the issue wrong or incomplete stops** and comments on the issue instead of guessing; the orchestrator fixes the issue first.

## Consequences

- Writing the issues is real work and comes before the code; a vague issue is a bug of the process.
- Agents follow `AGENTS.md` and `docs/agents/`, which must stay current.

## Rejected

- A plan in a single document: agents would each need all of it, and progress could not be tracked task by task.
