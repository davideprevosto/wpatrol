# Issue tracker: GitHub

Issues live on `davideprevosto/wpatrol` (the `origin` remote). Use the `gh` CLI; it infers the repository from the clone. Why and how work is split into issues: ADR 0004.

## Commands

- **Read a task**: `gh issue view <n> --comments`
- **Ready tasks**: `gh issue list --label ready-for-agent --state open --json number,title,labels`
- **Epic and its tasks**: `gh issue view <epic>` (sub-issues are listed on the page) or `gh api repos/{owner}/{repo}/issues/<epic>/sub_issues --jq '.[] | [.number,.state,.title] | @tsv'`
- **Create a task in an epic**: `gh issue create --parent <epic> --label task,ready-for-agent,area:<x> --title "..." --body-file <file>`
- **Comment**: `gh issue comment <n> --body "..."`
- **Labels**: `gh issue edit <n> --add-label blocked --remove-label ready-for-agent`

## Labels

| Label | Meaning |
| ----- | ------- |
| `epic` | Groups tasks as sub-issues; holds no work of its own |
| `task` | One unit of work for one agent, one pull request |
| `spike` | A task whose output is an answer (and an ADR), not production code |
| `contract` | Writes or reviews a file in `docs/contracts/` |
| `adr` | Writes or changes an ADR |
| `parity` | Parity test harness and fixtures |
| `port` | Ports Go code to Rust |
| `area:<name>` | The contract area: the contract file name without `.md` (`area:scan`, `area:malware`, …) |
| `ready-for-agent` | Fully specified, blockers closed: an agent may start |
| `blocked` | Waiting on the issues listed under "Blocked by" |
| `needs-human` | Needs a decision or an action of the maintainer |

## Title conventions

- Epic: `Epic: <outcome>`
- Task: imperative, specific: `Write the SCAN contract from internal/cli/scan.go`, `Port discovery of Bedrock layouts`.
