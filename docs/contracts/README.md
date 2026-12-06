# Behavioural contracts

What the Rust port must reproduce of the Go binary, as numbered rules (ADR 0003). Each rule is enforced by at least one test whose name contains its ID.

## Areas

| Prefix | File | Go sources |
| ------ | ---- | ---------- |
| `CLI` | [cli.md](cli.md) | `internal/cli` (root, style, version, sites, config), `internal/version`, `cmd/wpatrol` |
| `FIND` | [findings.md](findings.md) | `internal/findings` |
| `SCAN` | [scan.md](scan.md) | `internal/cli/scan.go`, `internal/checks/{checks,category,skip,ignore}.go` |
| `CONF` | [config.md](config.md) | `internal/config`, `internal/cli/config.go` |
| `DISC` | [discovery.md](discovery.md) | `internal/discovery` |
| `WPDB` | [wpdb.md](wpdb.md) | `internal/wpdb` |
| `INTEG` | [integrity.md](integrity.md) | `internal/integrity`, `internal/checks/{core,integrity,cache}.go`, `internal/cli/integrity.go` |
| `MAL` | [malware.md](malware.md) | `internal/checks/{content,phpcontent,signatures,uploads}.go` |
| `EXPO` | [exposure.md](exposure.md) | `internal/checks/{sensitive,hardening,permissions,filekey_*,group_unix}.go` |
| `HTTP` | [http.md](http.md) | `internal/checks/http.go` |
| `ADMIN` | [admins.md](admins.md) | `internal/admins`, `internal/checks/admins.go`, `internal/cli/{admins,approve}.go` |
| `DBSCAN` | [dbscan.md](dbscan.md) | `internal/dbscan`, `internal/checks/{database,cron}.go` |
| `DBHEALTH` | [dbhealth.md](dbhealth.md) | `internal/dbhealth`, `internal/checks/dbhealth.go` |
| `VULN` | [vulns.md](vulns.md) | `internal/vulns`, `internal/checks/vulns.go`, `internal/cli/vulns.go` |
| `OUTD` | [outdated.md](outdated.md) | `internal/outdated`, `internal/phpver`, `internal/checks/outdated.go` |
| `NOTIFY` | [notify.md](notify.md) | `internal/notify`, `internal/cli/notify.go` |
| `EVENT` | [events.md](events.md) | `internal/events` |
| `SCHED` | [schedule.md](schedule.md) | `internal/schedule`, `internal/cli/schedule.go` |
| `UPDATE` | [update.md](update.md) | `internal/update`, `internal/cli/selfupdate.go` |

`internal/memlimit` (Go runtime memory limit) and `tools/sign` (release signing) are not ported: see ADR 0001, point 5, and the inventory issues.

## Format of a contract file

```markdown
# SCAN · Scan orchestration

Go sources: `internal/cli/scan.go`, … · Status: draft | reviewed (YYYY-MM-DD)

## SCAN-001 · Exit code 1 when findings are shown at the chosen level

- Given: a site with one finding of severity high, category compromise
- When: `wpatrol scan --root <dir> --level 1`
- Then: exit code 1; the finding is printed; the first line is "Checked 1 site(s) at level 1"
- Source: `internal/cli/scan.go` `exitCode`
- Test: parity
```

- **One rule, one behaviour.** If the Then has two unrelated outcomes, split the rule.
- **Concrete values**: exact strings, exit codes, JSON fields, file paths, SQL. Copy them from the Go code, don't paraphrase.
- **Test** is `parity` (both binaries on the same fixture, outputs compared) or `unit` (a module-level test in Rust, for rules not visible from the command line).
- **Rules are numbered in order of writing**, three digits, never renumbered. A rule that no longer holds becomes `## SCAN-004 · withdrawn by ADR NNNN`.
- **Go bugs are rules too**, marked `- Note: Go bug, see #<issue>`; whether to keep them is decided by an ADR.

## Tests

A test enforcing a rule has the ID in its name, lower case with an underscore: `fn scan_001_exit_code_1_when_findings_shown()`. One test may enforce several rules (`scan_001_scan_002_…`). `scripts/contract-coverage.sh` lists rules without a test and tests naming unknown IDs, and fails CI if there are any.
