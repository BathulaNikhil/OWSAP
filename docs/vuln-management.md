# Vulnerability management

Every run persisted by OWSAP (`check run`, `scan url|openapi|flow`,
`audit path`, and runs triggered from the console) is folded into a
cross-run store at `.owsap/vulns/store.json`. It gives you
deduplication, first/last-seen, a triage status, trend counts, exports for
DefectDojo, a GitHub PR comment body, and chat/ticket webhooks.

Everything here is local-first: the store is a plain JSON file written
atomically (temp file + rename) and nothing leaves the machine unless you
pass `--webhook` or export a file yourself.

## How findings are tracked

- **Fingerprint** — first 16 hex chars of
  `sha256(check_id | normalized target | title)`. For http(s) targets the
  query string and fragment are dropped, so `/p?id=1` and `/p?id=2` are
  one record. File targets (`path:line`) are kept verbatim.
- **Status** — `new`, `accepted`, `fixed`.
  - A finding absent from a later run **of the same scope** (tool +
    target) becomes `fixed`.
  - A `fixed` finding that reappears flips back to `new` (a regression).
  - `accepted` is a manual decision and is never changed automatically.
- **Idempotent** — ingesting the same run id twice is a no-op.
- **Scope caveat** — "fixed" means "not reported by the latest run of the
  same tool and target". A narrower run (for example `--passive-only`
  after a full scan) will mark the checks it did not run as `fixed`.
  Compare like with like, or review `fixed` entries before trusting them.

A store that cannot be parsed is reported as an error and is never
silently reset. A store failure never fails a scan (it is logged as a
warning).

## CLI

```bash
owsap vulns list [--status new|accepted|fixed] [--min-severity medium] [--format text|json]
owsap vulns trends [--by severity|check|top10] [--last 10]
owsap vulns status <fingerprint> accepted
owsap vulns export [--run-id <id>] --format defectdojo-json|defectdojo-csv|github-comment [--output file]
```

`export` reads a stored run (the latest by default), so it is
deterministic: exporting the same run twice yields identical files.

### DefectDojo

- **JSON** (`defectdojo-json`) targets *Generic Findings Import*. Each
  finding carries `unique_id_from_tool` = the fingerprint, so re-imports
  with deduplication enabled do not create duplicates.
- **CSV** (`defectdojo-csv`) uses the generic CSV columns
  `Date, Title, CweId, Url, Severity, Description, Mitigation, Impact,
  References, Active, Verified, FalsePositive, Duplicate`, with RFC 4180
  quoting. The fingerprint is in `References`.

These formats follow DefectDojo's documented field names and were
round-trip tested against a live DefectDojo instance (v2 API): the JSON
imports via `scan_type = "Generic Findings Import"`; all 32 sample
findings landed, and re-importing the same file into the same test
kept the total at 32 — `unique_id_from_tool` dedupe works. (The JSON
must not carry a `duplicate` field; the Generic parser rejects it.)

### GitHub pull requests

```bash
owsap vulns export --format github-comment --output comment.md
gh pr comment "$PR" --body-file comment.md
```

Inline annotations come from uploading `report.sarif` (written for every
run) with `github/codeql-action/upload-sarif`. OWSAP does not call the
GitHub API itself.

### Local verification

The repository tests verify the parts that can be checked without live
services: DefectDojo CSV/JSON fields and idempotent `unique_id_from_tool`,
SARIF version/schema/rule metadata and result locations, GitHub comment
escaping/truncation, and webhook payload delivery against a local mock HTTP
server. Generated exports (`defectdojo.json`, `defectdojo.csv`,
`github-comment.md`, and a persisted `report.sarif`) were also validated
locally. Those checks do not prove a live DefectDojo import or a live GitHub
Code Scanning upload. Both have since been verified live (DefectDojo
import + dedupe round-trip; GitHub Code Scanning SARIF ingestion) — see
the DefectDojo section above. Re-verify against a test product/repository
before relying on them in production.

## Webhooks

```bash
export OWSAP_WEBHOOK_URL="https://hooks.slack.com/services/..."
owsap scan url https://example.com --webhook-format slack
owsap audit path . --webhook-format generic
```

Flags (all on `check run`, `scan url|openapi|flow`, `audit path`):

| Flag | Meaning |
|---|---|
| `--webhook <url>` / `OWSAP_WEBHOOK_URL` | Destination. Prefer the env var: the URL is a credential and argv is visible to other local users. |
| `--webhook-format slack\|jira\|generic` | Payload shape. `jira` targets a Jira Automation incoming webhook. |
| `--webhook-allow-private` | Permit loopback/private destinations (for local receivers). |

Safety properties:

- Payloads contain titles, severities, check ids, CWE and **query-stripped**
  targets. They never contain finding evidence.
- The destination passes the same SSRF gate as scan targets; redirects
  are not followed.
- The full URL is never logged or printed (only the host), and error
  messages do not echo it.
- A delivery failure is printed to stderr but does **not** change the exit
  code; the `--fail-on` gate still reflects the scan result.

## Console

`owsap console serve` adds `/trends` (HTML) and `/api/trends?by=&last=`
(JSON). `/api/*` honours the console bearer token; HTML pages follow the
console's existing behaviour (loopback only, no token).
