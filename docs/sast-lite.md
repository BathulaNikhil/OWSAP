# SAST-lite (advisory-only rule pack)

SAST-lite is a small defensive source-pattern scanner that ships with
`owsap audit`. It walks Rust, JavaScript/TypeScript, and Go sources in
the audited path and emits **advisory** findings (severity `Low`,
confidence `low`) for risky patterns a human should review.

> **Advisory only.** SAST-lite is intentionally not a semantic analyzer:
> findings are review hints, not verdicts. It uses simple line-pattern
> matching (no dataflow, no type inference), so it may flag benign code
> and will miss obfuscated variants. Treat `SAST-*` findings as prompts
> for a manual read, not as CI failures.

## Rules

| ID | Files | Pattern flagged | CWE | Human meaning |
|----|-------|-----------------|-----|---------------|
| `SAST-UNSAFE` | `.rs`, `.go` | `unsafe {`, `unsafe fn/impl`, `unsafe.Pointer` | CWE-704 | Unsafe code — soundness rests with the author |
| `SAST-TRANSMUTE` | `.rs` | `transmute` | CWE-704 | In-memory type punning — prefer safe conversions |
| `SAST-SQL-FORMAT` | `.rs`, `.go` | `format!`/`fmt.Sprintf` next to SQL keywords | CWE-89 | String-built SQL — use parameterized queries |
| `SAST-EVAL` | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs` | `eval(`, `new Function(` | CWE-95 | Dynamic code evaluation — XSS-adjacent |
| `SAST-INNERHTML` | `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs` | `.innerHTML`, `document.write(`, `dangerouslySetInnerHTML` | CWE-79 | Unsanitized HTML sink |

## How findings reach reports

- `owsap audit path <dir>` merges dependency findings (SCA/OSV),
  secrets-in-config findings (`CHK-SECRET-EXPOSED`, redacted), and
  SAST-lite advisories into one report.
- Secrets scanning covers `*.toml`, `*.json`, `*.yaml`/`*.yml`, and
  `.env*` files; lockfiles (`Cargo.lock`, `package-lock.json`,
  `pnpm-lock.yaml`, …) are excluded because checksum lines are entropy
  noise. Secret values never appear in reports — only pattern id,
  file/line, and a SHA-256 correlation hash.
- The same pattern/entropy scanner runs over fetched response bodies
  as catalog check `CHK-SECRET-EXPOSED` (`body_secrets` kind, passive,
  L1), and body-snippet evidence in other checks is redacted through
  the same helper before it can reach a report.

## Limits

- Line-based only: multi-line string/sink constructions and aliases
  are out of scope.
- Bounded walk: hidden dirs, `node_modules`, and `target/` are skipped;
  symlinks are not followed; files over 1 MB and > 2,000 files/traverse
  are capped.
- Placeholder-shaped values (`changeme`, `your_api_key_here`,
  `example`, `TODO`, …) are suppressed to keep signal high.
