# Roadmap

## Done — v1.0 gap closure

- [x] Config + projects
- [x] WSTG-mapped 406 checks, validator, baseline/soft-404
- [x] Auth profiles, multi-step login, session refresh, OpenAPI scan, proxy flows
- [x] Python/Go/Maven/Gradle/yarn/pnpm SCA, OSV cache, GHSA/NVD enrichment, CycloneDX + SARIF
- [x] ASVS/SAMM maturity/MASVS evidence-based scoring
- [x] Lab L-A01…L-A10 + expand to 51 lessons, DOM-XSS, threat cases + verify
- [x] Plugin ABI + registry client (signed install, `--trust-plugin`)
- [x] Loopback ops console + Trends view
- [x] TLS MITM proxy with managed local CA UX and HTTPS flow replay
- [x] Browser DOM-XSS probe (feature-gated) and Ajax spider-lite
- [x] WebSocket + gRPC reflection + GraphQL full-operation safe fuzz
- [x] Secrets scanning + SAST-lite advisory rules
- [x] Vuln store (dedupe/status/trends), DefectDojo export, GitHub PR comment/SARIF generation, Slack/Jira webhooks
- [x] Docs site, benchmarks/perf budgets, CI deny, release workflow with SLSA attestation

## Next (post-1.0)

No R1–R10 parity implementation items are outstanding.

Live external verification (DefectDojo round-trip import, posting the generated GitHub comment/SARIF, and verifying published SLSA attestations) remains an operational step when real services/artifacts are available; it is not an implementation gap.

Native MASVS mobile runtime/Frida/APK dynamic analysis is explicitly out of scope; MASVS scoring remains static + transport checks.
