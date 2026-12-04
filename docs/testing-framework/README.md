# OWSAP Testing Framework (outline)

**Goal:** A methodical blueprint for testing application security — parallel to OWASP’s early Testing Framework direction (before heavy automation).

## Principles

1. **Scope first** — what app, APIs, roles, and data are in scope?
2. **Map before poke** — routes, trust boundaries, authn/authz model.
3. **Reuse the shared language** — file findings against attack components + Top 10 IDs.
4. **Manual method before blind automation** — scanners help later; they do not define the method.
5. **Report to fix** — every finding needs impact, evidence, and a builder-facing fix hint.

## Test phases

| Phase | Activities |
|-------|------------|
| **1. Recon** | Entry points, roles, tech stack, sensitive flows |
| **2. Design review** | Abuse cases, missing controls (A06) |
| **3. Config review** | Headers, TLS, defaults, secrets exposure (A02/A04) |
| **4. Authn/Authz** | Login, sessions, IDOR, privilege checks (A07/A01) |
| **5. Input handling** | Injection, XSS, upload/parser abuse (A05) |
| **6. Integrity / supply chain** | Dependencies, update paths, CI trust (A03/A08) |
| **7. Detection** | Logging/alerting coverage (A09) |
| **8. Failure modes** | Timeouts, races, error content (A10) |
| **9. Report** | Map to Top 10 + attack components; prioritize fixes |

## Finding template

```text
ID:          OWSAP-YYYY-NNN
Title:
Severity:    Critical | High | Medium | Low | Info
Top10:       A0x
Attack:      AC-xx
Evidence:
Impact:
Fix hint:
Retest:
```

## Status

Outline only. Detailed test cases (WSTG-style) come after the CLI can list risks and guide chapters.
