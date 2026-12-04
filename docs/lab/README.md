# OWSAP Lab

Intentionally weak **training** app with a core set of lessons
(**L-A01 … L-A10**), a dedicated DOM-XSS lesson (**L-DOM-XSS**), and focused
drills across all ten categories (50+ lessons total, listed by
`GET /lessons`). `GET /threat-cases` returns lightweight threat cases derived
from `data/attack_components.json` (actor, scenario, assets, and mitigations).

```bash
cargo run -p owsap-lab -- serve --port 3000
cargo run -p owsap -- lab verify --port 3000
```

Bind is loopback-only. Do not expose to untrusted networks.

| Lesson | Top 10 | Path | Remediation |
|--------|--------|------|-------------|
| L-A01 | A01 | `/lab/profile` | Enforce server-side object-level authorization on every request; never trust client-supplied IDs. |
| L-A02 | A02 | `/lab/boom` | Return generic errors to clients; keep stack traces in protected server logs. |
| L-A03 | A03 | `/lab/deps` | Pin dependencies with lockfiles; run `owsap audit` (SCA/OSV) in CI. |
| L-A04 | A04 | `/lab/secret` | Never render sensitive values in HTML or logs; apply field-level redaction. |
| L-A05 | A05 | `/lab/search` | Parameterize queries; never string-build SQL or shell commands. |
| L-A06 | A06 | `/lab/transfer` | Add abuse-case design: rate limits, idempotency keys, step-up auth for state changes. |
| L-A07 | A07 | `/lab/login` | Set Secure/HttpOnly/SameSite cookie flags; rotate session IDs on login. |
| L-A08 | A08 | `/lab/update` | Sign updates and verify integrity before applying; pin download hashes. |
| L-A09 | A09 | `/lab/admin-action` | Log admin actions with actor, action, and outcome; alert on anomalies. |
| L-A10 | A10 | `/lab/failopen` | Fail closed on security-critical paths; test error paths explicitly. |

## Progress

`GET /api/progress` returns submitted lesson notes; `POST /api/reset` clears
them. `owsap lab verify` checks `/health` and `/lessons` (≥10) for CI.
