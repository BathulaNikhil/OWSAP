# Security Policy

OWSAP is a **defensive** assessment and training toolkit.

## Reporting

Email security findings about OWSAP itself to the maintainers via the repository security advisory flow.

## Scope notes

- `owsap-lab` is intentionally vulnerable and must bind to loopback only. The lab includes 50+ lessons (including a DOM-XSS demo that intentionally reflects URL data into `innerHTML`) and `/threat-cases` generated from attack components; keep the process on loopback and do not expose it to untrusted networks.
- Scanners default-deny private/loopback targets; use `--allow-private` only on systems you own or are authorized to test.
- Webhook URLs (`--webhook` / `OWSAP_WEBHOOK_URL`) are credentials: they are never logged or echoed in errors, payloads omit evidence and strip query strings, redirects are not followed, and destinations pass the scanner's SSRF gate (`--webhook-allow-private` opts out).
- `.owsap/vulns/store.json` holds finding titles and normalized targets (no evidence). Treat `.owsap/` as sensitive local state; it is gitignored.
- Auth profiles may contain usernames, passwords, and cookies (including `multi_steps`). Keep `owsap.toml` / `.owsap/config.toml` out of version control; OWSAP does not log credentials, and session refresh reuses the configured login at most once per scan.
- Proxy flow records in `.owsap/flows/` include request targets, host, scheme, and captured headers/body previews; treat them as sensitive because they may contain session tokens. MITM flow replay now preserves the HTTPS scheme.
- SCA reads dependency metadata (Cargo, npm/Yarn/pnpm, PyPI, Go, Maven/Gradle, and version catalogs) and enriches OSV results with GHSA/NVD aliases, direct GitHub Advisory Database and NVD details when available, advisory references, and CVSS score/vector metadata. `--offline` mode uses only the local OSV cache and does not fetch advisories.
## New network and trust surfaces (review log)

- **Headless browser (`--browser`, `browser` build feature, opt-in).** Launches a local Chrome/Chromium that loads the target page and executes its JavaScript. The browser is started with `--no-sandbox` (required in most containers/CI), so a browser exploit would run with your user's privileges: use it only on authorized targets, preferably in a disposable VM/container. The SSRF gate validates the scan target, and only same-origin links discovered in the rendered page are added to the crawl frontier, but the page's own scripts and subresources can still contact other hosts (including private ones) from your machine, as in any browser visit. Screenshots are captured in memory and only their SHA-256 is recorded in the finding; no image file is written.
- **Local CA for HTTPS interception (`owsap-proxy ca init`, `serve --mitm`).** The CA private key lives in `.owsap/ca/ca-key.pem` (gitignored; mode `0600` on Unix, user-profile ACLs on Windows). Anyone holding it can impersonate sites to clients that trust the CA: do not share it, trust it only on test clients, remove it from trust stores afterwards, and rotate with `ca init`. The proxy binds to loopback and verifies upstream origins against the web roots. OWSAP never edits the OS trust store.
- **WebSocket / gRPC / GraphQL probes (opt-in flags).** All run through the SSRF gate. GraphQL never executes mutations; WebSocket messages are sent only on channels that already accepted an authenticated handshake; gRPC only issues server-reflection RPCs. Do not enable them against systems you are not authorized to test.
- **Secrets scanning.** Findings carry the pattern id, line number and a SHA-256 prefix, never the secret value; body snippets in other findings are redacted with the same scanner.
- **Plugin registry (`owsap plugin add`, optional).** No default registry or trust key. Installs require explicitly configured ed25519 public keys, verify SHA-256 and signature (bound to name and version), accept only same-origin artifacts, and never load code. A plugin runs only with `--trust-plugin <name>` after its hash is re-verified. Plugins listed in `plugins = [...]` in the config are loaded on every run, so treat that file as code-execution authority. Plugins are native libraries and are not sandboxed.
- **Release artifacts.** Release builds use `--locked`, remapped source paths and a commit-derived `SOURCE_DATE_EPOCH`, and are attested with GitHub's SLSA build-provenance (Sigstore). Verify with `gh attestation verify <file> --repo <owner>/<repo>`. Bit-for-bit reproducibility across different build machines is not guaranteed.
- **Console.** `/api/*` requires the bearer token when `console_token` is set; the HTML pages (`/`, `/runs/*`, `/projects/*`, `/trends`) are served without it on loopback only. Do not expose the console port beyond loopback.

- Do not use OWSAP to attack third-party systems without authorization.
