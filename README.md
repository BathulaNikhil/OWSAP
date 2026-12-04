# OWSAP 1.0

Production-oriented Rust AppSec platform (OWASP-capability coverage): catalogs, WSTG checks, multi-step and refreshable authenticated/OpenAPI DAST, proxy and HTTPS MITM flows, multi-ecosystem SCA + SBOM/SARIF, secrets scanning (fetched bodies + config files, redacted), SAST-lite advisories, ASVS/SAMM maturity/MASVS scoring, a 50+ lesson Top 10 lab with threat cases, plugins, and a local ops console.

> Not affiliated with the OWASP Foundation. Defensive use only.

## Support matrix

| Platform | Target | Notes |
|----------|--------|-------|
| Linux x86_64 | `x86_64-unknown-linux-gnu` | Release artifact `owsap-x86_64-unknown-linux-gnu.tar.gz` |
| Windows x86_64 | `x86_64-pc-windows-msvc` | Release artifact `owsap-x86_64-pc-windows-msvc.zip` |
| macOS x86_64 | `x86_64-apple-darwin` | Release artifact `owsap-x86_64-apple-darwin.tar.gz` |

Requires Rust stable for building from source. Release artifacts are produced by `.github/workflows/release.yml` on `v*` tags and ship SHA256 checksums.

Licenses are gated by `cargo deny` (advisories + license allowlist in `deny.toml`); see `cargo deny check` in CI. OWSAP's own third-party inventory is included in releases as `sbom.cdx.json` (generated with `owsap audit`).

## Quality gates

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p owsap -- check validate
cargo deny check
```

Local external-integration checks cover the generated artifacts and workflows:
DefectDojo CSV/JSON shape and idempotency, GitHub PR comment rendering, SARIF
structure for GitHub Code Scanning upload, webhook payloads against a mock HTTP
server, the CI docs/release attestation workflow wiring, and a full local
`mkdocs build --strict` run (portable Python 3.12.7 + MkDocs 1.6.1). They
intentionally do **not** replace live-service verification: run a first
DefectDojo import against a test product, post a generated GitHub
comment/upload SARIF from a test repository, and verify published SLSA
attestations with `gh attestation verify` when real services/artifacts exist.
A local git repository has been initialized at `D:\owsap` (branch `main`);
no remote is configured yet.

## Quick start

```bash
cargo build --workspace --release
./target/release/owsap config init
./target/release/owsap check validate
./target/release/owsap project create demo --target https://example.com
./target/release/owsap-lab serve --port 3000
./target/release/owsap check run --target http://127.0.0.1:3000/ --allow-private --passive-only
./target/release/owsap score asvs --level L1
./target/release/owsap console serve --port 7420
```

SSRF defaults block private/loopback; use `--allow-private` for lab/authorized internal targets.

## Scanning options

```bash
# Concurrency is configurable via config (concurrency = 4) or --concurrency
owsap scan url https://example.com --concurrency 8
# Cookie-jar auth: set auth_profiles entry with cookie_jar = "/path/cookies.txt" (Netscape format)
# Form login supports additional steps in auth_profiles.multi_steps; successful
# logins can refresh an expired session once and retry the target
# GraphQL introspection probe (opt-in only; --graphql-mode full adds
# operation enumeration + safe read-only fuzzing)
owsap scan url https://example.com --allow-graphql --graphql-endpoint https://example.com/graphql
# WebSocket handshake probing + gRPC server-reflection discovery (opt-in)
owsap scan url https://example.com --ws-url wss://example.com/ws --grpc-reflection
# Dependency audit: Cargo, npm, Yarn, pnpm, PyPI, Go, Maven/Gradle +
# secrets-in-config + SAST-lite advisories (OSV plus direct GHSA/NVD
# references and CVSS metadata)
owsap audit path ./project --offline
# Proxy flow replay: owsap proxy serve --port 8088, then owsap scan flow <flow-id>
# Captured HTTPS MITM flows retain their https scheme on replay
# Optional browser probe (requires the browser feature): rendered DOM,
# screenshot, JS surface and DOM-XSS detection on the lab's DOM-XSS lesson
# Vulnerability tracking (dedupe/status/trends), DefectDojo export, webhooks
owsap vulns list --status new
owsap vulns export --format defectdojo-csv --output findings.csv
OWSAP_WEBHOOK_URL=https://hooks.slack.com/services/... owsap scan url https://example.com
```

See [docs/vuln-management.md](docs/vuln-management.md).

## Plugins, docs, benchmarks

```bash
# Signed plugin registry (optional; you configure the registry and trusted keys)
owsap plugin search header
owsap plugin add my-plugin
owsap scan url https://example.com --trust-plugin my-plugin   # nothing runs without this

# Documentation site (MkDocs, built from docs/)
pip install "mkdocs>=1.6,<2" && mkdocs build --strict

# Benchmarks + budget gate (time, storage and binary-size ceilings)
cargo bench -p owsap-bench
cargo run -p owsap-bench --bin bench-gate -- --binary owsap=target/release/owsap
```

See [docs/plugins.md](docs/plugins.md) and `crates/owsap-bench/budgets.json`.

HTTPS MITM is available with a managed local CA: `owsap-proxy ca init`
(generates `.owsap/ca/ca.pem` + key, gitignored) and then
`owsap-proxy serve --mitm` (trust the CA in your OS store; point the
scanner at it via `OWSAP_CA=.owsap/ca/ca.pem`). Upstream origins are
verified against the web roots; extra origin CAs via `--upstream-ca`
or `$OWSAP_UPSTREAM_CA`. Plain-HTTP forwarding stays available via
`owsap-proxy serve`.

## License

MIT — see `SECURITY.md` for reporting and lab warnings.
