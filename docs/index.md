# OWSAP

OWSAP is a production-oriented, OWASP-inspired application-security platform
written in Rust: catalogs (Top 10 families, attack components), 400+ WSTG-style
checks, authenticated and OpenAPI DAST, a flow-capturing proxy, multi-ecosystem
dependency audit with SBOM/SARIF, secrets scanning and SAST-lite advisories,
ASVS/SAMM/MASVS scoring, a deliberately vulnerable training lab, plugins, and a
local ops console.

It is a **defensive** toolkit. Scan only systems you own or are explicitly
authorized to test; private and loopback targets are blocked unless you pass
`--allow-private`.

## Where to start

| I want to... | Read |
|---|---|
| Build more secure software | [Developer guide](developer-guide/README.md) |
| Run a structured security test | [Testing framework](testing-framework/README.md) |
| Practise on a vulnerable app | [Lab](lab/README.md) |
| Intercept HTTPS traffic | [Proxy and local CA](proxy-ca.md) |
| Track findings across runs, export, notify | [Vulnerability management](vuln-management.md) |
| Understand the secrets/SAST rules | [SAST-lite](sast-lite.md) |
| Extend OWSAP with checks | [Plugins](plugins.md) |
| Look up risk IDs | [Top 10 reference](reference/top10.md) |

## Quick start

```bash
cargo run -p owsap -- foundation
cargo run -p owsap -- lab serve --port 3000          # terminal 1
cargo run -p owsap -- scan url http://127.0.0.1:3000 --allow-private   # terminal 2
```

See the repository README for the full command reference and quality gates.
