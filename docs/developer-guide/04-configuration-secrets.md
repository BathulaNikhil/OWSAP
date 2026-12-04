# 4. Configuration and secrets

## Intent

Misconfiguration and leaked secrets are common because defaults are convenient and secrets leak into repos, logs, and images.

## Practices

- Remove unused services and admin interfaces from production.
- No default passwords; unique credentials per environment.
- Secrets in a vault or environment — never committed.
- TLS for sensitive transport; modern cipher configuration.
- Safe public errors; detailed errors only in protected logs.

## Maps to

- Top 10: **A02** Security Misconfiguration, **A04** Cryptographic Failures
- Attack components: **AC-06**, **AC-05**
- Executable checks: `CHK-HDR-HSTS`, `CHK-TLS-HTTPS`, `CHK-PATH-ENV`, `CHK-PATH-GIT`, `CHK-HDR-CSP`
