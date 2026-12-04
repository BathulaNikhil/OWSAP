# 5. Dependencies and integrity

## Intent

Most apps are mostly other people’s code. Supply chain and integrity failures put attacker code into *your* release.

## Practices

- Lock dependency versions; review major upgrades.
- Scan for known vulnerabilities; remove abandoned critical packages when possible.
- Protect CI: least privilege, signed commits/releases where practical.
- Verify download checksums / signatures for critical tooling.
- Avoid unsafe deserialization of untrusted data.

## Maps to

- Top 10: **A03** Software Supply Chain Failures, **A08** Software or Data Integrity Failures
- Attack components: **AC-08**
- Executable checks: `AUD-*` via `owsap audit` (SCA/OSV), `CHK-PATH-ENV` for leaked artifacts
