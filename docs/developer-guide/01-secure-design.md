# 1. Secure design basics

## Intent

Security starts in the design: what can go wrong, who is trusted, and which controls must exist even if the UI looks fine.

## Practices

- List assets (accounts, money, PII, admin power) and who should touch them.
- Write abuse cases next to user stories (“what if an attacker repeats this 1000×?”).
- Prefer **deny by default** for sensitive actions.
- Keep security decisions on the **server** (or other trusted tier), never only in the client.
- Plan for failure: timeouts, partial writes, and dependency outages should fail closed for authz.

## Maps to

- Top 10: **A06** Insecure Design, **A01** Broken Access Control, **A10** Exception mishandling
- Attack components: **AC-07**, **AC-02**, **AC-10**
- Executable checks: `CHK-PATH-ADMIN` (A01), `CHK-BODY-STACK` (A10), `CHK-HDR-POWERED` (A02)

See the WSTG-mapped catalog (`data/checks.json` in the repository) and run `owsap check list` to see every check ID with its `wstg`, `top10`, `attack`, and `confidence` mapping; `owsap check validate` enforces that every check maps to Top 10 + attack + WSTG + level.
