# OWSAP Developer Guide (v0)

**Goal:** A short, practical guide to building more secure applications — the same *kind* of first artifact OWASP shipped (Developer Guide ~2002), kept minimal on purpose.

## Who this is for

Builders who need a baseline before deep frameworks (ASVS-scale) or heavy tooling.

## Chapters

1. [Secure design basics](01-secure-design.md)
2. [Input, output, and trust](02-input-output-trust.md)
3. [Identity and access](03-identity-access.md)
4. [Configuration and secrets](04-configuration-secrets.md)
5. [Dependencies and integrity](05-dependencies-integrity.md)
6. [Logging and failures](06-logging-failures.md)

## Executable check cross-reference

Each chapter maps to concrete `CHK-` checks so prose and tooling stay in sync. Run `owsap check list` to browse the full catalog (`data/checks.json`, WSTG-tagged, with `confidence`), and `owsap check validate` to verify every check maps to Top 10 + attack component + WSTG + level.

| Chapter | Representative CHK- checks |
|---------|----------------------------|
| 1. Secure design | `CHK-PATH-ADMIN`, `CHK-BODY-STACK`, `CHK-HDR-POWERED` |
| 2. Input/output | `CHK-BODY-SQL`, `CHK-BODY-XSS`, `CHK-HDR-XCTO` |
| 3. Identity/access | `CHK-COOKIE-SECURE`, `CHK-COOKIE-HTTPONLY`, `CHK-COOKIE-SAMESITE`, `CHK-PATH-ADMIN` |
| 4. Config/secrets | `CHK-HDR-HSTS`, `CHK-TLS-HTTPS`, `CHK-PATH-ENV`, `CHK-PATH-GIT` |
| 5. Dependencies | `CHK-PATH-ENV` (exposure), `AUD-*` via `owsap audit` (SCA/SBOM) |
| 6. Logging/failures | `CHK-BODY-STACK`, `CHK-BODY-EXCEPTION` |

(Checks marked `CHK-WSTG-*` are the WSTG-derived coverage set; see `data/checks.json` for the authoritative list.)

## How to use

1. Read chapters in order once.
2. Map each chapter to items in `data/top10.json`.
3. When testing, use `docs/testing-framework/` — do not skip straight to automated scanners.

## Status

v0 = foundation outline. Expand with examples and language-specific notes later.
