# Contributing to OWSAP

We follow the same spirit as early OWASP: improve the shared language and guides before adding tool complexity.

## What to contribute first

1. Clearer attack-component definitions
2. Developer Guide examples
3. Testing-framework test case drafts
4. CLI UX that makes catalogs easier to browse

## Rules

- Prefer small PRs with one purpose.
- Keep a defensive tone — teach and assess; do not publish exploit step-by-step misuse guides.
- New Top 10 text should stay short and original; cite external standards when aligning IDs.
- Run `cargo test` and `cargo run -- list-risks` before proposing CLI changes.

## Local setup

```bash
# Prefer stable-gnu on Windows if MSVC link.exe is missing
cargo build
cargo test
cargo run -p owsap -- --help
cargo run -p owsap-lab -- serve --port 3000
```
