# Plugins

Plugins add **check definitions** to the catalog. They are native `cdylib`
libraries, so loading one executes its code in the OWSAP process: only load
plugins you trust.

## Authoring

A plugin exports one C-ABI function that returns a JSON `CheckCatalog`. The
repository ships a complete example in `plugins/owsap-plugin-example`:

```toml
# Cargo.toml
[lib]
crate-type = ["cdylib"]
```

```rust
use std::ffi::CString;
use std::os::raw::c_char;

#[no_mangle]
pub extern "C" fn owsap_plugin_register() -> *const c_char {
    let json = r#"{
      "version": "1.0.0", "title": "My plugin",
      "checks": [{
        "id": "MY-HEADER", "name": "Custom header present",
        "summary": "Requires x-my-header", "level": "L2", "mode": "passive",
        "top10": ["A02"], "attack": ["AC-06"], "wstg": ["WSTG-CONF-02"],
        "confidence": "low", "kind": "header_present",
        "params": { "header": "x-my-header", "severity": "info" }
      }]
    }"#;
    CString::new(json).unwrap().into_raw()
}
```

- `kind` must be one of the built-in check kinds (`owsap check validate`
  lists them); plugins reuse the engine rather than shipping their own probes.
- Check IDs are namespaced with a `PLG-` prefix automatically.
- A plugin that fails to load is skipped with a warning; it never aborts a scan.

## Loading local plugins

List the built library in your config:

```toml
plugins = ["target/release/libmy_plugin.so"]
```

Everything listed in `plugins` is loaded on every run. Check with
`owsap plugin list`.

## Plugin registry (optional)

There is **no built-in registry and no built-in trust key**. To use one you
host (any static HTTPS origin serving `index.json`), configure it explicitly:

```toml
plugin_registry     = "https://plugins.example.com/"
plugin_trusted_keys = ["<64 hex chars: ed25519 public key>"]
```

```bash
owsap plugin search header
owsap plugin add my-plugin               # latest, or --version 1.2.0
owsap plugin installed
owsap scan url https://example.com --trust-plugin my-plugin
owsap plugin remove my-plugin
```

What `plugin add` guarantees, and what it deliberately does not do:

- It refuses to run unless at least one trusted key is configured. Trust keys
  come from the config file only, never from flags or environment variables.
- The artifact's SHA-256 must match the index, **and** the index's ed25519
  signature must verify against a trusted key. The signed message is
  `owsap-plugin:v1|<name>|<version>|<sha256>`, so a signature cannot be reused
  for a different plugin or version.
- Artifact URLs must be same-origin as the registry, pass the SSRF gate, are
  size-capped, and redirects are not followed.
- Nothing is written to disk unless every check passes, and **nothing is
  loaded**. An installed plugin only runs when you pass `--trust-plugin <name>`;
  its file hash is re-checked immediately before loading, so a file modified
  after install is refused.
- Installed plugins live in `.owsap/plugins/` with a record in
  `installed.json`.

### Publishing

Index format (`index.json`):

```json
{ "plugins": [{
    "name": "my-plugin", "version": "1.2.0", "description": "What it adds",
    "artifacts": { "linux-x86_64": {
        "url": "my-plugin-1.2.0.so",
        "sha256": "<hex sha256 of the file>",
        "signature": "<hex ed25519 signature>" } } }] }
```

Platform keys are `<os>-<arch>` as in Rust's `std::env::consts`. Sign the
message above with your ed25519 private key and publish the matching public
key to your users out of band.
