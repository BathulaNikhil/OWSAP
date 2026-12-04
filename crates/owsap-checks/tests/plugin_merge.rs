use owsap_catalog::{load_checks, CheckDef};
use owsap_plugin::{load_plugin_checks, merge_plugins};

#[test]
fn example_plugin_loads_and_namespaces() {
    // In CI (`cargo test --workspace`) the example cdylib is built under
    // target/debug. Load it when present and verify PLG- namespacing.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let candidates = [
        "libowsap_plugin_example.so",
        "libowsap_plugin_example.dylib",
        "owsap_plugin_example.dll",
        "owsap_plugin_example.lib",
    ];
    let mut found = None;
    for dir in [
        root.join("../../target/debug"),
        root.join("../../target/release"),
    ] {
        for name in candidates {
            let p = dir.join(name);
            if p.exists() {
                found = Some(p);
                break;
            }
        }
        if found.is_some() {
            break;
        }
    }
    let Some(path) = found else {
        // Plugin not built yet (e.g. `cargo test -p owsap-checks` without
        // building the example). Fall back to merge-behavior test.
        let mut base = load_checks().expect("base catalog");
        let before = base.checks.len();
        // Missing plugin path is skipped with a warning, base unchanged.
        merge_plugins(
            &mut base,
            &[std::path::PathBuf::from("/nonexistent/plugin.so")],
        );
        assert_eq!(base.checks.len(), before);
        return;
    };
    let defs = load_plugin_checks(&path).expect("plugin loads");
    assert!(!defs.is_empty(), "example plugin provides checks");
    for d in &defs {
        assert!(d.id.starts_with("PLG-"), "namespaced id: {}", d.id);
    }
}

#[test]
fn check_plugin_trait_namespaces_ids() {
    use owsap_plugin::CheckPlugin;

    struct ExamplePlugin;
    impl CheckPlugin for ExamplePlugin {
        fn id(&self) -> &str {
            "example"
        }
        fn version(&self) -> &str {
            "1.0.0"
        }
        fn checks(&self) -> Vec<CheckDef> {
            let mut cat = load_checks().expect("catalog");
            let mut out = Vec::new();
            if let Some(first) = cat.checks.pop() {
                let mut d = first;
                d.id = "EXAMPLE-HEADER".into();
                out.push(d);
            }
            out
        }
    }

    let ns = ExamplePlugin.namespaced_checks();
    assert!(ns.iter().all(|c| c.id.starts_with("PLG-")));
    assert_eq!(ns[0].id, "PLG-EXAMPLE-HEADER");
}
