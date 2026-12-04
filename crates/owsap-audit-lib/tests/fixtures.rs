use owsap_audit_lib::{
    collect_packages, parse_cargo_lock_str, parse_go_mod, parse_go_sum, parse_gradle_dependencies,
    parse_gradle_lockfile, parse_gradle_version_catalog, parse_npm_lock_str,
    parse_pipfile_lock_str, parse_pnpm_lock, parse_poetry_lock_names, parse_pom_dependencies,
    parse_requirements_txt, parse_yarn_lock,
};
use std::path::PathBuf;

fn testdata(name: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("../../testdata").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("fixture missing: {}", path.display()))
}

#[test]
fn parses_all_fixture_ecosystems() {
    // Cargo
    let cargo = parse_cargo_lock_str(&testdata("Cargo.lock")).expect("cargo");
    assert!(cargo.iter().any(|p| p.ecosystem == "crates.io"));
    // npm
    let npm = parse_npm_lock_str(&testdata("package-lock.json")).expect("npm");
    assert!(npm.iter().any(|p| p.name == "lodash"));
    // Poetry
    let poetry = parse_poetry_lock_names(&testdata("poetry.lock"));
    assert!(poetry.iter().any(|p| p.name == "requests"));
    // Pipfile (JSON, not TOML)
    let pip = parse_pipfile_lock_str(&testdata("Pipfile.lock"));
    assert!(pip
        .iter()
        .any(|p| p.name == "requests" && p.version == "2.31.0"));
    // requirements
    let req = parse_requirements_txt(&testdata("requirements.txt"));
    assert!(!req.is_empty());
    // Yarn / pnpm
    let yarn = parse_yarn_lock(&testdata("yarn.lock"));
    assert!(yarn
        .iter()
        .any(|p| p.name == "left-pad" && p.version == "1.3.0"));
    assert!(yarn
        .iter()
        .any(|p| p.name == "@types/node" && p.version == "18.11.19"));
    let pnpm = parse_pnpm_lock(&testdata("pnpm-lock.yaml"));
    assert!(pnpm
        .iter()
        .any(|p| p.name == "left-pad" && p.version == "1.3.0"));
    assert!(pnpm
        .iter()
        .any(|p| p.name == "@types/node" && p.version == "18.11.19"));
    // Go
    let go = parse_go_sum(&testdata("go.sum"));
    assert!(!go.is_empty());
    let go_mod = parse_go_mod(&testdata("go.mod"));
    assert!(go_mod
        .iter()
        .any(|p| p.name == "github.com/pkg/errors" && p.version == "v0.9.1"));
    // Pom
    let pom = parse_pom_dependencies(&testdata("pom.xml"));
    assert!(pom.iter().any(|p| p.name == "junit:junit"));
    // Gradle: lockfile, Groovy/Kotlin scripts, and version catalog.
    let gradle = parse_gradle_lockfile(&testdata("gradle.lockfile"));
    assert!(gradle
        .iter()
        .any(|p| p.name == "junit:junit" && p.version == "4.13.2"));
    let groovy = parse_gradle_dependencies(&testdata("build.gradle"));
    assert!(groovy
        .iter()
        .any(|p| p.name == "org.apache.commons:commons-lang3" && p.version == "3.14.0"));
    let kotlin = parse_gradle_dependencies(&testdata("build.gradle.kts"));
    assert!(kotlin
        .iter()
        .any(|p| p.name == "com.google.guava:guava" && p.version == "32.1.2-jre"));
    let catalog = parse_gradle_version_catalog(&testdata("gradle/libs.versions.toml"));
    assert!(catalog
        .iter()
        .any(|p| p.name == "junit:junit" && p.version == "4.13.2"));
}

#[test]
fn collect_packages_discovers_multiple_ecosystems() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let pkgs = collect_packages(&root).expect("collect");
    let ecos: std::collections::HashSet<&str> = pkgs.iter().map(|p| p.ecosystem.as_str()).collect();
    assert!(ecos.contains("crates.io"), "crates.io: {ecos:?}");
    assert!(ecos.contains("npm"), "npm: {ecos:?}");
    assert!(ecos.contains("PyPI"), "PyPI: {ecos:?}");
    assert!(ecos.contains("Go"), "Go: {ecos:?}");
    assert!(ecos.contains("Maven"), "Maven: {ecos:?}");
    assert!(
        pkgs.iter().any(|p| p.name == "left-pad"),
        "yarn/pnpm: {pkgs:?}"
    );
    assert!(
        pkgs.iter().any(|p| p.name == "@types/node"),
        "scoped npm: {pkgs:?}"
    );
    assert!(
        pkgs.iter()
            .any(|p| p.name == "github.com/pkg/errors" && p.version == "v0.9.1"),
        "go.mod: {pkgs:?}"
    );
    assert!(
        pkgs.iter()
            .any(|p| p.name == "org.apache.commons:commons-lang3"),
        "Gradle/POM: {pkgs:?}"
    );
    assert!(
        pkgs.iter().any(|p| p.name == "com.google.guava:guava"),
        "Gradle catalog: {pkgs:?}"
    );
}

#[test]
fn rejects_empty_max_packages() {
    // audit_path with max 0 errors at the API level (guard rail).
    // (Covered by lib unit path; here just assert collect on a missing
    //  dir returns an empty inventory rather than panicking.)
    let empty = PathBuf::from("/nonexistent-owsap-path-xyz");
    let pkgs = collect_packages(&empty).expect("collect missing");
    assert!(pkgs.is_empty());
}
