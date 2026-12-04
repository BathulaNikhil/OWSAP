use owsap_core::{Finding, RunReport, Severity};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageRef {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Deserialize)]
struct CargoLock {
    package: Vec<CargoPkg>,
}

#[derive(Debug, Deserialize)]
struct CargoPkg {
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
struct NpmLock {
    #[serde(default)]
    packages: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    dependencies: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct OsvQuery {
    vulns: Option<Vec<OsvVuln>>,
}

#[derive(Debug, Deserialize)]
struct OsvVuln {
    id: String,
    summary: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    references: Vec<OsvReference>,
    #[serde(default)]
    database_specific: Option<OsvDatabaseSpecific>,
    #[serde(default)]
    severity: Vec<OsvSeverity>,
}

#[derive(Debug, Deserialize)]
struct OsvReference {
    #[serde(rename = "type", default)]
    #[allow(dead_code)]
    type_: Option<String>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvDatabaseSpecific {
    #[serde(default)]
    severity: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OsvSeverity {
    // OSV severity entries carry a `type` field (CVSS_V3/CVSS_V4) alongside
    // a numeric score (or, when present, a CVSS vector string).
    #[serde(rename = "type", default)]
    type_: Option<String>,
    #[serde(default)]
    score: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GhsaAdvisory {
    #[serde(default)]
    ghsa_id: Option<String>,
    #[serde(default)]
    cve_id: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    summary: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    severity: Option<String>,
    #[serde(default)]
    cvss: Option<GhsaCvss>,
}

#[derive(Debug, Deserialize)]
struct GhsaCvss {
    #[serde(default)]
    score: Option<f32>,
    #[serde(default)]
    vector: Option<String>,
}

/// Best-effort GHSA/NVD details merged into an OSV finding. OSV remains the
/// primary advisory source; these fields add direct GHSA/NVD identifiers,
/// CVSS vectors, and advisory links when the public APIs answer.
#[derive(Debug, Clone, Default)]
struct AdvisoryDetails {
    ghsa_id: Option<String>,
    cve_id: Option<String>,
    cvss_vector: Option<String>,
    cvss_score: Option<f32>,
    references: Vec<String>,
}

pub fn discover_lockfiles(root: &Path) -> Vec<PathBuf> {
    let candidates = [
        "Cargo.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "Pipfile.lock",
        "requirements.txt",
        "go.mod",
        "go.sum",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
        "gradle/libs.versions.toml",
        "gradle.lockfile",
    ];
    let mut found = Vec::new();
    for c in candidates {
        let p = root.join(c);
        if p.exists() {
            found.push(p);
        }
    }
    found
}

/// Discover config files that may carry secrets: `*.toml`/`*.json`/
/// `*.yaml`/`*.yml`/`.env*`, excluding machine-generated lockfiles
/// (checksum noise). Bounded walk (depth 3, hidden dirs skipped).
pub fn discover_config_files(root: &Path) -> Vec<PathBuf> {
    const LOCKFILE_NAMES: &[&str] = &[
        "cargo.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "poetry.lock",
        "pipfile.lock",
        "gemfile.lock",
        "pnpm-lock.yaml",
        "yarn.lock",
        "go.sum",
        "gradle.lockfile",
        "composer.lock",
    ];
    let mut out = Vec::new();
    collect_config_files(root, 0, &mut out);
    out.retain(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .map(|n| !LOCKFILE_NAMES.contains(&n.to_ascii_lowercase().as_str()))
            .unwrap_or(false)
    });
    out.truncate(200);
    out
}

fn collect_config_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 3 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && name != ".env" && !name.starts_with(".env.") {
            continue;
        }
        if name == "node_modules" || name == "target" {
            continue;
        }
        if path.is_dir() {
            collect_config_files(&path, depth + 1, out);
        } else if path.is_file() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".toml")
                || lower.ends_with(".json")
                || lower.ends_with(".yaml")
                || lower.ends_with(".yml")
                || name == ".env"
                || lower.starts_with(".env.")
            {
                out.push(path);
            }
        }
    }
}

/// Secrets-in-config + SAST-lite findings for the audit path.
/// All advisory (Low/Medium); secret findings redact values.
pub fn secrets_and_sast_findings(root: &Path) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in discover_config_files(root) {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if text.len() > 262_144 {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        for mut f in owsap_secrets::scan_text(&rel, &text) {
            // Audit secrets are file-based: keep check id, re-target
            // already includes the file:line.
            f.title = format!("Config secret: {}", f.title);
            findings.push(f);
        }
        if findings.len() >= 256 {
            break;
        }
    }
    findings.extend(owsap_sast::scan_path(root));
    findings
}

pub fn parse_requirements_txt(text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, ver)) = line.split_once("==") {
            out.push(PackageRef {
                ecosystem: "PyPI".into(),
                name: name.trim().to_string(),
                version: ver.trim().to_string(),
            });
        }
    }
    out
}

pub fn parse_go_sum(text: &str) -> Vec<PackageRef> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let parts: Vec<_> = line.split_whitespace().collect();
        if parts.len() >= 2 {
            let name = parts[0].to_string();
            let version = parts[1].trim_end_matches("/go.mod").to_string();
            out.insert(PackageRef {
                ecosystem: "Go".into(),
                name,
                version,
            });
        }
    }
    out.into_iter().collect()
}

pub fn parse_pom_dependencies(text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    // Minimal regex-free scrape for <dependency><groupId/><artifactId/><version/>
    for block in text.split("<dependency>").skip(1) {
        let end = block.find("</dependency>").unwrap_or(block.len());
        let chunk = &block[..end];
        let group = xml_tag(chunk, "groupId");
        let art = xml_tag(chunk, "artifactId");
        let ver = xml_tag(chunk, "version");
        if let (Some(g), Some(a), Some(v)) = (group, art, ver) {
            if !v.contains("${") {
                out.push(PackageRef {
                    ecosystem: "Maven".into(),
                    name: format!("{g}:{a}"),
                    version: v,
                });
            }
        }
    }
    out
}

fn xml_tag(chunk: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = chunk.find(&open)? + open.len();
    let end = chunk[start..].find(&close)? + start;
    Some(chunk[start..end].trim().to_string())
}

pub fn parse_poetry_lock_names(text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    let mut name = None::<String>;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("name = ") {
            name = Some(
                t.trim_start_matches("name = ")
                    .trim_matches('"')
                    .to_string(),
            );
        } else if t.starts_with("version = ") {
            if let Some(n) = name.take() {
                let v = t
                    .trim_start_matches("version = ")
                    .trim_matches('"')
                    .to_string();
                out.push(PackageRef {
                    ecosystem: "PyPI".into(),
                    name: n,
                    version: v,
                });
            }
        }
    }
    out
}

pub fn parse_poetry_lock_str(text: &str) -> Vec<PackageRef> {
    parse_poetry_lock_names(text)
}

pub fn parse_pipfile_lock_str(text: &str) -> Vec<PackageRef> {
    let mut out = Vec::new();
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        for section in ["default", "develop"] {
            if let Some(obj) = v.get(section).and_then(|x| x.as_object()) {
                for (name, meta) in obj {
                    if let Some(version) = meta.get("version").and_then(|x| x.as_str()) {
                        let ver = version.trim_start_matches("==").to_string();
                        if !ver.is_empty() {
                            out.push(PackageRef {
                                ecosystem: "PyPI".into(),
                                name: name.clone(),
                                version: ver,
                            });
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn parse_cargo_lock(path: &Path) -> Result<Vec<PackageRef>, AuditError> {
    parse_cargo_lock_str(&fs::read_to_string(path)?)
}

pub fn parse_cargo_lock_str(text: &str) -> Result<Vec<PackageRef>, AuditError> {
    let lock: CargoLock = toml::from_str(text)?;
    Ok(lock
        .package
        .into_iter()
        .map(|p| PackageRef {
            ecosystem: "crates.io".into(),
            name: p.name,
            version: p.version,
        })
        .collect())
}

pub fn parse_npm_lock(path: &Path) -> Result<Vec<PackageRef>, AuditError> {
    parse_npm_lock_str(&fs::read_to_string(path)?)
}

pub fn parse_npm_lock_str(text: &str) -> Result<Vec<PackageRef>, AuditError> {
    let lock: NpmLock = serde_json::from_str(text)?;
    let mut out = BTreeSet::new();

    for (key, val) in lock.packages {
        if key.is_empty() {
            continue;
        }
        let name = key
            .trim_start_matches("node_modules/")
            .rsplit("node_modules/")
            .next()
            .unwrap_or(key.as_str())
            .to_string();
        if let Some(version) = val.get("version").and_then(|v| v.as_str()) {
            out.insert(PackageRef {
                ecosystem: "npm".into(),
                name,
                version: version.to_string(),
            });
        }
    }

    if out.is_empty() {
        for (name, val) in lock.dependencies {
            if let Some(version) = val.get("version").and_then(|v| v.as_str()) {
                out.insert(PackageRef {
                    ecosystem: "npm".into(),
                    name,
                    version: version.to_string(),
                });
            }
        }
    }

    Ok(out.into_iter().collect())
}

/// Parse a Yarn classic (`yarn.lock`) or Berry lockfile into npm package
/// references. Package descriptors are top-level keys ending in `:`; their
/// indented `version` entry carries the resolved version.
pub fn parse_yarn_lock(text: &str) -> Vec<PackageRef> {
    let mut out = BTreeSet::new();
    let mut pending_name: Option<String> = None;

    for line in text.lines() {
        if line.is_empty() {
            pending_name = None;
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if !indented {
            pending_name = yarn_descriptor_name(line);
            continue;
        }
        let Some(name) = pending_name.clone() else {
            continue;
        };
        let trimmed = line.trim();
        let version = if let Some(value) = trimmed.strip_prefix("version") {
            value
                .trim_start_matches([':', ' '])
                .trim_matches(['"', '\'', ' '])
                .to_string()
        } else {
            String::new()
        };
        if !version.is_empty() && !version.starts_with('$') && version != "workspace:0.0.0" {
            out.insert(PackageRef {
                ecosystem: "npm".into(),
                name,
                version,
            });
            pending_name = None;
        }
    }
    out.into_iter().collect()
}

fn yarn_descriptor_name(line: &str) -> Option<String> {
    let raw = line.trim().strip_suffix(':')?;
    let descriptor = raw.trim_matches(['"', '\'']);
    let descriptor = descriptor.split(',').next()?.trim();
    if !descriptor.contains('@') || descriptor.contains(' ') || descriptor.contains('"') {
        return None;
    }
    if let Some((name, remainder)) = descriptor.split_once("@npm:") {
        if npm_version_like(remainder) {
            return Some(name.to_string());
        }
        return None;
    }
    let (name, remainder) = if descriptor.starts_with('@') {
        let after_scope = descriptor.strip_prefix('@')?;
        let slash = after_scope.find('/')?;
        let after_slash = &after_scope[slash + 1..];
        let at = after_slash.find('@')?;
        (
            format!("@{}", &after_scope[..slash + 1 + at]),
            after_slash.get(at + 1..).unwrap_or(""),
        )
    } else {
        let at = descriptor.find('@')?;
        (descriptor[..at].to_string(), &descriptor[at + 1..])
    };
    let _ = remainder;
    if name.is_empty() || !npm_version_like(remainder) {
        return None;
    }
    Some(name)
}

fn npm_version_like(value: &str) -> bool {
    let mut value = value.trim().trim_matches(['"', '\'']);
    for prefix in ["^", "~", ">=", "<=", ">", "<", "=", "v"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            value = rest;
            break;
        }
    }
    value.starts_with(|c: char| c.is_ascii_digit())
}

/// Parse a pnpm lockfile (`pnpm-lock.yaml`) across its YAML layouts. Package
/// keys appear under `packages:`; the `name@version` descriptor is enough
/// without evaluating the full YAML dependency graph.
pub fn parse_pnpm_lock(text: &str) -> Vec<PackageRef> {
    let mut out = BTreeSet::new();
    let mut in_packages = false;
    let mut package_indent: Option<usize> = None;

    for raw_line in text.lines() {
        let indent = raw_line.len() - raw_line.trim_start_matches([' ', '\t']).len();
        let line = raw_line.trim();
        if line == "packages:" {
            in_packages = true;
            package_indent = Some(indent + 2);
            continue;
        }
        if in_packages {
            if line.is_empty() {
                continue;
            }
            if indent <= package_indent.unwrap_or(0) && !line.ends_with(':') {
                in_packages = false;
                continue;
            }
            if indent != package_indent.unwrap_or(usize::MAX) {
                continue;
            }
            if let Some(pkg) = parse_pnpm_package_descriptor(line) {
                out.insert(pkg);
            }
        }
    }
    out.into_iter().collect()
}

fn parse_pnpm_package_descriptor(line: &str) -> Option<PackageRef> {
    let descriptor = line.strip_suffix(':')?.trim_matches(['"', '\'']);
    let descriptor = descriptor
        .trim()
        .trim_start_matches('/')
        .split('(')
        .next()?
        .trim();
    let (name, version) = if let Some((name, version)) = descriptor.rsplit_once('/') {
        if descriptor.starts_with('/') || name.contains('/') {
            (name.to_string(), version.to_string())
        } else {
            return None;
        }
    } else if let Some((name, version)) = npm_descriptor_name_version(descriptor) {
        (name, version)
    } else {
        return None;
    };
    if name.is_empty()
        || !npm_version_like(&version)
        || version.starts_with('$')
        || version.contains("file:")
        || version.contains("link:")
    {
        return None;
    }
    Some(PackageRef {
        ecosystem: "npm".into(),
        name,
        version,
    })
}

fn npm_descriptor_name_version(descriptor: &str) -> Option<(String, String)> {
    if descriptor.starts_with('@') {
        let after_scope = descriptor.strip_prefix('@')?;
        let slash = after_scope.find('/')?;
        let after_slash = &after_scope[slash + 1..];
        let at = after_slash.find('@')?;
        let name = format!("@{}", &after_scope[..slash + 1 + at]);
        let version = after_slash[at + 1..].to_string();
        Some((name, version))
    } else {
        let (name, version) = descriptor.rsplit_once('@')?;
        Some((name.to_string(), version.to_string()))
    }
}

/// Parse a `go.mod` file's `require` directives (single-line and block form).
pub fn parse_go_mod(text: &str) -> Vec<PackageRef> {
    let mut out = BTreeSet::new();
    let mut in_require_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if in_require_block {
            if trimmed == ")" {
                in_require_block = false;
                continue;
            }
            if let Some(pkg) = parse_go_require_line(trimmed) {
                out.insert(pkg);
            }
            continue;
        }
        if trimmed == "require (" {
            in_require_block = true;
        } else if let Some(rest) = trimmed.strip_prefix("require ") {
            if let Some(pkg) = parse_go_require_line(rest.trim()) {
                out.insert(pkg);
            }
        }
    }
    out.into_iter().collect()
}

fn parse_go_require_line(line: &str) -> Option<PackageRef> {
    let line = line.split("//").next()?.trim();
    let mut parts = line.split_whitespace();
    let name = parts.next()?.to_string();
    let version = parts.next()?.trim_end_matches(" // indirect").to_string();
    if name.starts_with('(') || name.starts_with("module") || !version.starts_with('v') {
        return None;
    }
    Some(PackageRef {
        ecosystem: "Go".into(),
        name,
        version,
    })
}

/// Parse a Gradle lockfile. Entries are
/// `group:name:version=configuration` (possibly repeated configurations).
pub fn parse_gradle_lockfile(text: &str) -> Vec<PackageRef> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let Some((left, _configuration)) = line.split_once('=') else {
            continue;
        };
        let coords = left.trim().trim_matches('"');
        let parts: Vec<_> = coords.split(':').collect();
        if parts.len() != 3 {
            continue;
        }
        let (group, name, version) = (parts[0].trim(), parts[1].trim(), parts[2].trim());
        if group.is_empty()
            || name.is_empty()
            || !npm_version_like(version)
            || version.starts_with('$')
            || version.contains("${")
        {
            continue;
        }
        out.insert(PackageRef {
            ecosystem: "Maven".into(),
            name: format!("{group}:{name}"),
            version: version.to_string(),
        });
    }
    out.into_iter().collect()
}

/// Parse dependency coordinates in Groovy/Kotlin Gradle build scripts. Only
/// versions that are literal strings are returned; catalog or variable
/// references cannot be resolved outside a Gradle build.
pub fn parse_gradle_dependencies(text: &str) -> Vec<PackageRef> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        for token in quoted_tokens(line) {
            let parts: Vec<_> = token.split(':').collect();
            if parts.len() != 3 {
                continue;
            }
            let (group, name, version) = (parts[0].trim(), parts[1].trim(), parts[2].trim());
            if is_maven_coordinate(group, name, version) {
                out.insert(PackageRef {
                    ecosystem: "Maven".into(),
                    name: format!("{group}:{name}"),
                    version: version.to_string(),
                });
            }
        }
    }
    out.into_iter().collect()
}

fn is_maven_coordinate(group: &str, name: &str, version: &str) -> bool {
    !group.is_empty()
        && !name.is_empty()
        && npm_version_like(version)
        && !version.contains('$')
        && !group.starts_with("http")
        && !name.starts_with('/')
        && group
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn quoted_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\'' || c == '"' {
            let quote = c;
            let mut token = String::new();
            for inner in chars.by_ref() {
                if inner == quote {
                    break;
                }
                token.push(inner);
            }
            if !token.is_empty() {
                out.push(token);
            }
        }
    }
    out
}

/// Parse a Gradle version catalog (`gradle/libs.versions.toml`) and its
/// inline library declarations.
pub fn parse_gradle_version_catalog(text: &str) -> Vec<PackageRef> {
    let mut versions = std::collections::HashMap::<String, String>::new();
    let mut out = BTreeSet::new();
    let mut section = "";
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(|c| c == '[' || c == ']');
            continue;
        }
        if section == "versions" {
            if let Some((alias, value)) = trimmed.split_once('=') {
                versions.insert(
                    alias.trim().to_string(),
                    value.trim().trim_matches(['"', '\'']).to_string(),
                );
            }
        } else if section == "libraries" {
            let group = toml_string_value(trimmed, "group");
            let name = toml_string_value(trimmed, "name");
            let version = toml_string_value(trimmed, "version")
                .or_else(|| toml_string_value(trimmed, "version.ref"))
                .and_then(|version| versions.get(&version).cloned().or(Some(version)));
            if let (Some(group), Some(name), Some(version)) = (group, name, version) {
                if is_maven_coordinate(&group, &name, &version) {
                    out.insert(PackageRef {
                        ecosystem: "Maven".into(),
                        name: format!("{group}:{name}"),
                        version,
                    });
                }
            }
        }
    }
    out.into_iter().collect()
}

fn toml_string_value(line: &str, key: &str) -> Option<String> {
    let key = key.to_string();
    let start = line.find(&key)?;
    let after_key = &line[start + key.len()..];
    let equals = after_key.find('=')?;
    let rest = after_key[equals + 1..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let end = rest[1..].find(quote)? + 1;
    Some(rest[1..end].to_string())
}

pub fn collect_packages(root: &Path) -> Result<Vec<PackageRef>, AuditError> {
    let mut pkgs = Vec::new();
    for lock in discover_lockfiles(root) {
        let name = lock
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        match name {
            "Cargo.lock" => pkgs.extend(parse_cargo_lock(&lock)?),
            "package-lock.json" | "npm-shrinkwrap.json" => pkgs.extend(parse_npm_lock(&lock)?),
            "yarn.lock" => pkgs.extend(parse_yarn_lock(&fs::read_to_string(&lock)?)),
            "pnpm-lock.yaml" => pkgs.extend(parse_pnpm_lock(&fs::read_to_string(&lock)?)),
            "requirements.txt" => pkgs.extend(parse_requirements_txt(&fs::read_to_string(&lock)?)),
            "go.mod" => pkgs.extend(parse_go_mod(&fs::read_to_string(&lock)?)),
            "go.sum" => pkgs.extend(parse_go_sum(&fs::read_to_string(&lock)?)),
            "pom.xml" => pkgs.extend(parse_pom_dependencies(&fs::read_to_string(&lock)?)),
            "poetry.lock" => pkgs.extend(parse_poetry_lock_names(&fs::read_to_string(&lock)?)),
            "Pipfile.lock" => pkgs.extend(parse_pipfile_lock_str(&fs::read_to_string(&lock)?)),
            "build.gradle" | "build.gradle.kts" | "settings.gradle" | "settings.gradle.kts" => {
                pkgs.extend(parse_gradle_dependencies(&fs::read_to_string(&lock)?))
            }
            "libs.versions.toml" => {
                pkgs.extend(parse_gradle_version_catalog(&fs::read_to_string(&lock)?))
            }
            "gradle.lockfile" => pkgs.extend(parse_gradle_lockfile(&fs::read_to_string(&lock)?)),
            _ => {}
        }
    }
    pkgs.sort();
    pkgs.dedup();
    Ok(pkgs)
}

fn cvss_severity_rank(score_type: Option<&str>) -> u8 {
    match score_type.unwrap_or_default().to_ascii_uppercase().as_str() {
        "CVSS_V4" => 2,
        "CVSS_V3" | "CVSS_V2" => 1,
        _ => 0,
    }
}

/// Return preferred CVSS score metadata (`(type, score-or-vector)`).
fn cvss_score_details(vuln: &OsvVuln) -> Option<(String, String)> {
    vuln.severity
        .iter()
        .filter_map(|entry| {
            let kind = entry.type_.clone().unwrap_or_else(|| "CVSS".to_string());
            entry
                .score
                .clone()
                .map(|score| (cvss_severity_rank(entry.type_.as_deref()), kind, score))
        })
        .max_by_key(|(rank, _, _)| *rank)
        .map(|(_, kind, score)| (kind, score))
}

/// Concise GHSA/NVD enrichment for a finding. OSV supplies aliases and
/// references; direct GHSA/NVD details (when available) add identifiers,
/// CVSS vectors, and additional advisory links.
fn vuln_evidence(vuln: &OsvVuln, details: Option<&AdvisoryDetails>) -> Option<String> {
    let mut parts = Vec::new();
    if !vuln.aliases.is_empty() {
        parts.push(format!("Aliases: {}", vuln.aliases.join(", ")));
    }
    if let Some(details) = details {
        if let Some(ghsa_id) = details.ghsa_id.as_deref() {
            parts.push(format!("GHSA: {ghsa_id}"));
        }
        if let Some(cve_id) = details.cve_id.as_deref() {
            parts.push(format!("CVE: {cve_id}"));
        }
        if let Some(vector) = details.cvss_vector.as_deref() {
            parts.push(format!("CVSS vector: {vector}"));
        }
    }
    let mut refs: Vec<&str> = vuln
        .references
        .iter()
        .filter_map(|reference| reference.url.as_deref())
        .collect();
    if let Some(details) = details {
        for reference in &details.references {
            if !refs.contains(&reference.as_str()) {
                refs.push(reference.as_str());
            }
        }
    }
    refs.truncate(5);
    if !refs.is_empty() {
        parts.push(format!("Refs: {}", refs.join(", ")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" | "))
    }
}

fn finding_for_vuln(
    pkg: &PackageRef,
    vuln: &OsvVuln,
    details: Option<&AdvisoryDetails>,
) -> Finding {
    let summary = vuln
        .summary
        .clone()
        .unwrap_or_else(|| format!("Advisory {}", vuln.id));
    let mut finding = Finding::new(
        format!("AUD-{}", vuln.id),
        format!("{}@{} — {}", pkg.name, pkg.version, vuln.id),
        map_severity(vuln, details),
        summary,
    )
    .with_top10(&["A03", "A08"])
    .with_attack(&["AC-08"])
    .with_fix("Upgrade or replace the affected dependency; pin a fixed version.")
    .with_target(format!("{}:{}", pkg.ecosystem, pkg.name));
    let cvss = details
        .and_then(|details| details.cvss_vector.clone())
        .map(|vector| format!("CVSS: {vector}"))
        .or_else(|| {
            details
                .and_then(|details| details.cvss_score)
                .map(|score| format!("CVSS: {score}"))
        })
        .or_else(|| cvss_score_details(vuln).map(|(kind, score)| format!("{kind}: {score}")));
    if let Some(cvss) = cvss {
        finding = finding.with_cvss(cvss);
    }
    if let Some(evidence) = vuln_evidence(vuln, details) {
        finding = finding.with_evidence(evidence);
    }
    finding
}

fn severity_from_score(value: f32) -> Severity {
    if value >= 9.0 {
        Severity::Critical
    } else if value >= 7.0 {
        Severity::High
    } else if value >= 4.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn map_severity(vuln: &OsvVuln, details: Option<&AdvisoryDetails>) -> Severity {
    if let Some((_, score)) = cvss_score_details(vuln) {
        if let Ok(value) = score.parse::<f32>() {
            return severity_from_score(value);
        }
        let upper = score.to_ascii_uppercase();
        if upper.contains("CRITICAL") {
            return Severity::Critical;
        }
        if upper.contains("HIGH") {
            return Severity::High;
        }
        if upper.contains("MEDIUM") {
            return Severity::Medium;
        }
    }
    if let Some(score) = details.and_then(|details| details.cvss_score) {
        return severity_from_score(score);
    }
    if let Some(database_severity) = vuln
        .database_specific
        .as_ref()
        .and_then(|specific| specific.severity.as_deref())
    {
        let upper = database_severity.to_ascii_uppercase();
        if upper.contains("CRITICAL") {
            return Severity::Critical;
        }
        if upper.contains("HIGH") {
            return Severity::High;
        }
        if upper.contains("MEDIUM") {
            return Severity::Medium;
        }
    }
    Severity::Medium
}

fn package_cache_key(pkg: &PackageRef) -> String {
    format!("{}:{}:{}", pkg.ecosystem, pkg.name, pkg.version).replace(['/', '\\', ':', '@'], "_")
}

fn osv_cache_path(pkg: &PackageRef) -> PathBuf {
    PathBuf::from(".owsap")
        .join("cache")
        .join("osv")
        .join(format!("{}.json", package_cache_key(pkg)))
}

fn ghsa_cache_path(pkg: &PackageRef) -> PathBuf {
    PathBuf::from(".owsap")
        .join("cache")
        .join("ghsa")
        .join(format!("{}.json", package_cache_key(pkg)))
}

fn nvd_cache_path(cve_id: &str) -> PathBuf {
    PathBuf::from(".owsap")
        .join("cache")
        .join("nvd")
        .join(format!(
            "{}.json",
            cve_id.replace(['/', '\\', ':', '@'], "_")
        ))
}

fn ghsa_ecosystem(pkg: &PackageRef) -> Option<&'static str> {
    match pkg.ecosystem.as_str() {
        "crates.io" => Some("rust"),
        "npm" => Some("npm"),
        "PyPI" => Some("pip"),
        "Go" => Some("go"),
        "Maven" => Some("maven"),
        _ => None,
    }
}

fn parse_ghsa_advisories(text: &str) -> Vec<GhsaAdvisory> {
    serde_json::from_str(text).unwrap_or_default()
}

fn ghsa_details(advisory: &GhsaAdvisory) -> AdvisoryDetails {
    AdvisoryDetails {
        ghsa_id: advisory.ghsa_id.clone(),
        cve_id: advisory.cve_id.clone(),
        cvss_vector: advisory.cvss.as_ref().and_then(|cvss| cvss.vector.clone()),
        cvss_score: advisory.cvss.as_ref().and_then(|cvss| cvss.score),
        references: advisory.html_url.clone().into_iter().collect(),
    }
}

fn parse_nvd_cve(text: &str) -> Option<AdvisoryDetails> {
    let value: serde_json::Value = serde_json::from_str(text).ok()?;
    let cve = value.pointer("/vulnerabilities/0/cve")?;
    let cve_id = cve.get("id").and_then(|v| v.as_str()).map(str::to_string);
    let metrics = cve.get("metrics")?;
    let mut cvss_vector = None;
    let mut cvss_score = None;
    for key in [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ] {
        let Some(metric) = metrics
            .get(key)
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
        else {
            continue;
        };
        let Some(data) = metric.get("cvssData") else {
            continue;
        };
        cvss_vector = data
            .get("vectorString")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        cvss_score = data
            .get("baseScore")
            .and_then(|v| v.as_f64())
            .map(|score| score as f32);
        if cvss_vector.is_some() || cvss_score.is_some() {
            break;
        }
    }
    let references: Vec<String> = cve
        .get("references")
        .and_then(|v| v.as_array())
        .map(|refs| {
            refs.iter()
                .filter_map(|reference| reference.get("url").and_then(|v| v.as_str()))
                .take(5)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if cve_id.is_none() && cvss_vector.is_none() && cvss_score.is_none() && references.is_empty() {
        return None;
    }
    Some(AdvisoryDetails {
        ghsa_id: None,
        cve_id,
        cvss_vector,
        cvss_score,
        references,
    })
}

async fn query_github_advisories(pkg: &PackageRef) -> Vec<GhsaAdvisory> {
    let Some(ecosystem) = ghsa_ecosystem(pkg) else {
        return Vec::new();
    };
    let cache = ghsa_cache_path(pkg);
    if cache.exists() {
        if let Ok(text) = fs::read_to_string(&cache) {
            let advisories = parse_ghsa_advisories(&text);
            if !advisories.is_empty() {
                return advisories;
            }
        }
    }

    let Ok(mut url) = reqwest::Url::parse("https://api.github.com/advisories") else {
        return Vec::new();
    };
    url.query_pairs_mut()
        .append_pair("ecosystem", ecosystem)
        .append_pair("package", &pkg.name);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("OWSAP-Audit/1.0")
        .build()
    {
        Ok(client) => client,
        Err(_) => return Vec::new(),
    };
    let mut request = client
        .get(url)
        .header("Accept", "application/vnd.github+json");
    if let Ok(token) = std::env::var("GITHUB_TOKEN") {
        if !token.trim().is_empty() {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
    }
    let Ok(resp) = request.send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        tracing::debug!(
            package = %pkg.name,
            status = %resp.status(),
            "GHSA query non-success; OSV aliases retained"
        );
        return Vec::new();
    }
    let Ok(text) = resp.text().await else {
        return Vec::new();
    };
    if let Some(parent) = cache.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::write(&cache, &text);
    }
    parse_ghsa_advisories(&text)
}

async fn query_nvd_details(cve_id: &str) -> Option<AdvisoryDetails> {
    let cache = nvd_cache_path(cve_id);
    if cache.exists() {
        if let Ok(text) = fs::read_to_string(&cache) {
            if let Some(details) = parse_nvd_cve(&text) {
                return Some(details);
            }
        }
    }

    let Ok(mut url) = reqwest::Url::parse("https://services.nvd.nist.gov/rest/json/cves/2.0")
    else {
        return None;
    };
    url.query_pairs_mut().append_pair("cveId", cve_id);
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("OWSAP-Audit/1.0")
        .build()
        .ok()?;
    let mut request = client.get(url);
    if let Ok(api_key) = std::env::var("NVD_API_KEY") {
        if !api_key.trim().is_empty() {
            request = request.header("apiKey", api_key);
        }
    }
    let resp = request.send().await.ok()?;
    if !resp.status().is_success() {
        tracing::debug!(
            cve = cve_id,
            status = %resp.status(),
            "NVD query non-success; OSV aliases retained"
        );
        return None;
    }
    let text = resp.text().await.ok()?;
    if let Some(parent) = cache.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::write(&cache, &text);
    }
    parse_nvd_cve(&text)
}

async fn advisory_details_for_vulns(
    pkg: &PackageRef,
    vulns: &[OsvVuln],
) -> BTreeMap<String, AdvisoryDetails> {
    let mut out: BTreeMap<String, AdvisoryDetails> = BTreeMap::new();
    if vulns.is_empty() {
        return out;
    }

    for advisory in query_github_advisories(pkg).await {
        if let Some(vuln) = vulns.iter().find(|vuln| {
            advisory
                .ghsa_id
                .as_ref()
                .is_some_and(|ghsa| ghsa == &vuln.id)
                || advisory
                    .cve_id
                    .as_ref()
                    .is_some_and(|cve| vuln.aliases.iter().any(|alias| alias == cve))
        }) {
            out.insert(vuln.id.clone(), ghsa_details(&advisory));
        }
    }

    let mut queried_cves: BTreeSet<String> = BTreeSet::new();
    for vuln in vulns {
        for alias in &vuln.aliases {
            if !alias.starts_with("CVE-") || !queried_cves.insert(alias.clone()) {
                continue;
            }
            if let Some(details) = query_nvd_details(alias).await {
                let entry = out.entry(vuln.id.clone()).or_default();
                if entry.cve_id.is_none() {
                    entry.cve_id = Some(alias.clone());
                }
                if entry.cvss_vector.is_none() {
                    entry.cvss_vector = details.cvss_vector;
                }
                if entry.cvss_score.is_none() {
                    entry.cvss_score = details.cvss_score;
                }
                for reference in details.references {
                    if !entry.references.contains(&reference) {
                        entry.references.push(reference);
                    }
                }
            }
        }
    }
    out
}

async fn query_osv(pkg: &PackageRef) -> Result<Vec<OsvVuln>, AuditError> {
    let cache = osv_cache_path(pkg);
    if cache.exists() {
        if let Ok(text) = fs::read_to_string(&cache) {
            if let Ok(parsed) = serde_json::from_str::<OsvQuery>(&text) {
                return Ok(parsed.vulns.unwrap_or_default());
            }
        }
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("OWSAP-Audit/1.0")
        .build()?;
    let body = serde_json::json!({
        "package": { "name": pkg.name, "ecosystem": pkg.ecosystem },
        "version": pkg.version
    });
    let resp = client
        .post("https://api.osv.dev/v1/query")
        .json(&body)
        .send()
        .await?;
    if !resp.status().is_success() {
        tracing::warn!(
            package = %pkg.name,
            status = %resp.status(),
            "OSV query non-success"
        );
        return Ok(Vec::new());
    }
    let text = resp.text().await?;
    if let Some(parent) = cache.parent() {
        let _ = fs::create_dir_all(parent);
        let _ = fs::write(&cache, &text);
    }
    let parsed: OsvQuery = serde_json::from_str(&text)?;
    Ok(parsed.vulns.unwrap_or_default())
}

pub async fn audit_path(
    root: &Path,
    offline: bool,
    max_packages: usize,
) -> Result<RunReport, AuditError> {
    if max_packages == 0 {
        return Err(AuditError::Msg("max_packages must be >= 1".into()));
    }
    if !root.exists() {
        return Err(AuditError::Msg(format!(
            "path does not exist: {}",
            root.display()
        )));
    }

    tracing::info!(path = %root.display(), offline, max_packages, "audit started");
    // Secrets-in-config + SAST-lite are always collected (advisory).
    let mut extra_findings = secrets_and_sast_findings(root);
    let pkgs = collect_packages(root)?;
    if pkgs.is_empty() {
        let mut findings = vec![Finding::new(
            "AUD-NOLOCK",
            "No supported lockfile found",
            Severity::Info,
            "Place Cargo.lock or package-lock.json in the target path",
        )
        .with_top10(&["A03"])
        .with_attack(&["AC-08"])
        .with_target(root.display().to_string())];
        findings.append(&mut extra_findings);
        return Ok(RunReport::new(
            "audit",
            root.display().to_string(),
            findings,
        ));
    }

    let mut findings = Vec::new();
    findings.push(
        Finding::new(
            "AUD-INVENTORY",
            "Dependency inventory",
            Severity::Info,
            format!("Found {} package(s) in lockfiles", pkgs.len()),
        )
        .with_top10(&["A03"])
        .with_attack(&["AC-08"])
        .with_evidence(
            pkgs.iter()
                .take(30)
                .map(|p| format!("{}@{}", p.name, p.version))
                .collect::<Vec<_>>()
                .join(", "),
        )
        .with_target(root.display().to_string()),
    );
    findings.append(&mut extra_findings);

    if offline {
        // Offline mode still honors the OSV cache (`.owsap/cache/osv/*.json`).
        let total = pkgs.iter().take(max_packages).count();
        let mut cached_pkgs = Vec::new();
        for pkg in pkgs.iter().take(max_packages) {
            let cache = osv_cache_path(pkg);
            if cache.exists() {
                if let Ok(text) = fs::read_to_string(&cache) {
                    if let Ok(parsed) = serde_json::from_str::<OsvQuery>(&text) {
                        cached_pkgs.push((pkg.clone(), parsed.vulns.unwrap_or_default()));
                    }
                }
            }
        }
        for (pkg, vulns) in cached_pkgs {
            for v in &vulns {
                findings.push(finding_for_vuln(&pkg, v, None));
            }
        }
        let _ = total;
        findings.push(
            Finding::new(
                "AUD-OFFLINE",
                "OSV lookup offline — cache-only mode",
                Severity::Info,
                format!(
                    "Offline: evaluated {total} package(s) from cache; run without --offline to query https://api.osv.dev"
                ),
            )
            .with_top10(&["A03"])
            .with_target(root.display().to_string()),
        );
        return Ok(RunReport::new(
            "audit",
            root.display().to_string(),
            findings,
        ));
    }

    use futures::stream::{self, StreamExt};
    let pkgs_capped: Vec<PackageRef> = pkgs.into_iter().take(max_packages).collect();
    let mut stream = stream::iter(pkgs_capped.into_iter().map(|pkg| async move {
        match query_osv(&pkg).await {
            Ok(vulns) => {
                let details = advisory_details_for_vulns(&pkg, &vulns).await;
                vulns
                    .iter()
                    .map(|vuln| finding_for_vuln(&pkg, vuln, details.get(&vuln.id)))
                    .collect()
            }
            Err(e) => {
                tracing::warn!(package = %pkg.name, error = %e, "OSV query failed");
                Vec::new()
            }
        }
    }))
    .buffer_unordered(5);
    while let Some(mut f) = stream.next().await {
        findings.append(&mut f);
    }

    Ok(RunReport::new(
        "audit",
        root.display().to_string(),
        findings,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cargo_lock() {
        let txt = r#"
[[package]]
name = "serde"
version = "1.0.0"
"#;
        let pkgs = parse_cargo_lock_str(txt).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "serde");
        assert_eq!(pkgs[0].ecosystem, "crates.io");
    }

    #[test]
    fn parses_npm_lock_v2() {
        let txt = r#"{
          "packages": {
            "": { "name": "app" },
            "node_modules/lodash": { "version": "4.17.21" }
          }
        }"#;
        let pkgs = parse_npm_lock_str(txt).unwrap();
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "lodash");
        assert_eq!(pkgs[0].version, "4.17.21");
    }

    #[test]
    fn parses_pipfile_lock() {
        let txt = r#"{"default":{"requests":{"version":"==2.31.0"}},"develop":{"pytest":{"version":"==7.4.0"}}}"#;
        let pkgs = parse_pipfile_lock_str(txt);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs
            .iter()
            .any(|p| p.name == "requests" && p.version == "2.31.0"));
        assert!(pkgs
            .iter()
            .any(|p| p.name == "pytest" && p.version == "7.4.0"));
    }

    #[test]
    fn parses_poetry_lock() {
        let txt = "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n";
        let pkgs = parse_poetry_lock_names(txt);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "requests");
    }

    #[test]
    fn parses_pom_dependencies() {
        let txt = "<project><dependencies><dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.13.2</version></dependency></dependencies></project>";
        let pkgs = parse_pom_dependencies(txt);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "junit:junit");
    }

    #[test]
    fn parses_requirements_and_go_sum() {
        assert_eq!(parse_requirements_txt("requests==2.31.0\n").len(), 1);
        assert_eq!(parse_go_sum("example.com/mod v1.2.3 h1:abc=\n").len(), 1);
    }

    #[test]
    fn parses_yarn_lock() {
        let txt = r#"left-pad@1.3.0:
  version "1.3.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz"

"@types/node@^18.11.0":
  version "18.11.19"
"#;
        let pkgs = parse_yarn_lock(txt);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs
            .iter()
            .any(|p| p.name == "left-pad" && p.version == "1.3.0"));
        assert!(pkgs
            .iter()
            .any(|p| p.name == "@types/node" && p.version == "18.11.19"));
    }

    #[test]
    fn parses_pnpm_lock() {
        let txt = r#"lockfileVersion: '9.0'

packages:
  left-pad@1.3.0:
    resolution: {integrity: sha512-x}
  /@types/node/18.11.19:
    dev: true
"#;
        let pkgs = parse_pnpm_lock(txt);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs
            .iter()
            .any(|p| p.name == "left-pad" && p.version == "1.3.0"));
        assert!(pkgs
            .iter()
            .any(|p| p.name == "@types/node" && p.version == "18.11.19"));
    }

    #[test]
    fn parses_go_mod() {
        let txt = r#"module example.com/app

go 1.22

require (
    github.com/pkg/errors v0.9.1
    golang.org/x/crypto v0.21.0
)
require example.com/direct v1.2.3
"#;
        let pkgs = parse_go_mod(txt);
        assert_eq!(pkgs.len(), 3);
        assert!(pkgs
            .iter()
            .any(|p| p.name == "github.com/pkg/errors" && p.version == "v0.9.1"));
        assert!(pkgs
            .iter()
            .any(|p| p.name == "example.com/direct" && p.version == "v1.2.3"));
    }

    #[test]
    fn parses_gradle_lockfile_and_scripts() {
        let lock = "junit:junit:4.13.2=compileClasspath\n";
        let pkgs = parse_gradle_lockfile(lock);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "junit:junit");
        assert_eq!(pkgs[0].version, "4.13.2");

        let script = r#"dependencies {
    implementation 'org.apache.commons:commons-lang3:3.14.0'
    implementation("com.google.guava:guava:32.1.2-jre")
}
"#;
        let pkgs = parse_gradle_dependencies(script);
        assert_eq!(pkgs.len(), 2);
        assert!(pkgs.iter().any(|p| p.name.contains("commons-lang3")));
        assert!(pkgs.iter().any(|p| p.name.contains("guava")));
    }

    #[test]
    fn parses_gradle_version_catalog() {
        let txt = r#"[versions]
junit = "4.13.2"

[libraries]
junit = { group = "junit", name = "junit", version.ref = "junit" }
"#;
        let pkgs = parse_gradle_version_catalog(txt);
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].name, "junit:junit");
        assert_eq!(pkgs[0].version, "4.13.2");
    }

    #[test]
    fn vuln_enrichment_includes_cvss_and_ghsa_nvd_aliases() {
        let vuln: OsvVuln = serde_json::from_str(
            r#"{
              "id": "GHSA-xxxx-yyyy-zzzz",
              "summary": "Example advisory",
              "aliases": ["CVE-2024-1234"],
              "references": [
                {"type": "ADVISORY", "url": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"}
              ],
              "severity": [{"type": "CVSS_V3", "score": "7.5"}]
            }"#,
        )
        .expect("parse OSV fixture");
        assert_eq!(map_severity(&vuln, None), Severity::High);
        let evidence = vuln_evidence(&vuln, None).expect("evidence");
        assert!(evidence.contains("CVE-2024-1234"));
        assert!(evidence.contains("GHSA-xxxx-yyyy-zzzz"));
        let finding = finding_for_vuln(
            &PackageRef {
                ecosystem: "npm".into(),
                name: "example".into(),
                version: "1.0.0".into(),
            },
            &vuln,
            None,
        );
        assert_eq!(finding.cvss.as_deref(), Some("CVSS_V3: 7.5"));
        assert_eq!(finding.severity, Severity::High);
    }

    #[test]
    fn ghsa_advisory_parses_cvss_vector_and_reference() {
        let advisories = parse_ghsa_advisories(
            r#"[{
              "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
              "cve_id": "CVE-2024-1234",
              "html_url": "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
              "summary": "Example advisory",
              "severity": "Moderate",
              "cvss": {"score": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
            }]"#,
        );
        assert_eq!(advisories.len(), 1);
        let details = ghsa_details(&advisories[0]);
        assert_eq!(details.ghsa_id.as_deref(), Some("GHSA-xxxx-yyyy-zzzz"));
        assert_eq!(details.cve_id.as_deref(), Some("CVE-2024-1234"));
        assert_eq!(details.cvss_score, Some(7.5));
        assert!(details
            .cvss_vector
            .as_deref()
            .is_some_and(|vector| vector.starts_with("CVSS:3.1/")));
        assert_eq!(details.references.len(), 1);
    }

    #[test]
    fn nvd_cve_parses_cvss_vector_and_references() {
        let details = parse_nvd_cve(
            r#"{
              "vulnerabilities": [{
                "cve": {
                  "id": "CVE-2024-1234",
                  "metrics": {
                    "cvssMetricV31": [{
                      "cvssData": {
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        "baseScore": 7.5
                      }
                    }]
                  },
                  "references": [
                    {"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"}
                  ]
                }
              }]
            }"#,
        )
        .expect("NVD fixture");
        assert_eq!(details.cve_id.as_deref(), Some("CVE-2024-1234"));
        assert_eq!(details.cvss_score, Some(7.5));
        assert!(details
            .cvss_vector
            .as_deref()
            .is_some_and(|vector| vector.starts_with("CVSS:3.1/")));
        assert!(details
            .references
            .iter()
            .any(|reference| reference.contains("CVE-2024-1234")));
    }

    #[test]
    fn finding_merges_direct_ghsa_nvd_details() {
        let vuln: OsvVuln = serde_json::from_str(
            r#"{
              "id": "CVE-2024-1234",
              "summary": "Example advisory",
              "aliases": [],
              "references": []
            }"#,
        )
        .expect("parse OSV fixture");
        let details = AdvisoryDetails {
            ghsa_id: Some("GHSA-xxxx-yyyy-zzzz".into()),
            cve_id: Some("CVE-2024-1234".into()),
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".into()),
            cvss_score: Some(7.5),
            references: vec!["https://github.com/advisories/GHSA-xxxx-yyyy-zzzz".into()],
        };
        let finding = finding_for_vuln(
            &PackageRef {
                ecosystem: "npm".into(),
                name: "example".into(),
                version: "1.0.0".into(),
            },
            &vuln,
            Some(&details),
        );
        assert_eq!(
            finding.cvss.as_deref(),
            Some("CVSS: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        );
        assert_eq!(finding.severity, Severity::High);
        let evidence = finding.evidence.expect("evidence");
        assert!(evidence.contains("GHSA-xxxx-yyyy-zzzz"));
        assert!(evidence.contains("CVSS vector: CVSS:3.1/"));
    }
}
