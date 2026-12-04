//! Shared OWSAP domain types.
//!
//! The run store lives under `.owsap/runs/<uuid>/` and projects under
//! `.owsap/projects/<uuid>/`. All paths are relative to the current
//! working directory so runs travel with the project checkout.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

/// Severity of a finding. Ordered so `>=` comparisons work for `--fail-on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Critical => write!(f, "critical"),
            Severity::High => write!(f, "high"),
            Severity::Medium => write!(f, "medium"),
            Severity::Low => write!(f, "low"),
            Severity::Info => write!(f, "info"),
        }
    }
}

impl Severity {
    pub fn exit_weight(self) -> i32 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
            Severity::Info => 0,
        }
    }
}

/// A single defensive observation produced by a check, scan, or audit run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_hint: Option<String>,
    #[serde(default)]
    pub top10: Vec<String>,
    #[serde(default)]
    pub attack: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<String>,
}

impl Finding {
    pub fn new(
        check_id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        summary: impl Into<String>,
    ) -> Self {
        let check_id = check_id.into();
        Self {
            id: format!("F-{}", &Uuid::new_v4().as_simple().to_string()[..8]),
            title: title.into(),
            severity,
            summary: summary.into(),
            evidence: None,
            fix_hint: None,
            top10: Vec::new(),
            attack: Vec::new(),
            check_id: Some(check_id),
            target: None,
            confidence: None,
            cwe: None,
            cvss: None,
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(evidence.into());
        self
    }

    pub fn with_fix(mut self, hint: impl Into<String>) -> Self {
        self.fix_hint = Some(hint.into());
        self
    }

    pub fn with_top10(mut self, ids: &[&str]) -> Self {
        self.top10 = ids.iter().map(|s| (*s).to_string()).collect();
        self
    }

    pub fn with_attack(mut self, ids: &[&str]) -> Self {
        self.attack = ids.iter().map(|s| (*s).to_string()).collect();
        self
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn with_confidence(mut self, confidence: impl Into<String>) -> Self {
        self.confidence = Some(confidence.into());
        self
    }

    pub fn with_cwe(mut self, cwe: impl Into<String>) -> Self {
        self.cwe = Some(cwe.into());
        self
    }

    pub fn with_cvss(mut self, cvss: impl Into<String>) -> Self {
        self.cvss = Some(cvss.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunMeta {
    pub id: String,
    pub tool: String,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub finished_at: OffsetDateTime,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunReport {
    pub meta: RunMeta,
    pub findings: Vec<Finding>,
}

impl RunReport {
    pub fn start(tool: impl Into<String>, target: impl Into<String>) -> Self {
        let now = OffsetDateTime::now_utc();
        Self {
            meta: RunMeta {
                id: Uuid::new_v4().to_string(),
                tool: tool.into(),
                started_at: now,
                finished_at: now,
                target: target.into(),
                project_id: None,
            },
            findings: Vec::new(),
        }
    }

    pub fn new(tool: impl Into<String>, target: impl Into<String>, findings: Vec<Finding>) -> Self {
        let mut report = Self::start(tool, target);
        report.findings = findings;
        report.finish();
        report
    }

    pub fn finish(&mut self) {
        self.meta.finished_at = OffsetDateTime::now_utc();
    }

    pub fn with_project_id(mut self, project_id: impl Into<String>) -> Self {
        self.meta.project_id = Some(project_id.into());
        self
    }

    pub fn set_project_id(&mut self, project_id: Option<String>) {
        self.meta.project_id = project_id;
    }

    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }

    pub fn ci_exit_code(&self, fail_on: Severity) -> i32 {
        match self.highest_severity() {
            Some(sev) if sev >= fail_on => 1,
            _ => 0,
        }
    }
}

#[derive(Debug, Error)]
pub enum RunStoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("run not found: {0}")]
    NotFound(String),
    #[error("invalid run id: {0}")]
    InvalidId(String),
}

pub fn runs_root() -> PathBuf {
    PathBuf::from(".owsap").join("runs")
}

pub fn ensure_runs_root() -> Result<PathBuf, RunStoreError> {
    let root = runs_root();
    std::fs::create_dir_all(&root)?;
    Ok(root)
}

pub fn validate_run_id(run_id: &str) -> Result<(), RunStoreError> {
    if run_id.is_empty() || run_id.len() > 128 {
        return Err(RunStoreError::InvalidId(run_id.to_string()));
    }
    let path = Path::new(run_id);
    if path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) || matches!(c, Component::Normal(s) if s.to_string_lossy().contains(['/', '\\']))
    }) || run_id.contains("..")
        || run_id.contains('/')
        || run_id.contains('\\')
    {
        return Err(RunStoreError::InvalidId(run_id.to_string()));
    }
    Ok(())
}

pub fn save_run(report: &RunReport) -> Result<PathBuf, RunStoreError> {
    validate_run_id(&report.meta.id)?;
    let root = ensure_runs_root()?;
    let dir = root.join(&report.meta.id);
    std::fs::create_dir_all(&dir)?;
    let json_path = dir.join("report.json");
    std::fs::write(&json_path, serde_json::to_string_pretty(report)?)?;
    Ok(dir)
}

pub fn load_run(run_id: &str) -> Result<RunReport, RunStoreError> {
    validate_run_id(run_id)?;
    let path = runs_root().join(run_id).join("report.json");
    if !path.exists() {
        return Err(RunStoreError::NotFound(run_id.to_string()));
    }
    let data = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&data)?)
}

pub fn list_runs() -> Result<Vec<String>, RunStoreError> {
    let root = runs_root();
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if validate_run_id(&name).is_ok() {
                ids.push(name);
            }
        }
    }
    ids.sort();
    Ok(ids)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub auth_profile_ids: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

pub fn projects_root() -> PathBuf {
    PathBuf::from(".owsap").join("projects")
}

pub fn create_project(
    name: impl Into<String>,
    targets: Vec<String>,
) -> Result<Project, RunStoreError> {
    create_project_in(&projects_root(), name, targets)
}

pub fn create_project_in(
    root: &Path,
    name: impl Into<String>,
    targets: Vec<String>,
) -> Result<Project, RunStoreError> {
    let id = Uuid::new_v4().to_string();
    validate_run_id(&id)?;
    let project = Project {
        id: id.clone(),
        name: name.into(),
        targets,
        auth_profile_ids: Vec::new(),
        created_at: OffsetDateTime::now_utc(),
    };
    let dir = root.join(&id);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("project.json"),
        serde_json::to_string_pretty(&project)?,
    )?;
    Ok(project)
}

pub fn load_project(id: &str) -> Result<Project, RunStoreError> {
    load_project_from(&projects_root(), id)
}

pub fn load_project_from(root: &Path, id: &str) -> Result<Project, RunStoreError> {
    validate_run_id(id)?;
    let path = root.join(id).join("project.json");
    if !path.exists() {
        return Err(RunStoreError::NotFound(id.to_string()));
    }
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}

pub fn list_projects_from(root: &Path) -> Result<Vec<Project>, RunStoreError> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Ok(p) = load_project_from(root, &name) {
            out.push(p);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn list_projects() -> Result<Vec<Project>, RunStoreError> {
    list_projects_from(&projects_root())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_builder() {
        let f = Finding::new("CHK-1", "Missing header", Severity::Medium, "no csp")
            .with_top10(&["A02"])
            .with_attack(&["AC-06"])
            .with_confidence("high");
        assert_eq!(f.top10, vec!["A02"]);
        assert_eq!(f.check_id.as_deref(), Some("CHK-1"));
        assert_eq!(f.confidence.as_deref(), Some("high"));
    }

    #[test]
    fn run_project_id_roundtrip() {
        let report = RunReport::start("check", "https://example.com").with_project_id("proj-123");
        assert_eq!(report.meta.project_id.as_deref(), Some("proj-123"));
        let json = serde_json::to_string(&report).unwrap();
        let back: RunReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back.meta.project_id.as_deref(), Some("proj-123"));
        // Backwards compat: old report JSON without project_id parses.
        let old = r#"{"meta":{"id":"x","tool":"check","started_at":"2024-01-01T00:00:00Z","finished_at":"2024-01-01T00:00:00Z","target":"https://example.com"},"findings":[]}"#;
        let parsed: RunReport = serde_json::from_str(old).unwrap();
        assert_eq!(parsed.meta.project_id, None);
    }

    #[test]
    fn severity_ordering_for_ci() {
        let mut report = RunReport::start("t", "x");
        report
            .findings
            .push(Finding::new("a", "a", Severity::Low, "l"));
        report
            .findings
            .push(Finding::new("b", "b", Severity::High, "h"));
        assert_eq!(report.highest_severity(), Some(Severity::High));
        assert_eq!(report.ci_exit_code(Severity::Medium), 1);
        assert_eq!(report.ci_exit_code(Severity::Critical), 0);
    }

    #[test]
    fn rejects_path_traversal_run_id() {
        assert!(validate_run_id("../etc").is_err());
        assert!(validate_run_id("a/b").is_err());
        assert!(validate_run_id("ok-id-123").is_ok());
    }

    #[test]
    fn project_store_roundtrip_in_temp_dir() {
        let root = std::env::temp_dir().join(format!(
            "owsap-test-projects-{}",
            Uuid::new_v4().as_simple()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let created = create_project_in(&root, "demo", vec!["https://example.com".into()]).unwrap();
        let loaded = load_project_from(&root, &created.id).unwrap();
        assert_eq!(loaded.name, "demo");
        assert_eq!(loaded.targets, vec!["https://example.com".to_string()]);
        let second = create_project_in(&root, "alpha", vec![]).unwrap();
        let list = list_projects_from(&root).unwrap();
        assert_eq!(list.len(), 2);
        // Sorted by name.
        assert_eq!(list[0].name, "alpha");
        assert_eq!(list[1].name, "demo");
        let _ = second;
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn load_missing_project_errors() {
        let root = std::env::temp_dir().join("owsap-test-missing-nonexistent");
        assert!(load_project_from(&root, "nope-id").is_err());
    }
}
