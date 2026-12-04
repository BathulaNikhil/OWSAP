//! Vulnerability management for OWSAP.
//!
//! - [`VulnStore`] (`.owsap/vulns/store.json`): findings deduplicated
//!   across runs by a stable fingerprint, with first/last-seen, seen
//!   count, and a triage status (`new` / `accepted` / `fixed`).
//! - Trend snapshots per ingested run (counts per severity, check and
//!   Top 10 category) for the console Trends view and `owsap vulns trends`.
//! - [`export`]: DefectDojo CSV/JSON, GitHub PR comment, Slack/Jira payloads.
//! - [`webhook`]: SSRF-gated, secret-safe webhook delivery.
//!
//! ## Semantics
//! A finding's fingerprint is `sha256(check_id | normalized target | title)`
//! (URL targets drop query/fragment so `?id=1` and `?id=2` share one
//! record). A record is marked `fixed` when a later run with the same
//! *scope* (tool + target) no longer reports it; it flips back to `new`
//! (a regression) if it reappears. `accepted` records are never changed
//! automatically. Ingestion is idempotent per run id.

use owsap_core::{Finding, RunReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use thiserror::Error;
use time::OffsetDateTime;

pub mod export;
pub mod webhook;

const STORE_FILE: &str = "store.json";
const STORE_VERSION: u32 = 1;
/// Most recent trend snapshots kept (oldest are dropped first).
const MAX_TRENDS: usize = 500;

/// Serializes read-modify-write cycles inside one process (the console
/// persists runs from concurrent tasks).
static STORE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Error)]
pub enum VulnError {
    #[error("vuln store I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("vuln store corrupt: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unknown vulnerability fingerprint: {0}")]
    NotFound(String),
    #[error("invalid status '{0}' (expected new|accepted|fixed)")]
    BadStatus(String),
}

/// Triage status of a deduplicated finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    New,
    Accepted,
    Fixed,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::New => "new",
            Status::Accepted => "accepted",
            Status::Fixed => "fixed",
        })
    }
}

impl FromStr for Status {
    type Err = VulnError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "new" => Ok(Status::New),
            "accepted" => Ok(Status::Accepted),
            "fixed" => Ok(Status::Fixed),
            other => Err(VulnError::BadStatus(other.to_string())),
        }
    }
}

/// One deduplicated finding tracked across runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnRecord {
    pub fingerprint: String,
    pub check_id: String,
    pub title: String,
    /// Normalized target (query/fragment stripped for URLs).
    pub target: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default)]
    pub top10: Vec<String>,
    pub status: Status,
    /// Number of distinct runs that reported this finding.
    pub count: u32,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    pub first_run: String,
    pub last_run: String,
    /// `tool|target` scope of the run that last reported it.
    pub scope: String,
}

/// Aggregate counts for one ingested run (one point on the trend line).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrendPoint {
    pub run_id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub scope: String,
    pub total: usize,
    pub by_severity: BTreeMap<String, usize>,
    pub by_check: BTreeMap<String, usize>,
    pub by_top10: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnStore {
    pub version: u32,
    pub vulns: BTreeMap<String, VulnRecord>,
    pub trends: Vec<TrendPoint>,
}

impl Default for VulnStore {
    fn default() -> Self {
        Self {
            version: STORE_VERSION,
            vulns: BTreeMap::new(),
            trends: Vec::new(),
        }
    }
}

/// What one [`ingest`] call changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IngestSummary {
    /// Findings seen for the first time.
    pub new: usize,
    /// Findings already known (count/last-seen bumped).
    pub seen: usize,
    /// Findings absent from this run and now marked fixed.
    pub fixed: usize,
    /// Previously fixed findings that reappeared (regressions).
    pub reopened: usize,
    /// True when this run id was already ingested (no-op).
    pub skipped: bool,
}

/// Group key for [`trend_table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendBy {
    Check,
    Top10,
    Severity,
}

impl FromStr for TrendBy {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "check" => Ok(TrendBy::Check),
            "top10" => Ok(TrendBy::Top10),
            "severity" => Ok(TrendBy::Severity),
            other => Err(format!(
                "invalid trend grouping '{other}' (expected check|top10|severity)"
            )),
        }
    }
}

/// Default store directory (relative to the working directory).
pub fn default_dir() -> PathBuf {
    PathBuf::from(".owsap").join("vulns")
}

/// Stable fingerprint of a finding: `sha256(check | target | title)`,
/// first 16 hex chars.
pub fn fingerprint(f: &Finding) -> String {
    let mut h = Sha256::new();
    h.update(f.check_id.as_deref().unwrap_or("").as_bytes());
    h.update(b"\x1f");
    h.update(normalize_target(f.target.as_deref().unwrap_or("")).as_bytes());
    h.update(b"\x1f");
    h.update(f.title.as_bytes());
    hex::encode(&h.finalize()[..8])
}

/// Strip query and fragment from http(s) URLs; other targets (file:line,
/// package refs) are kept verbatim.
pub fn normalize_target(target: &str) -> String {
    if let Ok(mut u) = url::Url::parse(target) {
        if matches!(u.scheme(), "http" | "https") {
            u.set_query(None);
            u.set_fragment(None);
            return u.to_string();
        }
    }
    target.to_string()
}

impl VulnStore {
    /// Load the store from `dir`; a missing file yields an empty store.
    pub fn load(dir: &Path) -> Result<Self, VulnError> {
        let path = dir.join(STORE_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
    }

    /// Persist atomically (write temp file, then rename over the store).
    pub fn save(&self, dir: &Path) -> Result<(), VulnError> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!("{STORE_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        std::fs::rename(&tmp, dir.join(STORE_FILE))?;
        Ok(())
    }

    /// Fold one run into the store (pure; no I/O).
    pub fn ingest_report(&mut self, report: &RunReport) -> IngestSummary {
        let mut summary = IngestSummary::default();
        if self.trends.iter().any(|t| t.run_id == report.meta.id) {
            summary.skipped = true;
            return summary;
        }
        let scope = format!("{}|{}", report.meta.tool, report.meta.target);
        let at = report.meta.started_at;
        let mut present: BTreeSet<String> = BTreeSet::new();
        let mut point = TrendPoint {
            run_id: report.meta.id.clone(),
            at,
            scope: scope.clone(),
            total: 0,
            by_severity: BTreeMap::new(),
            by_check: BTreeMap::new(),
            by_top10: BTreeMap::new(),
        };

        for f in &report.findings {
            let fp = fingerprint(f);
            // The same finding twice in one run counts once.
            if !present.insert(fp.clone()) {
                continue;
            }
            let check = f.check_id.clone().unwrap_or_default();
            point.total += 1;
            *point.by_severity.entry(f.severity.to_string()).or_default() += 1;
            *point.by_check.entry(check.clone()).or_default() += 1;
            for t in &f.top10 {
                *point.by_top10.entry(t.clone()).or_default() += 1;
            }
            match self.vulns.get_mut(&fp) {
                Some(rec) => {
                    rec.count += 1;
                    rec.last_seen = at;
                    rec.last_run = report.meta.id.clone();
                    rec.severity = f.severity.to_string();
                    rec.scope = scope.clone();
                    if rec.status == Status::Fixed {
                        rec.status = Status::New;
                        summary.reopened += 1;
                    }
                    summary.seen += 1;
                }
                None => {
                    self.vulns.insert(
                        fp.clone(),
                        VulnRecord {
                            fingerprint: fp,
                            check_id: check,
                            title: f.title.clone(),
                            target: normalize_target(f.target.as_deref().unwrap_or("")),
                            severity: f.severity.to_string(),
                            cwe: f.cwe.clone(),
                            top10: f.top10.clone(),
                            status: Status::New,
                            count: 1,
                            first_seen: at,
                            last_seen: at,
                            first_run: report.meta.id.clone(),
                            last_run: report.meta.id.clone(),
                            scope: scope.clone(),
                        },
                    );
                    summary.new += 1;
                }
            }
        }

        // Absent from a same-scope run => fixed (accepted stays accepted).
        for rec in self.vulns.values_mut() {
            if rec.scope == scope
                && rec.status == Status::New
                && !present.contains(&rec.fingerprint)
            {
                rec.status = Status::Fixed;
                summary.fixed += 1;
            }
        }

        self.trends.push(point);
        if self.trends.len() > MAX_TRENDS {
            let drop = self.trends.len() - MAX_TRENDS;
            self.trends.drain(..drop);
        }
        summary
    }

    /// Set a record's triage status (e.g. mark `accepted`).
    pub fn set_status(&mut self, fingerprint: &str, status: Status) -> Result<(), VulnError> {
        let rec = self
            .vulns
            .get_mut(fingerprint)
            .ok_or_else(|| VulnError::NotFound(fingerprint.to_string()))?;
        rec.status = status;
        Ok(())
    }
}

/// Load → ingest → save under the in-process lock.
pub fn ingest(dir: &Path, report: &RunReport) -> Result<IngestSummary, VulnError> {
    let _guard = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = VulnStore::load(dir)?;
    let summary = store.ingest_report(report);
    if !summary.skipped {
        store.save(dir)?;
    }
    Ok(summary)
}

/// [`ingest`] into the default `.owsap/vulns` store.
pub fn ingest_default(report: &RunReport) -> Result<IngestSummary, VulnError> {
    ingest(&default_dir(), report)
}

/// Load → set status → save under the in-process lock.
pub fn set_status(dir: &Path, fingerprint: &str, status: Status) -> Result<(), VulnError> {
    let _guard = STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = VulnStore::load(dir)?;
    store.set_status(fingerprint, status)?;
    store.save(dir)
}

/// Per-group counts over the most recent `limit` snapshots.
///
/// Returns `(group, counts per snapshot oldest→newest)` sorted by group.
pub fn trend_table(store: &VulnStore, by: TrendBy, limit: usize) -> Vec<(String, Vec<usize>)> {
    let start = store.trends.len().saturating_sub(limit.max(1));
    let points = &store.trends[start..];
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for p in points {
        let map = match by {
            TrendBy::Check => &p.by_check,
            TrendBy::Top10 => &p.by_top10,
            TrendBy::Severity => &p.by_severity,
        };
        keys.extend(map.keys().cloned());
    }
    keys.into_iter()
        .map(|k| {
            let counts = points
                .iter()
                .map(|p| {
                    let map = match by {
                        TrendBy::Check => &p.by_check,
                        TrendBy::Top10 => &p.by_top10,
                        TrendBy::Severity => &p.by_severity,
                    };
                    map.get(&k).copied().unwrap_or(0)
                })
                .collect();
            (k, counts)
        })
        .collect()
}
