use owsap_core::RunReport;
use serde::Deserialize;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScoreError {
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Deserialize, Clone)]
pub struct AsvsCatalog {
    pub version: String,
    pub title: String,
    pub requirements: Vec<AsvsReq>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AsvsReq {
    pub id: String,
    pub level: String,
    pub title: String,
    #[serde(default)]
    pub check_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SammCatalog {
    pub version: String,
    pub title: String,
    pub practices: Vec<SammPractice>,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
pub struct SammLevelEvidence {
    /// SAMM maturity level, 1..=5.
    pub level: u8,
    /// Checks that must be clean for this level to count. A level is
    /// credited only when every lower level is also clean.
    #[serde(default)]
    pub check_ids: Vec<String>,
    #[serde(default)]
    pub evidence: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct SammPractice {
    pub id: String,
    pub stream: String,
    pub practice: String,
    #[serde(default)]
    pub questions: Vec<String>,
    /// Checks whose clean run evidences this practice. Empty = org-level
    /// practice with no single-scan evidence, scored unmet (documented).
    #[serde(default)]
    pub check_ids: Vec<String>,
    /// Progressive maturity evidence for levels 1..=5.
    #[serde(default)]
    pub level_evidence: Vec<SammLevelEvidence>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct SammMaturityScore {
    pub total: usize,
    pub scored: usize,
    pub covered: usize,
    pub average_level: f64,
    pub levels: Vec<(String, Option<u8>)>,
    pub unmet: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct MasvsCatalog {
    pub version: String,
    pub title: String,
    pub controls: Vec<MasvsControl>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct MasvsControl {
    pub id: String,
    pub title: String,
    /// Checks whose clean run evidences this control. Empty = control is
    /// out of scope for web scanning, scored unmet (documented).
    #[serde(default)]
    pub check_ids: Vec<String>,
    /// Human-readable evidence rule used by the scorer.
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct AsvsScore {
    pub level: String,
    pub total: usize,
    pub covered: usize,
    pub unmet: Vec<String>,
}

impl AsvsScore {
    pub fn percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.covered as f64) * 100.0 / (self.total as f64)
        }
    }
}

/// Score for SAMM practices and MASVS controls (no level filter).
/// Same coverage rule as ASVS: covered iff none of its mapped checks
/// failed; empty check_ids are unscored and counted unmet.
#[derive(Debug, Clone)]
pub struct CoverageScore {
    pub total: usize,
    pub covered: usize,
    pub unmet: Vec<String>,
}

impl CoverageScore {
    pub fn percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.covered as f64) * 100.0 / (self.total as f64)
        }
    }
}

fn score_items(
    report: &RunReport,
    items: impl IntoIterator<Item = (String, Vec<String>)>,
) -> CoverageScore {
    let failed: HashSet<String> = report
        .findings
        .iter()
        .filter_map(|f| f.check_id.clone())
        .collect();
    let mut unmet = Vec::new();
    let mut covered = 0usize;
    let mut total = 0usize;
    for (id, check_ids) in items {
        total += 1;
        if check_ids.is_empty() || check_ids.iter().any(|c| failed.contains(c)) {
            unmet.push(id);
        } else {
            covered += 1;
        }
    }
    CoverageScore {
        total,
        covered,
        unmet,
    }
}

pub fn score_samm(report: &RunReport) -> Result<CoverageScore, ScoreError> {
    let cat = load_samm()?;
    Ok(score_items(
        report,
        cat.practices.into_iter().map(|p| (p.id, p.check_ids)),
    ))
}

/// Maturity-oriented SAMM scoring. Each practice is credited with the
/// highest contiguous maturity level whose evidence checks are clean.
/// Practices with no single-scan evidence are reported as `None` and are
/// excluded from the average; they are not silently treated as level 0.
pub fn score_samm_maturity(report: &RunReport) -> Result<SammMaturityScore, ScoreError> {
    let cat = load_samm()?;
    let failed: HashSet<String> = report
        .findings
        .iter()
        .filter_map(|f| f.check_id.clone())
        .collect();
    let mut levels = Vec::new();
    let mut unmet = Vec::new();
    let mut sum = 0u32;
    let mut scored = 0usize;
    let mut covered = 0usize;

    for practice in &cat.practices {
        let mut evidence: Vec<SammLevelEvidence> = practice.level_evidence.clone();
        if evidence.is_empty() && !practice.check_ids.is_empty() {
            evidence.push(SammLevelEvidence {
                level: 1,
                check_ids: practice.check_ids.clone(),
                evidence: "Mapped checks are clean in this run.".into(),
            });
        }
        if evidence.is_empty() {
            levels.push((practice.id.clone(), None));
            continue;
        }
        evidence.sort_by_key(|e| e.level);
        let mut highest = 0u8;
        for item in evidence {
            let contiguous = item.level == highest + 1;
            let clean = !item.check_ids.iter().any(|check| failed.contains(check));
            if contiguous && clean {
                highest = item.level;
            } else {
                break;
            }
        }
        scored += 1;
        if highest > 0 {
            covered += 1;
            sum += u32::from(highest);
        } else {
            unmet.push(practice.id.clone());
        }
        levels.push((practice.id.clone(), Some(highest)));
    }

    Ok(SammMaturityScore {
        total: cat.practices.len(),
        scored,
        covered,
        average_level: if scored == 0 {
            0.0
        } else {
            sum as f64 / scored as f64
        },
        levels,
        unmet,
    })
}

pub fn score_masvs(report: &RunReport) -> Result<CoverageScore, ScoreError> {
    let cat = load_masvs()?;
    Ok(score_items(
        report,
        cat.controls.into_iter().map(|c| (c.id, c.check_ids)),
    ))
}

const ASVS: &str = include_str!("../../../data/asvs.json");
const SAMM: &str = include_str!("../../../data/samm.json");
const MASVS: &str = include_str!("../../../data/masvs.json");

pub fn load_asvs() -> Result<AsvsCatalog, ScoreError> {
    Ok(serde_json::from_str(ASVS)?)
}
pub fn load_samm() -> Result<SammCatalog, ScoreError> {
    Ok(serde_json::from_str(SAMM)?)
}
pub fn load_masvs() -> Result<MasvsCatalog, ScoreError> {
    Ok(serde_json::from_str(MASVS)?)
}

/// Coverage: a requirement is covered if none of its mapped checks produced findings
/// OR it has no mapped checks (documentation-only counts as unmet for L1+ with empty maps...
/// empty check_ids => treated as unmet until mapped).
pub fn score_asvs(report: &RunReport, level: &str) -> Result<AsvsScore, ScoreError> {
    let cat = load_asvs()?;
    let failed: HashSet<String> = report
        .findings
        .iter()
        .filter_map(|f| f.check_id.clone())
        .collect();
    let mut unmet = Vec::new();
    let mut covered = 0usize;
    let mut total = 0usize;
    for req in cat.requirements.iter().filter(|r| match level {
        "L1" => r.level == "L1",
        "L2" => r.level == "L1" || r.level == "L2",
        _ => true,
    }) {
        total += 1;
        if req.check_ids.is_empty() {
            unmet.push(req.id.clone());
            continue;
        }
        let any_failed = req.check_ids.iter().any(|id| failed.contains(id));
        if any_failed {
            unmet.push(req.id.clone());
        } else {
            covered += 1;
        }
    }
    Ok(AsvsScore {
        level: level.into(),
        total,
        covered,
        unmet,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use owsap_core::{Finding, Severity};

    #[test]
    fn scores_fixture() {
        let mut report = RunReport::start("check", "https://example.com");
        report.findings.push(Finding::new(
            "CHK-HDR-CSP",
            "csp",
            Severity::Medium,
            "missing",
        ));
        let score = score_asvs(&report, "L1").unwrap();
        assert!(score.total >= 1);
        assert!(score.percent() <= 100.0);
    }

    #[test]
    fn deterministic_coverage_with_clean_report() {
        // A report with no findings covers every requirement that has at
        // least one mapped check; empty-map requirements stay unmet.
        let report = RunReport::start("check", "https://example.com");
        let score = score_asvs(&report, "L1").unwrap();
        // V10.1.1 (L2) is excluded from L1, so L1 total is L1-only count.
        let l1_total = load_asvs()
            .unwrap()
            .requirements
            .iter()
            .filter(|r| r.level == "L1")
            .count();
        assert_eq!(score.total, l1_total);
        // Every L1 requirement with a non-empty check_ids list is covered.
        let unmet_nonempty = score
            .unmet
            .iter()
            .filter(|id| {
                load_asvs()
                    .unwrap()
                    .requirements
                    .iter()
                    .any(|r| &r.id == *id && !r.check_ids.is_empty())
            })
            .count();
        assert_eq!(unmet_nonempty, 0, "clean report covers mapped L1");
        assert_eq!(score.covered + score.unmet.len(), score.total);
    }

    #[test]
    fn deterministic_unmet_with_failing_check() {
        let mut report = RunReport::start("check", "https://example.com");
        // V8.1.1 maps to CHK-TLS-HTTPS + CHK-HDR-HSTS.
        report.findings.push(Finding::new(
            "CHK-TLS-HTTPS",
            "tls",
            Severity::High,
            "missing",
        ));
        let score = score_asvs(&report, "L1").unwrap();
        assert!(
            score.unmet.contains(&"V8.1.1".to_string()),
            "V8.1.1 should be unmet, unmet={:?}",
            score.unmet
        );
    }

    #[test]
    fn samm_clean_report_covers_mapped_practices() {
        // Clean report: evidence-backed practices covered, org-level
        // practices (empty check_ids) stay unmet by design.
        let report = RunReport::start("check", "https://example.com");
        let score = score_samm(&report).unwrap();
        assert_eq!(score.total, load_samm().unwrap().practices.len());
        assert_eq!(
            score.covered, 5,
            "D-SA, I-SB, I-SD, V-RT, V-ST carry evidence"
        );
        assert!(score.unmet.contains(&"G-SM".to_string()));
        assert!(!score.unmet.contains(&"D-SA".to_string()));
        assert_eq!(score.covered + score.unmet.len(), score.total);
    }

    #[test]
    fn samm_failing_check_marks_practice_unmet() {
        let mut report = RunReport::start("check", "https://example.com");
        report.findings.push(Finding::new(
            "CHK-HDR-CSP",
            "csp",
            Severity::Medium,
            "missing",
        ));
        let score = score_samm(&report).unwrap();
        // D-SA and V-RT/V-ST map CHK-HDR-CSP, so they flip to unmet.
        assert!(
            score.unmet.contains(&"D-SA".to_string()),
            "D-SA should be unmet, unmet={:?}",
            score.unmet
        );
    }

    #[test]
    fn masvs_clean_report_covers_mapped_controls() {
        let report = RunReport::start("check", "https://example.com");
        let score = score_masvs(&report).unwrap();
        assert_eq!(score.total, load_masvs().unwrap().controls.len());
        assert_eq!(
            score.covered, 10,
            "only MASVS-RESILIENCE-1 has no web evidence"
        );
        assert!(score.unmet.contains(&"MASVS-RESILIENCE-1".to_string()));
        assert_eq!(score.covered + score.unmet.len(), score.total);
    }

    #[test]
    fn samm_maturity_uses_contiguous_evidence() {
        let report = RunReport::start("check", "https://example.com");
        let score = score_samm_maturity(&report).unwrap();
        assert_eq!(score.total, load_samm().unwrap().practices.len());
        assert!(score.scored >= 5);
        assert_eq!(score.average_level, 5.0);
        assert!(score
            .levels
            .iter()
            .any(|(id, level)| id == "G-SM" && level.is_none()));

        let mut failing = RunReport::start("check", "https://example.com");
        failing.findings.push(Finding::new(
            "CHK-HDR-CSP",
            "csp",
            Severity::Medium,
            "missing",
        ));
        let score = score_samm_maturity(&failing).unwrap();
        let d_sa = score.levels.iter().find(|(id, _)| id == "D-SA").unwrap();
        assert_eq!(d_sa.1, Some(0));
        assert!(score.unmet.contains(&"D-SA".to_string()));
    }

    #[test]
    fn samm_maturity_stops_at_first_failed_level() {
        let mut report = RunReport::start("check", "https://example.com");
        report.findings.push(Finding::new(
            "CHK-HDR-XFO",
            "xfo",
            Severity::Medium,
            "missing",
        ));
        let score = score_samm_maturity(&report).unwrap();
        let d_sa = score.levels.iter().find(|(id, _)| id == "D-SA").unwrap();
        // CSP (level 1) is clean, XFO (level 2) is not.
        assert_eq!(d_sa.1, Some(1));
    }

    #[test]
    fn masvs_controls_have_evidence_rules() {
        let cat = load_masvs().unwrap();
        for control in &cat.controls {
            assert!(
                !control.evidence.is_empty() || !control.check_ids.is_empty(),
                "control {} needs an evidence rule",
                control.id
            );
        }
    }

    #[test]
    fn masvs_failing_check_marks_control_unmet() {
        let mut report = RunReport::start("check", "https://example.com");
        report.findings.push(Finding::new(
            "CHK-TLS-HTTPS",
            "tls",
            Severity::High,
            "missing",
        ));
        let score = score_masvs(&report).unwrap();
        for id in ["MASVS-CRYPTO-1", "MASVS-NETWORK-1"] {
            assert!(
                score.unmet.contains(&id.to_string()),
                "{id} should be unmet, unmet={:?}",
                score.unmet
            );
        }
    }
}
