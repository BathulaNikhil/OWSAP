use serde::Deserialize;
use std::fmt;

#[derive(Debug, Deserialize, Clone)]
pub struct AttackCatalog {
    pub version: String,
    pub title: String,
    pub purpose: String,
    pub components: Vec<AttackComponent>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AttackComponent {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub examples: Vec<String>,
    pub related_risks: Vec<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Top10Catalog {
    pub version: String,
    pub title: String,
    pub year: u16,
    #[serde(default)]
    pub source: String,
    pub risks: Vec<Risk>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Risk {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub builder_focus: String,
    pub tester_focus: String,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckLevel {
    L1,
    L2,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CheckMode {
    Passive,
    Active,
}

#[derive(Debug, Deserialize, Clone)]
pub struct CheckDef {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub level: CheckLevel,
    pub mode: CheckMode,
    #[serde(default)]
    pub top10: Vec<String>,
    #[serde(default)]
    pub attack: Vec<String>,
    pub kind: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub wstg: Vec<String>,
    #[serde(default = "default_confidence")]
    pub confidence: String,
    /// CWE identifier (e.g. "CWE-79") when the check maps to one.
    #[serde(default)]
    pub cwe: Option<String>,
    /// CVSS 3.1 base vector (e.g. "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N").
    #[serde(default)]
    pub cvss: Option<String>,
}

fn default_confidence() -> String {
    "medium".into()
}

#[derive(Debug, Deserialize, Clone)]
pub struct CheckCatalog {
    pub version: String,
    pub title: String,
    pub checks: Vec<CheckDef>,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("invalid catalog JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("not found: {0}")]
    NotFound(String),
}

impl fmt::Display for CheckLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckLevel::L1 => write!(f, "L1"),
            CheckLevel::L2 => write!(f, "L2"),
        }
    }
}

const ATTACK_JSON: &str = include_str!("../../../data/attack_components.json");
const TOP10_JSON: &str = include_str!("../../../data/top10.json");
const TOP10_API_JSON: &str = include_str!("../../../data/top10_api.json");
const TOP10_MOBILE_JSON: &str = include_str!("../../../data/top10_mobile.json");
const TOP10_LLM_JSON: &str = include_str!("../../../data/top10_llm.json");
const TOP10_IOT_JSON: &str = include_str!("../../../data/top10_iot.json");
const TOP10_CICD_JSON: &str = include_str!("../../../data/top10_cicd.json");
const CHECKS_JSON: &str = include_str!("../../../data/checks.json");
const GUIDE_INDEX: &str = include_str!("../../../docs/developer-guide/README.md");

pub fn load_attacks() -> Result<AttackCatalog, CatalogError> {
    Ok(serde_json::from_str(ATTACK_JSON)?)
}

pub fn load_top10() -> Result<Top10Catalog, CatalogError> {
    Ok(serde_json::from_str(TOP10_JSON)?)
}

pub fn load_top10_api() -> Result<Top10Catalog, CatalogError> {
    Ok(serde_json::from_str(TOP10_API_JSON)?)
}

pub fn load_top10_mobile() -> Result<Top10Catalog, CatalogError> {
    Ok(serde_json::from_str(TOP10_MOBILE_JSON)?)
}

pub fn load_top10_llm() -> Result<Top10Catalog, CatalogError> {
    Ok(serde_json::from_str(TOP10_LLM_JSON)?)
}

pub fn load_top10_iot() -> Result<Top10Catalog, CatalogError> {
    Ok(serde_json::from_str(TOP10_IOT_JSON)?)
}

pub fn load_top10_cicd() -> Result<Top10Catalog, CatalogError> {
    Ok(serde_json::from_str(TOP10_CICD_JSON)?)
}

pub fn load_checks() -> Result<CheckCatalog, CatalogError> {
    Ok(serde_json::from_str(CHECKS_JSON)?)
}

pub fn find_risk<'a>(catalog: &'a Top10Catalog, id: &str) -> Result<&'a Risk, CatalogError> {
    let needle = id.trim().to_uppercase();
    catalog
        .risks
        .iter()
        .find(|r| {
            r.id.eq_ignore_ascii_case(&needle)
                || format!("{}:{}", r.id, catalog.year).eq_ignore_ascii_case(&needle)
        })
        .ok_or_else(|| CatalogError::NotFound(id.to_string()))
}

pub fn find_attack<'a>(
    catalog: &'a AttackCatalog,
    id: &str,
) -> Result<&'a AttackComponent, CatalogError> {
    let needle = id.trim().to_uppercase();
    catalog
        .components
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&needle))
        .ok_or_else(|| CatalogError::NotFound(id.to_string()))
}

pub fn find_check<'a>(catalog: &'a CheckCatalog, id: &str) -> Result<&'a CheckDef, CatalogError> {
    catalog
        .checks
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| CatalogError::NotFound(id.to_string()))
}

pub fn guide_index() -> &'static str {
    GUIDE_INDEX
}

pub fn checks_for_level(catalog: &CheckCatalog, max_level: CheckLevel) -> Vec<&CheckDef> {
    catalog
        .checks
        .iter()
        .filter(|c| match max_level {
            CheckLevel::L1 => c.level == CheckLevel::L1,
            CheckLevel::L2 => true,
        })
        .collect()
}

impl fmt::Display for CheckMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckMode::Passive => write!(f, "passive"),
            CheckMode::Active => write!(f, "active"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn top10_has_ten_risks() {
        let cat = load_top10().expect("top10 json");
        assert_eq!(cat.risks.len(), 10);
    }

    #[test]
    fn checks_load() {
        let cat = load_checks().expect("checks json");
        assert!(cat.checks.len() >= 400);
        assert!(find_check(&cat, "CHK-HDR-CSP").is_ok());
    }

    #[test]
    fn top10_catalogs_have_source_fields() {
        for cat in [
            load_top10().expect("top10"),
            load_top10_api().expect("api"),
            load_top10_mobile().expect("mobile"),
            load_top10_llm().expect("llm"),
            load_top10_iot().expect("iot"),
            load_top10_cicd().expect("cicd"),
        ] {
            assert!(!cat.version.trim().is_empty(), "version for {}", cat.title);
            assert!(cat.source.starts_with("http"), "source for {}", cat.title);
        }
    }

    #[test]
    fn find_risk_case_insensitive() {
        let cat = load_top10().unwrap();
        assert_eq!(find_risk(&cat, "a01").unwrap().id, "A01");
    }

    #[test]
    fn l1_filter_excludes_l2_only() {
        let cat = load_checks().unwrap();
        let l1 = checks_for_level(&cat, CheckLevel::L1);
        assert!(l1.iter().all(|c| c.level == CheckLevel::L1));
        assert!(l1.len() < cat.checks.len());
    }
}
