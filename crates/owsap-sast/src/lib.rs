//! SAST-lite: a small defensive rule pack over Rust/JS/Go sources.
//!
//! Emits ADVISORY findings only (severity `Low`, confidence `low`):
//! they flag risky patterns worth a human look, never verdicts. The
//! pack deliberately does not attempt dataflow or semantic analysis —
//! `owsap audit` consumers should read these as hints, not failures.
//!
//! Rules:
//! | id | files | pattern | CWE |
//! |----|-------|---------|-----|
//! | SAST-UNSAFE | .rs .go | `unsafe` blocks/functions, `unsafe.Pointer` | CWE-704 |
//! | SAST-TRANSMUTE | .rs | `transmute` | CWE-704 |
//! | SAST-SQL-FORMAT | .rs .go | `format!`/ `fmt.Sprintf` next to SQL keywords | CWE-89 |
//! | SAST-EVAL | .js .ts | `eval(`, `new Function(` | CWE-95 |
//! | SAST-INNERHTML | .js .ts | `.innerHTML`, `document.write(`, `dangerouslySetInnerHTML` | CWE-79 |
//!
//! Findings carry the offending line snippet as evidence (source code,
//! not credentials — safe to print).

use owsap_core::{Finding, Severity};
use std::path::{Path, PathBuf};

pub struct SastRule {
    pub id: &'static str,
    pub title: &'static str,
    pub cwe: &'static str,
    pub fix: &'static str,
    pub extensions: &'static [&'static str],
    pub matches: fn(&str) -> bool,
}

fn sql_near_format(line: &str, format_names: &[&str]) -> bool {
    let lower = line.to_ascii_lowercase();
    if !format_names.iter().any(|f| line.contains(f)) {
        return false;
    }
    [
        "select ", "insert ", "update ", "delete ", "from ", "where ",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

static RULES: &[SastRule] = &[
    SastRule {
        id: "SAST-UNSAFE",
        title: "Unsafe code block",
        cwe: "CWE-704",
        fix: "Audit the unsafe block for soundness; document the invariant it upholds.",
        extensions: &["rs", "go"],
        matches: |line| {
            line.contains("unsafe {")
                || line.contains("unsafe fn")
                || line.contains("unsafe impl")
                || line.contains("unsafe.Pointer")
        },
    },
    SastRule {
        id: "SAST-TRANSMUTE",
        title: "Unsafe transmute",
        cwe: "CWE-704",
        fix: "Prefer safe conversion helpers (TryInto, from_le_bytes, etc.) over transmute.",
        extensions: &["rs"],
        matches: |line| line.contains("transmute"),
    },
    SastRule {
        id: "SAST-SQL-FORMAT",
        title: "SQL built with string formatting",
        cwe: "CWE-89",
        fix: "Use parameterized queries instead of formatting SQL strings.",
        extensions: &["rs", "go"],
        matches: |line| {
            sql_near_format(line, &["format!(", "Sprintf(", "sprintf("])
                || (line.contains("sqlx::query")
                    && sql_near_format(line, &["format!(", "Sprintf("]))
        },
    },
    SastRule {
        id: "SAST-EVAL",
        title: "Dynamic code evaluation",
        cwe: "CWE-95",
        fix: "Avoid eval/new Function; restructure to a data-driven dispatch.",
        extensions: &["js", "jsx", "ts", "tsx", "mjs"],
        matches: |line| line.contains("eval(") || line.contains("new Function("),
    },
    SastRule {
        id: "SAST-INNERHTML",
        title: "Unsanitized HTML sink",
        cwe: "CWE-79",
        fix: "Escape user input before writing HTML, or use textContent / a sanitizer.",
        extensions: &["js", "jsx", "ts", "tsx", "mjs"],
        matches: |line| {
            line.contains(".innerHTML")
                || line.contains("document.write(")
                || line.contains("dangerouslySetInnerHTML")
        },
    },
];

pub fn rules() -> &'static [SastRule] {
    RULES
}

fn extension_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
}

/// Scan one source file's text for applicable rules.
pub fn scan_text(filename: &str, text: &str) -> Vec<Finding> {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let applicable: Vec<&SastRule> = RULES
        .iter()
        .filter(|r| r.extensions.contains(&ext.as_str()))
        .collect();
    if applicable.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if findings.len() >= 25 {
            break;
        }
        for rule in &applicable {
            if (rule.matches)(line) {
                let snippet: String = line.chars().take(80).collect();
                findings.push(
                    Finding::new(
                        rule.id,
                        format!("{} (advisory)", rule.title),
                        Severity::Low,
                        "SAST-lite advisory: risky pattern worth review.",
                    )
                    .with_target(format!("{filename}:{}", idx + 1))
                    .with_evidence(format!("{}: {}", rule.id, snippet.trim()))
                    .with_confidence("low")
                    .with_cwe(rule.cwe.to_string())
                    .with_top10(&["A05"])
                    .with_attack(&["AC-07"])
                    .with_fix(rule.fix),
                );
            }
        }
    }
    findings
}

/// Walk `root` and scan Rust/JS/Go sources (bounded, symlinks skipped).
pub fn scan_path(root: &Path) -> Vec<Finding> {
    let mut files: Vec<PathBuf> = Vec::new();
    walk(root, 0, &mut files);
    if files.len() > 2000 {
        files.truncate(2000);
    }
    let mut findings = Vec::new();
    for path in files {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        if text.len() > 1_000_000 {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        findings.extend(scan_text(&rel, &text));
        if findings.len() >= 512 {
            break;
        }
    }
    findings
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    const MAX_DEPTH: usize = 6;
    if depth > MAX_DEPTH {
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
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || name == "node_modules" || name == "target" {
            continue;
        }
        if path.is_dir() {
            walk(&path, depth + 1, out);
        } else if path.is_file() {
            if let Some(ext) = extension_of(&path) {
                if RULES.iter().any(|r| r.extensions.contains(&ext.as_str())) {
                    out.push(path);
                }
            }
        }
    }
}
