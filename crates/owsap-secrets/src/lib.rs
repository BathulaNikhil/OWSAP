//! Secrets scanning: known-format patterns + Shannon-entropy tokens.
//!
//! Reports are redacted BY CONSTRUCTION — a [`SecretHit`] and every
//! emitted [`Finding`] contain only the pattern id, line number, and a
//! SHA-256 correlation hash of the matched bytes. Secret values are
//! never copied into findings, evidence strings, or error messages.
//!
//! Two surfaces use this crate:
//! - fetched response bodies via the `body_secrets` check kind in
//!   `owsap-checks` (catalog check `CHK-SECRET-EXPOSED`), and
//! - config files (`*.toml`/`*.json`/`*.yaml`/`.env*`) in the audit path.

use owsap_core::{Finding, Severity};

/// Pattern id for a known-format secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pattern {
    PrivateKey,
    AwsAccessKey,
    GithubToken,
    SlackToken,
    Jwt,
    GenericAssignment,
    HighEntropy,
}

impl Pattern {
    pub fn id(self) -> &'static str {
        match self {
            Pattern::PrivateKey => "private_key",
            Pattern::AwsAccessKey => "aws_access_key",
            Pattern::GithubToken => "github_token",
            Pattern::SlackToken => "slack_token",
            Pattern::Jwt => "jwt",
            Pattern::GenericAssignment => "generic_assignment",
            Pattern::HighEntropy => "high_entropy",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Pattern::PrivateKey
            | Pattern::AwsAccessKey
            | Pattern::GithubToken
            | Pattern::SlackToken => Severity::High,
            Pattern::Jwt | Pattern::GenericAssignment => Severity::Medium,
            Pattern::HighEntropy => Severity::Low,
        }
    }

    pub fn cwe(self) -> &'static str {
        match self {
            Pattern::Jwt | Pattern::HighEntropy => "CWE-200",
            _ => "CWE-798",
        }
    }
}

/// One detected secret. Holds NO secret bytes — only identifying
/// metadata plus a hash that lets two reports correlate the same secret
/// without ever exposing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretHit {
    pub pattern: Pattern,
    /// 1-based line inside the scanned text.
    pub line: usize,
    /// First 16 hex chars of SHA-256 over the matched bytes.
    pub sha: String,
}

impl SecretHit {
    pub fn evidence(&self) -> String {
        format!(
            "pattern={} line={} sha256={}",
            self.pattern.id(),
            self.line,
            self.sha
        )
    }
}

/// Scan `text` (fetched body or config file) and produce redacted
/// findings. `source` is the URL or file path used for the target field.
pub fn scan_text(source: &str, text: &str) -> Vec<Finding> {
    scan_hits(text)
        .into_iter()
        .map(|hit| finding(source, &hit))
        .collect()
}

/// One raw match: (pattern, line, absolute byte range in the text).
pub type RangeHit = (Pattern, usize, usize, usize);

/// Scan `text` and return raw hits (for tests / custom reporters).
pub fn scan_hits(text: &str) -> Vec<SecretHit> {
    scan_ranges(text)
        .into_iter()
        .map(|(pattern, line, start, end)| SecretHit {
            pattern,
            line,
            sha: sha16(&text.as_bytes()[start..end]),
        })
        .collect()
}

/// Scan `text` and return hits with absolute byte ranges, so callers can
/// redact the matched spans (see [`redact_text`]).
pub fn scan_ranges(text: &str) -> Vec<RangeHit> {
    let mut hits: Vec<RangeHit> = Vec::new();
    let mut seen: Vec<(Pattern, usize, usize, usize)> = Vec::new();
    // Byte offset of each line (handles \n and \r\n line endings).
    let mut starts: Vec<usize> = vec![0];
    for (i, c) in text.char_indices() {
        if c == '\n' {
            starts.push(i + 1);
        }
    }
    let mut entropy_hits = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if hits.len() >= 64 || entropy_hits >= 12 {
            break;
        }
        let line_no = idx + 1;
        let line_start = *starts.get(idx).unwrap_or(&0);
        let mut line_hits: Vec<(Pattern, usize, usize)> = Vec::new();
        scan_line(line, &mut |p, s, e| line_hits.push((p, s, e)));
        for tok in entropy_ranges(line) {
            entropy_hits += 1;
            if entropy_hits >= 12 {
                break;
            }
            line_hits.push((Pattern::HighEntropy, tok.0, tok.1));
        }
        for (pattern, s, e) in line_hits {
            if e <= s || e - s > 2048 {
                continue;
            }
            let key = (pattern, line_no, line_start + s, line_start + e);
            if !seen.contains(&key) {
                seen.push(key);
                hits.push((pattern, line_no, line_start + s, line_start + e));
            }
        }
    }
    hits
}

/// Replace every secret span in `text` with `<redacted:pattern>`.
/// Use this before embedding body snippets in any report field.
pub fn redact_text(text: &str) -> String {
    let ranges = scan_ranges(text);
    if ranges.is_empty() {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    for (pattern, _line, s, e) in ranges {
        let (s, e) = (s.min(bytes.len()), e.min(bytes.len()));
        if s < pos || s >= e {
            continue;
        }
        out.push_str(&text[pos..s]);
        out.push_str(&format!("<redacted:{}>", pattern.id()));
        pos = e;
    }
    out.push_str(&text[pos..]);
    out
}

fn finding(source: &str, hit: &SecretHit) -> Finding {
    Finding::new(
        "CHK-SECRET-EXPOSED",
        format!("Exposed secret material ({})", hit.pattern.id()),
        hit.pattern.severity(),
        "Secret-like material detected; treat as exposed and rotate it.",
    )
    .with_target(format!("{source}:{}", hit.line))
    .with_evidence(hit.evidence())
    .with_confidence("medium")
    .with_cwe(hit.pattern.cwe().to_string())
    .with_top10(&["A02", "A05"])
    .with_attack(&["AC-08"])
    .with_fix("Remove the secret from the file/response, rotate it, and use a secrets manager.")
}

fn sha16(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(bytes)[..8])
}

// ---------- known-format line scanners ----------

fn scan_line(line: &str, emit: &mut dyn FnMut(Pattern, usize, usize)) {
    let lower = line.to_ascii_lowercase();
    // Private key headers.
    if lower.contains("-----begin") && lower.contains("private key-----") {
        if let Some(pos) = lower.find("-----begin") {
            emit(Pattern::PrivateKey, pos, line.len());
        }
    }
    // AKIA + 16 uppercase alphanumerics.
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i + 20 <= bytes.len() {
        if &bytes[i..i + 4] == b"AKIA"
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (i + 20 >= bytes.len()
                || !(bytes[i + 20].is_ascii_uppercase() || bytes[i + 20].is_ascii_digit()))
        {
            emit(Pattern::AwsAccessKey, i, i + 20);
        }
        i += 1;
    }
    // GitHub classic tokens.
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        let mut from = 0usize;
        while let Some(rel) = line[from..].find(prefix) {
            let start = from + rel + prefix.len();
            let run = count_run(bytes, start, |b| b.is_ascii_alphanumeric() || b == b'_');
            if run >= 34 {
                emit(Pattern::GithubToken, start - prefix.len(), start + run);
            }
            from = start + run.max(1);
        }
    }
    if let Some(pos) = line.find("github_pat_") {
        let start = pos + "github_pat_".len();
        let run = count_run(bytes, start, |b| b.is_ascii_alphanumeric() || b == b'_');
        if run >= 22 {
            emit(Pattern::GithubToken, pos, start + run);
        }
    }
    // Slack tokens.
    for tag in ["xoxb", "xoxp", "xoxa", "xoxr", "xoxs"] {
        let mut from = 0usize;
        while let Some(rel) = line[from..].find(tag) {
            let start = from + rel + 4;
            if bytes.get(start) == Some(&b'-') {
                let run = count_run(bytes, start + 1, |b| b.is_ascii_alphanumeric() || b == b'-');
                if run >= 10 {
                    emit(Pattern::SlackToken, from + rel, start + 1 + run);
                }
                from = start + 1 + run.max(1);
            } else {
                from = start;
            }
        }
    }
    // JSON Web Tokens: three base64url segments, first starting eyJ.
    let mut from = 0usize;
    while let Some(rel) = line[from..].find("eyJ") {
        let start = from + rel;
        let seg = count_run(bytes, start, |b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
        });
        // Need seg . seg . seg
        let mut dots = 0;
        let mut end = start;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_' | b'.'))
        {
            if bytes[end] == b'.' {
                dots += 1;
            }
            end += 1;
        }
        if seg >= 8 && dots == 2 {
            // Each segment must be non-trivial.
            let parts: Vec<&[u8]> = bytes[start..end].split(|b| *b == b'.').collect();
            if parts.len() == 3 && parts.iter().all(|p| p.len() >= 4) {
                emit(Pattern::Jwt, start, end);
            }
        }
        from = end.max(start + 1);
    }
    // Generic credential assignments.
    const KEYWORDS: &[&str] = &[
        "api_key",
        "apikey",
        "api-key",
        "secret_key",
        "secret-key",
        "client_secret",
        "access_token",
        "auth_token",
        "private_key",
        "private-key",
        "password",
        "passwd",
        "encryption_key",
    ];
    for kw in KEYWORDS {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(kw) {
            let after = from + rel + kw.len();
            // Extract delimiter + value
            if let Some((vs, ve)) = line.get(after..).and_then(assignment_value_range) {
                let value =
                    &line[after + vs.min(line.len() - after)..after + ve.min(line.len() - after)];
                if !is_placeholder(value) {
                    emit(Pattern::GenericAssignment, after + vs, after + ve);
                }
            }
            from = after.max(from + kw.len());
        }
    }
}

/// From the text after a keyword, find `=`/`:`/`=>` followed by a value.
/// Returns the (start, end) byte range of the value within `after`.
fn assignment_value_range(after: &str) -> Option<(usize, usize)> {
    let bytes = after.as_bytes();
    let mut i = 0usize;
    while i < bytes.len()
        && (bytes[i].is_ascii_whitespace() || bytes[i] == b'"' || bytes[i] == b'\'')
    {
        i += 1;
    }
    // `=` or `:` or `->` / `=>` delimiters.
    let delim = if bytes.get(i) == Some(&b'=') || bytes.get(i) == Some(&b':') {
        i + 1
    } else if (bytes.get(i) == Some(&b'-') || bytes.get(i) == Some(&b'='))
        && bytes.get(i + 1) == Some(&b'>')
    {
        i + 2
    } else {
        return None;
    };
    let mut j = delim;
    while j < bytes.len()
        && (bytes[j].is_ascii_whitespace() || bytes[j] == b'"' || bytes[j] == b'\'')
    {
        j += 1;
    }
    // Take the value run; stop at whitespace/quote/comma.
    let start = j;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric()
            || matches!(
                bytes[j],
                b'!' | b'@'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'^'
                    | b'&'
                    | b'*'
                    | b'('
                    | b')'
                    | b'_'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'/'
                    | b'='
                    | b'~'
            ))
    {
        j += 1;
    }
    if j - start >= 8 {
        Some((start, j))
    } else {
        None
    }
}

fn is_placeholder(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "example",
        "placeholder",
        "changeme",
        "change_me",
        "replace",
        "todo",
        "sample",
        "dummy",
        "xxx",
        "your_",
        "your-",
        "your ",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

// ---------- entropy tokens ----------

/// Candidate high-entropy runs in one line, as byte ranges.
fn entropy_ranges(line: &str) -> Vec<(usize, usize)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
        if ok {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if check_entropy(&bytes[s..i]) {
                out.push((s, i));
            }
        }
    }
    if let Some(s) = start {
        if check_entropy(&bytes[s..]) {
            out.push((s, bytes.len()));
        }
    }
    out
}

fn check_entropy(tok: &[u8]) -> bool {
    if tok.len() < 24 {
        return false;
    }
    // Skip purely alphabetic words (lowercase or uppercase runs).
    let letters: Vec<u8> = tok
        .iter()
        .filter(|b| b.is_ascii_alphabetic())
        .copied()
        .collect();
    if letters.len() == tok.len() {
        return false;
    }
    // Distinct byte count: obvious non-random repeats.
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for &b in tok {
        if !seen[b as usize] {
            seen[b as usize] = true;
            distinct += 1;
        }
    }
    if distinct <= 4 {
        return false;
    }
    let lower = tok
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect::<Vec<_>>();
    if is_placeholder(std::str::from_utf8(&lower).unwrap_or("")) {
        return false;
    }
    let entropy = shannon(tok);
    let is_hex = tok.iter().all(|b| b.is_ascii_hexdigit());
    if is_hex {
        return tok.len() >= 40 && entropy >= 3.6;
    }
    entropy >= 4.5
}

fn shannon(tok: &[u8]) -> f64 {
    let mut counts = [0f64; 256];
    for &b in tok {
        counts[b as usize] += 1.0;
    }
    let len = tok.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0.0)
        .map(|&c| {
            let p = c / len;
            -p * p.log2()
        })
        .sum()
}

fn count_run(bytes: &[u8], start: usize, pred: impl Fn(u8) -> bool) -> usize {
    let mut n = 0;
    while start + n < bytes.len() && pred(bytes[start + n]) {
        n += 1;
    }
    n
}
