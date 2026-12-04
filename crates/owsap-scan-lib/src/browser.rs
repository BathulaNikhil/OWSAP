//! Browser-based scanning behind the `browser` feature.
//!
//! Loads a page in headless Chromium and collects evidence that only a
//! rendered browser can see:
//! - reflected query parameters in the DOM (potential DOM XSS surface),
//! - a screenshot artifact (clickjacking/rendering evidence),
//! - the JS surface (external vs inline scripts, mixed content),
//! - DOM links/forms for the HTTP spider (Ajax spider-lite).
//!
//! If Chromium cannot be launched, the probe degrades to a single
//! informational finding and never fails the scan.

use owsap_core::Finding;
#[cfg(feature = "browser")]
use owsap_core::Severity;

/// Marker used to detect unescaped reflection of query parameters.
#[cfg(feature = "browser")]
const PROBE_MARKER: &str = "owsap-browser-probe-7c29f3";

#[cfg(feature = "browser")]
struct Surface {
    title: String,
    links: Vec<String>,
    scripts: Vec<String>,
    /// Fetch/XHR/resource URLs observed via the Performance API
    /// (Ajax spider-lite evidence).
    resources: Vec<String>,
    forms: usize,
    /// Effective CSP from the meta tag (headers are covered by passive checks).
    meta_csp: Option<String>,
    final_url: String,
}

/// Run the browser probe against `target`. Returns findings; discovered
/// same-origin URLs are pushed onto `frontier` for the HTTP spider.
#[cfg(feature = "browser")]
pub async fn browser_probe(target: &str, frontier: &mut Vec<String>, limit: usize) -> Vec<Finding> {
    use futures::StreamExt;

    let mut findings = Vec::new();
    let config = match chromiumoxide::BrowserConfig::builder()
        .new_headless_mode()
        .no_sandbox()
        .request_timeout(std::time::Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "browser config failed; skipping browser probe");
            findings.push(
                Finding::new(
                    "CHK-BROWSER-UNAVAILABLE",
                    "Browser probe unavailable",
                    Severity::Info,
                    "Browser configuration failed; rendered-DOM checks were skipped.",
                )
                .with_cwe(String::from("CWE-16")),
            );
            return findings;
        }
    };
    let (browser, handler) = match chromiumoxide::Browser::launch(config).await {
        Ok(pair) => pair,
        Err(e) => {
            tracing::warn!(error = %e, "browser unavailable; skipping browser probe");
            findings.push(
                Finding::new(
                    "CHK-BROWSER-UNAVAILABLE",
                    "Browser probe unavailable",
                    Severity::Info,
                    "Chrome/Chromium could not launch; rendered-DOM checks were skipped.",
                )
                .with_cwe(String::from("CWE-16")),
            );
            return findings;
        }
    };
    tokio::spawn(async move {
        let mut handler = handler;
        while handler.next().await.is_some() {}
    });

    let page = match browser.new_page(target).await {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "browser page load failed");
            return findings;
        }
    };
    let Some(surface) = surface_of(&page).await else {
        return findings;
    };

    // DOM reflection probe.
    if let Some(marker_url) = probe_url(target) {
        if let Ok(probe) = browser.new_page(&marker_url).await {
            if let Some(body) = body_html_of(&probe).await {
                if body.contains(PROBE_MARKER) {
                    findings.push(
                        Finding::new(
                            "CHK-BROWSER-DOM-XSS-REFLECTED",
                            "Reflected probe value in DOM",
                            Severity::Low,
                            "A probe query parameter appears unescaped in the rendered DOM (potential DOM XSS surface).",
                        )
                        .with_cwe(String::from("CWE-79"))
                        .with_evidence(PROBE_MARKER.to_string()),
                    );
                }
            }
        }
    }

    // Screenshot artifact (clickjacking/rendering evidence).
    if let Ok(png) = page
        .screenshot(chromiumoxide::page::ScreenshotParams::default())
        .await
    {
        let hash = sha256_hex(&png);
        findings.push(
            Finding::new(
                "CHK-BROWSER-SCREENSHOT",
                "Rendered screenshot captured",
                Severity::Info,
                "Page rendered in headless Chromium; artifact hashed for evidence.",
            )
            .with_evidence(format!("sha256:{hash} bytes:{}", png.len())),
        );
    }

    // JS surface: mixed content + script inventory.
    let is_https = target.starts_with("https://");
    let mixed: Vec<&String> = surface
        .scripts
        .iter()
        .filter(|s| s.starts_with("http://"))
        .collect();
    if is_https && !mixed.is_empty() {
        findings.push(
            Finding::new(
                "CHK-BROWSER-MIXED-CONTENT",
                "Mixed-content script on HTTPS page",
                Severity::Medium,
                "The page loads scripts over plain HTTP from an HTTPS origin.",
            )
            .with_cwe(String::from("CWE-319"))
            .with_evidence(
                mixed
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        );
    }
    findings.push(
        Finding::new(
            "CHK-BROWSER-JS-SURFACE",
            "Script surface inventory",
            Severity::Info,
            &format!(
                "{} script(s), {} form(s) on rendered page",
                surface.scripts.len(),
                surface.forms
            ),
        )
        .with_evidence(format!(
            "title:{} scripts:{}",
            surface.title,
            surface.scripts.join(",")
        )),
    );

    // CSP effective analysis: meta-tag CSP visible only in rendered DOM.
    findings.push(
        Finding::new(
            "CHK-BROWSER-CSP-EFFECTIVE",
            "Effective CSP from rendered page",
            Severity::Info,
            match &surface.meta_csp {
                Some(_csp) => "Meta CSP detected in rendered page.",
                None => "No meta CSP (effective policy comes from the response header, analyzed by passive checks).",
            },
        )
        .with_evidence(surface.meta_csp.clone().unwrap_or_else(|| "(none)".into())),
    );

    // Feed the HTTP spider: render-time links (Ajax spider-lite).
    for link in surface.links.iter().chain(surface.resources.iter()) {
        if frontier.len() >= limit {
            break;
        }
        if same_origin(&surface.final_url, link) && !frontier.contains(link) {
            frontier.push(link.clone());
        }
    }
    findings
}

/// `browser_probe` without the feature: no-op so call sites stay simple.
#[cfg(not(feature = "browser"))]
pub async fn browser_probe(
    _target: &str,
    _frontier: &mut Vec<String>,
    _limit: usize,
) -> Vec<Finding> {
    Vec::new()
}

#[cfg(feature = "browser")]
async fn surface_of(page: &chromiumoxide::Page) -> Option<Surface> {
    let js = r#"
(() => {
  const all = (sel) => Array.from(document.querySelectorAll(sel));
  const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
  const resourceEntries = window.performance
    ? performance.getEntriesByType("resource")
    : [];
  const navigations = window.performance
    ? performance.getEntriesByType("navigation")
    : [];
  const resources = [...resourceEntries, ...navigations]
    .map(e => e.name)
    .filter(Boolean)
    .slice(0, 500);
  const links = [
    ...all("a[href]").map(a => a.href),
    ...all("link[href]").map(l => l.href),
    ...all("iframe[src]").map(f => f.src),
    ...all("form[action]").map(f => f.action),
    ...all("object[data]").map(o => o.data),
    ...all("video[src], audio[src], source[src]").map(m => m.src),
    ...all("input[src]").map(i => i.src),
  ].filter(Boolean).slice(0, 500);
  return {
    title: document.title || "",
    links: links,
    scripts: all("script").map(s => s.src || "<inline>"),
    resources: resources,
    forms: document.forms.length,
    metaCsp: meta ? meta.content : null,
    url: window.location.href
  };
})()
"#;
    let result = page.evaluate(js).await.ok()?;
    let value = result.into_value::<serde_json::Value>().ok()?;
    let str_vec = |key: &str| -> Vec<String> {
        value
            .get(key)
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(Surface {
        title: value
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        links: str_vec("links"),
        scripts: str_vec("scripts"),
        resources: str_vec("resources"),
        forms: value.get("forms").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
        meta_csp: value
            .get("metaCsp")
            .and_then(|v| v.as_str())
            .map(String::from),
        final_url: value
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
    })
}

#[cfg(feature = "browser")]
async fn body_html_of(page: &chromiumoxide::Page) -> Option<String> {
    let result = page
        .evaluate("document.body ? document.body.innerHTML.slice(0, 200000) : \"\"")
        .await
        .ok()?;
    result.into_value::<String>().ok()
}

#[cfg(feature = "browser")]
fn probe_url(target: &str) -> Option<String> {
    let mut url = url::Url::parse(target).ok()?;
    // Keep existing parameters other than the two probe names. Common
    // DOM-sink labs read `q`, while scanner-specific pages may read
    // `owsap_probe`; probe both as the same marker value.
    let existing: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "q" && key != "owsap_probe")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.set_query(None);
    {
        let mut pairs = url.query_pairs_mut();
        for (key, value) in existing {
            pairs.append_pair(&key, &value);
        }
        pairs.append_pair("q", PROBE_MARKER);
        pairs.append_pair("owsap_probe", PROBE_MARKER);
    }
    Some(url.to_string())
}

#[cfg(feature = "browser")]
fn same_origin(base: &str, other: &str) -> bool {
    let (Ok(b), Ok(o)) = (url::Url::parse(base), url::Url::parse(other)) else {
        return false;
    };
    b.scheme() == o.scheme() && b.host_str() == o.host_str() && b.port() == o.port()
}

#[cfg(feature = "browser")]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------- unit tests (no browser required) ----------

#[cfg(feature = "browser")]
#[test]
fn probe_url_appends_marker() {
    let u = probe_url("https://example.com/search?q=1&page=2").unwrap();
    assert!(u.contains("owsap_probe=owsap-browser-probe-7c29f3"));
    assert!(u.contains("q=owsap-browser-probe-7c29f3"));
    assert!(u.contains("page=2"));
    assert!(!u.contains("q=1"));
}

#[cfg(feature = "browser")]
#[test]
fn same_origin_compares_scheme_host_port() {
    assert!(same_origin(
        "https://example.com/a",
        "https://example.com/b"
    ));
    assert!(!same_origin(
        "https://example.com/a",
        "http://example.com/b"
    ));
    assert!(!same_origin("https://example.com/a", "https://other.com/b"));
    assert!(!same_origin(
        "https://example.com:8443/a",
        "https://example.com/b"
    ));
    assert!(!same_origin("not a url", "https://example.com/b"));
}
