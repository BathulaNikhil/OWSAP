use serde_json::Value;
use std::fs;
use std::path::Path;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum OpenApiError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone)]
pub struct SafeRequest {
    pub method: String,
    pub url: String,
}

pub fn load_openapi(path: &Path) -> Result<Value, OpenApiError> {
    Ok(serde_json::from_str(&fs::read_to_string(path)?)?)
}

/// Generate safe GET/HEAD templates from OpenAPI 3 paths (no payload fuzzing).
pub fn safe_requests(doc: &Value, base_url: &str) -> Result<Vec<SafeRequest>, OpenApiError> {
    let base = Url::parse(base_url).map_err(|e| OpenApiError::Msg(e.to_string()))?;
    let paths = doc
        .get("paths")
        .and_then(|v| v.as_object())
        .ok_or_else(|| OpenApiError::Msg("missing paths".into()))?;
    let mut out = Vec::new();
    for (path, item) in paths {
        let Some(obj) = item.as_object() else {
            continue;
        };
        for method in ["get", "head", "options"] {
            if obj.contains_key(method) {
                let joined = base
                    .join(path.trim_start_matches('/'))
                    .or_else(|_| base.join(path))
                    .map_err(|e| OpenApiError::Msg(e.to_string()))?;
                // Replace `{param}` with benign placeholder.
                // Url percent-encodes braces, so normalize first.
                let mut s = joined
                    .to_string()
                    .replace("%7B", "{")
                    .replace("%7b", "{")
                    .replace("%7D", "}")
                    .replace("%7d", "}");
                while let Some(start) = s.find('{') {
                    if let Some(end) = s[start..].find('}') {
                        s.replace_range(start..start + end + 1, "1");
                    } else {
                        break;
                    }
                }
                out.push(SafeRequest {
                    method: method.to_ascii_uppercase(),
                    url: s,
                });
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_get() {
        let doc = json!({"paths": {"/users/{id}": {"get": {}}}});
        let reqs = safe_requests(&doc, "https://example.com/api/").unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(reqs[0].url.contains("/users/1"));
    }
}
