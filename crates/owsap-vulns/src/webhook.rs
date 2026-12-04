//! Webhook delivery.
//!
//! Webhook URLs are credentials (Slack incoming webhooks embed the
//! secret in the path), so this module never logs or returns the full
//! URL — only the host. Targets pass the same SSRF gate as the scanner
//! (`allow_private` opt-in for local/mock endpoints), redirects are not
//! followed, and the response body is never echoed into errors.

use crate::export;
use owsap_core::RunReport;
use serde_json::Value;
use std::str::FromStr;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WebhookError {
    #[error("invalid webhook url")]
    BadUrl,
    #[error("webhook blocked: {0}")]
    Blocked(String),
    #[error("webhook request failed: {0}")]
    Request(String),
    #[error("webhook endpoint returned HTTP {0}")]
    Status(u16),
    #[error("invalid webhook format '{0}' (expected slack|jira|generic)")]
    BadFormat(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookFormat {
    Slack,
    Jira,
    Generic,
}

impl FromStr for WebhookFormat {
    type Err = WebhookError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "slack" => Ok(Self::Slack),
            "jira" => Ok(Self::Jira),
            "generic" | "json" => Ok(Self::Generic),
            other => Err(WebhookError::BadFormat(other.to_string())),
        }
    }
}

/// Build the JSON payload for `format`.
pub fn payload(report: &RunReport, format: WebhookFormat) -> Value {
    match format {
        WebhookFormat::Slack => export::slack_payload(report),
        WebhookFormat::Jira => export::jira_payload(report),
        WebhookFormat::Generic => export::generic_payload(report),
    }
}

/// POST `payload` to `url`. Returns the HTTP status on success (2xx).
pub async fn send(url: &str, payload: &Value, allow_private: bool) -> Result<u16, WebhookError> {
    let parsed = url::Url::parse(url).map_err(|_| WebhookError::BadUrl)?;
    owsap_http::validate_url(&parsed, allow_private)
        .map_err(|e| WebhookError::Blocked(e.to_string()))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("OWSAP-Webhook/1.0")
        .build()
        .map_err(|e| WebhookError::Request(e.without_url().to_string()))?;
    tracing::info!(host = parsed.host_str().unwrap_or("?"), "sending webhook");
    let resp = client
        .post(parsed)
        .json(payload)
        .send()
        .await
        .map_err(|e| WebhookError::Request(e.without_url().to_string()))?;
    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(WebhookError::Status(status))
    }
}

/// Convenience: build + send the report payload.
pub async fn notify(
    url: &str,
    format: WebhookFormat,
    report: &RunReport,
    allow_private: bool,
) -> Result<u16, WebhookError> {
    send(url, &payload(report, format), allow_private).await
}
