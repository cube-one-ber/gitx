//! Verified GitHub webhook receiver (`POST /v1/webhooks/github`) and event inspection endpoint.
//!
//! Verifies `X-Hub-Signature-256` using constant-time HMAC-SHA256 whenever
//! `ServerConfig::github_webhook_secret` is configured.

use crate::auth::extract_principal_from_http;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use gitx_git_bridge::verify_github_webhook_signature;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;

/// Stored summary of a verified GitHub webhook delivery received by `gitx-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubWebhookEvent {
    pub delivery_id: Option<String>,
    pub event: String,
    pub repository: Option<String>,
    pub action: Option<String>,
    pub git_ref: Option<String>,
    pub pull_request_number: Option<u64>,
    pub head_sha: Option<String>,
    pub received_at: DateTime<Utc>,
    pub signature_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubWebhookAck {
    pub ok: bool,
    pub event: String,
    pub delivery_id: Option<String>,
    pub repository: Option<String>,
    pub signature_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHubWebhookEventsResponse {
    pub events: Vec<GitHubWebhookEvent>,
}

/// `POST /v1/webhooks/github`
pub async fn receive_github_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<GitHubWebhookAck>> {
    let signature_verified = if let Some(ref secret) = state.config.github_webhook_secret {
        let sig_header = headers
            .get("x-hub-signature-256")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                ApiError::unauthorized("missing X-Hub-Signature-256 header for GitHub webhook")
            })?;
        if !verify_github_webhook_signature(secret, &body, sig_header) {
            return Err(ApiError::unauthorized(
                "invalid X-Hub-Signature-256 signature for GitHub webhook",
            ));
        }
        true
    } else {
        false
    };

    let event_name = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("missing X-GitHub-Event header"))?
        .to_string();

    let delivery_id = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let payload: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON webhook payload: {e}")))?;

    let repository = payload
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(Value::as_str)
        .map(String::from);

    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .map(String::from);

    let git_ref = payload
        .get("ref")
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| {
            payload
                .get("pull_request")
                .and_then(|pr| pr.get("head"))
                .and_then(|h| h.get("ref"))
                .and_then(Value::as_str)
                .map(String::from)
        });

    let pull_request_number = payload
        .get("pull_request")
        .and_then(|pr| pr.get("number"))
        .and_then(Value::as_u64)
        .or_else(|| payload.get("number").and_then(Value::as_u64));

    let head_sha = payload
        .get("after")
        .and_then(Value::as_str)
        .map(String::from)
        .or_else(|| {
            payload
                .get("pull_request")
                .and_then(|pr| pr.get("head"))
                .and_then(|h| h.get("sha"))
                .and_then(Value::as_str)
                .map(String::from)
        })
        .or_else(|| {
            payload
                .get("check_run")
                .and_then(|cr| cr.get("head_sha"))
                .and_then(Value::as_str)
                .map(String::from)
        })
        .or_else(|| {
            payload
                .get("sha")
                .and_then(Value::as_str)
                .map(String::from)
        });

    let record = GitHubWebhookEvent {
        delivery_id: delivery_id.clone(),
        event: event_name.clone(),
        repository: repository.clone(),
        action,
        git_ref,
        pull_request_number,
        head_sha,
        received_at: Utc::now(),
        signature_verified,
    };

    state.record_github_webhook(record);

    Ok(Json(GitHubWebhookAck {
        ok: true,
        event: event_name,
        delivery_id,
        repository,
        signature_verified,
    }))
}

/// `GET /v1/webhooks/github/events`
pub async fn list_github_webhooks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<GitHubWebhookEventsResponse>> {
    let principal = extract_principal_from_http(&state, &headers)?;
    if principal.is_anonymous {
        return Err(ApiError::unauthorized(
            "authentication required to inspect received GitHub webhook events",
        ));
    }
    let events = state.list_github_webhooks();
    Ok(Json(GitHubWebhookEventsResponse { events }))
}
