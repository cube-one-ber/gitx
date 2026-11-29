//! Pure-Rust GitHub REST API client, remote URL parser, stacked-PR formatter,
//! and HMAC-SHA256 webhook signature verifier.

use gitx_core::{GitxError, Result};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

pub const DEFAULT_GITHUB_HOST: &str = "github.com";
pub const DEFAULT_GITHUB_API_URL: &str = "https://api.github.com";
pub const GITHUB_API_VERSION: &str = "2022-11-28";
pub const STACK_SECTION_START: &str = "<!-- gitx:stack:start -->";
pub const STACK_SECTION_END: &str = "<!-- gitx:stack:end -->";

/// Parsed GitHub repository coordinates (`host`, `owner`, `repo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRepoRef {
    pub host: String,
    pub owner: String,
    pub repo: String,
}

impl GitHubRepoRef {
    pub fn new(
        host: impl Into<String>,
        owner: impl Into<String>,
        repo: impl Into<String>,
    ) -> Result<Self> {
        let host = host.into().trim().to_ascii_lowercase();
        let owner = owner.into().trim().to_string();
        let repo = repo
            .into()
            .trim()
            .trim_end_matches(".git")
            .trim_end_matches('/')
            .to_string();
        if host.is_empty() || owner.is_empty() || repo.is_empty() {
            return Err(GitxError::GitBridge(
                "GitHub repository reference must include non-empty host, owner, and repo".into(),
            ));
        }
        if owner.contains('/') || repo.contains('/') || owner.contains("..") || repo.contains("..")
        {
            return Err(GitxError::GitBridge(format!(
                "invalid GitHub owner/repo '{owner}/{repo}'"
            )));
        }
        Ok(Self { host, owner, repo })
    }

    /// Parse a GitHub repository reference from:
    /// - `owner/repo`
    /// - `https://github.com/owner/repo[.git]`
    /// - `http://github.com/owner/repo[.git]`
    /// - `git@github.com:owner/repo[.git]`
    /// - `ssh://git@github.com[:22]/owner/repo[.git]`
    /// - GitHub Enterprise URLs (`https://github.acme.com/owner/repo.git`)
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(GitxError::GitBridge(
                "GitHub repository specification must not be empty".into(),
            ));
        }

        // 1. Scheme URLs: https://..., http://..., ssh://...
        if let Some(scheme_idx) = trimmed.find("://") {
            let after_scheme = &trimmed[scheme_idx + 3..];
            let (authority, path) = after_scheme.split_once('/').ok_or_else(|| {
                GitxError::GitBridge(format!("GitHub URL '{raw}' missing owner/repo path"))
            })?;
            let host_port = authority.rsplit('@').next().unwrap_or(authority);
            let host = host_port.split(':').next().unwrap_or(host_port);
            let mut segs = path.split('/').filter(|s| !s.is_empty());
            let owner = segs
                .next()
                .ok_or_else(|| GitxError::GitBridge(format!("GitHub URL '{raw}' missing owner")))?;
            let repo = segs
                .next()
                .ok_or_else(|| GitxError::GitBridge(format!("GitHub URL '{raw}' missing repo")))?;
            return Self::new(host, owner, repo);
        }

        // 2. SCP-style SSH URL: git@github.com:owner/repo.git
        if let Some((left, right)) = trimmed.split_once(':')
            && !left.contains('/')
            && right.contains('/')
        {
            let host = left.rsplit('@').next().unwrap_or(left);
            let mut segs = right.split('/').filter(|s| !s.is_empty());
            let owner = segs.next().ok_or_else(|| {
                GitxError::GitBridge(format!("GitHub SSH URL '{raw}' missing owner"))
            })?;
            let repo = segs.next().ok_or_else(|| {
                GitxError::GitBridge(format!("GitHub SSH URL '{raw}' missing repo"))
            })?;
            return Self::new(host, owner, repo);
        }

        // 3. Shorthand: owner/repo
        let parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() == 2 {
            return Self::new(DEFAULT_GITHUB_HOST, parts[0], parts[1]);
        }

        Err(GitxError::GitBridge(format!(
            "cannot parse GitHub repository from '{raw}' (expected owner/repo, https://github.com/owner/repo, or git@github.com:owner/repo.git)"
        )))
    }

    /// Detect the GitHub repository configured on `remote_name` (e.g. `"origin"`) inside a `.git`
    /// directory's `config` file without spawning any subprocesses.
    pub fn detect_from_git_dir(git_dir: &Path, remote_name: &str) -> Option<Self> {
        let url = read_git_remote_url(git_dir, remote_name)?;
        Self::parse(&url).ok()
    }

    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.repo)
    }

    pub fn api_base_url(&self) -> String {
        if self.host == DEFAULT_GITHUB_HOST {
            DEFAULT_GITHUB_API_URL.to_string()
        } else {
            format!("https://{}/api/v3", self.host)
        }
    }

    pub fn https_clone_url(&self) -> String {
        format!("https://{}/{}/{}.git", self.host, self.owner, self.repo)
    }

    pub fn web_url(&self) -> String {
        format!("https://{}/{}/{}", self.host, self.owner, self.repo)
    }
}

/// Read `remote.<remote_name>.url` directly from `<git_dir>/config`.
pub fn read_git_remote_url(git_dir: &Path, remote_name: &str) -> Option<String> {
    let config_path = git_dir.join("config");
    let raw = fs::read_to_string(config_path).ok()?;
    let target_header = format!("[remote \"{remote_name}\"]");
    let mut in_section = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_section = trimmed == target_header;
            continue;
        }
        if in_section
            && let Some((key, val)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case("url")
        {
            let url = val.trim().trim_matches('"');
            if !url.is_empty() {
                return Some(url.to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// GitHub REST API Data Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubUser {
    pub login: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRepository {
    pub full_name: String,
    #[serde(default)]
    pub default_branch: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub clone_url: String,
    #[serde(default)]
    pub ssh_url: String,
    #[serde(default)]
    pub open_issues_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubPrRef {
    #[serde(rename = "ref")]
    pub ref_name: String,
    #[serde(default)]
    pub sha: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubPullRequest {
    pub number: u64,
    pub state: String,
    pub title: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub merged: Option<bool>,
    #[serde(default)]
    pub mergeable: Option<bool>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    pub head: GitHubPrRef,
    pub base: GitHubPrRef,
    #[serde(default)]
    pub commits: Option<u64>,
    #[serde(default)]
    pub additions: Option<u64>,
    #[serde(default)]
    pub deletions: Option<u64>,
    #[serde(default)]
    pub changed_files: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePrRequest {
    pub title: String,
    pub head: String,
    pub base: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default)]
    pub draft: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdatePrRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MergeMethod {
    Merge,
    Squash,
    Rebase,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergePrRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_message: Option<String>,
    pub merge_method: MergeMethod,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergePrResponse {
    #[serde(default)]
    pub sha: Option<String>,
    pub merged: bool,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubReview {
    pub id: u64,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    pub state: String,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub submitted_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubIssueComment {
    pub id: u64,
    #[serde(default)]
    pub user: Option<GitHubUser>,
    pub body: String,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCommitStatus {
    pub context: String,
    pub state: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub target_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCombinedStatus {
    pub state: String,
    #[serde(default)]
    pub sha: String,
    #[serde(default)]
    pub total_count: u64,
    #[serde(default)]
    pub statuses: Vec<GitHubCommitStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCheckRun {
    pub id: u64,
    pub name: String,
    pub status: String,
    #[serde(default)]
    pub conclusion: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubCheckRunsResponse {
    #[serde(default)]
    pub total_count: u64,
    #[serde(default)]
    pub check_runs: Vec<GitHubCheckRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCommitStatusRequest {
    pub state: String,
    pub context: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}

// ---------------------------------------------------------------------------
// Async GitHub REST API Client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct GitHubClient {
    http: Client,
    api_base_url: String,
    token: Option<String>,
}

impl GitHubClient {
    pub fn new(api_base_url: impl Into<String>, token: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .user_agent("gitx/0.1.0")
            .build()
            .map_err(|e| GitxError::GitBridge(format!("failed to build HTTP client: {e}")))?;
        let api_base_url = api_base_url.into().trim_end_matches('/').to_string();
        let token = token.and_then(|t| {
            let trimmed = t.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        });
        Ok(Self {
            http,
            api_base_url,
            token,
        })
    }

    pub fn for_repo(repo: &GitHubRepoRef, token: Option<String>) -> Result<Self> {
        Self::new(repo.api_base_url(), token)
    }

    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let url = format!("{}/{}", self.api_base_url, path.trim_start_matches('/'));
        let mut req = self
            .http
            .request(method, url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);
        if let Some(ref tok) = self.token {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }
        req
    }

    async fn send_json<T: for<'de> Deserialize<'de>>(&self, req: RequestBuilder) -> Result<T> {
        let resp = req
            .send()
            .await
            .map_err(|e| GitxError::GitBridge(format!("GitHub API request failed: {e}")))?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| {
            GitxError::GitBridge(format!("failed to read GitHub API response: {e}"))
        })?;
        if !status.is_success() {
            return Err(format_github_api_error(status, &body));
        }
        serde_json::from_str(&body).map_err(|e| {
            GitxError::GitBridge(format!("failed to decode GitHub API JSON response: {e}"))
        })
    }

    pub async fn get_authenticated_user(&self) -> Result<GitHubUser> {
        self.send_json(self.request(Method::GET, "/user")).await
    }

    pub async fn get_repo(&self, owner: &str, repo: &str) -> Result<GitHubRepository> {
        self.send_json(self.request(Method::GET, &format!("/repos/{owner}/{repo}")))
            .await
    }

    pub async fn list_pull_requests(
        &self,
        owner: &str,
        repo: &str,
        state: Option<&str>,
        base: Option<&str>,
        head: Option<&str>,
    ) -> Result<Vec<GitHubPullRequest>> {
        let mut req = self.request(Method::GET, &format!("/repos/{owner}/{repo}/pulls"));
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(s) = state {
            query.push(("state", s));
        }
        if let Some(b) = base {
            query.push(("base", b));
        }
        if let Some(h) = head {
            query.push(("head", h));
        }
        if !query.is_empty() {
            req = req.query(&query);
        }
        self.send_json(req).await
    }

    pub async fn get_pull_request(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<GitHubPullRequest> {
        self.send_json(self.request(
            Method::GET,
            &format!("/repos/{owner}/{repo}/pulls/{number}"),
        ))
        .await
    }

    pub async fn create_pull_request(
        &self,
        owner: &str,
        repo: &str,
        body: &CreatePrRequest,
    ) -> Result<GitHubPullRequest> {
        let req = self
            .request(Method::POST, &format!("/repos/{owner}/{repo}/pulls"))
            .json(body);
        self.send_json(req).await
    }

    pub async fn update_pull_request(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        body: &UpdatePrRequest,
    ) -> Result<GitHubPullRequest> {
        let req = self
            .request(
                Method::PATCH,
                &format!("/repos/{owner}/{repo}/pulls/{number}"),
            )
            .json(body);
        self.send_json(req).await
    }

    pub async fn merge_pull_request(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        body: &MergePrRequest,
    ) -> Result<MergePrResponse> {
        let req = self
            .request(
                Method::PUT,
                &format!("/repos/{owner}/{repo}/pulls/{number}/merge"),
            )
            .json(body);
        self.send_json(req).await
    }

    pub async fn list_pr_reviews(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<Vec<GitHubReview>> {
        self.send_json(self.request(
            Method::GET,
            &format!("/repos/{owner}/{repo}/pulls/{number}/reviews"),
        ))
        .await
    }

    pub async fn list_pr_comments(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<Vec<GitHubIssueComment>> {
        self.send_json(self.request(
            Method::GET,
            &format!("/repos/{owner}/{repo}/issues/{number}/comments"),
        ))
        .await
    }

    pub async fn create_pr_comment(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
        body: &str,
    ) -> Result<GitHubIssueComment> {
        let req = self
            .request(
                Method::POST,
                &format!("/repos/{owner}/{repo}/issues/{number}/comments"),
            )
            .json(&serde_json::json!({ "body": body }));
        self.send_json(req).await
    }

    pub async fn get_combined_status(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
    ) -> Result<GitHubCombinedStatus> {
        self.send_json(self.request(
            Method::GET,
            &format!("/repos/{owner}/{repo}/commits/{git_ref}/status"),
        ))
        .await
    }

    pub async fn list_check_runs(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
    ) -> Result<GitHubCheckRunsResponse> {
        self.send_json(self.request(
            Method::GET,
            &format!("/repos/{owner}/{repo}/commits/{git_ref}/check-runs"),
        ))
        .await
    }

    pub async fn create_commit_status(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        body: &CreateCommitStatusRequest,
    ) -> Result<GitHubCommitStatus> {
        let req = self
            .request(
                Method::POST,
                &format!("/repos/{owner}/{repo}/statuses/{sha}"),
            )
            .json(body);
        self.send_json(req).await
    }
}

fn format_github_api_error(status: StatusCode, body: &str) -> GitxError {
    let parsed_msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            let msg = v.get("message").and_then(Value::as_str).map(String::from);
            let detail = v
                .get("errors")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|e| {
                            e.get("message")
                                .and_then(Value::as_str)
                                .or_else(|| e.get("code").and_then(Value::as_str))
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|s| !s.is_empty());
            match (msg, detail) {
                (Some(m), Some(d)) => Some(format!("{m} ({d})")),
                (Some(m), None) => Some(m),
                _ => None,
            }
        })
        .unwrap_or_else(|| body.trim().to_string());

    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        GitxError::AccessDenied {
            domain: "github".to_string(),
            reason: format!("GitHub API HTTP {}: {parsed_msg}", status.as_u16()),
        }
    } else {
        GitxError::GitBridge(format!("GitHub API HTTP {}: {parsed_msg}", status.as_u16()))
    }
}

// ---------------------------------------------------------------------------
// Stacked PR Markdown Rendering
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackPrEntry {
    pub index: usize,
    pub change_id_short: String,
    pub pr_number: u64,
    pub title: String,
    pub branch: String,
    pub base: String,
}

/// Render a GitHub Markdown stack navigation section for stacked PRs.
pub fn render_stack_pr_section(
    stack_name: &str,
    entries: &[StackPrEntry],
    current_pr: u64,
) -> String {
    let mut out = String::new();
    out.push_str(STACK_SECTION_START);
    out.push('\n');
    out.push_str(&format!(
        "### GitX Stack: `{stack_name}` ({} PRs)\n\n",
        entries.len()
    ));
    for e in entries {
        let marker = if e.pr_number == current_pr {
            " ◀"
        } else {
            ""
        };
        out.push_str(&format!(
            "{}. #{} — {} (`{}` → `{}`){}\n",
            e.index, e.pr_number, e.title, e.branch, e.base, marker
        ));
    }
    out.push_str(STACK_SECTION_END);
    out
}

/// Insert or replace the `<!-- gitx:stack:start --> ... <!-- gitx:stack:end -->` section
/// inside an existing PR body while preserving human-authored text outside the markers.
pub fn upsert_stack_pr_section(existing_body: &str, section: &str) -> String {
    if let Some(start_idx) = existing_body.find(STACK_SECTION_START)
        && let Some(rel_end) = existing_body[start_idx..].find(STACK_SECTION_END)
    {
        let end_idx = start_idx + rel_end + STACK_SECTION_END.len();
        let before = existing_body[..start_idx].trim_end();
        let after = existing_body[end_idx..].trim_start();
        let mut combined = String::new();
        if !before.is_empty() {
            combined.push_str(before);
            combined.push_str("\n\n");
        }
        combined.push_str(section);
        if !after.is_empty() {
            combined.push_str("\n\n");
            combined.push_str(after);
        }
        return combined;
    }

    let trimmed = existing_body.trim();
    if trimmed.is_empty() {
        section.to_string()
    } else {
        format!("{trimmed}\n\n{section}")
    }
}

// ---------------------------------------------------------------------------
// GitHub Webhook HMAC-SHA256 Verification (RFC 2104, constant-time)
// ---------------------------------------------------------------------------

/// Compute RFC 2104 HMAC-SHA256 in pure Rust using `sha2::Sha256`.
pub fn hmac_sha256(secret: &[u8], payload: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if secret.len() > BLOCK_SIZE {
        let digest = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(payload);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// Produce a GitHub `X-Hub-Signature-256` header value (`sha256=<64 hex chars>`).
pub fn sign_github_webhook_payload(secret: &[u8], payload: &[u8]) -> String {
    let mac = hmac_sha256(secret, payload);
    format!("sha256={}", hex::encode(mac))
}

/// Constant-time verification of a GitHub `X-Hub-Signature-256` header.
pub fn verify_github_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(hex_sig) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let expected = hmac_sha256(secret, payload);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}
