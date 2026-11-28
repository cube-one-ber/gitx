//! Always-online, ACL-enforcing HTTP/JSON and Git Smart HTTP server for GitX.

pub mod api;
pub mod auth;
pub mod derived;
pub mod error;
pub mod fleet_api;
pub mod git_http;
pub mod github_webhook;
pub mod grpc;
pub mod outbox;
pub mod queue;
pub mod ssh_server;
pub mod state;

pub use api::{
    ActorAgentInput, BlameLine, BlameResponse, CommitRequest, CommitResponse, CreateRepoRequest,
    CreateRepoResponse, DiffFileEntry, DiffResponse, GrepMatch, GrepResponse, HealthResponse,
    LandRequest, LandResponse, ListReposResponse, LogEntry, LogResponse, OutboxResponse,
    PublishEmbargoRequest, PublishEmbargoResponse, RebaseRequest, RebaseResponse, RevertResponse,
    SymbolsQuery, SymbolsResponse, TreeFileEntry, TreeResponse, TreeSecretEntry, WhyResponse,
};
pub use auth::{
    AuthenticatedPrincipal, HEADER_FINGERPRINT, HEADER_ROLES, HEADER_TEAMS, HEADER_USER,
    allowed_domains_for_repo, can_administer_acl, extract_principal,
    extract_principal_from_grpc_metadata, extract_principal_from_http,
};
pub use derived::{
    CommitGraphIndex, CommitGraphNode, DerivedIndex, DerivedStats, IndexedSymbol, PathHistoryIndex,
    SymbolIndex, TrigramIndex, TrigramSearchIndex,
};
pub use error::{ApiError, ApiResult};
pub use fleet_api::{FleetSyncRecord, FleetUploadRequest};
pub use github_webhook::{
    GitHubWebhookAck, GitHubWebhookEvent, GitHubWebhookEventsResponse,
};
pub use grpc::{GitxGrpcService, serve_grpc, serve_grpc_addr};
pub use outbox::{OutboxEvent, WebhookOutbox};
pub use queue::{
    ConflictResolverFn, DrainRequest, DrainResponse, EnqueueRequest, EnqueueResponse, MergeQueue,
    QueueEntry, QueueListQuery, QueueListResponse, QueueStatus, command_conflict_resolver,
};
pub use ssh_server::{serve_ssh, serve_ssh_addr};
pub use state::{AppState, RepoHandle, RepoInfo, ServerConfig};

use axum::Router;
use axum::routing::{get, post};
use gitx_core::{GitxError, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

/// Build the complete Axum router for the GitX JSON API and ACL-filtered Git Smart HTTP server.
pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(api::health))
        // Repository management
        .route("/v1/repos", get(api::list_all_repos))
        .route("/v1/repos/{owner}/repos", get(api::list_owner_repos))
        .route(
            "/v1/repos/{owner}/{name}/repos",
            get(api::list_repo_scoped_repos),
        )
        .route("/v1/repos/{owner}/{name}", post(api::create_repo))
        // Zero-clone server-side operations
        .route("/v1/repos/{owner}/{name}/commit", post(api::commit))
        .route(
            "/v1/repos/{owner}/{name}/rebase",
            post(api::rebase_changeset),
        )
        .route("/v1/repos/{owner}/{name}/land", post(api::land))
        .route(
            "/v1/repos/{owner}/{name}/revert/{land_seq}",
            post(api::revert_land),
        )
        .route("/v1/repos/{owner}/{name}/tree", get(api::get_tree))
        .route("/v1/repos/{owner}/{name}/diff", get(api::get_diff))
        .route("/v1/repos/{owner}/{name}/grep", get(api::grep))
        .route("/v1/repos/{owner}/{name}/blame", get(api::blame))
        .route("/v1/repos/{owner}/{name}/log", get(api::log_history))
        .route("/v1/repos/{owner}/{name}/why", get(api::why))
        .route("/v1/repos/{owner}/{name}/symbols", get(api::get_symbols))
        .route(
            "/v1/repos/{owner}/{name}/embargo/{advisory}/publish",
            post(api::publish_embargo),
        )
        // Derived data engine observability
        .route(
            "/v1/repos/{owner}/{name}/derived/stats",
            get(api::derived_stats),
        )
        // Durable webhook outbox inspection
        .route("/v1/repos/{owner}/{name}/outbox", get(api::list_outbox))
        // Verified GitHub webhook receiver & event log
        .route(
            "/v1/webhooks/github",
            post(github_webhook::receive_github_webhook),
        )
        .route(
            "/v1/webhooks/github/events",
            get(github_webhook::list_github_webhooks),
        )
        // Live cross-machine encrypted Fleet Sync ("Dropbox for Devs")
        .route(
            "/v1/repos/{owner}/{name}/fleet",
            post(fleet_api::upload_fleet_bundle).get(fleet_api::download_fleet_bundle),
        )
        // Batched lock-free agentic merge queue
        .route(
            "/v1/repos/{owner}/{name}/queue/enqueue",
            post(queue::enqueue),
        )
        .route("/v1/repos/{owner}/{name}/queue", get(queue::list_queue))
        .route(
            "/v1/repos/{owner}/{name}/queue/drain",
            post(queue::drain_queue),
        )
        // ACL-filtered Git Smart HTTP endpoints (supports `/{owner}/{name}.git/...`)
        .route("/{owner}/{repo}/info/refs", get(git_http::info_refs))
        .route(
            "/{owner}/{repo}/git-upload-pack",
            post(git_http::upload_pack),
        )
        .route(
            "/{owner}/{repo}/git-receive-pack",
            post(git_http::receive_pack),
        )
        .with_state(state)
}

/// Serve the GitX HTTP/JSON and Git Smart HTTP server using a shared `AppState`
/// (useful when sharing state with a concurrent Tonic gRPC server).
pub async fn serve_with_state(listener: TcpListener, state: Arc<AppState>) -> Result<()> {
    state.replay_all_pending_outboxes();
    let router = build_router(state);
    if let Ok(local_addr) = listener.local_addr() {
        tracing::info!("gitx-server listening on http://{local_addr}");
    }
    axum::serve(listener, router).await.map_err(GitxError::Io)
}

/// Serve the GitX HTTP/JSON and Git Smart HTTP server on a pre-bound `TcpListener`.
pub async fn serve(listener: TcpListener, config: ServerConfig) -> Result<()> {
    let state = Arc::new(AppState::new(config));
    serve_with_state(listener, state).await
}

/// Bind `addr` and serve the GitX HTTP/JSON and Git Smart HTTP server.
pub async fn serve_addr(addr: SocketAddr, config: ServerConfig) -> Result<()> {
    let listener = TcpListener::bind(addr).await.map_err(GitxError::Io)?;
    serve(listener, config).await
}
