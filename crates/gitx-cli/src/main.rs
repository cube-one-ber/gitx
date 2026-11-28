mod commands;
mod repo;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "gitx",
    version,
    about = "GitX — Visibility-domain VCS with native secrets, lock-free workspaces, stacked diffs, and durable AI context"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new gitx repository (optionally colocated with an existing .git repository)
    Init {
        /// Import history from an existing colocated .git repository
        #[arg(long)]
        colocate: bool,
        /// Limit how many recent Git commits to import during --colocate (full history remains in .git)
        #[arg(long)]
        depth: Option<usize>,
        /// Author name for commits
        #[arg(long)]
        name: Option<String>,
        /// Author email for commits
        #[arg(long)]
        email: Option<String>,
    },

    /// Auto-snapshot working copy and show status grouped by visibility domain
    Status,

    /// Show unified diff vs parent, or revision-to-revision interdiff
    Diff {
        /// Compare previous revision vs current revision of the same ChangeId
        #[arg(long)]
        interdiff: bool,
        /// Source revision hash, ChangeId, or bookmark
        #[arg(long)]
        from: Option<String>,
        /// Target revision hash, ChangeId, or bookmark
        #[arg(long)]
        to: Option<String>,
    },

    /// Display ChangeSet history with visibility domains, agent metadata, and conflict badges
    Log {
        /// Maximum number of ChangeSets to display
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Show ChangeSets from all visibility domains
        #[arg(long)]
        all_domains: bool,
    },

    /// Snapshot current `@` and start a new child ChangeSet on top
    New {
        /// Description for the new ChangeSet
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
        /// Primary visibility domain (e.g., public, team:core, private:user:alice)
        #[arg(long)]
        visibility: Option<String>,
        /// Automatically promote private change to public on land
        #[arg(long)]
        reveal_on_land: bool,
        /// Record an AI agent committer (`<harness>:<model>`)
        #[arg(long)]
        agent: Option<String>,
    },

    /// Update the description of the current `@` ChangeSet as a new immutable revision
    Describe {
        /// New description text
        #[arg(short = 'm', long = "message")]
        message: String,
    },

    /// Manage native stacked diffs
    Stack {
        #[command(subcommand)]
        action: StackAction,
    },

    /// Squash current `@` ChangeSet into its parent ChangeSet
    Squash {
        /// Optional replacement description for the squashed ChangeSet
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
    },

    /// Split selected paths or hunks out of `@` into a lower stacked ChangeSet ("edit first, organize later")
    Split {
        /// Comma-separated or repeatable relative file paths to move into the base ChangeSet
        #[arg(long = "paths")]
        paths: Vec<String>,
        /// Scriptable hunk selection (`<path>:<1,2,...>`, 1-based hunk indices, repeatable)
        #[arg(long = "hunks")]
        hunks: Vec<String>,
        /// Interactive hunk-by-hunk patch selection (`gitx split -p`)
        #[arg(short = 'p', long = "patch")]
        patch: bool,
        /// Description for the newly created base ChangeSet
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
    },

    /// Rebase `@` onto another revision/bookmark (records first-class conflicts without blocking)
    Rebase {
        /// Target revision hash, ChangeId, or bookmark
        #[arg(long)]
        onto: String,
    },

    /// Atomically land the current ChangeSet onto a target bookmark (defaults to repository default branch)
    Land {
        /// Target bookmark to land onto (defaults to repository default branch)
        #[arg(long)]
        target: Option<String>,
    },

    /// O(1) atomic revert of a previously landed sequence number
    Revert {
        /// Monotonic land_seq assigned by `gitx land`
        land_seq: u64,
    },

    /// Inspect the immutable operation log
    Op {
        #[command(subcommand)]
        action: OpAction,
    },

    /// Restore the previous OpLog snapshot (bookmarks, workspaces, and working tree)
    Undo,

    /// Manage lock-free concurrent workspaces
    Ws {
        #[command(subcommand)]
        action: WsAction,
    },

    /// Manage native envelope-encrypted secrets inside `secret:*` domains
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },

    /// Manage embargoed security ChangeSets and coordinated disclosure
    Embargo {
        #[command(subcommand)]
        action: EmbargoAction,
    },

    /// Record durable "Why" context records anchored to code ranges
    Context {
        #[command(subcommand)]
        action: ContextAction,
    },

    /// Query durable "Why" context for a file line (`<path>:<line>`)
    Why {
        /// Target file and 1-based line (`<path>:<line>`)
        target: String,
        /// Comma-separated authorized visibility domains
        #[arg(long, default_value = "public")]
        domains: String,
    },

    /// Manage sub-commit AI agent checkpoints with human-edit-preserving undo
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointAction,
    },

    /// Export an ACL-filtered Git repository containing only authorized domains
    GitExport {
        /// Target directory for the exported Git repository
        target_dir: PathBuf,
        /// Comma-separated visibility domains to export
        #[arg(long, default_value = "public")]
        domains: String,
    },

    /// Cross-machine overlay sync for local files (`.env`, `.env.local`, configs)
    Fleet {
        #[command(subcommand)]
        action: FleetAction,
    },

    /// Start the GitX HTTP/JSON, optional Tonic gRPC, optional SSH, and ACL-filtered Git Smart HTTP server
    Serve {
        /// HTTP listen address (host:port)
        #[arg(long, default_value = "127.0.0.1:7878")]
        addr: String,
        /// Optional Tonic gRPC listen address (host:port) sharing the same server state
        #[arg(long)]
        grpc_addr: Option<String>,
        /// Optional Git SSH listen address (host:port) sharing the same server state
        #[arg(long)]
        ssh_addr: Option<String>,
        /// Authorized SSH public key binding (`<user>[:teams=a,b][:roles=admin]=<pubkey-or-path>`, repeatable)
        #[arg(long = "ssh-key")]
        ssh_keys: Vec<String>,
        /// Server data directory
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Static bearer token binding (`<token>=<user>[:teams=a,b][:roles=admin]`, repeatable)
        #[arg(long = "token")]
        tokens: Vec<String>,
        /// Shared signing secret for verifying `gitx1h.*` cryptographically signed bearer tokens
        #[arg(long)]
        signing_secret: Option<String>,
        /// Strictly reject unauthenticated X-Gitx-* proxy headers (require valid Bearer tokens)
        #[arg(long)]
        strict_auth: bool,
        /// Optional tiered object_store backend URI (`memory://`, `fs:///path`, `s3://bucket[/prefix]`, `r2://acct/bucket[/prefix]`, `gcs://bucket[/prefix]`)
        #[arg(long)]
        object_store: Option<String>,
        /// Optional PostgreSQL metadata URL (`postgres://user:pass@host/db`)
        #[arg(long)]
        postgres_url: Option<String>,
        /// Webhook URL notified via durable outbox on every atomic land/revert (repeatable)
        #[arg(long = "webhook-url")]
        webhook_urls: Vec<String>,
        /// Shared HMAC-SHA256 secret for verifying incoming GitHub webhooks (`POST /v1/webhooks/github`)
        #[arg(long)]
        github_webhook_secret: Option<String>,
        /// Optional shell/agent conflict-resolver command invoked by the batched merge queue
        #[arg(long)]
        conflict_resolver_cmd: Option<String>,
        /// Optional post-land verification command; non-zero exit triggers O(1) atomic auto-revert
        #[arg(long)]
        post_land_cmd: Option<String>,
    },

    /// Mint cryptographically signed bearer tokens for `gitx serve --signing-secret`
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Bidirectional ACL-filtered Git mirror sync (GitHub / Forgejo / bare Git remotes)
    Mirror {
        #[command(subcommand)]
        action: MirrorAction,
    },

    /// Native GitHub integration (auth, clone, ACL-filtered sync, PRs, stacked PRs, and CI checks)
    #[command(visible_alias = "gh")]
    Github {
        #[command(subcommand)]
        action: GithubAction,
    },

    /// Start the JSON-RPC 2.0 Model Context Protocol (MCP) server over stdin/stdout
    Mcp {
        /// Run a pure zero-disk in-memory AgentRepo (no .gitx directory required)
        #[arg(long)]
        in_memory: bool,
    },

    /// Extract Tree-sitter AST symbols (Rust/TS/TSX/JS) with kind and line ranges
    Symbols {
        /// Path to source file to inspect
        path: PathBuf,
        /// Output extracted symbols as JSON
        #[arg(long)]
        json: bool,
    },

    /// Manage remote gitx-server configurations and run zero-clone remote RPC queries
    Remote {
        #[command(subcommand)]
        action: RemoteAction,
    },

    /// Push local ChangeSet (including encrypted `.env` secrets) to a remote gitx-server (supports direct URL push-to-create)
    Push {
        /// Configured remote name (defaults to 'origin') or direct http(s)://host/owner/repo URL
        remote: Option<String>,
        /// Target bookmark on the remote (defaults to repository default branch)
        #[arg(long)]
        target: Option<String>,
        /// Commit message override for the pushed ChangeSet
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
        /// Authentication token override (e.g. 'alice', 'user=alice;teams=core', or signed 'gitx1h...')
        #[arg(long)]
        token: Option<String>,
        /// Allow pushing a WIP ChangeSet containing unresolved conflicts to a non-trunk branch
        #[arg(long)]
        allow_conflicts: bool,
    },

    /// Pull ACL-filtered ChangeSets and files from a remote gitx-server into the local repo
    Pull {
        /// Configured remote name (defaults to 'origin')
        remote: Option<String>,
        /// Target bookmark to pull from the remote (defaults to repository default branch)
        #[arg(long)]
        target: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },

    /// Interact with a remote gitx-server batched agentic merge queue
    Queue {
        #[command(subcommand)]
        action: QueueAction,
    },
}

#[derive(Subcommand)]
enum StackAction {
    /// Create a named stack from open changes above master
    Create { name: String },
    /// List all stacks
    List,
    /// Restack open stack changes onto latest master (recording conflicts without failing)
    Sync,
}

#[derive(Subcommand)]
enum OpAction {
    /// Show recent entries from the immutable operation log
    Log {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Restore repository state to any historical OpLog entry by ID/prefix/suffix
    Restore {
        /// Operation ID (full ULID or prefix/suffix from `gitx op log`)
        op_id: String,
    },
}

#[derive(Subcommand)]
enum WsAction {
    /// Add a new lock-free workspace off latest trunk (automatically prefers fresh remote head)
    Add {
        name: String,
        /// Target directory for a Copy-on-Write or lazy overlay workspace
        #[arg(long)]
        path: Option<PathBuf>,
        /// Create an in-memory workspace instead of a disk workspace
        #[arg(long, conflicts_with = "lazy")]
        mem: bool,
        /// Create a demand-paged virtualized sparse workspace (O(1) mount, zero base files written)
        #[arg(long, conflicts_with = "mem")]
        lazy: bool,
        /// Base workspace explicitly off `<remote>/<default_branch>` tracking ref
        #[arg(long)]
        from_remote: Option<String>,
        /// Reflink-hydrate shared ignored directories (e.g. `--share node_modules`, repeatable)
        #[arg(long = "share")]
        share: Vec<String>,
    },
    /// List registered workspaces
    List,
    /// Remove a registered workspace
    Rm { name: String },
    /// Mount a workspace onto an OS-level virtualized mountpoint (`vfs://`)
    Mount {
        /// Name of the registered workspace to mount
        name: String,
        /// Target mountpoint directory
        mountpoint: PathBuf,
        /// Virtual mount backend (`fuse` on Linux FUSE3 or `loopback` TCP NFSv3-style server)
        #[arg(long, value_enum, default_value_t = commands::workspace::MountBackend::Fuse)]
        backend: commands::workspace::MountBackend,
    },
    /// Unmount an active OS-level virtualized workspace mountpoint
    Unmount {
        /// Mounted directory path to unmount
        mountpoint: PathBuf,
    },
}

#[derive(Subcommand)]
enum SecretAction {
    /// Encrypt and store a local file inside a `secret:*` domain tree
    Set {
        path: String,
        #[arg(long, default_value = "secret:dev")]
        domain: String,
    },
    /// Decrypt and print a secret file from a `secret:*` domain tree
    Get {
        path: String,
        #[arg(long, default_value = "secret:dev")]
        domain: String,
    },
    /// Generate a new X25519 + Ed25519 recipient keypair and print its PublicKeyBundle JSON
    Keygen { name: String },
    /// Grant a recipient's PublicKeyBundle JSON access to future secret encryptions
    Grant { name: String, pubkey_json: String },
    /// Rotate a secret's DEK to epoch+1, optionally dropping a revoked recipient fingerprint
    Rotate {
        path: String,
        #[arg(long, default_value = "secret:dev")]
        domain: String,
        #[arg(long)]
        drop: Option<String>,
    },
    /// Import an existing OpenSSH Ed25519 private key (`~/.ssh/id_ed25519`) or teammate `.pub` key
    ImportSsh {
        /// Path to local OpenSSH Ed25519 private key (defaults to ~/.ssh/id_ed25519)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Path or inline string of a teammate's `ssh-ed25519` public key to grant access
        #[arg(long = "pub", conflicts_with = "path")]
        pub_key: Option<PathBuf>,
        /// Optional label / recipient name
        #[arg(long)]
        name: Option<String>,
        /// Passphrase for encrypted OpenSSH private keys (or set GITX_SSH_PASSPHRASE)
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Revoke a recipient across ALL secret domains, rotate all DEKs, and print exposure audit
    Revoke {
        /// Recipient name or public-key fingerprint to revoke
        target: String,
    },
    /// Print deterministic exposure audit report for a revoked/target identity
    RotateReport {
        /// Recipient name or public-key fingerprint
        target: String,
    },
}

#[derive(Subcommand)]
enum EmbargoAction {
    /// Create an embargoed security ChangeSet isolated from public projections
    Create {
        advisory: String,
        /// Team or domain allowed to read the embargoed change (repeatable or comma-separated)
        #[arg(long = "allow", required = true)]
        allow: Vec<String>,
        /// Description for the embargoed ChangeSet
        #[arg(short = 'm', long = "message")]
        message: String,
    },
    /// Publish an active embargoed advisory, promoting it to public
    Publish { advisory: String },
}

#[derive(Subcommand)]
enum ContextAction {
    /// Attach a durable prompt/rationale record anchored to a code range
    Add {
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        path: String,
        /// 1-based line range (`start-end` or single line)
        #[arg(long)]
        lines: String,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long, default_value = "public")]
        visibility: String,
    },
}

#[derive(Subcommand)]
enum CheckpointAction {
    /// Save a sub-commit agent checkpoint of the current working tree
    Save {
        #[arg(short = 'm', long = "message")]
        message: String,
        #[arg(long)]
        session: Option<String>,
    },
    /// List checkpoints for the active workspace
    List,
    /// Undo an agent checkpoint while preserving subsequent human edits via 3-way inverse patch
    Undo { checkpoint_id: String },
}

#[derive(Subcommand)]
enum FleetAction {
    /// Export local overlay files to a portable JSON bundle (optionally end-to-end encrypted)
    Export {
        bundle_path: PathBuf,
        /// Comma-separated glob patterns to include
        #[arg(long, default_value = ".env,.env.local")]
        include: String,
        /// Encrypt the exported overlay bundle end-to-end for authorized keyring recipients
        #[arg(long)]
        encrypted: bool,
        /// Source machine identifier recorded in bundle metadata and AEAD AAD
        #[arg(long)]
        machine: Option<String>,
    },
    /// Apply a fleet overlay bundle onto the current directory
    Apply {
        bundle_path: PathBuf,
        /// Decrypt an end-to-end encrypted fleet overlay bundle using the repo's local keypair
        #[arg(long)]
        encrypted: bool,
    },
    /// Live end-to-end encrypted cross-machine sync ("Dropbox for Devs") via `gitx-server`
    Sync {
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Comma-separated glob patterns to include
        #[arg(long, default_value = ".env,.env.local")]
        include: String,
        /// Source machine identifier
        #[arg(long)]
        machine: Option<String>,
        /// Push local encrypted overlay bundle to remote
        #[arg(long)]
        push: bool,
        /// Pull and decrypt remote overlay bundle onto local workspace
        #[arg(long)]
        pull: bool,
        /// Include active anonymous WIP ChangeSet edits inside the encrypted fleet bundle
        #[arg(long)]
        include_wip: bool,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// Mint a signed `gitx1h.*` bearer token using the server's signing secret
    Mint {
        /// Shared signing secret matching `gitx serve --signing-secret`
        #[arg(long)]
        secret: String,
        /// Principal user ID (`sub`)
        #[arg(long)]
        user: String,
        /// Comma-separated teams (e.g. `core,security`)
        #[arg(long)]
        teams: Option<String>,
        /// Comma-separated roles (e.g. `admin`)
        #[arg(long)]
        roles: Option<String>,
        /// Optional expiration TTL in seconds
        #[arg(long)]
        ttl_secs: Option<i64>,
    },
}

#[derive(Subcommand)]
enum MirrorAction {
    /// Push ACL-filtered projection to a Git remote and pull upstream public commits back
    Sync {
        /// Target Git remote URL or bare repository path
        remote: String,
        /// Comma-separated visibility domains to mirror (default: public)
        #[arg(long, default_value = "public")]
        domains: String,
        /// Branch name to mirror (defaults to repository default branch)
        #[arg(long)]
        branch: Option<String>,
    },
}

#[derive(Subcommand)]
enum GithubAction {
    /// Show detected GitHub repo, colocated sync state, tracked GitX PRs, and open PRs
    Status {
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// Git remote name to inspect (default: origin)
        #[arg(long)]
        remote: Option<String>,
        /// GitHub REST API base URL override (or set GITHUB_API_URL)
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub personal access token override (or set GITHUB_TOKEN / GH_TOKEN)
        #[arg(long)]
        token: Option<String>,
    },
    /// Verify or save GitHub authentication and repository connection settings
    Auth {
        /// GitHub personal access token (or set GITHUB_TOKEN / GH_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// Git remote name (default: origin)
        #[arg(long)]
        remote: Option<String>,
        /// GitHub REST API base URL override (e.g. GitHub Enterprise)
        #[arg(long)]
        api_url: Option<String>,
        /// Persist configuration in `.gitx/github.json` (0600 permissions when storing token)
        #[arg(long)]
        save: bool,
    },
    /// Clone a GitHub repository and initialize colocated GitX + Git in one step
    Clone {
        /// GitHub repository (`owner/repo`, HTTPS/SSH URL, or local bare path)
        repo: String,
        /// Optional target directory (defaults to repo name)
        dir: Option<PathBuf>,
        /// Limit how many recent Git commits to import during colocated init
        #[arg(long)]
        depth: Option<usize>,
        /// Explicit GitHub `owner/repo` metadata when cloning from a custom/local URL
        #[arg(long = "github-repo")]
        github_repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token to save for this repo
        #[arg(long)]
        token: Option<String>,
    },
    /// Bidirectional ACL-filtered sync with GitHub (incremental pull + SHA-preserving push)
    Sync {
        /// Git remote name (default: origin)
        #[arg(long)]
        remote: Option<String>,
        /// Branch name to sync (defaults to repository default branch)
        #[arg(long)]
        branch: Option<String>,
        /// Comma-separated visibility domains to project (default: public)
        #[arg(long, default_value = "public")]
        domains: String,
        /// Only push local public commits to GitHub
        #[arg(long, conflicts_with = "pull")]
        push: bool,
        /// Only fetch and incrementally import upstream GitHub commits into GitX
        #[arg(long, conflicts_with = "push")]
        pull: bool,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
    },
    /// Manage GitHub Pull Requests directly from GitX
    Pr {
        #[command(subcommand)]
        action: GithubPrAction,
    },
    /// Submit and update GitX stacked diffs as chained GitHub Pull Requests
    Stack {
        #[command(subcommand)]
        action: GithubStackAction,
    },
}

#[derive(Subcommand)]
enum GithubPrAction {
    /// List GitHub Pull Requests
    List {
        /// Filter by state (`open`, `closed`, `all`)
        #[arg(long, default_value = "open")]
        state: String,
        /// Filter by base branch
        #[arg(long)]
        base: Option<String>,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
    /// View a GitHub Pull Request with reviews, comments, and CI checks
    View {
        /// Pull Request number
        number: u64,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Project public domain, push branch, and open a GitHub Pull Request for `@`
    Create {
        /// Pull Request title (defaults to first line of `@` description)
        #[arg(short = 't', long)]
        title: Option<String>,
        /// Pull Request body (defaults to remaining lines of `@` description)
        #[arg(short = 'b', long)]
        body: Option<String>,
        /// Base branch on GitHub (defaults to repository default branch)
        #[arg(long)]
        base: Option<String>,
        /// Head branch name to push and open PR from (defaults to `gitx/<change-id>`)
        #[arg(long)]
        head: Option<String>,
        /// Open as a draft Pull Request
        #[arg(long)]
        draft: bool,
        /// Do not push branch to Git remote before creating PR
        #[arg(long)]
        no_push: bool,
        /// Attach public `gitx why` context records to the PR description
        #[arg(long)]
        include_why: bool,
        /// Git remote name (default: origin)
        #[arg(long)]
        remote: Option<String>,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Merge a GitHub Pull Request via the GitHub API
    Merge {
        /// Pull Request number
        number: u64,
        /// Merge method (`squash`, `merge`, or `rebase`)
        #[arg(long, default_value = "squash")]
        method: String,
        /// Pull merged commit back into local GitX after merging
        #[arg(long)]
        sync: bool,
        /// Git remote name (default: origin)
        #[arg(long)]
        remote: Option<String>,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Post a comment on a GitHub Pull Request
    Comment {
        /// Pull Request number
        number: u64,
        /// Comment body text
        #[arg(short = 'b', long)]
        body: String,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Inspect GitHub Actions check runs and commit statuses for a PR number, bookmark, or SHA
    Checks {
        /// Pull Request number, GitX bookmark/ChangeId, or Git commit SHA
        target: String,
        /// Output raw JSON
        #[arg(long)]
        json: bool,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum GithubStackAction {
    /// Push each ChangeSet in a GitX stack and create/update chained GitHub Pull Requests
    Submit {
        /// Optional GitX stack name (from `gitx stack create <name>`)
        name: Option<String>,
        /// Override base branch for the bottom of the stack
        #[arg(long)]
        base: Option<String>,
        /// Create new PRs in the stack as drafts
        #[arg(long)]
        draft: bool,
        /// Do not push stack branches to Git remote before opening/updating PRs
        #[arg(long)]
        no_push: bool,
        /// Attach public `gitx why` context records to each PR description
        #[arg(long)]
        include_why: bool,
        /// Git remote name (default: origin)
        #[arg(long)]
        remote: Option<String>,
        /// Override GitHub repository (`owner/repo` or URL)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub REST API base URL override
        #[arg(long)]
        api_url: Option<String>,
        /// GitHub token override
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum RemoteAction {
    /// Register a new remote gitx-server repository in .gitx/remotes.toml
    Add {
        /// Local alias for the remote (e.g. origin)
        name: String,
        /// Remote URL (e.g. http://127.0.0.1:7878/owner/repo or http://127.0.0.1:7878)
        url: String,
        /// Repository owner (optional when embedded in <url>)
        #[arg(long)]
        owner: Option<String>,
        /// Repository name (optional when embedded in <url>)
        #[arg(long)]
        repo: Option<String>,
        /// Default authentication token for this remote
        #[arg(long)]
        token: Option<String>,
    },
    /// List configured remotes
    List,
    /// Show details and tracked heads for a configured remote
    Show {
        /// Remote name
        name: String,
    },
    /// Remove a configured remote
    Rm {
        /// Remote name
        name: String,
    },
    /// Zero-clone server-side grep (works with --url even without a local .gitx repo)
    Grep {
        /// Search query pattern
        pattern: String,
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Revision hash, ChangeId, or bookmark to search
        #[arg(long)]
        rev: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
        /// Case-insensitive matching
        #[arg(short = 'i', long)]
        case_insensitive: bool,
    },
    /// Zero-clone server-side unified diff between two revisions
    Diff {
        /// Source revision hash, ChangeId, or bookmark
        from: String,
        /// Target revision hash, ChangeId, or bookmark
        to: String,
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Zero-clone server-side line-by-line blame for a file path
    Blame {
        /// Repository-relative file path
        path: String,
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Revision hash, ChangeId, or bookmark
        #[arg(long)]
        rev: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Zero-clone server-side ACL-filtered commit history log
    Log {
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Revision hash, ChangeId, or bookmark to start from
        #[arg(long)]
        rev: Option<String>,
        /// Maximum number of commits to show
        #[arg(long)]
        limit: Option<usize>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Query server-side derived data engine cache statistics (/derived/stats)
    Stats {
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Zero-clone server-side Tree-sitter AST symbols query (/symbols)
    Symbols {
        /// Optional repository-relative path filter
        #[arg(long)]
        path: Option<String>,
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Revision hash, ChangeId, or bookmark
        #[arg(long)]
        rev: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Zero-clone server-side 3-way semantic rebase (/rebase)
    Rebase {
        /// Source ChangeSet hash, ChangeId, or bookmark to rebase
        changeset_id: String,
        /// Target revision hash, ChangeId, or bookmark to rebase onto
        #[arg(long)]
        onto: String,
        /// Optional bookmark to advance to the rebased ChangeSet
        #[arg(long)]
        update_bookmark: Option<String>,
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
}

#[derive(Subcommand)]
enum QueueAction {
    /// Upload current ChangeSet lock-free and enqueue it onto the remote merge queue
    Enqueue {
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Target bookmark on the remote (defaults to repository default branch)
        #[arg(long)]
        target: Option<String>,
        /// Commit message override
        #[arg(short = 'm', long = "message")]
        message: Option<String>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// List entries in the remote merge queue
    List {
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Target bookmark on the remote (defaults to 'master')
        #[arg(long)]
        target: Option<String>,
        /// Show only pending entries
        #[arg(long)]
        pending_only: bool,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
    /// Atomically drain pending entries from the remote merge queue
    Drain {
        /// Configured remote name (defaults to 'origin')
        #[arg(long)]
        remote: Option<String>,
        /// Direct remote URL (e.g. http://127.0.0.1:7878/owner/repo)
        #[arg(long)]
        url: Option<String>,
        /// Target bookmark on the remote (defaults to repository default branch or 'master')
        #[arg(long)]
        target: Option<String>,
        /// Maximum number of pending entries to drain in one batch
        #[arg(long)]
        max_batch_size: Option<usize>,
        /// Authentication token override
        #[arg(long)]
        token: Option<String>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init {
            colocate,
            depth,
            name,
            email,
        } => commands::core::cmd_init(colocate, depth, name, email),
        Commands::Status => commands::core::cmd_status(),
        Commands::Diff {
            interdiff,
            from,
            to,
        } => commands::core::cmd_diff(interdiff, from, to),
        Commands::Log { limit, all_domains } => commands::core::cmd_log(limit, all_domains),
        Commands::New {
            message,
            visibility,
            reveal_on_land,
            agent,
        } => commands::core::cmd_new(message, visibility, reveal_on_land, agent),
        Commands::Describe { message } => commands::core::cmd_describe(message),
        Commands::Stack { action } => match action {
            StackAction::Create { name } => commands::stack::cmd_stack_create(name),
            StackAction::List => commands::stack::cmd_stack_list(),
            StackAction::Sync => commands::stack::cmd_stack_sync(),
        },
        Commands::Squash { message } => commands::stack::cmd_squash(message),
        Commands::Split {
            paths,
            hunks,
            patch,
            message,
        } => commands::stack::cmd_split(paths, hunks, patch, message),
        Commands::Rebase { onto } => commands::stack::cmd_rebase(onto),
        Commands::Land { target } => commands::stack::cmd_land(target),
        Commands::Revert { land_seq } => commands::stack::cmd_revert(land_seq),
        Commands::Op { action } => match action {
            OpAction::Log { limit } => commands::stack::cmd_op_log(limit),
            OpAction::Restore { op_id } => commands::stack::cmd_op_restore(op_id),
        },
        Commands::Undo => commands::stack::cmd_undo(),
        Commands::Ws { action } => match action {
            WsAction::Add {
                name,
                path,
                mem,
                lazy,
                from_remote,
                share,
            } => commands::workspace::cmd_ws_add(name, path, mem, lazy, from_remote, share),
            WsAction::List => commands::workspace::cmd_ws_list(),
            WsAction::Rm { name } => commands::workspace::cmd_ws_rm(name),
            WsAction::Mount {
                name,
                mountpoint,
                backend,
            } => commands::workspace::cmd_ws_mount(name, mountpoint, backend),
            WsAction::Unmount { mountpoint } => commands::workspace::cmd_ws_unmount(mountpoint),
        },
        Commands::Secret { action } => match action {
            SecretAction::Set { path, domain } => commands::security::cmd_secret_set(path, domain),
            SecretAction::Get { path, domain } => commands::security::cmd_secret_get(path, domain),
            SecretAction::Keygen { name } => commands::security::cmd_secret_keygen(name),
            SecretAction::Grant { name, pubkey_json } => {
                commands::security::cmd_secret_grant(name, pubkey_json)
            }
            SecretAction::Rotate { path, domain, drop } => {
                commands::security::cmd_secret_rotate(path, domain, drop)
            }
            SecretAction::ImportSsh {
                path,
                pub_key,
                name,
                passphrase,
            } => commands::security::cmd_secret_import_ssh(path, pub_key, name, passphrase),
            SecretAction::Revoke { target } => commands::security::cmd_secret_revoke(target),
            SecretAction::RotateReport { target } => {
                commands::security::cmd_secret_rotate_report(target)
            }
        },
        Commands::Embargo { action } => match action {
            EmbargoAction::Create {
                advisory,
                allow,
                message,
            } => commands::security::cmd_embargo_create(advisory, allow, message),
            EmbargoAction::Publish { advisory } => {
                commands::security::cmd_embargo_publish(advisory)
            }
        },
        Commands::Context { action } => match action {
            ContextAction::Add {
                prompt,
                path,
                lines,
                model,
                harness,
                visibility,
            } => {
                commands::context::cmd_context_add(prompt, path, lines, model, harness, visibility)
            }
        },
        Commands::Why { target, domains } => commands::context::cmd_why(target, domains),
        Commands::Checkpoint { action } => match action {
            CheckpointAction::Save { message, session } => {
                commands::context::cmd_checkpoint_save(message, session)
            }
            CheckpointAction::List => commands::context::cmd_checkpoint_list(),
            CheckpointAction::Undo { checkpoint_id } => {
                commands::context::cmd_checkpoint_undo(checkpoint_id)
            }
        },
        Commands::GitExport {
            target_dir,
            domains,
        } => commands::workspace::cmd_git_export(target_dir, domains),
        Commands::Fleet { action } => match action {
            FleetAction::Export {
                bundle_path,
                include,
                encrypted,
                machine,
            } => commands::workspace::cmd_fleet_export(bundle_path, include, encrypted, machine),
            FleetAction::Apply {
                bundle_path,
                encrypted,
            } => commands::workspace::cmd_fleet_apply(bundle_path, encrypted),
            FleetAction::Sync {
                remote,
                url,
                include,
                machine,
                push,
                pull,
                include_wip,
                token,
            } => commands::workspace::cmd_fleet_sync(
                remote,
                url,
                include,
                machine,
                push,
                pull,
                include_wip,
                token,
            ),
        },
        Commands::Serve {
            addr,
            grpc_addr,
            ssh_addr,
            ssh_keys,
            data_dir,
            tokens,
            signing_secret,
            strict_auth,
            object_store,
            postgres_url,
            webhook_urls,
            github_webhook_secret,
            conflict_resolver_cmd,
            post_land_cmd,
        } => commands::serve::cmd_serve(
            addr,
            grpc_addr,
            ssh_addr,
            ssh_keys,
            data_dir,
            tokens,
            signing_secret,
            strict_auth,
            object_store,
            postgres_url,
            webhook_urls,
            github_webhook_secret,
            conflict_resolver_cmd,
            post_land_cmd,
        ),
        Commands::Token { action } => match action {
            TokenAction::Mint {
                secret,
                user,
                teams,
                roles,
                ttl_secs,
            } => commands::serve::cmd_token_mint(secret, user, teams, roles, ttl_secs),
        },
        Commands::Mirror { action } => match action {
            MirrorAction::Sync {
                remote,
                domains,
                branch,
            } => commands::workspace::cmd_mirror_sync(remote, domains, branch),
        },
        Commands::Github { action } => match action {
            GithubAction::Status {
                repo,
                remote,
                api_url,
                token,
            } => commands::github::cmd_gh_status(commands::github::GitHubConnectionOpts {
                repo,
                remote,
                api_url,
                token,
            }),
            GithubAction::Auth {
                token,
                repo,
                remote,
                api_url,
                save,
            } => commands::github::cmd_gh_auth(
                commands::github::GitHubConnectionOpts {
                    repo,
                    remote,
                    api_url,
                    token,
                },
                save,
            ),
            GithubAction::Clone {
                repo,
                dir,
                depth,
                github_repo,
                api_url,
                token,
            } => commands::github::cmd_gh_clone(
                repo,
                dir,
                depth,
                commands::github::GitHubConnectionOpts {
                    repo: github_repo,
                    remote: None,
                    api_url,
                    token,
                },
            ),
            GithubAction::Sync {
                remote,
                branch,
                domains,
                push,
                pull,
                repo,
            } => commands::github::cmd_gh_sync(
                commands::github::GitHubConnectionOpts {
                    repo,
                    remote,
                    api_url: None,
                    token: None,
                },
                branch,
                domains,
                push,
                pull,
            ),
            GithubAction::Pr { action } => match action {
                GithubPrAction::List {
                    state,
                    base,
                    json,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_pr_list(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote: None,
                        api_url,
                        token,
                    },
                    state,
                    base,
                    json,
                ),
                GithubPrAction::View {
                    number,
                    json,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_pr_view(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote: None,
                        api_url,
                        token,
                    },
                    number,
                    json,
                ),
                GithubPrAction::Create {
                    title,
                    body,
                    base,
                    head,
                    draft,
                    no_push,
                    include_why,
                    remote,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_pr_create(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote,
                        api_url,
                        token,
                    },
                    title,
                    body,
                    base,
                    head,
                    draft,
                    no_push,
                    include_why,
                ),
                GithubPrAction::Merge {
                    number,
                    method,
                    sync,
                    remote,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_pr_merge(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote,
                        api_url,
                        token,
                    },
                    number,
                    method,
                    sync,
                ),
                GithubPrAction::Comment {
                    number,
                    body,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_pr_comment(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote: None,
                        api_url,
                        token,
                    },
                    number,
                    body,
                ),
                GithubPrAction::Checks {
                    target,
                    json,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_pr_checks(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote: None,
                        api_url,
                        token,
                    },
                    target,
                    json,
                ),
            },
            GithubAction::Stack { action } => match action {
                GithubStackAction::Submit {
                    name,
                    base,
                    draft,
                    no_push,
                    include_why,
                    remote,
                    repo,
                    api_url,
                    token,
                } => commands::github::cmd_gh_stack_submit(
                    commands::github::GitHubConnectionOpts {
                        repo,
                        remote,
                        api_url,
                        token,
                    },
                    name,
                    base,
                    draft,
                    no_push,
                    include_why,
                ),
            },
        },
        Commands::Mcp { in_memory } => commands::mcp::cmd_mcp(in_memory),
        Commands::Symbols { path, json } => commands::symbols::cmd_symbols(path, json),
        Commands::Remote { action } => match action {
            RemoteAction::Add {
                name,
                url,
                owner,
                repo,
                token,
            } => commands::remote::cmd_remote_add(name, url, owner, repo, token),
            RemoteAction::List => commands::remote::cmd_remote_list(),
            RemoteAction::Show { name } => commands::remote::cmd_remote_show(name),
            RemoteAction::Rm { name } => commands::remote::cmd_remote_rm(name),
            RemoteAction::Grep {
                pattern,
                remote,
                url,
                rev,
                token,
                case_insensitive,
            } => commands::remote::cmd_remote_grep(
                pattern,
                remote,
                url,
                rev,
                token,
                case_insensitive,
            ),
            RemoteAction::Diff {
                from,
                to,
                remote,
                url,
                token,
            } => commands::remote::cmd_remote_diff(from, to, remote, url, token),
            RemoteAction::Blame {
                path,
                remote,
                url,
                rev,
                token,
            } => commands::remote::cmd_remote_blame(path, remote, url, rev, token),
            RemoteAction::Log {
                remote,
                url,
                rev,
                limit,
                token,
            } => commands::remote::cmd_remote_log(remote, url, rev, limit, token),
            RemoteAction::Stats { remote, url, token } => {
                commands::remote::cmd_remote_stats(remote, url, token)
            }
            RemoteAction::Symbols {
                path,
                remote,
                url,
                rev,
                token,
            } => commands::remote::cmd_remote_symbols(path, remote, url, rev, token),
            RemoteAction::Rebase {
                changeset_id,
                onto,
                update_bookmark,
                remote,
                url,
                token,
            } => commands::remote::cmd_remote_rebase(
                changeset_id,
                onto,
                update_bookmark,
                remote,
                url,
                token,
            ),
        },
        Commands::Push {
            remote,
            target,
            message,
            token,
            allow_conflicts,
        } => commands::remote::cmd_push(remote, target, message, token, allow_conflicts),
        Commands::Pull {
            remote,
            target,
            token,
        } => commands::remote::cmd_pull(remote, target, token),
        Commands::Queue { action } => match action {
            QueueAction::Enqueue {
                remote,
                url,
                target,
                message,
                token,
            } => commands::queue::cmd_queue_enqueue(remote, url, target, message, token),
            QueueAction::List {
                remote,
                url,
                target,
                pending_only,
                token,
            } => commands::queue::cmd_queue_list(remote, url, target, pending_only, token),
            QueueAction::Drain {
                remote,
                url,
                target,
                max_batch_size,
                token,
            } => commands::queue::cmd_queue_drain(remote, url, target, max_batch_size, token),
        },
    }
}
