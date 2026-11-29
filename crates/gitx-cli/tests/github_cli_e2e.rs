use axum::extract::{Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use gitx_git_bridge::{
    CreatePrRequest, GitHubCheckRun, GitHubCheckRunsResponse, GitHubCombinedStatus,
    GitHubCommitStatus, GitHubIssueComment, GitHubPrRef, GitHubPullRequest, GitHubRepository,
    GitHubReview, GitHubUser, MergePrRequest, MergePrResponse, UpdatePrRequest,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn gitx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_gitx")
}

fn run_git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to execute git");
    assert!(
        out.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn gitx_ok_with_env(dir: &Path, args: &[&str], envs: &[(&str, &str)]) -> String {
    let mut cmd = Command::new(gitx_bin());
    cmd.args(args).current_dir(dir).env("GITX_NO_GH_CLI", "1");
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("failed to run gitx");
    assert!(
        out.status.success(),
        "gitx {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[derive(Default)]
struct MockGhServer {
    next_pr: u64,
    prs: BTreeMap<u64, GitHubPullRequest>,
    comments: BTreeMap<u64, Vec<GitHubIssueComment>>,
}

fn spawn_mock_gh_api() -> (String, Arc<Mutex<MockGhServer>>) {
    let state = Arc::new(Mutex::new(MockGhServer {
        next_pr: 1,
        ..Default::default()
    }));
    let state_clone = Arc::clone(&state);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let app = Router::new()
                .route(
                    "/user",
                    get(|| async {
                        Json(GitHubUser {
                            login: "remy".into(),
                            name: Some("Remy".into()),
                            html_url: Some("https://github.com/remy".into()),
                        })
                    }),
                )
                .route(
                    "/repos/{owner}/{repo}",
                    get(|AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                        Json(GitHubRepository {
                            full_name: format!("{owner}/{repo}"),
                            default_branch: "main".into(),
                            private: false,
                            html_url: format!("https://github.com/{owner}/{repo}"),
                            clone_url: format!("https://github.com/{owner}/{repo}.git"),
                            ssh_url: format!("git@github.com:{owner}/{repo}.git"),
                            open_issues_count: 0,
                        })
                    }),
                )
                .route(
                    "/repos/{owner}/{repo}/pulls",
                    get(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         Query(q): Query<HashMap<String, String>>| async move {
                            let guard = st.lock().unwrap();
                            let state_filter = q.get("state").map(String::as_str).unwrap_or("open");
                            let head_filter = q.get("head").map(String::as_str);
                            let list: Vec<GitHubPullRequest> = guard
                                .prs
                                .values()
                                .filter(|p| state_filter == "all" || p.state == state_filter)
                                .filter(|p| {
                                    head_filter.is_none_or(|hf| {
                                        let branch = hf.split_once(':').map(|(_, b)| b).unwrap_or(hf);
                                        p.head.ref_name == branch
                                    })
                                })
                                .cloned()
                                .collect();
                            Json(list)
                        },
                    )
                    .post(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         AxumPath((owner, repo)): AxumPath<(String, String)>,
                         Json(req): Json<CreatePrRequest>| async move {
                            let mut guard = st.lock().unwrap();
                            let num = guard.next_pr;
                            guard.next_pr += 1;
                            let pr = GitHubPullRequest {
                                number: num,
                                state: "open".into(),
                                title: req.title,
                                body: req.body,
                                draft: req.draft,
                                merged: Some(false),
                                mergeable: Some(true),
                                html_url: format!("https://github.com/{owner}/{repo}/pull/{num}"),
                                user: Some(GitHubUser {
                                    login: "remy".into(),
                                    name: None,
                                    html_url: None,
                                }),
                                head: GitHubPrRef {
                                    ref_name: req.head,
                                    sha: format!("{num:040x}"),
                                    label: None,
                                },
                                base: GitHubPrRef {
                                    ref_name: req.base,
                                    sha: "1".repeat(40),
                                    label: None,
                                },
                                commits: Some(1),
                                additions: Some(5),
                                deletions: Some(0),
                                changed_files: Some(1),
                            };
                            guard.prs.insert(num, pr.clone());
                            (StatusCode::CREATED, Json(pr))
                        },
                    ),
                )
                .route(
                    "/repos/{owner}/{repo}/pulls/{number}",
                    get(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         AxumPath((_, _, num)): AxumPath<(String, String, u64)>| async move {
                            let guard = st.lock().unwrap();
                            match guard.prs.get(&num) {
                                Some(pr) => (StatusCode::OK, Json(json!(pr))),
                                None => (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"message": "Not Found"})),
                                ),
                            }
                        },
                    )
                    .patch(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         AxumPath((_, _, num)): AxumPath<(String, String, u64)>,
                         Json(req): Json<UpdatePrRequest>| async move {
                            let mut guard = st.lock().unwrap();
                            let Some(pr) = guard.prs.get_mut(&num) else {
                                return (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"message": "Not Found"})),
                                );
                            };
                            if let Some(t) = req.title {
                                pr.title = t;
                            }
                            if let Some(b) = req.body {
                                pr.body = Some(b);
                            }
                            if let Some(base) = req.base {
                                pr.base.ref_name = base;
                            }
                            if let Some(s) = req.state {
                                pr.state = s;
                            }
                            (StatusCode::OK, Json(json!(pr.clone())))
                        },
                    ),
                )
                .route(
                    "/repos/{owner}/{repo}/pulls/{number}/merge",
                    put(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         AxumPath((_, _, num)): AxumPath<(String, String, u64)>,
                         Json(_req): Json<MergePrRequest>| async move {
                            let mut guard = st.lock().unwrap();
                            let Some(pr) = guard.prs.get_mut(&num) else {
                                return (
                                    StatusCode::NOT_FOUND,
                                    Json(json!({"message": "Not Found"})),
                                );
                            };
                            pr.state = "closed".into();
                            pr.merged = Some(true);
                            (
                                StatusCode::OK,
                                Json(json!(MergePrResponse {
                                    sha: Some(pr.head.sha.clone()),
                                    merged: true,
                                    message: "Pull Request successfully merged".into(),
                                })),
                            )
                        },
                    ),
                )
                .route(
                    "/repos/{owner}/{repo}/pulls/{number}/reviews",
                    get(|| async {
                        Json(vec![GitHubReview {
                            id: 1,
                            user: Some(GitHubUser {
                                login: "alice".into(),
                                name: None,
                                html_url: None,
                            }),
                            state: "APPROVED".into(),
                            body: Some("Looks clean".into()),
                            submitted_at: None,
                        }])
                    }),
                )
                .route(
                    "/repos/{owner}/{repo}/issues/{number}/comments",
                    get(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         AxumPath((_, _, num)): AxumPath<(String, String, u64)>| async move {
                            let guard = st.lock().unwrap();
                            Json(guard.comments.get(&num).cloned().unwrap_or_default())
                        },
                    )
                    .post(
                        |State(st): State<Arc<Mutex<MockGhServer>>>,
                         AxumPath((owner, repo, num)): AxumPath<(String, String, u64)>,
                         Json(v): Json<Value>| async move {
                            let mut guard = st.lock().unwrap();
                            let list = guard.comments.entry(num).or_default();
                            let id = (list.len() as u64) + 1;
                            let c = GitHubIssueComment {
                                id,
                                user: Some(GitHubUser {
                                    login: "remy".into(),
                                    name: None,
                                    html_url: None,
                                }),
                                body: v.get("body").and_then(Value::as_str).unwrap_or("").into(),
                                html_url: Some(format!(
                                    "https://github.com/{owner}/{repo}/pull/{num}#issuecomment-{id}"
                                )),
                                created_at: None,
                            };
                            list.push(c.clone());
                            (StatusCode::CREATED, Json(c))
                        },
                    ),
                )
                .route(
                    "/repos/{owner}/{repo}/commits/{git_ref}/check-runs",
                    get(|| async {
                        Json(GitHubCheckRunsResponse {
                            total_count: 1,
                            check_runs: vec![GitHubCheckRun {
                                id: 99,
                                name: "ci/rust-tests".into(),
                                status: "completed".into(),
                                conclusion: Some("success".into()),
                                html_url: None,
                            }],
                        })
                    }),
                )
                .route(
                    "/repos/{owner}/{repo}/commits/{git_ref}/status",
                    get(|AxumPath((_, _, git_ref)): AxumPath<(String, String, String)>| async move {
                        Json(GitHubCombinedStatus {
                            state: "success".into(),
                            sha: git_ref,
                            total_count: 1,
                            statuses: vec![GitHubCommitStatus {
                                context: "gitx/security".into(),
                                state: "success".into(),
                                description: Some("No secrets leaked".into()),
                                target_url: None,
                            }],
                        })
                    }),
                )
                .with_state(state_clone);

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tx.send(format!("http://{addr}")).unwrap();
            let _ = axum::serve(listener, app).await;
        });
    });

    let url = rx.recv().unwrap();
    (url, state)
}

#[test]
fn e2e_github_clone_sync_pr_with_why_and_stacked_prs_never_leak_secrets() {
    let (api_url, mock_state) = spawn_mock_gh_api();
    let tmp = TempDir::new().unwrap();

    // 1. Set up a bare remote acting as GitHub's Git server + a peer checkout to simulate upstream pushes.
    let remote_bare = tmp.path().join("github-origin.git");
    let peer = tmp.path().join("peer");
    fs::create_dir_all(&remote_bare).unwrap();
    fs::create_dir_all(&peer).unwrap();

    run_git_ok(&remote_bare, &["init", "--bare", "-b", "main"]);
    run_git_ok(&peer, &["init", "-b", "main"]);
    run_git_ok(&peer, &["config", "user.name", "Upstream Dev"]);
    run_git_ok(&peer, &["config", "user.email", "upstream@example.com"]);
    fs::write(peer.join("README.md"), "# Acme App\n").unwrap();
    fs::write(peer.join(".gitignore"), ".env\n").unwrap();
    run_git_ok(&peer, &["add", "README.md", ".gitignore"]);
    run_git_ok(&peer, &["commit", "-m", "Initial commit"]);
    run_git_ok(
        &peer,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git_ok(&peer, &["push", "-u", "origin", "main"]);
    let initial_sha = run_git_ok(&peer, &["rev-parse", "HEAD"]);

    let env_vars = [
        ("GITHUB_API_URL", api_url.as_str()),
        ("GITHUB_TOKEN", "ghp_mock_token"),
    ];

    // 2. `gitx gh clone` clones & initializes colocated GitX + saves GitHub repo metadata.
    let work = tmp.path().join("acme-app");
    let clone_out = gitx_ok_with_env(
        tmp.path(),
        &[
            "gh",
            "clone",
            remote_bare.to_str().unwrap(),
            work.to_str().unwrap(),
            "--github-repo",
            "acme/app",
        ],
        &env_vars,
    );
    assert!(clone_out.contains("Cloned acme/app"));
    assert_eq!(run_git_ok(&work, &["rev-parse", "HEAD"]), initial_sha);

    // 3. `gitx gh auth` verifies token & repo metadata against the mock GitHub API.
    let auth_out = gitx_ok_with_env(&work, &["gh", "auth"], &env_vars);
    assert!(auth_out.contains("authenticated as @remy"));
    assert!(auth_out.contains("acme/app"));

    // 4. Simulate an upstream teammate pushing a new commit to GitHub `main`, then `gitx gh sync --pull`.
    fs::write(
        peer.join("upstream.rs"),
        "pub fn upstream() -> u32 { 42 }\n",
    )
    .unwrap();
    run_git_ok(&peer, &["add", "upstream.rs"]);
    run_git_ok(&peer, &["commit", "-m", "Upstream feature"]);
    run_git_ok(&peer, &["push", "origin", "main"]);
    let upstream_sha = run_git_ok(&peer, &["rev-parse", "HEAD"]);

    let pull_out = gitx_ok_with_env(&work, &["gh", "sync", "--pull"], &env_vars);
    assert!(
        pull_out.contains("imported 1 new commit(s)"),
        "pull_out: {pull_out}"
    );
    assert!(pull_out.contains("fast-forwarded"), "pull_out: {pull_out}");
    assert!(work.join("upstream.rs").is_file());
    assert_eq!(run_git_ok(&work, &["rev-parse", "HEAD"]), upstream_sha);

    // Re-pulling must import 0 commits (incremental, no duplicates).
    let pull_noop = gitx_ok_with_env(&work, &["gh", "sync", "--pull"], &env_vars);
    assert!(pull_noop.contains("imported 0 new commit(s)"));

    // 5. Make a local GitX change WITH a secret `.env` AND both public & private `gitx why` context,
    //    then open a PR via `gitx gh pr create --include-why`.
    fs::write(
        work.join("feature.rs"),
        "pub fn greet() -> &'static str {\n    \"hello github\"\n}\n",
    )
    .unwrap();
    fs::write(work.join(".env"), "STRIPE_KEY=sk_live_never_leak\n").unwrap();
    gitx_ok_with_env(&work, &["describe", "-m", "Add greeting API"], &env_vars);
    gitx_ok_with_env(
        &work,
        &[
            "context",
            "add",
            "--prompt",
            "Public rationale for greet()",
            "--path",
            "feature.rs",
            "--lines",
            "1-3",
            "--visibility",
            "public",
        ],
        &env_vars,
    );
    gitx_ok_with_env(
        &work,
        &[
            "context",
            "add",
            "--prompt",
            "SECRET INTERNAL NOTE DO NOT LEAK",
            "--path",
            "feature.rs",
            "--lines",
            "1-3",
            "--visibility",
            "team:security",
        ],
        &env_vars,
    );

    let pr_create_out = gitx_ok_with_env(
        &work,
        &[
            "gh",
            "pr",
            "create",
            "--head",
            "feat/greet",
            "--include-why",
        ],
        &env_vars,
    );
    assert!(pr_create_out.contains("Created GitHub PR #1: Add greeting API (feat/greet -> main)"));

    // Verify pushed remote branch `feat/greet`:
    // - has `feature.rs`
    // - NEVER leaks `.env`
    // - has exact `upstream_sha` as its parent (fast-forward compatible!)
    let remote_files = run_git_ok(
        &remote_bare,
        &["ls-tree", "-r", "--name-only", "refs/heads/feat/greet"],
    );
    assert!(
        remote_files.contains("feature.rs"),
        "remote files: {remote_files}"
    );
    assert!(
        !remote_files.contains(".env"),
        "SECRET LEAKED TO GITHUB: {remote_files}"
    );
    let remote_parent = run_git_ok(&remote_bare, &["rev-parse", "refs/heads/feat/greet^"]);
    assert_eq!(
        remote_parent, upstream_sha,
        "PR branch parent must match exact GitHub upstream SHA-1"
    );

    // Verify PR #1 body includes public `gitx why` context and NEVER includes private `team:security` context!
    {
        let guard = mock_state.lock().unwrap();
        let pr1 = guard.prs.get(&1).unwrap();
        let body = pr1.body.as_deref().unwrap_or("");
        assert!(
            body.contains("Public rationale for greet()"),
            "body: {body}"
        );
        assert!(
            !body.contains("SECRET INTERNAL NOTE DO NOT LEAK"),
            "PRIVATE CONTEXT LEAKED: {body}"
        );
    }

    // 6. Verify `pr list`, `pr view`, `pr checks`, `pr comment`, and `pr merge`.
    let list_out = gitx_ok_with_env(&work, &["gh", "pr", "list"], &env_vars);
    assert!(list_out.contains("#1 [open] Add greeting API"));

    let comment_out = gitx_ok_with_env(
        &work,
        &["gh", "pr", "comment", "1", "--body", "Ready for review"],
        &env_vars,
    );
    assert!(comment_out.contains("Posted comment #1 on PR #1"));

    let view_out = gitx_ok_with_env(&work, &["gh", "pr", "view", "1"], &env_vars);
    assert!(view_out.contains("PR #1 [open]: Add greeting API"));
    assert!(view_out.contains("APPROVED"));
    assert!(view_out.contains("Ready for review"));
    assert!(view_out.contains("ci/rust-tests"));

    let checks_out = gitx_ok_with_env(&work, &["gh", "pr", "checks", "1"], &env_vars);
    assert!(checks_out.contains("ci/rust-tests"));
    assert!(checks_out.contains("gitx/security"));

    let merge_out = gitx_ok_with_env(
        &work,
        &["gh", "pr", "merge", "1", "--method", "squash"],
        &env_vars,
    );
    assert!(merge_out.contains("Merged PR #1 (merged=true"));

    // 7. Land PR #1 locally & push to `main` via `gitx gh sync --push` (fast-forward, zero secret leak).
    gitx_ok_with_env(&work, &["land"], &env_vars);
    let push_out = gitx_ok_with_env(&work, &["gh", "sync", "--push"], &env_vars);
    assert!(push_out.contains("Pushed 'main' to 'origin'"));
    let main_files = run_git_ok(
        &remote_bare,
        &["ls-tree", "-r", "--name-only", "refs/heads/main"],
    );
    assert!(main_files.contains("feature.rs"));
    assert!(!main_files.contains(".env"));
    assert_eq!(
        run_git_ok(&remote_bare, &["rev-parse", "refs/heads/main^"]),
        upstream_sha
    );

    // 8. Test Stacked PRs (`gitx gh stack submit`)!
    // Create a 2-commit stack on top of `main`.
    gitx_ok_with_env(&work, &["new", "-m", "Stack step 1"], &env_vars);
    fs::write(work.join("step1.rs"), "pub fn step1() {}\n").unwrap();
    gitx_ok_with_env(&work, &["new", "-m", "Stack step 2"], &env_vars);
    fs::write(work.join("step2.rs"), "pub fn step2() {}\n").unwrap();
    gitx_ok_with_env(&work, &["stack", "create", "auth-flow"], &env_vars);

    let stack_out = gitx_ok_with_env(&work, &["gh", "stack", "submit", "auth-flow"], &env_vars);
    assert!(
        stack_out.contains("Submitted GitX stack 'auth-flow' (2 PR(s))"),
        "{stack_out}"
    );

    {
        let guard = mock_state.lock().unwrap();
        let pr2 = guard.prs.get(&2).expect("PR #2 should be created");
        let pr3 = guard.prs.get(&3).expect("PR #3 should be created");
        assert_eq!(pr2.title, "Stack step 1");
        assert_eq!(pr2.base.ref_name, "main");
        assert_eq!(pr3.title, "Stack step 2");
        assert_eq!(
            pr3.base.ref_name, pr2.head.ref_name,
            "second stacked PR must target first PR's branch"
        );
        // Both PRs must contain the GitX Stack navigation table with `◀` on themselves.
        let body2 = pr2.body.as_deref().unwrap_or("");
        let body3 = pr3.body.as_deref().unwrap_or("");
        assert!(body2.contains("### GitX Stack: `auth-flow` (2 PRs)"));
        assert!(body2.contains("1. #2 — Stack step 1") && body2.contains("◀"));
        assert!(body3.contains("### GitX Stack: `auth-flow` (2 PRs)"));
        assert!(body3.contains("2. #3 — Stack step 2") && body3.contains("◀"));
    }

    // Re-running `gitx gh stack submit auth-flow` must update existing PRs #2 & #3 idempotently
    // without creating duplicate PRs #4/#5!
    gitx_ok_with_env(
        &work,
        &["describe", "-m", "Stack step 2 (updated)"],
        &env_vars,
    );
    gitx_ok_with_env(&work, &["gh", "stack", "submit", "auth-flow"], &env_vars);
    {
        let guard = mock_state.lock().unwrap();
        assert_eq!(
            guard.prs.len(),
            3,
            "re-submitting stack must not create duplicate PRs"
        );
        assert_eq!(guard.prs.get(&3).unwrap().title, "Stack step 2 (updated)");
    }

    // 9. `gitx gh status` summarizes repo, tracked PRs, and open PRs.
    let status_out = gitx_ok_with_env(&work, &["gh", "status"], &env_vars);
    assert!(status_out.contains("GitHub Repository: acme/app"));
    assert!(status_out.contains("Tracked GitX PRs (3)"));
    assert!(status_out.contains("[stack:auth-flow]"));
}
