use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use gitx_core::DomainId;
use gitx_git_bridge::{
    CreateCommitStatusRequest, CreatePrRequest, GitHubCheckRun, GitHubCheckRunsResponse,
    GitHubClient, GitHubCombinedStatus, GitHubCommitStatus, GitHubIssueComment, GitHubPrRef,
    GitHubPullRequest, GitHubRepoRef, GitHubRepository, GitHubReview, GitHubUser, MergeMethod,
    MergePrRequest, MergePrResponse, StackPrEntry, UpdatePrRequest,
    import_from_git_repo_incremental, import_from_git_repo_with_depth, render_stack_pr_section,
    sign_github_webhook_payload, upsert_stack_pr_section, verify_github_webhook_signature,
};
use gitx_store::{MemoryStore, ObjectStore};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;

fn run_git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("failed to execute git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn github_repo_ref_parses_all_url_forms_and_detects_git_config() {
    let https = GitHubRepoRef::parse("https://github.com/acme/gitx.git").unwrap();
    assert_eq!(https.host, "github.com");
    assert_eq!(https.owner, "acme");
    assert_eq!(https.repo, "gitx");
    assert_eq!(https.api_base_url(), "https://api.github.com");
    assert_eq!(https.https_clone_url(), "https://github.com/acme/gitx.git");

    let ssh = GitHubRepoRef::parse("git@github.com:acme/gitx.git").unwrap();
    assert_eq!(ssh, https);

    let ssh_scheme = GitHubRepoRef::parse("ssh://git@github.com:22/acme/gitx.git").unwrap();
    assert_eq!(ssh_scheme, https);

    let short = GitHubRepoRef::parse("acme/gitx").unwrap();
    assert_eq!(short, https);

    let ghe = GitHubRepoRef::parse("https://github.corp.example/sec/core.git").unwrap();
    assert_eq!(ghe.host, "github.corp.example");
    assert_eq!(ghe.api_base_url(), "https://github.corp.example/api/v3");

    assert!(GitHubRepoRef::parse("not-a-repo").is_err());
    assert!(GitHubRepoRef::parse("https://github.com/only-owner").is_err());

    let tmp = TempDir::new().unwrap();
    let git_dir = tmp.path().join(".git");
    fs::create_dir_all(&git_dir).unwrap();
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:acme/gitx.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
    )
    .unwrap();
    let detected = GitHubRepoRef::detect_from_git_dir(&git_dir, "origin").unwrap();
    assert_eq!(detected, https);
    assert!(GitHubRepoRef::detect_from_git_dir(&git_dir, "upstream").is_none());
}

#[test]
fn github_webhook_hmac_sha256_signature_verification() {
    // Matches GitHub's official webhook signature test vector:
    // secret = "It's a Secret to Everybody", payload = "Hello, World!"
    let secret = b"It's a Secret to Everybody";
    let payload = b"Hello, World!";
    let expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    let signed = sign_github_webhook_payload(secret, payload);
    assert_eq!(signed, expected);
    assert!(verify_github_webhook_signature(secret, payload, &signed));
    assert!(!verify_github_webhook_signature(
        b"wrong-secret",
        payload,
        &signed
    ));
    assert!(!verify_github_webhook_signature(
        secret,
        b"tampered",
        &signed
    ));
    assert!(!verify_github_webhook_signature(
        secret,
        payload,
        "sha1=deadbeef"
    ));
    assert!(!verify_github_webhook_signature(b"", payload, &signed));
}

#[test]
fn stack_pr_section_upsert_preserves_human_description() {
    let entries = vec![
        StackPrEntry {
            index: 1,
            change_id_short: "aaaa1111".into(),
            pr_number: 101,
            title: "Add core parser".into(),
            branch: "gitx/stack/feat/1-aaaa1111".into(),
            base: "main".into(),
        },
        StackPrEntry {
            index: 2,
            change_id_short: "bbbb2222".into(),
            pr_number: 102,
            title: "Wire CLI".into(),
            branch: "gitx/stack/feat/2-bbbb2222".into(),
            base: "gitx/stack/feat/1-aaaa1111".into(),
        },
    ];

    let sec1 = render_stack_pr_section("feat", &entries, 102);
    let body1 = upsert_stack_pr_section("Human written summary.\n\nDetails here.", &sec1);
    assert!(body1.starts_with("Human written summary."));
    assert!(body1.contains("#101"));
    assert!(body1.contains("#102 — Wire CLI (`gitx/stack/feat/2-bbbb2222` → `gitx/stack/feat/1-aaaa1111`) ◀"));

    // Updating the stack section must replace only the block between markers.
    let sec2 = render_stack_pr_section("feat", &entries, 101);
    let body2 = upsert_stack_pr_section(&body1, &sec2);
    assert!(body2.starts_with("Human written summary."));
    assert_eq!(body2.matches("<!-- gitx:stack:start -->").count(), 1);
    assert!(body2.contains("#101 — Add core parser (`gitx/stack/feat/1-aaaa1111` → `main`) ◀"));
    assert!(!body2.contains("Wire CLI (`gitx/stack/feat/2-bbbb2222` → `gitx/stack/feat/1-aaaa1111`) ◀"));
}

#[test]
fn incremental_git_import_avoids_duplicating_existing_commits_and_preserves_ancestry() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    run_git_ok(&repo_dir, &["init", "-b", "main"]);
    run_git_ok(&repo_dir, &["config", "user.name", "Alice"]);
    run_git_ok(&repo_dir, &["config", "user.email", "alice@example.com"]);

    fs::write(repo_dir.join("a.txt"), "v1\n").unwrap();
    run_git_ok(&repo_dir, &["add", "a.txt"]);
    run_git_ok(&repo_dir, &["commit", "-m", "Commit 1"]);

    fs::write(repo_dir.join("b.txt"), "v1\n").unwrap();
    run_git_ok(&repo_dir, &["add", "b.txt"]);
    run_git_ok(&repo_dir, &["commit", "-m", "Commit 2"]);

    let store = MemoryStore::new();
    let initial = import_from_git_repo_with_depth(&repo_dir, &store, DomainId::public(), None)
        .expect("initial import");
    assert_eq!(initial.imported_commits, 2);
    let head2 = initial.head_changeset.unwrap();
    let mut oid_map = initial.commit_oid_map.clone();
    assert_eq!(oid_map.len(), 2);

    // Re-running incremental import with no new commits must be a no-op!
    let noop = import_from_git_repo_incremental(
        &repo_dir,
        &store,
        DomainId::public(),
        None,
        &oid_map,
    )
    .expect("noop incremental import");
    assert_eq!(noop.imported_commits, 0);
    assert_eq!(noop.head_changeset, Some(head2));
    assert_eq!(store.list_changesets().unwrap().len(), 2);

    // Add a 3rd commit in Git and run incremental import: only Commit 3 is imported,
    // and its parent points directly to the exact existing `head2` ChangeSet!
    fs::write(repo_dir.join("c.txt"), "v1\n").unwrap();
    run_git_ok(&repo_dir, &["add", "c.txt"]);
    run_git_ok(&repo_dir, &["commit", "-m", "Commit 3"]);

    let inc = import_from_git_repo_incremental(
        &repo_dir,
        &store,
        DomainId::public(),
        None,
        &oid_map,
    )
    .expect("incremental import");
    assert_eq!(inc.imported_commits, 1);
    let head3 = inc.head_changeset.unwrap();
    let cs3 = store.get_changeset(head3).unwrap();
    assert_eq!(cs3.description, "Commit 3");
    assert_eq!(cs3.parents, vec![head2]);
    assert_eq!(store.list_changesets().unwrap().len(), 3);

    oid_map.extend(inc.commit_oid_map);
    assert_eq!(oid_map.len(), 3);
}

#[derive(Default)]
struct MockGitHubState {
    next_pr: u64,
    prs: BTreeMap<u64, GitHubPullRequest>,
    comments: BTreeMap<u64, Vec<GitHubIssueComment>>,
    statuses: BTreeMap<String, Vec<GitHubCommitStatus>>,
}

async fn start_mock_github() -> (String, Arc<Mutex<MockGitHubState>>) {
    let state = Arc::new(Mutex::new(MockGitHubState {
        next_pr: 1,
        ..Default::default()
    }));

    let app = Router::new()
        .route(
            "/user",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer test-gh-token" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"message": "Bad credentials"})),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "login": "octocat",
                        "name": "The Octocat",
                        "html_url": "https://github.com/octocat"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(
                |AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                    Json(GitHubRepository {
                        full_name: format!("{owner}/{repo}"),
                        default_branch: "main".to_string(),
                        private: false,
                        html_url: format!("https://github.com/{owner}/{repo}"),
                        clone_url: format!("https://github.com/{owner}/{repo}.git"),
                        ssh_url: format!("git@github.com:{owner}/{repo}.git"),
                        open_issues_count: 1,
                    })
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 Query(q): Query<HashMap<String, String>>| async move {
                    let guard = st.lock().unwrap();
                    let state_filter = q.get("state").map(String::as_str).unwrap_or("open");
                    let list: Vec<GitHubPullRequest> = guard
                        .prs
                        .values()
                        .filter(|p| state_filter == "all" || p.state == state_filter)
                        .cloned()
                        .collect();
                    Json(list)
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(req): Json<CreatePrRequest>| async move {
                    let mut guard = st.lock().unwrap();
                    let num = guard.next_pr;
                    guard.next_pr += 1;
                    let pr = GitHubPullRequest {
                        number: num,
                        state: "open".to_string(),
                        title: req.title,
                        body: req.body,
                        draft: req.draft,
                        merged: Some(false),
                        mergeable: Some(true),
                        html_url: format!("https://github.com/{owner}/{repo}/pull/{num}"),
                        user: Some(GitHubUser {
                            login: "octocat".into(),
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
                            sha: "0".repeat(40),
                            label: None,
                        },
                        commits: Some(1),
                        additions: Some(12),
                        deletions: Some(2),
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
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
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
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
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
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_, _, num)): AxumPath<(String, String, u64)>,
                 Json(req): Json<MergePrRequest>| async move {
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
                            message: format!("Merged via {:?}", req.merge_method),
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{number}/reviews",
            get(|| async {
                Json(vec![GitHubReview {
                    id: 10,
                    user: Some(GitHubUser {
                        login: "reviewer".into(),
                        name: None,
                        html_url: None,
                    }),
                    state: "APPROVED".into(),
                    body: Some("LGTM!".into()),
                    submitted_at: None,
                }])
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/comments",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_, _, num)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    Json(guard.comments.get(&num).cloned().unwrap_or_default())
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((owner, repo, num)): AxumPath<(String, String, u64)>,
                 Json(v): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let list = guard.comments.entry(num).or_default();
                    let id = (list.len() as u64) + 1;
                    let c = GitHubIssueComment {
                        id,
                        user: Some(GitHubUser {
                            login: "octocat".into(),
                            name: None,
                            html_url: None,
                        }),
                        body: v
                            .get("body")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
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
                        id: 500,
                        name: "cargo test".into(),
                        status: "completed".into(),
                        conclusion: Some("success".into()),
                        html_url: Some("https://github.com/acme/gitx/runs/500".into()),
                    }],
                })
            }),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{git_ref}/status",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_, _, git_ref)): AxumPath<(String, String, String)>| async move {
                    let guard = st.lock().unwrap();
                    let statuses = guard.statuses.get(&git_ref).cloned().unwrap_or_default();
                    Json(GitHubCombinedStatus {
                        state: if statuses.is_empty() {
                            "pending".into()
                        } else {
                            "success".into()
                        },
                        sha: git_ref,
                        total_count: statuses.len() as u64,
                        statuses,
                    })
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/statuses/{sha}",
            post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_, _, sha)): AxumPath<(String, String, String)>,
                 Json(req): Json<CreateCommitStatusRequest>| async move {
                    let mut guard = st.lock().unwrap();
                    let status = GitHubCommitStatus {
                        context: req.context,
                        state: req.state,
                        description: req.description,
                        target_url: req.target_url,
                    };
                    guard.statuses.entry(sha).or_default().push(status.clone());
                    (StatusCode::CREATED, Json(status))
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn github_client_full_rest_lifecycle_against_mock_api() {
    let (base_url, _state) = start_mock_github().await;

    let bad_client = GitHubClient::new(&base_url, Some("wrong".into())).unwrap();
    assert!(bad_client.get_authenticated_user().await.is_err());

    let client = GitHubClient::new(&base_url, Some("test-gh-token".into())).unwrap();
    let user = client.get_authenticated_user().await.unwrap();
    assert_eq!(user.login, "octocat");

    let repo = client.get_repo("acme", "gitx").await.unwrap();
    assert_eq!(repo.full_name, "acme/gitx");
    assert_eq!(repo.default_branch, "main");

    let created = client
        .create_pull_request(
            "acme",
            "gitx",
            &CreatePrRequest {
                title: "Add GitHub integration".into(),
                head: "feat/github".into(),
                base: "main".into(),
                body: Some("Initial body".into()),
                draft: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(created.number, 1);

    let updated = client
        .update_pull_request(
            "acme",
            "gitx",
            1,
            &UpdatePrRequest {
                title: Some("Add native GitHub integration".into()),
                body: Some("Updated body".into()),
                base: None,
                state: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.title, "Add native GitHub integration");

    let listed = client
        .list_pull_requests("acme", "gitx", Some("open"), None, None)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);

    let reviews = client.list_pr_reviews("acme", "gitx", 1).await.unwrap();
    assert_eq!(reviews[0].state, "APPROVED");

    let comment = client
        .create_pr_comment("acme", "gitx", 1, "Ship it!")
        .await
        .unwrap();
    assert_eq!(comment.body, "Ship it!");
    let comments = client.list_pr_comments("acme", "gitx", 1).await.unwrap();
    assert_eq!(comments.len(), 1);

    let checks = client
        .list_check_runs("acme", "gitx", &created.head.sha)
        .await
        .unwrap();
    assert_eq!(checks.check_runs[0].conclusion.as_deref(), Some("success"));

    client
        .create_commit_status(
            "acme",
            "gitx",
            &created.head.sha,
            &CreateCommitStatusRequest {
                state: "success".into(),
                context: "gitx/acl-verify".into(),
                description: Some("Zero secret leaks".into()),
                target_url: None,
            },
        )
        .await
        .unwrap();
    let combined = client
        .get_combined_status("acme", "gitx", &created.head.sha)
        .await
        .unwrap();
    assert_eq!(combined.state, "success");
    assert_eq!(combined.statuses[0].context, "gitx/acl-verify");

    let merged = client
        .merge_pull_request(
            "acme",
            "gitx",
            1,
            &MergePrRequest {
                commit_title: None,
                commit_message: None,
                merge_method: MergeMethod::Squash,
            },
        )
        .await
        .unwrap();
    assert!(merged.merged);
}
