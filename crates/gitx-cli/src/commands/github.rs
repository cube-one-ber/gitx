use crate::repo::{Repo, load_json_file, save_json_file, save_secret_json_file};
use anyhow::{Context, Result, anyhow, bail};
use gitx_context::ContextKind;
use gitx_core::{
    Actor, ChangeSet, ChangeSetBuilder, DomainId, DomainTree, EntryKind, ObjectHash, OpKind,
    StackState,
};
use gitx_git_bridge::{
    CreatePrRequest, GitHubClient, GitHubPullRequest, GitHubRepoRef, MergeMethod, MergePrRequest,
    StackPrEntry, UpdatePrRequest, export_to_git_repo_colocated, import_git_ref_incremental,
    read_git_remote_url, render_stack_pr_section, upsert_stack_pr_section,
};
use gitx_store::ObjectStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const GITHUB_CONFIG_FILE: &str = "github.json";
const GITHUB_PRS_FILE: &str = "github-prs.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitHubRepoConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<GitHubRepoRef>,
    #[serde(default = "default_remote_name")]
    pub remote: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

fn default_remote_name() -> String {
    "origin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedPr {
    pub number: u64,
    pub branch: String,
    pub base: String,
    pub html_url: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GitHubPrTracking {
    #[serde(default)]
    pub change_prs: BTreeMap<String, TrackedPr>,
}

#[derive(Debug, Clone, Default)]
pub struct GitHubConnectionOpts {
    pub repo: Option<String>,
    pub remote: Option<String>,
    pub api_url: Option<String>,
    pub token: Option<String>,
}

fn load_github_config(repo: &Repo) -> GitHubRepoConfig {
    let path = repo.gitx_dir.join(GITHUB_CONFIG_FILE);
    if !path.is_file() {
        return GitHubRepoConfig {
            remote: default_remote_name(),
            ..Default::default()
        };
    }
    load_json_file(&path).unwrap_or_else(|_| GitHubRepoConfig {
        remote: default_remote_name(),
        ..Default::default()
    })
}

fn save_github_config(repo: &Repo, cfg: &GitHubRepoConfig) -> Result<()> {
    let path = repo.gitx_dir.join(GITHUB_CONFIG_FILE);
    if cfg.token.is_some() {
        save_secret_json_file(&path, cfg)
    } else {
        save_json_file(&path, cfg)
    }
}

fn load_pr_tracking(repo: &Repo) -> GitHubPrTracking {
    let path = repo.gitx_dir.join(GITHUB_PRS_FILE);
    if !path.is_file() {
        return GitHubPrTracking::default();
    }
    load_json_file(&path).unwrap_or_default()
}

fn save_pr_tracking(repo: &Repo, tracking: &GitHubPrTracking) -> Result<()> {
    save_json_file(&repo.gitx_dir.join(GITHUB_PRS_FILE), tracking)
}

fn resolve_token(explicit: Option<&str>, saved: Option<&str>) -> Option<String> {
    if let Some(tok) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(tok.to_string());
    }
    if let Ok(tok) = env::var("GITHUB_TOKEN")
        && !tok.trim().is_empty()
    {
        return Some(tok.trim().to_string());
    }
    if let Ok(tok) = env::var("GH_TOKEN")
        && !tok.trim().is_empty()
    {
        return Some(tok.trim().to_string());
    }
    if let Some(tok) = saved.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(tok.to_string());
    }
    let disable_gh_cli = env::var("GITX_NO_GH_CLI")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    if !disable_gh_cli
        && let Ok(out) = Command::new("gh").args(["auth", "token"]).output()
        && out.status.success()
    {
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

fn resolve_connection(
    repo: &Repo,
    opts: &GitHubConnectionOpts,
) -> Result<(GitHubRepoRef, String, GitHubClient, String)> {
    let saved = load_github_config(repo);
    let remote_name = opts
        .remote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            if saved.remote.trim().is_empty() {
                default_remote_name()
            } else {
                saved.remote.clone()
            }
        });

    let repo_ref = if let Some(ref raw) = opts.repo {
        GitHubRepoRef::parse(raw)?
    } else if let Some(ref cfg_repo) = saved.repo {
        cfg_repo.clone()
    } else if repo.root.join(".git").is_dir() {
        GitHubRepoRef::detect_from_git_dir(&repo.root.join(".git"), &remote_name).ok_or_else(
            || {
                anyhow!(
                    "could not detect GitHub repository from .git remote '{remote_name}'; \
                     run `gitx gh auth --repo <owner/repo> --save` or pass `--repo <owner/repo>`"
                )
            },
        )?
    } else {
        bail!(
            "no GitHub repository configured; run `gitx gh auth --repo <owner/repo> --save` \
             or pass `--repo <owner/repo>`"
        );
    };

    let api_url = opts
        .api_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            env::var("GITHUB_API_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| saved.api_url.clone())
        .unwrap_or_else(|| repo_ref.api_base_url());

    let token = resolve_token(opts.token.as_deref(), saved.token.as_deref());
    let client = GitHubClient::new(&api_url, token)?;

    Ok((repo_ref, remote_name, client, api_url))
}

fn build_tokio_rt() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to initialize tokio runtime")
}

fn run_git_cmd(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .with_context(|| format!("failed to run `git {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        bail!("git {} failed: {detail}", args.join(" "));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn resolve_git_push_target(repo: &Repo, repo_ref: &GitHubRepoRef, remote_name: &str) -> String {
    let git_dir = repo.root.join(".git");
    if git_dir.is_dir() && read_git_remote_url(&git_dir, remote_name).is_some() {
        return remote_name.to_string();
    }
    repo_ref.https_clone_url()
}

/// Project allowed domains (preserving exact GitHub SHA-1s via `.gitx/git-oid-map.json`)
/// and push the given branches to the Git remote.
fn project_and_push_branches(
    repo: &Repo,
    remote_target: &str,
    branches: &[String],
    domains: &[DomainId],
    force_with_lease: bool,
) -> Result<(usize, usize)> {
    let bookmarks = repo.store.list_bookmarks()?;
    let mut oid_map = repo.load_git_oid_map();
    let git_dir = repo.root.join(".git");
    let use_colocated = repo.config.colocated && git_dir.is_dir();

    if use_colocated {
        let report = export_to_git_repo_colocated(
            repo.store.as_ref(),
            &git_dir,
            domains,
            &bookmarks,
            &oid_map,
        )?;
        if !report.exported_oid_map.is_empty() {
            oid_map.extend(report.exported_oid_map);
            repo.save_git_oid_map(&oid_map)?;
        }

        for branch in branches {
            let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
            if force_with_lease {
                run_git_cmd(
                    &repo.root,
                    &["push", "--force-with-lease", remote_target, &refspec],
                )?;
            } else {
                run_git_cmd(&repo.root, &["push", remote_target, &refspec])?;
            }
        }
        Ok((report.exported_commits, report.omitted_private_files))
    } else {
        let tmp_dir = env::temp_dir().join(format!(
            "gitx-gh-push-{}",
            ulid::Ulid::new().to_string().to_lowercase()
        ));
        fs::create_dir_all(&tmp_dir)?;
        let res = (|| -> Result<(usize, usize)> {
            let report = export_to_git_repo_colocated(
                repo.store.as_ref(),
                &tmp_dir,
                domains,
                &bookmarks,
                &oid_map,
            )?;
            if !report.exported_oid_map.is_empty() {
                oid_map.extend(report.exported_oid_map);
                repo.save_git_oid_map(&oid_map)?;
            }
            for branch in branches {
                let refspec = format!("refs/heads/{branch}:refs/heads/{branch}");
                if force_with_lease {
                    run_git_cmd(
                        &tmp_dir,
                        &["push", "--force-with-lease", remote_target, &refspec],
                    )?;
                } else {
                    run_git_cmd(&tmp_dir, &["push", remote_target, &refspec])?;
                }
            }
            Ok((report.exported_commits, report.omitted_private_files))
        })();
        let _ = fs::remove_dir_all(&tmp_dir);
        res
    }
}

/// Fetch `branch` from `remote_target` and incrementally import any new upstream commits
/// into `repo.store` without duplicating previously imported history.
fn fetch_and_import_branch(
    repo: &Repo,
    remote_target: &str,
    remote_label: &str,
    branch: &str,
    target_domain: DomainId,
) -> Result<(usize, Option<ObjectHash>, String)> {
    let git_dir = repo.root.join(".git");
    let use_colocated = repo.config.colocated && git_dir.is_dir();
    let mut oid_map = repo.load_git_oid_map();

    let (import_report, upstream_ref_name) = if use_colocated {
        let tracking_ref = format!("refs/remotes/{remote_label}/{branch}");
        let refspec = format!("+refs/heads/{branch}:{tracking_ref}");
        run_git_cmd(&repo.root, &["fetch", remote_target, &refspec])?;
        let rep = import_git_ref_incremental(
            &repo.root,
            repo.store.as_ref(),
            target_domain,
            Some(&tracking_ref),
            None,
            &oid_map,
        )?;
        (rep, format!("{remote_label}/{branch}"))
    } else {
        let tmp_dir = env::temp_dir().join(format!(
            "gitx-gh-pull-{}",
            ulid::Ulid::new().to_string().to_lowercase()
        ));
        fs::create_dir_all(&tmp_dir)?;
        let res = (|| -> Result<_> {
            run_git_cmd(&tmp_dir, &["init", "--bare"])?;
            let tracking_ref = format!("refs/heads/{branch}");
            let refspec = format!("+refs/heads/{branch}:{tracking_ref}");
            run_git_cmd(&tmp_dir, &["fetch", remote_target, &refspec])?;
            let rep = import_git_ref_incremental(
                &tmp_dir,
                repo.store.as_ref(),
                target_domain,
                Some(&tracking_ref),
                None,
                &oid_map,
            )?;
            Ok((rep, format!("{remote_label}/{branch}")))
        })();
        let _ = fs::remove_dir_all(&tmp_dir);
        res?
    };

    if !import_report.commit_oid_map.is_empty() {
        oid_map.extend(import_report.commit_oid_map.clone());
        repo.save_git_oid_map(&oid_map)?;
    }

    let Some(upstream_head) = import_report.head_changeset else {
        return Ok((0, None, "empty upstream branch".to_string()));
    };

    // Always record remote tracking bookmark (`origin/<branch>`).
    repo.store.set_bookmark(&upstream_ref_name, upstream_head)?;

    let local_head = repo.store.get_bookmark(branch)?;
    let status_note = match local_head {
        None => {
            repo.store.set_bookmark(branch, upstream_head)?;
            "initialized bookmark from upstream".to_string()
        }
        Some(local_id) if local_id == upstream_head => "already up to date".to_string(),
        Some(local_id) if repo.is_ancestor(local_id, upstream_head)? => {
            repo.store.set_bookmark(branch, upstream_head)?;
            advance_clean_working_copy_if_based_on(repo, local_id, upstream_head)?;
            "fast-forwarded".to_string()
        }
        Some(local_id) if repo.is_ancestor(upstream_head, local_id)? => {
            "local bookmark is ahead of upstream".to_string()
        }
        Some(local_id) => {
            // Diverged: attempt 3-way semantic merge (AST + JSON/TOML + line).
            let local_cs = repo.store.get_changeset(local_id)?;
            let upstream_cs = repo.store.get_changeset(upstream_head)?;
            let base_cs = match repo.find_common_ancestor(local_id, upstream_head)? {
                Some(base_id) => Some(repo.store.get_changeset(base_id)?),
                None => None,
            };
            let (merged_trees, conflicts) =
                repo.merge_changeset_trees(base_cs.as_ref(), &local_cs, &upstream_cs)?;
            if conflicts.is_empty() {
                let merged_cs = ChangeSetBuilder::new(repo.config.author.clone())
                    .parents(vec![local_id, upstream_head])
                    .public_parents(vec![
                        local_cs.public_projection_hash,
                        upstream_cs.public_projection_hash,
                    ])
                    .domain_trees(merged_trees)
                    .visibility(local_cs.visibility.clone())
                    .description(format!("Merge {upstream_ref_name} into {branch}"))
                    .build();
                repo.store.put_changeset(&merged_cs)?;
                repo.store.set_bookmark(branch, merged_cs.id)?;
                advance_clean_working_copy_if_based_on(repo, local_id, merged_cs.id)?;
                "merged cleanly".to_string()
            } else {
                format!(
                    "diverged with conflict(s) in [{}]; upstream saved at bookmark '{upstream_ref_name}' (run `gitx rebase --onto {upstream_ref_name}`)",
                    conflicts.join(", ")
                )
            }
        }
    };

    if use_colocated {
        // Keep `.git/refs/heads/<branch>` aligned with the imported/merged bookmark (preserving exact SHAs).
        repo.sync_colocated_git_if_enabled();
    }

    repo.append_op(
        OpKind::Snapshot {
            workspace: repo.config.active_workspace.clone(),
        },
        format!("GitHub pull {remote_label}/{branch} ({status_note})"),
    )?;

    Ok((
        import_report.imported_commits,
        Some(upstream_head),
        status_note,
    ))
}

/// If `@` sits directly on `old_head` with no uncommitted user changes (ignoring auto-generated
/// `.gitxacl` and local `secret:*` domains), advance `@` onto `new_head` and materialize the
/// updated tree into the working directory while preserving `.gitxacl` and local secrets.
fn advance_clean_working_copy_if_based_on(
    repo: &Repo,
    old_head: ObjectHash,
    new_head: ObjectHash,
) -> Result<()> {
    let cur = repo.current_changeset()?;
    if cur.parents.as_slice() != [old_head] || !cur.description.is_empty() {
        return Ok(());
    }
    let old_cs = repo.store.get_changeset(old_head)?;
    if !working_copy_matches_ignoring_acl_and_secrets(repo, &cur, &old_cs)? {
        return Ok(());
    }

    let new_cs = repo.store.get_changeset(new_head)?;
    let mut next_trees = new_cs.domain_trees.clone();
    // Preserve any local `secret:*` domain trees across upstream public pulls.
    for (domain, &tree_hash) in &cur.domain_trees {
        if domain.is_secret() && !next_trees.contains_key(domain) {
            next_trees.insert(domain.clone(), tree_hash);
        }
    }

    let next_working = ChangeSetBuilder::new(repo.config.author.clone())
        .parents(vec![new_cs.id])
        .public_parents(vec![new_cs.public_projection_hash])
        .domain_trees(next_trees)
        .visibility(cur.visibility.clone())
        .description("")
        .build();
    repo.store.put_changeset(&next_working)?;
    repo.update_active_workspace_head(&next_working)?;

    // Materialize non-secret files while preserving `.gitxacl` and local secret paths on disk.
    let mut combined = DomainTree::new(DomainId::public());
    let mut preserve_paths = std::collections::BTreeSet::new();
    preserve_paths.insert(".gitxacl".to_string());
    for (domain, &tree_hash) in &next_working.domain_trees {
        let tree = repo.store.get_tree(tree_hash)?;
        for (path, kind) in tree.entries {
            if domain.is_secret() || matches!(kind, EntryKind::EncryptedSecret { .. }) {
                preserve_paths.insert(path);
            } else {
                combined.insert(path, kind);
            }
        }
    }
    repo.materialize_domain_tree(&combined, &preserve_paths)?;
    Ok(())
}

fn working_copy_matches_ignoring_acl_and_secrets(
    repo: &Repo,
    cur: &ChangeSet,
    base: &ChangeSet,
) -> Result<bool> {
    let mut domains = std::collections::BTreeSet::new();
    for d in cur.domain_trees.keys().chain(base.domain_trees.keys()) {
        if !d.is_secret() {
            domains.insert(d.clone());
        }
    }
    for domain in domains {
        let mut cur_entries = repo.get_domain_tree_or_empty(Some(cur), &domain)?.entries;
        let mut base_entries = repo.get_domain_tree_or_empty(Some(base), &domain)?.entries;
        cur_entries.remove(".gitxacl");
        base_entries.remove(".gitxacl");
        if cur_entries != base_entries {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Public CLI Commands (`gitx gh ...` / `gitx github ...`)
// ---------------------------------------------------------------------------

pub fn cmd_gh_auth(opts: GitHubConnectionOpts, save: bool) -> Result<()> {
    let repo_opt = Repo::open(&env::current_dir()?).ok();

    let (repo_ref, api_url, token) = if let Some(ref repo) = repo_opt {
        let saved = load_github_config(repo);
        let remote_name = opts.remote.clone().unwrap_or_else(|| saved.remote.clone());
        let repo_ref = if let Some(ref raw) = opts.repo {
            Some(GitHubRepoRef::parse(raw)?)
        } else if let Some(ref r) = saved.repo {
            Some(r.clone())
        } else if repo.root.join(".git").is_dir() {
            GitHubRepoRef::detect_from_git_dir(&repo.root.join(".git"), &remote_name)
        } else {
            None
        };
        let api_url = opts
            .api_url
            .clone()
            .or_else(|| {
                env::var("GITHUB_API_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| saved.api_url.clone())
            .or_else(|| repo_ref.as_ref().map(GitHubRepoRef::api_base_url))
            .unwrap_or_else(|| gitx_git_bridge::DEFAULT_GITHUB_API_URL.to_string());
        let token = resolve_token(opts.token.as_deref(), saved.token.as_deref());

        if save {
            let updated = GitHubRepoConfig {
                repo: repo_ref.clone(),
                remote: remote_name,
                api_url: Some(api_url.clone()),
                token: opts.token.clone().or(saved.token).or_else(|| token.clone()),
            };
            save_github_config(repo, &updated)?;
            println!(
                "Saved GitHub configuration in {}",
                repo.gitx_dir.join(GITHUB_CONFIG_FILE).display()
            );
        }
        (repo_ref, api_url, token)
    } else {
        let repo_ref = match opts.repo {
            Some(ref raw) => Some(GitHubRepoRef::parse(raw)?),
            None => None,
        };
        let api_url = opts
            .api_url
            .clone()
            .or_else(|| {
                env::var("GITHUB_API_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| repo_ref.as_ref().map(GitHubRepoRef::api_base_url))
            .unwrap_or_else(|| gitx_git_bridge::DEFAULT_GITHUB_API_URL.to_string());
        let token = resolve_token(opts.token.as_deref(), None);
        if save {
            bail!("--save requires running inside an initialized GitX repository");
        }
        (repo_ref, api_url, token)
    };

    let client = GitHubClient::new(&api_url, token.clone())?;
    println!("GitHub API: {}", client.api_base_url());
    if let Some(ref r) = repo_ref {
        println!("Repository: {} ({})", r.full_name(), r.web_url());
    }

    if !client.has_token() {
        println!("Auth:       unauthenticated (set GITHUB_TOKEN, GH_TOKEN, or pass --token)");
        return Ok(());
    }

    let rt = build_tokio_rt()?;
    let user = rt.block_on(client.get_authenticated_user())?;
    let name_suffix = user
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|n| format!(" ({n})"))
        .unwrap_or_default();
    println!(
        "Auth:       authenticated as @{}{}",
        user.login, name_suffix
    );

    if let Some(ref r) = repo_ref
        && let Ok(gh_repo) = rt.block_on(client.get_repo(&r.owner, &r.repo))
    {
        println!(
            "Remote:     {} (default_branch={}, private={})",
            gh_repo.full_name, gh_repo.default_branch, gh_repo.private
        );
    }

    Ok(())
}

pub fn cmd_gh_status(opts: GitHubConnectionOpts) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let (repo_ref, remote_name, client, api_url) = resolve_connection(&repo, &opts)?;
    let tracking = load_pr_tracking(&repo);

    println!("GitHub Repository: {}", repo_ref.full_name());
    println!("Web URL:           {}", repo_ref.web_url());
    println!("API URL:           {api_url}");
    println!("Git Remote:        {remote_name}");
    println!("Default Branch:    {}", repo.config.default_branch);
    println!("Colocated .git:    {}", repo.config.colocated);
    println!(
        "Authentication:    {}",
        if client.has_token() {
            "token configured"
        } else {
            "none (public read-only)"
        }
    );

    if let Some(bm_hash) = repo.store.get_bookmark(&repo.config.default_branch)? {
        let oid_map = repo.load_git_oid_map();
        let git_sha = oid_map
            .get(&bm_hash)
            .map(|o| o.to_hex())
            .unwrap_or_else(|| "(not yet projected)".to_string());
        println!(
            "Local {} head: {} (git SHA: {})",
            repo.config.default_branch,
            bm_hash.short(),
            git_sha
        );
    }

    if !tracking.change_prs.is_empty() {
        println!("\nTracked GitX PRs ({}):", tracking.change_prs.len());
        for (cid, pr) in &tracking.change_prs {
            let short_cid = &cid[..cid.len().min(8)];
            let stack_tag = pr
                .stack_name
                .as_deref()
                .map(|s| format!(" [stack:{s}]"))
                .unwrap_or_default();
            println!(
                "  #{} {} ({} -> {}){stack_tag} [change:{short_cid}] {}",
                pr.number, pr.title, pr.branch, pr.base, pr.html_url
            );
        }
    }

    let rt = build_tokio_rt()?;
    match rt.block_on(client.list_pull_requests(
        &repo_ref.owner,
        &repo_ref.repo,
        Some("open"),
        None,
        None,
    )) {
        Ok(prs) => {
            println!("\nOpen GitHub PRs ({}):", prs.len());
            for pr in prs.iter().take(10) {
                let draft = if pr.draft { " [DRAFT]" } else { "" };
                println!(
                    "  #{}{} {} ({} -> {}) {}",
                    pr.number, draft, pr.title, pr.head.ref_name, pr.base.ref_name, pr.html_url
                );
            }
        }
        Err(e) => {
            println!("\nOpen GitHub PRs: unavailable ({e})");
        }
    }

    Ok(())
}

pub fn cmd_gh_clone(
    repo_spec: String,
    target_dir: Option<PathBuf>,
    depth: Option<usize>,
    opts: GitHubConnectionOpts,
) -> Result<()> {
    // Support both GitHub repo specs (`owner/repo`, `https://github.com/owner/repo`) and
    // local/custom Git URLs paired with `--repo owner/repo` (great for testing & mirrors).
    let (clone_url, repo_ref) =
        if Path::new(&repo_spec).exists() || repo_spec.starts_with("file://") {
            let gh_ref = match opts.repo {
                Some(ref r) => GitHubRepoRef::parse(r)?,
                None => {
                    let inferred = Path::new(&repo_spec)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("repo");
                    GitHubRepoRef::new(gitx_git_bridge::DEFAULT_GITHUB_HOST, "local", inferred)?
                }
            };
            (repo_spec.clone(), gh_ref)
        } else {
            let gh_ref = GitHubRepoRef::parse(&repo_spec)?;
            let url = if repo_spec.contains("://") || repo_spec.contains(':') {
                repo_spec.clone()
            } else {
                gh_ref.https_clone_url()
            };
            (url, gh_ref)
        };

    let dest = target_dir.unwrap_or_else(|| PathBuf::from(&repo_ref.repo));
    if dest.exists() {
        bail!("destination directory '{}' already exists", dest.display());
    }

    let mut clone_cmd = Command::new("git");
    clone_cmd.arg("clone");
    if let Some(d) = depth {
        clone_cmd.args(["--depth", &d.max(1).to_string()]);
    }
    clone_cmd.arg(&clone_url).arg(&dest);
    let out = clone_cmd
        .output()
        .context("failed to execute `git clone`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git clone failed: {}", stderr.trim());
    }

    let summary = Repo::init(&dest, true, depth, None, None)?;
    let repo = Repo::open(&dest)?;

    let cfg = GitHubRepoConfig {
        repo: Some(repo_ref.clone()),
        remote: default_remote_name(),
        api_url: opts.api_url.clone(),
        token: opts.token.clone(),
    };
    save_github_config(&repo, &cfg)?;

    println!(
        "Cloned {} into {} (colocated GitX + Git)",
        repo_ref.full_name(),
        summary.root.display()
    );
    println!("  branch:   {}", repo.config.default_branch);
    println!(
        "  imported: {} commit(s)",
        summary.imported_commits.unwrap_or(0)
    );
    println!("  head:     {}", summary.master_hash.short());
    Ok(())
}

pub fn cmd_gh_sync(
    opts: GitHubConnectionOpts,
    branch: Option<String>,
    domains: String,
    push_only: bool,
    pull_only: bool,
) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let _snap = repo.snapshot_working_copy()?;

    let allowed_domains: Vec<DomainId> = domains
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(DomainId::new)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if allowed_domains.is_empty() {
        bail!("--domains must include at least one visibility domain (e.g. 'public')");
    }

    let branch = branch.unwrap_or_else(|| repo.config.default_branch.clone());
    let saved = load_github_config(&repo);
    let remote_name = opts
        .remote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| saved.remote.clone());

    let remote_target = if repo.root.join(".git").is_dir()
        && read_git_remote_url(&repo.root.join(".git"), &remote_name).is_some()
    {
        remote_name.clone()
    } else if let Ok((repo_ref, rname, _, _)) = resolve_connection(&repo, &opts) {
        resolve_git_push_target(&repo, &repo_ref, &rname)
    } else {
        remote_name.clone()
    };

    let do_pull = pull_only || !push_only;
    let do_push = push_only || !pull_only;

    if do_pull {
        let (imported, head_opt, note) = fetch_and_import_branch(
            &repo,
            &remote_target,
            &remote_name,
            &branch,
            allowed_domains[0].clone(),
        )?;
        println!(
            "Pulled from '{remote_name}' ({branch}): imported {imported} new commit(s), {note}{}",
            head_opt
                .map(|h| format!(" [upstream {}]", h.short()))
                .unwrap_or_default()
        );
    }

    if do_push {
        if repo.store.get_bookmark(&branch)?.is_none() {
            bail!(
                "local bookmark '{branch}' does not exist; land changes first or pull from remote"
            );
        }
        let (exported, omitted) = project_and_push_branches(
            &repo,
            &remote_target,
            std::slice::from_ref(&branch),
            &allowed_domains,
            false,
        )?;
        println!(
            "Pushed '{branch}' to '{remote_name}': {exported} new Git commit(s) projected, {omitted} private/secret file(s) omitted"
        );
    }

    Ok(())
}

pub fn cmd_gh_pr_list(
    opts: GitHubConnectionOpts,
    state: String,
    base: Option<String>,
    json_output: bool,
) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let (repo_ref, _, client, _) = resolve_connection(&repo, &opts)?;
    let rt = build_tokio_rt()?;
    let prs = rt.block_on(client.list_pull_requests(
        &repo_ref.owner,
        &repo_ref.repo,
        Some(&state),
        base.as_deref(),
        None,
    ))?;

    if json_output {
        println!("{}", serde_json::to_string_pretty(&prs)?);
        return Ok(());
    }

    if prs.is_empty() {
        println!(
            "No {state} pull requests found in {}.",
            repo_ref.full_name()
        );
        return Ok(());
    }

    println!(
        "Pull requests in {} ({}, {} total):",
        repo_ref.full_name(),
        state,
        prs.len()
    );
    for pr in prs {
        let badge = if pr.draft {
            "DRAFT"
        } else if pr.merged.unwrap_or(false) {
            "MERGED"
        } else {
            pr.state.as_str()
        };
        let author = pr
            .user
            .as_ref()
            .map(|u| format!("@{}", u.login))
            .unwrap_or_else(|| "unknown".to_string());
        println!(
            "  #{} [{}] {} ({} -> {}) by {} — {}",
            pr.number, badge, pr.title, pr.head.ref_name, pr.base.ref_name, author, pr.html_url
        );
    }
    Ok(())
}

pub fn cmd_gh_pr_view(opts: GitHubConnectionOpts, number: u64, json_output: bool) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let (repo_ref, _, client, _) = resolve_connection(&repo, &opts)?;
    let rt = build_tokio_rt()?;

    let pr = rt.block_on(client.get_pull_request(&repo_ref.owner, &repo_ref.repo, number))?;
    let reviews = rt
        .block_on(client.list_pr_reviews(&repo_ref.owner, &repo_ref.repo, number))
        .unwrap_or_default();
    let comments = rt
        .block_on(client.list_pr_comments(&repo_ref.owner, &repo_ref.repo, number))
        .unwrap_or_default();
    let checks = if !pr.head.sha.is_empty() {
        rt.block_on(client.list_check_runs(&repo_ref.owner, &repo_ref.repo, &pr.head.sha))
            .ok()
    } else {
        None
    };

    if json_output {
        let out = serde_json::json!({
            "pull_request": pr,
            "reviews": reviews,
            "comments": comments,
            "checks": checks,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    let badge = if pr.draft {
        "DRAFT"
    } else if pr.merged.unwrap_or(false) {
        "MERGED"
    } else {
        pr.state.as_str()
    };
    println!("PR #{} [{}]: {}", pr.number, badge, pr.title);
    println!("URL:      {}", pr.html_url);
    println!(
        "Branches: {} -> {} (head SHA: {})",
        pr.head.ref_name,
        pr.base.ref_name,
        if pr.head.sha.is_empty() {
            "unknown"
        } else {
            &pr.head.sha
        }
    );
    if let Some(ref user) = pr.user {
        println!("Author:   @{}", user.login);
    }
    if let (Some(add), Some(del), Some(files)) = (pr.additions, pr.deletions, pr.changed_files) {
        println!("Diff:     +{add} -{del} across {files} file(s)");
    }

    if let Some(ref body) = pr.body
        && !body.trim().is_empty()
    {
        println!("\n{body}");
    }

    if let Some(ref chk) = checks
        && !chk.check_runs.is_empty()
    {
        println!("\nChecks ({}):", chk.check_runs.len());
        for run in &chk.check_runs {
            let state = run.conclusion.as_deref().unwrap_or(run.status.as_str());
            println!("  - [{}] {}", state, run.name);
        }
    }

    if !reviews.is_empty() {
        println!("\nReviews ({}):", reviews.len());
        for rev in &reviews {
            let who = rev
                .user
                .as_ref()
                .map(|u| u.login.as_str())
                .unwrap_or("unknown");
            let body = rev.body.as_deref().unwrap_or("").trim();
            if body.is_empty() {
                println!("  - @{who}: {}", rev.state);
            } else {
                println!("  - @{who}: {} — {body}", rev.state);
            }
        }
    }

    if !comments.is_empty() {
        println!("\nComments ({}):", comments.len());
        for c in &comments {
            let who = c
                .user
                .as_ref()
                .map(|u| u.login.as_str())
                .unwrap_or("unknown");
            println!("  - @{who}: {}", c.body.trim());
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_gh_pr_create(
    opts: GitHubConnectionOpts,
    title: Option<String>,
    body: Option<String>,
    base: Option<String>,
    head: Option<String>,
    draft: bool,
    no_push: bool,
    include_why: bool,
) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let snap = repo.snapshot_working_copy()?;
    let cs = snap.changeset;

    if cs.has_conflicts {
        bail!(
            "cannot open a GitHub PR for ChangeSet {} while unresolved conflicts remain",
            cs.change_id.short()
        );
    }

    let (repo_ref, remote_name, client, _) = resolve_connection(&repo, &opts)?;
    let base_branch = base.unwrap_or_else(|| repo.config.default_branch.clone());
    let head_branch = head.unwrap_or_else(|| format!("gitx/{}", cs.change_id.short()));

    if head_branch == base_branch {
        bail!(
            "PR head branch '{head_branch}' cannot be the same as base branch '{base_branch}'; \
             pass `--head <feature-branch>`"
        );
    }

    let (default_title, default_body) = split_title_and_body(&cs);
    let pr_title = title.unwrap_or(default_title);
    let mut pr_body = body.unwrap_or(default_body);

    // Enrich PR body with GitX agent provenance and (when requested) public `gitx why` records.
    // Strictly filters to `DomainId::public()` so private context never leaks to GitHub.
    let footer = build_gitx_pr_footer(&repo, &cs, include_why)?;
    if !footer.is_empty() {
        if !pr_body.trim().is_empty() {
            pr_body.push_str("\n\n");
        }
        pr_body.push_str(&footer);
    }

    // Bind local bookmark to this ChangeSet and project + push public domain only.
    repo.store.set_bookmark(&head_branch, cs.id)?;
    if !no_push {
        let remote_target = resolve_git_push_target(&repo, &repo_ref, &remote_name);
        let (_, omitted) = project_and_push_branches(
            &repo,
            &remote_target,
            std::slice::from_ref(&head_branch),
            &[DomainId::public()],
            true,
        )?;
        if omitted > 0 {
            println!("  omitted {omitted} private/secret file(s) from public GitHub push");
        }
    }

    let req = CreatePrRequest {
        title: pr_title.clone(),
        head: head_branch.clone(),
        base: base_branch.clone(),
        body: if pr_body.trim().is_empty() {
            None
        } else {
            Some(pr_body)
        },
        draft,
    };

    let rt = build_tokio_rt()?;
    let pr = rt.block_on(client.create_pull_request(&repo_ref.owner, &repo_ref.repo, &req))?;

    let mut tracking = load_pr_tracking(&repo);
    tracking.change_prs.insert(
        cs.change_id.to_string(),
        TrackedPr {
            number: pr.number,
            branch: head_branch.clone(),
            base: base_branch.clone(),
            html_url: pr.html_url.clone(),
            title: pr.title.clone(),
            stack_name: None,
        },
    );
    save_pr_tracking(&repo, &tracking)?;

    println!(
        "Created GitHub PR #{}: {} ({} -> {})",
        pr.number, pr.title, pr.head.ref_name, pr.base.ref_name
    );
    println!("  URL: {}", pr.html_url);
    Ok(())
}

pub fn cmd_gh_pr_merge(
    opts: GitHubConnectionOpts,
    number: u64,
    method: String,
    sync: bool,
) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let (repo_ref, remote_name, client, _) = resolve_connection(&repo, &opts)?;

    let merge_method = match method.trim().to_ascii_lowercase().as_str() {
        "merge" => MergeMethod::Merge,
        "squash" => MergeMethod::Squash,
        "rebase" => MergeMethod::Rebase,
        other => bail!("unsupported merge method '{other}' (expected merge, squash, or rebase)"),
    };

    let rt = build_tokio_rt()?;
    let res = rt.block_on(client.merge_pull_request(
        &repo_ref.owner,
        &repo_ref.repo,
        number,
        &MergePrRequest {
            commit_title: None,
            commit_message: None,
            merge_method,
        },
    ))?;

    println!(
        "Merged PR #{} (merged={}, sha={}): {}",
        number,
        res.merged,
        res.sha.as_deref().unwrap_or("unknown"),
        res.message
    );

    if sync {
        let remote_target = resolve_git_push_target(&repo, &repo_ref, &remote_name);
        let default_branch = repo.config.default_branch.clone();
        let (imported, _, note) = fetch_and_import_branch(
            &repo,
            &remote_target,
            &remote_name,
            &default_branch,
            DomainId::public(),
        )?;
        println!("Synced local '{default_branch}': imported {imported} commit(s), {note}");
    }

    Ok(())
}

pub fn cmd_gh_pr_comment(opts: GitHubConnectionOpts, number: u64, body: String) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let (repo_ref, _, client, _) = resolve_connection(&repo, &opts)?;
    let rt = build_tokio_rt()?;
    let comment =
        rt.block_on(client.create_pr_comment(&repo_ref.owner, &repo_ref.repo, number, &body))?;
    println!(
        "Posted comment #{} on PR #{}{}",
        comment.id,
        number,
        comment
            .html_url
            .as_deref()
            .map(|u| format!(" ({u})"))
            .unwrap_or_default()
    );
    Ok(())
}

pub fn cmd_gh_pr_checks(
    opts: GitHubConnectionOpts,
    target: String,
    json_output: bool,
) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let (repo_ref, _, client, _) = resolve_connection(&repo, &opts)?;
    let rt = build_tokio_rt()?;

    let git_ref = if let Ok(pr_num) = target.parse::<u64>() {
        let pr = rt.block_on(client.get_pull_request(&repo_ref.owner, &repo_ref.repo, pr_num))?;
        if !pr.head.sha.is_empty() {
            pr.head.sha
        } else {
            pr.head.ref_name
        }
    } else if let Ok(cs) = repo.resolve_changeset(&target) {
        let oid_map = repo.load_git_oid_map();
        oid_map
            .get(&cs.id)
            .map(|o| o.to_hex())
            .unwrap_or(target.clone())
    } else {
        target.clone()
    };

    let check_runs = rt
        .block_on(client.list_check_runs(&repo_ref.owner, &repo_ref.repo, &git_ref))
        .ok();
    let combined_status = rt
        .block_on(client.get_combined_status(&repo_ref.owner, &repo_ref.repo, &git_ref))
        .ok();

    if json_output {
        let out = serde_json::json!({
            "ref": git_ref,
            "check_runs": check_runs,
            "combined_status": combined_status,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }

    println!("GitHub Checks for {} ({git_ref}):", repo_ref.full_name());
    if let Some(ref cr) = check_runs {
        println!("  Check Runs ({}):", cr.check_runs.len());
        for run in &cr.check_runs {
            let outcome = run.conclusion.as_deref().unwrap_or(run.status.as_str());
            println!("    [{}] {}", outcome, run.name);
        }
    }
    if let Some(ref st) = combined_status {
        println!(
            "  Combined Status: {} ({} status(es))",
            st.state,
            st.statuses.len()
        );
        for s in &st.statuses {
            let desc = s
                .description
                .as_deref()
                .map(|d| format!(" — {d}"))
                .unwrap_or_default();
            println!("    [{}] {}{desc}", s.state, s.context);
        }
    }
    Ok(())
}

pub fn cmd_gh_stack_submit(
    opts: GitHubConnectionOpts,
    stack_name: Option<String>,
    base_override: Option<String>,
    draft: bool,
    no_push: bool,
    include_why: bool,
) -> Result<()> {
    let repo = Repo::open(&env::current_dir()?)?;
    let snap = repo.snapshot_working_copy()?;
    let (repo_ref, remote_name, client, _) = resolve_connection(&repo, &opts)?;

    // Resolve either a named GitX Stack or the current linear stack of commits above default_branch.
    let (resolved_stack_name, base_branch, change_ids) = if let Some(ref name) = stack_name {
        let stacks = repo.store.list_stacks()?;
        let stack = stacks
            .into_iter()
            .find(|s| s.name == *name)
            .ok_or_else(|| {
                anyhow!("stack '{name}' not found; create one with `gitx stack create {name}`")
            })?;
        let base = base_override.unwrap_or(stack.base_target);
        (stack.name, base, stack.changes)
    } else {
        let stacks: Vec<_> = repo
            .store
            .list_stacks()?
            .into_iter()
            .filter(|s| !matches!(s.state, StackState::Landed | StackState::Abandoned))
            .collect();
        if stacks.len() == 1 {
            let s = stacks.into_iter().next().unwrap();
            let base = base_override.unwrap_or(s.base_target);
            (s.name, base, s.changes)
        } else {
            let base = base_override.unwrap_or_else(|| repo.config.default_branch.clone());
            let base_hash = repo.store.get_bookmark(&base)?;
            let cids = repo.collect_change_ids_since(snap.changeset.id, base_hash)?;
            ("default".to_string(), base, cids)
        }
    };

    if change_ids.is_empty() {
        bail!("stack '{resolved_stack_name}' has no unlanded changes to submit");
    }

    let mut tracking = load_pr_tracking(&repo);
    let slug = sanitize_branch_slug(&resolved_stack_name);

    struct StackItem {
        change_id_str: String,
        change_id_short: String,
        cs: ChangeSet,
        branch: String,
        base: String,
        title: String,
        body: String,
    }

    let mut items: Vec<StackItem> = Vec::with_capacity(change_ids.len());
    let mut prev_branch = base_branch.clone();

    for (idx, cid) in change_ids.iter().enumerate() {
        let revisions = repo.store.get_revisions_for_change(*cid)?;
        let latest = revisions
            .last()
            .cloned()
            .ok_or_else(|| anyhow!("ChangeId {} has no stored revisions", cid.short()))?;
        if latest.has_conflicts {
            bail!(
                "cannot submit stack '{resolved_stack_name}': ChangeId {} has unresolved conflicts",
                cid.short()
            );
        }

        let cid_str = cid.to_string();
        let branch = tracking
            .change_prs
            .get(&cid_str)
            .map(|t| t.branch.clone())
            .unwrap_or_else(|| format!("gitx/stack/{slug}/{}-{}", idx + 1, cid.short()));

        let (title, mut body) = split_title_and_body(&latest);
        let footer = build_gitx_pr_footer(&repo, &latest, include_why)?;
        if !footer.is_empty() {
            if !body.trim().is_empty() {
                body.push_str("\n\n");
            }
            body.push_str(&footer);
        }

        repo.store.set_bookmark(&branch, latest.id)?;
        items.push(StackItem {
            change_id_str: cid_str,
            change_id_short: cid.short(),
            cs: latest,
            branch: branch.clone(),
            base: prev_branch,
            title,
            body,
        });
        prev_branch = branch;
    }

    // Push all stack branches in a single ACL-filtered projection pass (zero secret leaks).
    let branch_names: Vec<String> = items.iter().map(|i| i.branch.clone()).collect();
    if !no_push {
        let remote_target = resolve_git_push_target(&repo, &repo_ref, &remote_name);
        let (_, omitted) = project_and_push_branches(
            &repo,
            &remote_target,
            &branch_names,
            &[DomainId::public()],
            true,
        )?;
        if omitted > 0 {
            println!("  omitted {omitted} private/secret file(s) from public stack push");
        }
    }

    let rt = build_tokio_rt()?;
    let mut created_or_updated: Vec<(GitHubPullRequest, String)> = Vec::with_capacity(items.len());

    // 1. Create or update each PR with the right chained base branch.
    for item in &items {
        let existing_pr = if let Some(tracked) = tracking.change_prs.get(&item.change_id_str) {
            rt.block_on(client.get_pull_request(&repo_ref.owner, &repo_ref.repo, tracked.number))
                .ok()
                .filter(|pr| pr.state == "open")
        } else {
            let head_query = format!("{}:{}", repo_ref.owner, item.branch);
            rt.block_on(client.list_pull_requests(
                &repo_ref.owner,
                &repo_ref.repo,
                Some("open"),
                None,
                Some(&head_query),
            ))
            .ok()
            .and_then(|mut list| list.drain(..).next())
        };

        let pr = if let Some(existing) = existing_pr {
            rt.block_on(client.update_pull_request(
                &repo_ref.owner,
                &repo_ref.repo,
                existing.number,
                &UpdatePrRequest {
                    title: Some(item.title.clone()),
                    body: None,
                    base: Some(item.base.clone()),
                    state: None,
                },
            ))?
        } else {
            rt.block_on(client.create_pull_request(
                &repo_ref.owner,
                &repo_ref.repo,
                &CreatePrRequest {
                    title: item.title.clone(),
                    head: item.branch.clone(),
                    base: item.base.clone(),
                    body: if item.body.trim().is_empty() {
                        None
                    } else {
                        Some(item.body.clone())
                    },
                    draft,
                },
            ))?
        };
        let existing_body = pr.body.clone().unwrap_or_else(|| item.body.clone());
        created_or_updated.push((pr, existing_body));
    }

    // 2. Render & upsert the stack navigation table into every PR in the stack.
    let stack_entries: Vec<StackPrEntry> = items
        .iter()
        .zip(created_or_updated.iter())
        .enumerate()
        .map(|(idx, (item, (pr, _)))| StackPrEntry {
            index: idx + 1,
            change_id_short: item.change_id_short.clone(),
            pr_number: pr.number,
            title: item.title.clone(),
            branch: item.branch.clone(),
            base: item.base.clone(),
        })
        .collect();

    println!(
        "Submitted GitX stack '{}' ({} PR(s)) to {}:",
        resolved_stack_name,
        stack_entries.len(),
        repo_ref.full_name()
    );

    for (item, (pr, current_body)) in items.iter().zip(created_or_updated.iter()) {
        let section = render_stack_pr_section(&resolved_stack_name, &stack_entries, pr.number);
        let new_body = upsert_stack_pr_section(current_body, &section);
        let updated = rt.block_on(client.update_pull_request(
            &repo_ref.owner,
            &repo_ref.repo,
            pr.number,
            &UpdatePrRequest {
                title: None,
                body: Some(new_body),
                base: None,
                state: None,
            },
        ))?;

        tracking.change_prs.insert(
            item.change_id_str.clone(),
            TrackedPr {
                number: updated.number,
                branch: item.branch.clone(),
                base: item.base.clone(),
                html_url: updated.html_url.clone(),
                title: updated.title.clone(),
                stack_name: Some(resolved_stack_name.clone()),
            },
        );
        let _ = &item.cs;
        println!(
            "  #{} {} ({} -> {}) {}",
            updated.number, updated.title, item.branch, item.base, updated.html_url
        );
    }

    save_pr_tracking(&repo, &tracking)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn split_title_and_body(cs: &ChangeSet) -> (String, String) {
    let trimmed = cs.description.trim();
    if trimmed.is_empty() {
        return (
            format!("GitX change {}", cs.change_id.short()),
            String::new(),
        );
    }
    let mut lines = trimmed.lines();
    let title = lines.next().unwrap_or("").trim().to_string();
    let rest: Vec<&str> = lines.collect();
    let body = rest.join("\n").trim().to_string();
    (title, body)
}

fn build_gitx_pr_footer(repo: &Repo, cs: &ChangeSet, include_why: bool) -> Result<String> {
    let mut sections: Vec<String> = Vec::new();

    if let Actor::Agent {
        harness,
        model,
        initiated_by,
        ..
    } = &cs.committer
    {
        sections.push(format!(
            "_Authored via GitX agent `{harness}` (`{model}`), initiated by {}._",
            initiated_by.name
        ));
    }

    if include_why {
        // Strictly read ONLY `public` domain context records so private context never leaks.
        let records = repo
            .context
            .records_for_change(cs.change_id, &[DomainId::public()])?;
        if !records.is_empty() {
            let mut why_block =
                String::from("<details>\n<summary>GitX Context (\"Why\")</summary>\n\n");
            for rec in records {
                let anchor_str = rec
                    .anchors
                    .first()
                    .map(|a| format!("`{}:{}-{}`", a.path, a.line_start, a.line_end))
                    .unwrap_or_else(|| "`repo`".to_string());
                match &rec.kind {
                    ContextKind::Prompt {
                        prompt,
                        model,
                        harness,
                        ..
                    } => {
                        why_block
                            .push_str(&format!("- {anchor_str} ({harness}/{model}): {prompt}\n"));
                    }
                    ContextKind::AgentTrace { summary, .. } => {
                        why_block.push_str(&format!("- {anchor_str} [agent-trace]: {summary}\n"));
                    }
                    ContextKind::ReviewThread {
                        reviewer,
                        body,
                        resolved,
                    } => {
                        let status = if *resolved { "resolved" } else { "open" };
                        why_block.push_str(&format!(
                            "- {anchor_str} [review/{status} by {}]: {body}\n",
                            reviewer.name
                        ));
                    }
                    ContextKind::DesignDecision { title, rationale } => {
                        why_block.push_str(&format!("- {anchor_str} **{title}**: {rationale}\n"));
                    }
                    ContextKind::IssueLink { tracker, key, url } => {
                        if let Some(u) = url {
                            why_block.push_str(&format!("- {anchor_str} [{tracker} {key}]({u})\n"));
                        } else {
                            why_block.push_str(&format!("- {anchor_str} {tracker} {key}\n"));
                        }
                    }
                }
            }
            why_block.push_str("\n</details>");
            sections.push(why_block);
        }
    }

    Ok(sections.join("\n\n"))
}

fn sanitize_branch_slug(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "stack".to_string()
    } else {
        trimmed
    }
}
