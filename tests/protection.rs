//! Branch protection: pushes (HTTP, real git), commits through the API, and merging pull requests.
mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::mail_env::Env;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

async fn call(
    e: &Env,
    method: Method,
    tok: Option<&str>,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = e.c.request(method, e.url(&format!("/api/v1{path}")));
    if let Some(t) = tok {
        r = r.bearer_auth(t);
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .expect("run git")
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn git_url(e: &Env, tok: &str, owner: &str, repo: &str) -> String {
    let host = e.server.base_url.trim_start_matches("http://");
    format!("http://x-token:{tok}@{host}/git/{owner}/{repo}")
}

/// A clone of alice/proj for one person.
fn clone(e: &Env, tok: &str) -> TempDir {
    let dir = TempDir::new().unwrap();
    let out = git(
        dir.path(),
        &["clone", "-q", &git_url(e, tok, "alice", "proj"), "."],
    );
    assert!(out.status.success(), "{}", err(&out));
    dir
}

fn commit(dir: &Path, file: &str, text: &str) {
    std::fs::write(dir.join(file), text).unwrap();
    git(dir, &["add", "."]);
    let o = git(dir, &["commit", "-q", "-m", &format!("edit {file}")]);
    assert!(o.status.success(), "{}", err(&o));
}

fn push(dir: &Path, args: &[&str]) -> Output {
    let mut a = vec!["push", "-q", "origin"];
    a.extend_from_slice(args);
    git(dir, &a)
}

async fn put_rule(e: &Env, tok: &str, repo: &str, rule: Value) -> (StatusCode, Value) {
    call(
        e,
        Method::PUT,
        Some(tok),
        &format!("/repos/{repo}/branch-protection"),
        Some(rule),
    )
    .await
}

#[tokio::test]
async fn protected_branches_stop_pushes_api_commits_and_unreviewed_merges() {
    let e = Env::with_mail().await;
    let (alice, bob, carol, dave) = (
        e.user("alice").await,
        e.user("bob").await,
        e.user("carol").await,
        e.user("dave").await,
    );
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    for (who, role) in [("bob", "write"), ("carol", "write"), ("dave", "read")] {
        let (st, _) = call(
            &e,
            Method::PUT,
            Some(&alice),
            &format!("/repos/{repo}/collaborators/{who}"),
            Some(json!({"role": role})),
        )
        .await;
        assert!(
            st == StatusCode::OK || st == StatusCode::CREATED,
            "{who}: {st}"
        );
    }

    // alice's first push (no rules yet)
    let work = TempDir::new().unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]);
    commit(work.path(), "a.txt", "hello\n");
    git(
        work.path(),
        &[
            "remote",
            "add",
            "origin",
            &git_url(&e, &alice, "alice", "proj"),
        ],
    );
    let o = push(work.path(), &["main"]);
    assert!(o.status.success(), "{}", err(&o));

    // ---- who may manage the rules
    let main_rule = json!({"pattern": "main", "restrict_pushes": true, "required_approvals": 1});
    let (st, _) = put_rule(&e, "", &repo, main_rule.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = put_rule(&e, &bob, &repo, main_rule.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "a writer may not set rules");
    let (st, _) = put_rule(&e, &dave, &repo, main_rule.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    for bad in [
        json!({"pattern": ""}),
        json!({"pattern": "a b"}),
        json!({"pattern": "refs/heads/main"}),
        json!({"pattern": "main", "required_approvals": 11}),
    ] {
        let (st, _) = put_rule(&e, &alice, &repo, bad).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, b) = put_rule(&e, &alice, &repo, main_rule.clone()).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let main_id = b["data"]["id"].as_str().unwrap().to_string();
    // the same pattern again replaces the rule instead of adding one
    let (st, b) = put_rule(&e, &alice, &repo, main_rule.clone()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b["data"]["id"], json!(main_id));
    let (st, b) = put_rule(&e, &alice, &repo, json!({"pattern": "release/*"})).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["block_force_push"], json!(true), "default");
    assert_eq!(b["data"]["block_deletion"], json!(true), "default");
    assert_eq!(b["data"]["restrict_pushes"], json!(false));
    let (st, b) = call(
        &e,
        Method::GET,
        Some(&bob),
        &format!("/repos/{repo}/branch-protection"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b["data"].as_array().unwrap().len(), 2);

    // ---- pushes with real git
    let bobs = clone(&e, &bob);
    commit(bobs.path(), "b.txt", "bob\n");
    let o = push(bobs.path(), &["main"]);
    assert!(
        !o.status.success(),
        "a writer cannot push to a restricted branch"
    );
    assert!(err(&o).contains("protected"), "{}", err(&o));
    // another branch is free, and so is a tag
    git(bobs.path(), &["checkout", "-q", "-b", "feature"]);
    let o = push(bobs.path(), &["feature"]);
    assert!(o.status.success(), "{}", err(&o));
    git(bobs.path(), &["tag", "v1"]);
    let o = push(bobs.path(), &["v1"]);
    assert!(o.status.success(), "{}", err(&o));
    // the administrator may push to the restricted branch
    commit(work.path(), "c.txt", "alice\n");
    let o = push(work.path(), &["main"]);
    assert!(
        o.status.success(),
        "an administrator is exempt: {}",
        err(&o)
    );
    // ...unless the rule says it applies to administrators too
    let (st, _) = put_rule(
        &e,
        &alice,
        &repo,
        json!({"pattern": "main", "restrict_pushes": true, "required_approvals": 1, "enforce_admins": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    commit(work.path(), "d.txt", "alice again\n");
    let o = push(work.path(), &["main"]);
    assert!(!o.status.success(), "enforce_admins binds the owner");
    // put it back
    put_rule(&e, &alice, &repo, main_rule.clone()).await;
    let o = push(work.path(), &["main"]);
    assert!(o.status.success(), "{}", err(&o));

    // release/*: fast-forwards pass, rewriting and deleting do not
    let o = push(bobs.path(), &["feature:release/1"]);
    assert!(
        o.status.success(),
        "making a protected branch is fine: {}",
        err(&o)
    );
    commit(bobs.path(), "e.txt", "more\n");
    let o = push(bobs.path(), &["feature:release/1"]);
    assert!(o.status.success(), "{}", err(&o));
    git(bobs.path(), &["reset", "-q", "--hard", "HEAD~1"]);
    commit(bobs.path(), "f.txt", "rewritten\n");
    let o = push(bobs.path(), &["-f", "feature:release/1"]);
    assert!(!o.status.success(), "a force push is refused");
    assert!(err(&o).contains("force push"), "{}", err(&o));
    let o = push(bobs.path(), &[":release/1"]);
    assert!(!o.status.success(), "deleting is refused");
    assert!(err(&o).contains("cannot be deleted"), "{}", err(&o));
    // the unprotected branch can be rewritten freely
    let o = push(bobs.path(), &["-f", "feature"]);
    assert!(o.status.success(), "{}", err(&o));

    // ---- commits and ref changes through the API
    let put = |tok: &str, branch: &str, path: &str| {
        let (e, repo) = (&e, repo.clone());
        let (tok, branch, path) = (tok.to_string(), branch.to_string(), path.to_string());
        async move {
            call(
                e,
                Method::PUT,
                Some(&tok),
                &format!("/repos/{repo}/blob/{branch}/{path}"),
                Some(json!({"content": "x", "message": "m"})),
            )
            .await
        }
    };
    let (st, b) = put(&bob, "main", "api.txt").await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["code"], json!("branch_protected"));
    let (st, b) = put(&bob, "feature", "api.txt").await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let (st, b) = put(&alice, "main", "api.txt").await;
    assert_eq!(st, StatusCode::CREATED, "an administrator may: {b}");
    let (st, b) = call(
        &e,
        Method::DELETE,
        Some(&bob),
        &format!("/repos/{repo}/refs/branch/release%2F1"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/repos/{repo}/commits"),
        Some(json!({"branch": "main", "message": "m",
            "actions": [{"action": "create", "path": "z.txt", "content": "z"}]})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "multi-file commit: {b}");

    // ---- merging needs approvals
    let open_pr = |title: &'static str, head: &'static str| {
        let (e, repo, bob) = (&e, repo.clone(), bob.clone());
        async move {
            let (st, b) = call(
                e,
                Method::POST,
                Some(&bob),
                &format!("/repos/{repo}/pulls"),
                Some(json!({"title": title, "base": "main", "head": head})),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{b}");
            b["data"]["number"].as_i64().unwrap()
        }
    };
    let n1 = open_pr("Feature", "feature").await;
    let detail = |tok: &str, n: i64| {
        let (e, repo, tok) = (&e, repo.clone(), tok.to_string());
        async move {
            let (st, b) = call(
                e,
                Method::GET,
                Some(&tok),
                &format!("/repos/{repo}/pulls/{n}"),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            b["data"].clone()
        }
    };
    let merge = |tok: &str, n: i64| {
        let (e, repo, tok) = (&e, repo.clone(), tok.to_string());
        async move {
            call(
                e,
                Method::POST,
                Some(&tok),
                &format!("/repos/{repo}/pulls/{n}/merge"),
                Some(json!({})),
            )
            .await
        }
    };
    let review = |tok: &str, n: i64, state: &'static str| {
        let (e, repo, tok) = (&e, repo.clone(), tok.to_string());
        async move {
            call(
                e,
                Method::POST,
                Some(&tok),
                &format!("/repos/{repo}/pulls/{n}/reviews"),
                Some(json!({"state": state, "body": "notes"})),
            )
            .await
        }
    };
    let d = detail(&carol, n1).await;
    assert_eq!(d["merge_gate"]["required_approvals"], json!(1));
    assert_eq!(d["merge_gate"]["approvals"], json!(0));
    assert_eq!(d["merge_gate"]["can_bypass"], json!(false));
    assert!(
        d["merge_gate"]["blocked"]
            .as_str()
            .unwrap()
            .contains("1 approval")
    );
    let (st, b) = merge(&carol, n1).await;
    assert_eq!(st, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], json!("merge_blocked"));
    // a reader's approval is only an opinion; it does not count
    let (st, b) = review(&dave, n1, "approved").await;
    assert!(
        st == StatusCode::CREATED || st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
        "{st} {b}"
    );
    let (st, _) = merge(&carol, n1).await;
    assert_eq!(st, StatusCode::CONFLICT);
    // carol (a writer) approves
    let (st, b) = review(&carol, n1, "approved").await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let d = detail(&carol, n1).await;
    assert_eq!(d["merge_gate"]["approvals"], json!(1));
    assert!(d["merge_gate"].get("blocked").is_none(), "{d}");
    // but an open "changes requested" blocks it, from alice (an administrator) as well
    let (st, _) = review(&alice, n1, "changes_requested").await;
    assert_eq!(st, StatusCode::CREATED);
    let d = detail(&carol, n1).await;
    assert!(
        d["merge_gate"]["blocked"]
            .as_str()
            .unwrap()
            .contains("asked for changes")
    );
    let (st, _) = merge(&carol, n1).await;
    assert_eq!(st, StatusCode::CONFLICT);
    // alice then approves instead
    let (st, _) = review(&alice, n1, "approved").await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, b) = merge(&carol, n1).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["state"], json!("merged"));

    // ---- an approval of an older version stops counting after new commits
    git(bobs.path(), &["fetch", "-q", "origin"]);
    git(
        bobs.path(),
        &["checkout", "-q", "-B", "feature2", "origin/main"],
    );
    commit(bobs.path(), "second.txt", "second\n");
    let o = push(bobs.path(), &["feature2"]);
    assert!(o.status.success(), "{}", err(&o));
    let n2 = open_pr("Second", "feature2").await;
    let (st, _) = review(&carol, n2, "approved").await;
    assert_eq!(st, StatusCode::CREATED);
    assert!(
        detail(&carol, n2).await["merge_gate"]
            .get("blocked")
            .is_none()
    );
    commit(bobs.path(), "g.txt", "after the approval\n");
    let o = push(bobs.path(), &["feature2"]);
    assert!(o.status.success(), "{}", err(&o));
    let d = detail(&carol, n2).await;
    assert_eq!(d["merge_gate"]["approvals"], json!(0), "{d}");
    assert_eq!(d["merge_gate"]["outdated_approvals"], json!(1));
    let (st, _) = merge(&carol, n2).await;
    assert_eq!(st, StatusCode::CONFLICT);
    // the administrator may merge anyway, and the page said so
    let d = detail(&alice, n2).await;
    assert_eq!(d["merge_gate"]["can_bypass"], json!(true));
    let (st, b) = merge(&alice, n2).await;
    assert_eq!(st, StatusCode::OK, "{b}");

    // ---- removing a rule
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&bob),
        &format!("/repos/{repo}/branch-protection/{main_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&alice),
        &format!("/repos/{repo}/branch-protection/{main_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&alice),
        &format!("/repos/{repo}/branch-protection/{main_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    git(
        bobs.path(),
        &["checkout", "-q", "-B", "main", "origin/main"],
    );
    git(bobs.path(), &["pull", "-q", "--ff-only", "origin", "main"]);
    commit(bobs.path(), "h.txt", "free again\n");
    let o = push(bobs.path(), &["main"]);
    assert!(o.status.success(), "{}", err(&o));
}
