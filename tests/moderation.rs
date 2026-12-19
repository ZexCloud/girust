//! Moderation: reports, takedowns and suspensions.
mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::mail_env::{Env, PASSWORD};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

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

fn git_url(e: &Env, tok: &str, owner: &str, repo: &str) -> String {
    let host = e.server.base_url.trim_start_matches("http://");
    format!("http://x-token:{tok}@{host}/git/{owner}/{repo}")
}

fn clones(e: &Env, tok: &str, owner: &str, repo: &str) -> bool {
    let dir = tempfile::tempdir().unwrap();
    git(
        dir.path(),
        &["clone", "-q", &git_url(e, tok, owner, repo), "c"],
    )
    .status
    .success()
}

async fn make_repo(e: &Env, tok: &str, name: &str, public: bool) -> String {
    let (st, b) = call(
        e,
        Method::POST,
        Some(tok),
        "/repos",
        Some(json!({"name": name, "public": public})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    b["data"]["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn reports_takedowns_and_suspensions() {
    let e = Env::with_mail().await;
    let admin = e.server.admin_token.clone();
    let (alice, bob, carol) = (
        e.user("alice").await,
        e.user("bob").await,
        e.user("carol").await,
    );
    let repo = make_repo(&e, &alice, "proj", true).await;
    let secret = make_repo(&e, &alice, "secret", false).await;

    // alice pushes one commit
    let work = tempfile::tempdir().unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("a.txt"), "hello").unwrap();
    git(work.path(), &["add", "."]);
    git(work.path(), &["commit", "-q", "-m", "one"]);
    let url = git_url(&e, &alice, "alice", "proj");
    git(work.path(), &["remote", "add", "origin", &url]);
    let out = git(work.path(), &["push", "-q", "origin", "main"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // an issue to report
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("/repos/{repo}/issues"),
        Some(json!({"title": "Buy pills", "body": "spam"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // ---- filing reports
    let rep = |kind: Value| async { kind };
    let _ = rep;
    let file = |tok: Option<String>, body: Value| {
        let e = &e;
        async move { call(e, Method::POST, tok.as_deref(), "/reports", Some(body)).await }
    };
    let (st, _) = file(None, json!({"kind":"repo","repo_id":repo,"reason":"spam"})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "signing in is required");
    let (st, b) = file(
        Some(bob.clone()),
        json!({"kind":"repo","repo_id":repo,"reason":"nonsense"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
    let (st, _) = file(
        Some(bob.clone()),
        json!({"kind":"repo","repo_id":repo,"reason":"other"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "'other' needs words");
    let (st, _) = file(
        Some(alice.clone()),
        json!({"kind":"repo","repo_id":repo,"reason":"spam"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "not your own repository");
    let (st, _) = file(
        Some(bob.clone()),
        json!({"kind":"repo","repo_id":secret,"reason":"spam"}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "a private repository is invisible"
    );
    let (st, _) = file(
        Some(bob.clone()),
        json!({"kind":"user","username":"bob","reason":"spam"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "not yourself");

    let (st, b) = file(
        Some(bob.clone()),
        json!({"kind":"repo","repo_id":repo,"reason":"illegal","details":"  see the readme  "}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let first = b["data"]["id"].as_str().unwrap().to_string();
    // the same report again is the same report
    let (st, b) = file(
        Some(bob.clone()),
        json!({"kind":"repo","repo_id":repo,"reason":"spam"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(b["data"]["id"], first.as_str());
    let (st, _) = file(
        Some(bob.clone()),
        json!({"kind":"issue","repo_id":repo,"number":1,"reason":"spam"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = file(
        Some(bob.clone()),
        json!({"kind":"issue","repo_id":repo,"number":99,"reason":"spam"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = file(
        Some(bob.clone()),
        json!({"kind":"user","username":"CAROL","reason":"abuse"}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // ---- the queue is for administrators
    let (st, _) = call(&e, Method::GET, Some(&bob), "/admin/reports", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, b) = call(&e, Method::GET, Some(&admin), "/admin/reports", None).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["open"], 3);
    let list = b["data"]["reports"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    let by_label = |l: &str| list.iter().find(|r| r["label"] == l).unwrap().clone();
    let r = by_label("alice/proj");
    assert_eq!(r["reporter"], "bob");
    assert_eq!(r["reason"], "illegal");
    assert_eq!(r["details"], "see the readme");
    assert_eq!(r["path"], "/alice/proj");
    assert_eq!(by_label("alice/proj#1")["path"], "/alice/proj/issues/1");
    assert_eq!(by_label("@carol")["path"], "/carol");

    // closing a report
    let issue_report = by_label("alice/proj#1")["id"].as_str().unwrap().to_string();
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&admin),
        &format!("/admin/reports/{issue_report}/resolve"),
        Some(json!({"status": "bogus"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&admin),
        &format!("/admin/reports/{issue_report}/resolve"),
        Some(json!({"status": "dismissed", "note": "it is a joke"})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&admin),
        &format!("/admin/reports/{issue_report}/resolve"),
        Some(json!({"status": "actioned"})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "already closed");
    let (_, b) = call(&e, Method::GET, Some(&admin), "/admin/reports", None).await;
    assert_eq!(b["data"]["open"], 2);
    let (_, b) = call(
        &e,
        Method::GET,
        Some(&admin),
        "/admin/reports?status=dismissed",
        None,
    )
    .await;
    assert_eq!(b["data"]["reports"][0]["note"], "it is a joke");

    // ---- takedown
    assert!(clones(&e, &bob, "alice", "proj"), "readable before");
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/admin/repos/{repo}/takedown"),
        Some(json!({"reason": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "administrators only");
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&admin),
        &format!("/admin/repos/{repo}/takedown"),
        Some(json!({"reason": "  "})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "a reason is required");
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&admin),
        &format!("/admin/repos/{repo}/takedown"),
        Some(json!({"reason": "Illegal content, see the report"})),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{b}");

    // nobody can reach it: not the public, not another user, not even the owner
    for tok in [None, Some(bob.as_str()), Some(alice.as_str())] {
        let (st, _) = call(
            &e,
            Method::GET,
            tok,
            &format!("/repos/{repo}/tree/main"),
            None,
        )
        .await;
        assert!(
            st == StatusCode::NOT_FOUND
                || st == StatusCode::FORBIDDEN
                || st == StatusCode::UNAUTHORIZED,
            "content API: {st}"
        );
        let (st, _) = call(&e, Method::GET, tok, &format!("/repos/{repo}/issues"), None).await;
        assert!(st != StatusCode::OK, "issues: {st}");
    }
    assert!(!clones(&e, &bob, "alice", "proj"), "clone is refused");
    assert!(!clones(&e, &alice, "alice", "proj"), "even for the owner");
    std::fs::write(work.path().join("b.txt"), "more").unwrap();
    git(work.path(), &["add", "."]);
    git(work.path(), &["commit", "-q", "-m", "two"]);
    let out = git(work.path(), &["push", "-q", "origin", "main"]);
    assert!(!out.status.success(), "push is refused");
    // not reportable any more
    let (st, _) = file(
        Some(carol.clone()),
        json!({"kind":"repo","repo_id":repo,"reason":"spam"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // hidden from the profile and from explore
    let (_, b) = call(&e, Method::GET, Some(&bob), "/profiles/alice", None).await;
    let names: Vec<_> = b["data"]["repos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].clone())
        .collect();
    assert!(!names.contains(&json!("proj")), "{names:?}");
    let (_, b) = call(&e, Method::GET, None, "/explore/repos", None).await;
    assert!(!b.to_string().contains("\"proj\""), "{b}");
    // others get a plain 404 from the lookup; the owner learns why
    let (st, _) = call(&e, Method::GET, Some(&bob), "/lookup/alice/proj", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(&e, Method::GET, None, "/lookup/alice/proj", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, b) = call(&e, Method::GET, Some(&alice), "/lookup/alice/proj", None).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["repo"]["taken_down"], true);
    assert_eq!(
        b["data"]["takedown"]["reason"],
        "Illegal content, see the report"
    );
    assert!(
        b["data"]["takedown"]["taken_by"].is_null(),
        "the owner is not told who"
    );
    assert_eq!(b["data"]["viewer"]["can_read"], false);
    assert_eq!(b["data"]["viewer"]["can_write"], false);
    // the owner cannot lift it, change it, or delete it from under the review
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&alice),
        &format!("/repos/{repo}/takedown"),
        None,
    )
    .await;
    assert!(
        st == StatusCode::NOT_FOUND || st == StatusCode::METHOD_NOT_ALLOWED,
        "{st}"
    );
    // administrators see it listed
    let (_, b) = call(&e, Method::GET, Some(&admin), "/admin/takedowns", None).await;
    assert_eq!(b["data"][0]["repo"], "alice/proj");
    assert_eq!(b["data"][0]["reason"], "Illegal content, see the report");

    // ---- restoring
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&bob),
        &format!("/admin/repos/{repo}/takedown"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&admin),
        &format!("/admin/repos/{repo}/takedown"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&admin),
        &format!("/admin/repos/{repo}/takedown"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "no longer taken down");
    assert!(clones(&e, &bob, "alice", "proj"), "readable again");
    let (st, b) = call(&e, Method::GET, Some(&bob), "/lookup/alice/proj", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b["data"]["repo"]["taken_down"], false);

    // ---- suspending an account: the reason is shown to the person, and only to them
    let carol_id = e.me(&carol).await["id"].as_str().unwrap().to_string();
    let (st, _) = call(
        &e,
        Method::PATCH,
        Some(&admin),
        &format!("/admin/users/{carol_id}"),
        Some(json!({"is_active": false, "suspend_reason": "spamming repositories"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, b) = call(&e, Method::GET, Some(&carol), "/user", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "old tokens stop working: {b}");
    let (st, b) = call(
        &e,
        Method::POST,
        None,
        "/auth/login",
        Some(json!({"login": "carol", "password": PASSWORD})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["code"], "account_suspended");
    assert!(
        b["error"]
            .as_str()
            .unwrap()
            .contains("spamming repositories"),
        "{b}"
    );
    let (st, b) = call(
        &e,
        Method::POST,
        None,
        "/auth/login",
        Some(json!({"login": "carol", "password": "not the password"})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{b}");
    assert!(
        !b.to_string().contains("suspend"),
        "nothing leaks without the password: {b}"
    );
    let (st, _) = call(
        &e,
        Method::PATCH,
        Some(&admin),
        &format!("/admin/users/{carol_id}"),
        Some(json!({"is_active": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !e.login("carol", PASSWORD).await.is_empty(),
        "signs in again"
    );

    // ---- deleting a repository outright
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&bob),
        &format!("/admin/repos/{repo}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        &e,
        Method::DELETE,
        Some(&admin),
        &format!("/admin/repos/{repo}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&e, Method::GET, Some(&alice), "/lookup/alice/proj", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // reports about it go with it
    let (_, b) = call(
        &e,
        Method::GET,
        Some(&admin),
        "/admin/reports?status=all",
        None,
    )
    .await;
    assert!(
        b["data"]["reports"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["label"] != "alice/proj"),
        "{b}"
    );
}
