//! Sharing a repository with other people: roles, who may manage them, and what each role allows.
mod common;

use std::path::Path;
use std::process::Command;

use common::mail_env::Env;
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn call(
    e: &Env,
    method: reqwest::Method,
    tok: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = e.c.request(method, e.url(path)).bearer_auth(tok);
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, args: &[&str]) {
    let o = git(dir, args);
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn remote(e: &Env, tok: &str) -> String {
    format!(
        "http://x-token:{tok}@{}/git/alice/r",
        e.server.base_url.trim_start_matches("http://")
    )
}

#[tokio::test]
async fn roles_decide_what_a_collaborator_can_do_and_only_admins_manage_them() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let carol = e.user("carol").await;

    let (st, made) = call(
        &e,
        reqwest::Method::POST,
        &alice,
        "/api/v1/repos",
        Some(json!({"name": "r", "public": false})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    let id = made["data"]["id"].as_str().unwrap().to_string();
    let coll = format!("/api/v1/repos/{id}/collaborators");
    let work = tempfile::tempdir().unwrap();
    git_ok(work.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("a.txt"), "one").unwrap();
    git_ok(work.path(), &["add", "."]);
    git_ok(work.path(), &["commit", "-q", "-m", "one"]);
    git_ok(work.path(), &["push", "-q", &remote(&e, &alice), "main"]);

    // a stranger cannot even tell the repository exists
    let missing = call(
        &e,
        reqwest::Method::GET,
        &bob,
        "/api/v1/lookup/alice/nothing",
        None,
    )
    .await;
    assert_eq!(
        call(
            &e,
            reqwest::Method::GET,
            &bob,
            "/api/v1/lookup/alice/r",
            None
        )
        .await,
        missing
    );
    assert_eq!(
        call(&e, reqwest::Method::GET, &bob, &coll, None).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(
        !git(work.path(), &["ls-remote", &remote(&e, &bob)])
            .status
            .success()
    );

    // read: bob sees and clones it, cannot push
    let (st, b) = call(
        &e,
        reqwest::Method::PUT,
        &alice,
        &format!("{coll}/bob"),
        Some(json!({"role": "read"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["role"], "read");
    let (st, l) = call(&e, reqwest::Method::GET, &alice, &coll, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(l["data"].as_array().unwrap().len(), 1);
    assert_eq!(
        (
            l["data"][0]["username"].clone(),
            l["data"][0]["role"].clone()
        ),
        (json!("bob"), json!("read"))
    );
    assert!(
        !l.to_string().contains("example.org"),
        "no email in the list: {l}"
    );
    let (_, lk) = call(
        &e,
        reqwest::Method::GET,
        &bob,
        "/api/v1/lookup/alice/r",
        None,
    )
    .await;
    assert_eq!(
        lk["data"]["viewer"],
        json!({"can_read": true, "can_write": false, "can_admin": false})
    );
    assert!(
        git(work.path(), &["ls-remote", &remote(&e, &bob)])
            .status
            .success(),
        "bob can read"
    );
    std::fs::write(work.path().join("a.txt"), "two").unwrap();
    git_ok(work.path(), &["commit", "-qam", "two"]);
    assert!(
        !git(work.path(), &["push", "-q", &remote(&e, &bob), "main"])
            .status
            .success(),
        "a reader cannot push"
    );
    // the shared repository shows up in bob's own list
    let (_, mine) = call(&e, reqwest::Method::GET, &bob, "/api/v1/repos", None).await;
    assert!(
        mine["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "r"),
        "{mine}"
    );

    // write: bob can push, still cannot manage who has access
    let (st, _) = call(
        &e,
        reqwest::Method::PUT,
        &alice,
        &format!("{coll}/bob"),
        Some(json!({"role": "write"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "changing a role is an update");
    git_ok(work.path(), &["push", "-q", &remote(&e, &bob), "main"]);
    assert_eq!(
        call(&e, reqwest::Method::GET, &bob, &coll, None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &e,
            reqwest::Method::PUT,
            &bob,
            &format!("{coll}/carol"),
            Some(json!({"role": "read"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &e,
            reqwest::Method::DELETE,
            &bob,
            &format!("{coll}/alice"),
            None
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    // and cannot change the repository's settings or visibility
    let (st, _) = call(
        &e,
        reqwest::Method::PATCH,
        &bob,
        &format!("/api/v1/repos/{id}"),
        Some(json!({"public": true})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // admin: bob can share it further
    call(
        &e,
        reqwest::Method::PUT,
        &alice,
        &format!("{coll}/bob"),
        Some(json!({"role": "admin"})),
    )
    .await;
    let (st, b) = call(
        &e,
        reqwest::Method::PUT,
        &bob,
        &format!("{coll}/carol"),
        Some(json!({"role": "read"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(
        call(
            &e,
            reqwest::Method::GET,
            &carol,
            "/api/v1/lookup/alice/r",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(&e, reqwest::Method::GET, &alice, &coll, None).await.1["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // an administrator removes carol: she loses access again
    assert_eq!(
        call(
            &e,
            reqwest::Method::DELETE,
            &bob,
            &format!("{coll}/carol"),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &e,
            reqwest::Method::GET,
            &carol,
            "/api/v1/lookup/alice/r",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &e,
            reqwest::Method::DELETE,
            &bob,
            &format!("{coll}/carol"),
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
        "already gone"
    );

    // anyone can leave a repository they were given, whatever their role
    call(
        &e,
        reqwest::Method::PUT,
        &alice,
        &format!("{coll}/carol"),
        Some(json!({"role": "read"})),
    )
    .await;
    assert_eq!(
        call(
            &e,
            reqwest::Method::DELETE,
            &carol,
            &format!("{coll}/carol"),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &e,
            reqwest::Method::DELETE,
            &bob,
            &format!("{coll}/bob"),
            None
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(
            &e,
            reqwest::Method::GET,
            &bob,
            "/api/v1/lookup/alice/r",
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert!(
        !git(work.path(), &["ls-remote", &remote(&e, &bob)])
            .status
            .success(),
        "access is really gone"
    );
}

#[tokio::test]
async fn the_requests_are_checked() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let (_, made) = call(
        &e,
        reqwest::Method::POST,
        &alice,
        "/api/v1/repos",
        Some(json!({"name": "r"})),
    )
    .await;
    let id = made["data"]["id"].as_str().unwrap().to_string();
    let coll = format!("/api/v1/repos/{id}/collaborators");

    // the owner already has everything; nobody unknown can be added; the role must be a real one
    let (st, b) = call(
        &e,
        reqwest::Method::PUT,
        &alice,
        &format!("{coll}/alice"),
        Some(json!({"role": "read"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
    assert_eq!(
        call(
            &e,
            reqwest::Method::PUT,
            &alice,
            &format!("{coll}/nobody"),
            Some(json!({"role": "read"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    for bad in [
        json!({"role": "owner"}),
        json!({"role": ""}),
        json!({}),
        json!({"role": 3}),
    ] {
        let st = call(
            &e,
            reqwest::Method::PUT,
            &alice,
            &format!("{coll}/bob"),
            Some(bad.clone()),
        )
        .await
        .0;
        assert!(
            st.is_client_error() && st != StatusCode::CREATED,
            "{bad}: {st}"
        );
    }
    assert!(
        call(&e, reqwest::Method::GET, &alice, &coll, None).await.1["data"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // a name in capitals finds the same person; a disabled account cannot be added
    assert_eq!(
        call(
            &e,
            reqwest::Method::PUT,
            &alice,
            &format!("{coll}/BOB"),
            Some(json!({"role": "read"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let bob_id = e.me(&bob).await["id"].as_str().unwrap().to_string();
    let r =
        e.c.patch(e.url(&format!("/api/v1/admin/users/{bob_id}")))
            .bearer_auth(&e.server.admin_token)
            .json(&json!({"is_active": false}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let carol = e.user("carol").await;
    let carol_id = e.me(&carol).await["id"].as_str().unwrap().to_string();
    let r =
        e.c.patch(e.url(&format!("/api/v1/admin/users/{carol_id}")))
            .bearer_auth(&e.server.admin_token)
            .json(&json!({"is_active": false}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        call(
            &e,
            reqwest::Method::PUT,
            &alice,
            &format!("{coll}/carol"),
            Some(json!({"role": "read"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    // nobody is signed in: no
    let r = e.c.get(e.url(&coll)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // a public repository can be shared for writing too
    let (_, pubr) = call(
        &e,
        reqwest::Method::POST,
        &alice,
        "/api/v1/repos",
        Some(json!({"name": "open", "public": true})),
    )
    .await;
    let pid = pubr["data"]["id"].as_str().unwrap().to_string();
    let dave = e.user("dave").await;
    let (_, lk) = call(
        &e,
        reqwest::Method::GET,
        &dave,
        "/api/v1/lookup/alice/open",
        None,
    )
    .await;
    assert_eq!(lk["data"]["viewer"]["can_write"], false);
    assert_eq!(
        call(
            &e,
            reqwest::Method::PUT,
            &alice,
            &format!("/api/v1/repos/{pid}/collaborators/dave"),
            Some(json!({"role": "write"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (_, lk) = call(
        &e,
        reqwest::Method::GET,
        &dave,
        "/api/v1/lookup/alice/open",
        None,
    )
    .await;
    assert_eq!(
        lk["data"]["viewer"],
        json!({"can_read": true, "can_write": true, "can_admin": false})
    );
}
