//! Personal access tokens: made by their owner, usable for REST and git, shown once, revocable,
//! invisible to anyone else.
mod common;

use common::mail_env::Env;
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn call(
    e: &Env,
    method: reqwest::Method,
    tok: Option<&str>,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = e.c.request(method, e.url(path));
    if let Some(t) = tok {
        r = r.bearer_auth(t);
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

fn git(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap()
}

#[tokio::test]
async fn a_user_makes_uses_lists_and_revokes_a_token() {
    let e = Env::with_mail().await;
    let session = e.user("alice").await;

    // no token without signing in
    let (st, _) = call(
        &e,
        reqwest::Method::POST,
        None,
        "/api/v1/user/tokens",
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, made) = call(
        &e,
        reqwest::Method::POST,
        Some(&session),
        "/api/v1/user/tokens",
        Some(json!({"name": "laptop", "expires_in_days": 30})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{made}");
    let secret = made["data"]["secret"]
        .as_str()
        .expect("the secret is returned once")
        .to_string();
    let id = made["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(made["data"]["name"], "laptop");
    assert!(made["data"]["expires_at"].is_string());

    // it works as a bearer token ...
    let (st, me) = call(
        &e,
        reqwest::Method::GET,
        Some(&secret),
        "/api/v1/user",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["data"]["username"], "alice");

    // ... and for git over http (user name x-token), which is what it is for
    let (st, repo) = call(
        &e,
        reqwest::Method::POST,
        Some(&session),
        "/api/v1/repos",
        Some(json!({"name": "r"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{repo}");
    let dir = tempfile::tempdir().unwrap();
    assert!(
        git(dir.path(), &["init", "-q", "-b", "main"])
            .status
            .success()
    );
    std::fs::write(dir.path().join("a.txt"), "hi").unwrap();
    assert!(git(dir.path(), &["add", "."]).status.success());
    assert!(
        git(dir.path(), &["commit", "-q", "-m", "one"])
            .status
            .success()
    );
    let host = e.server.base_url.trim_start_matches("http://");
    let push = git(
        dir.path(),
        &[
            "push",
            "-q",
            &format!("http://x-token:{secret}@{host}/git/alice/r"),
            "main",
        ],
    );
    assert!(
        push.status.success(),
        "{}",
        String::from_utf8_lossy(&push.stderr)
    );

    // the list names it, never shows the secret or its hash, and leaves login sessions out
    let (st, list) = call(
        &e,
        reqwest::Method::GET,
        Some(&session),
        "/api/v1/user/tokens",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let items = list["data"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{list}");
    assert_eq!(items[0]["name"], "laptop");
    assert!(
        items[0]["last_used_at"].is_string(),
        "use is recorded: {list}"
    );
    let text = list.to_string();
    assert!(
        !text.contains(&secret) && !text.contains("secret") && !text.contains("hash"),
        "{text}"
    );

    // a login session is not a personal token: it cannot be revoked here
    let sess_id = {
        let (_, s) = call(
            &e,
            reqwest::Method::GET,
            Some(&session),
            "/api/v1/user/sessions",
            None,
        )
        .await;
        s["data"][0]["token_id"].as_str().unwrap().to_string()
    };
    let (st, _) = call(
        &e,
        reqwest::Method::DELETE,
        Some(&session),
        &format!("/api/v1/user/tokens/{sess_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(
        call(
            &e,
            reqwest::Method::GET,
            Some(&session),
            "/api/v1/user",
            None
        )
        .await
        .0,
        StatusCode::OK
    );

    // revoking kills it everywhere at once
    let (st, _) = call(
        &e,
        reqwest::Method::DELETE,
        Some(&session),
        &format!("/api/v1/user/tokens/{id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        call(
            &e,
            reqwest::Method::GET,
            Some(&secret),
            "/api/v1/user",
            None
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let push = git(
        dir.path(),
        &[
            "push",
            "-q",
            &format!("http://x-token:{secret}@{host}/git/alice/r"),
            "main",
        ],
    );
    assert!(!push.status.success(), "a revoked token must not push");
    let (_, list) = call(
        &e,
        reqwest::Method::GET,
        Some(&session),
        "/api/v1/user/tokens",
        None,
    )
    .await;
    assert!(list["data"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn tokens_are_private_to_their_owner() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let (_, made) = call(
        &e,
        reqwest::Method::POST,
        Some(&alice),
        "/api/v1/user/tokens",
        Some(json!({"name": "mine"})),
    )
    .await;
    let id = made["data"]["id"].as_str().unwrap().to_string();

    let (_, list) = call(
        &e,
        reqwest::Method::GET,
        Some(&bob),
        "/api/v1/user/tokens",
        None,
    )
    .await;
    assert!(list["data"].as_array().unwrap().is_empty(), "{list}");
    let (st, _) = call(
        &e,
        reqwest::Method::DELETE,
        Some(&bob),
        &format!("/api/v1/user/tokens/{id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, list) = call(
        &e,
        reqwest::Method::GET,
        Some(&alice),
        "/api/v1/user/tokens",
        None,
    )
    .await;
    assert_eq!(
        list["data"].as_array().unwrap().len(),
        1,
        "bob did not delete it"
    );
}

#[tokio::test]
async fn names_and_expiry_are_validated() {
    let e = Env::with_mail().await;
    let s = e.user("alice").await;
    for body in [
        json!({"name": ""}),
        json!({"name": "   "}),
        json!({"name": "x".repeat(61)}),
        json!({"name": "bad\nname"}),
        json!({"name": "ok", "expires_in_days": 0}),
        json!({"name": "ok", "expires_in_days": -5}),
        json!({"name": "ok", "expires_in_days": 100000}),
    ] {
        let (st, b) = call(
            &e,
            reqwest::Method::POST,
            Some(&s),
            "/api/v1/user/tokens",
            Some(body.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}: {b}");
    }
    let (_, l) = call(
        &e,
        reqwest::Method::GET,
        Some(&s),
        "/api/v1/user/tokens",
        None,
    )
    .await;
    assert!(l["data"].as_array().unwrap().is_empty(), "nothing was made");
    // no expiry is allowed, and the cap is enforced
    for i in 0..50 {
        let (st, b) = call(
            &e,
            reqwest::Method::POST,
            Some(&s),
            "/api/v1/user/tokens",
            Some(json!({"name": format!("t{i}")})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{b}");
    }
    let (st, _) = call(
        &e,
        reqwest::Method::POST,
        Some(&s),
        "/api/v1/user/tokens",
        Some(json!({"name": "one too many"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}
