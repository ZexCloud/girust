//! Accounts over the API: login, logout, password change, lockout, disabling, validation.
mod common;

use std::process::Command;

use common::TestServer;
use jiff::Timestamp;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

struct Api {
    client: Client,
    base: String,
    admin: String,
}

impl Api {
    fn new(server: &TestServer) -> Self {
        Self {
            client: Client::new(),
            base: server.base_url.clone(),
            admin: server.admin_token.clone(),
        }
    }

    async fn create_user(&self, username: &str, email: &str) -> (StatusCode, Value) {
        let r = self
            .client
            .post(format!("{}/api/v1/admin/users", self.base))
            .bearer_auth(&self.admin)
            .json(
                &json!({"username": username, "email": email, "password": PASSWORD,
                          "display_name": "Test User"}),
            )
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    async fn login(&self, login: &str, password: &str) -> (StatusCode, Value) {
        let r = self
            .client
            .post(format!("{}/api/v1/auth/login", self.base))
            .json(&json!({"login": login, "password": password}))
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    async fn login_token(&self, login: &str) -> String {
        let (status, body) = self.login(login, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["data"]["token"].as_str().unwrap().to_string()
    }

    async fn get_with(&self, token: &str, path: &str) -> StatusCode {
        self.client
            .get(format!("{}{path}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn admin_patch(&self, user_id: &str, body: Value) -> StatusCode {
        self.client
            .patch(format!("{}/api/v1/admin/users/{user_id}", self.base))
            .bearer_auth(&self.admin)
            .json(&body)
            .send()
            .await
            .unwrap()
            .status()
    }
}

#[tokio::test]
async fn create_login_and_use_the_token_everywhere() {
    let server = TestServer::start().await;
    let api = Api::new(&server);

    let (status, body) = api.create_user("alice", "Alice@Example.org").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["username"], "alice");
    assert!(
        body["data"].get("password_hash").is_none(),
        "hash must never be returned"
    );

    // by username, by email (any case), and username is case-insensitive
    for login in ["alice", "ALICE", "alice@example.org", "ALICE@EXAMPLE.ORG"] {
        let (status, body) = api.login(login, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{login}: {body}");
        assert!(
            body["data"]["token"]
                .as_str()
                .unwrap()
                .starts_with("girust_")
        );
        assert_eq!(body["data"]["user"]["username"], "alice");
        assert!(body["data"]["expires_at"].is_string());
    }

    let token = api.login_token("alice").await;
    assert_eq!(api.get_with(&token, "/api/v1/user").await, StatusCode::OK);
    assert_eq!(api.get_with(&token, "/api/v1/repos").await, StatusCode::OK);

    // the same token is the password for git over HTTP, and the new account owns its namespace
    let work = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(work.path())
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("f"), "x").unwrap();
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "c"]);
    let host = server.base_url.trim_start_matches("http://");
    run(&[
        "push",
        &format!("http://x-token:{token}@{host}/git/alice/mine"),
        "main",
    ]);
}

#[tokio::test]
async fn bad_logins_look_identical() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;

    let (s1, b1) = api.login("alice", "wrong password").await;
    let (s2, b2) = api.login("nobody", PASSWORD).await;
    let (s3, b3) = api.login("nobody@example.org", PASSWORD).await;
    assert_eq!(
        (s1, s2, s3),
        (
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED
        )
    );
    assert_eq!(b1, b2);
    assert_eq!(b2, b3);
    assert_eq!(b1["error"], "Invalid credentials");
}

#[tokio::test]
async fn logout_revokes_only_that_token() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;

    let t1 = api.login_token("alice").await;
    let t2 = api.login_token("alice").await;
    let r = api
        .client
        .post(format!("{}/api/v1/auth/logout", api.base))
        .bearer_auth(&t1)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        api.get_with(&t1, "/api/v1/user").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(api.get_with(&t2, "/api/v1/user").await, StatusCode::OK);
}

#[tokio::test]
async fn password_change_revokes_other_sessions_but_not_api_tokens() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (_, body) = api.create_user("alice", "alice@example.org").await;
    let principal_id = body["data"]["principal_id"].as_str().unwrap().to_string();

    let current = api.login_token("alice").await;
    let other = api.login_token("alice").await;

    // an API token created by an admin for the same principal
    let r: Value = api
        .client
        .post(format!(
            "{}/api/v1/admin/principals/{principal_id}/tokens",
            api.base
        ))
        .bearer_auth(&api.admin)
        .json(&json!({"description": "ci"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_token = r["data"]["token"].as_str().unwrap().to_string();

    let change = |current_pw: &str, new_pw: &str| {
        let req = api
            .client
            .put(format!("{}/api/v1/user/password", api.base))
            .bearer_auth(&current)
            .json(&json!({"current_password": current_pw, "new_password": new_pw}));
        async move { req.send().await.unwrap().status() }
    };

    assert_eq!(
        change("not my password", "a brand new password").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(change(PASSWORD, "short").await, StatusCode::BAD_REQUEST);
    assert_eq!(
        change(PASSWORD, "a brand new password").await,
        StatusCode::NO_CONTENT
    );

    assert_eq!(
        api.login("alice", PASSWORD).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.login("alice", "a brand new password").await.0,
        StatusCode::OK
    );

    assert_eq!(
        api.get_with(&current, "/api/v1/user").await,
        StatusCode::OK,
        "current session survives"
    );
    assert_eq!(
        api.get_with(&other, "/api/v1/user").await,
        StatusCode::UNAUTHORIZED,
        "other session revoked"
    );
    assert_eq!(
        api.get_with(&api_token, "/api/v1/repos").await,
        StatusCode::OK,
        "API token untouched"
    );
}

#[tokio::test]
async fn sessions_can_be_listed_and_revoked() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    let a = api.login_token("alice").await;
    let b = api.login_token("alice").await;

    let list: Value = api
        .client
        .get(format!("{}/api/v1/user/sessions", api.base))
        .bearer_auth(&a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sessions = list["data"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);

    let r = api
        .client
        .delete(format!("{}/api/v1/user/sessions", api.base))
        .bearer_auth(&a)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(api.get_with(&a, "/api/v1/user").await, StatusCode::OK);
    assert_eq!(
        api.get_with(&b, "/api/v1/user").await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn account_locks_after_repeated_failures_and_admin_can_unlock() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (_, body) = api.create_user("alice", "alice@example.org").await;
    let id = body["data"]["id"].as_str().unwrap().to_string();

    for _ in 0..10 {
        assert_eq!(
            api.login("alice", "wrong password").await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    // locked: even the right password is refused, with the same generic answer
    let (status, body) = api.login("alice", PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "Invalid credentials");

    assert_eq!(
        api.admin_patch(&id, json!({"unlock": true})).await,
        StatusCode::OK
    );
    assert_eq!(api.login("alice", PASSWORD).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_success_resets_the_failure_counter() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    for _ in 0..9 {
        api.login("alice", "wrong password").await;
    }
    assert_eq!(api.login("alice", PASSWORD).await.0, StatusCode::OK);
    for _ in 0..9 {
        api.login("alice", "wrong password").await;
    }
    assert_eq!(
        api.login("alice", PASSWORD).await.0,
        StatusCode::OK,
        "counter must have reset"
    );
}

#[tokio::test]
async fn disabling_an_account_revokes_all_access() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (_, body) = api.create_user("alice", "alice@example.org").await;
    let id = body["data"]["id"].as_str().unwrap().to_string();
    let principal_id = body["data"]["principal_id"].as_str().unwrap().to_string();

    let login_token = api.login_token("alice").await;
    let r: Value = api
        .client
        .post(format!(
            "{}/api/v1/admin/principals/{principal_id}/tokens",
            api.base
        ))
        .bearer_auth(&api.admin)
        .json(&json!({"description": "ci"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let api_token = r["data"]["token"].as_str().unwrap().to_string();

    assert_eq!(
        api.admin_patch(&id, json!({"is_active": false})).await,
        StatusCode::OK
    );
    // the right password is told the account is suspended; a wrong one learns nothing
    let (status, body) = api.login("alice", PASSWORD).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["code"], "account_suspended");
    assert_eq!(
        api.login("alice", "not the password").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.get_with(&login_token, "/api/v1/user").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.get_with(&api_token, "/api/v1/repos").await,
        StatusCode::UNAUTHORIZED
    );

    // re-enabling restores login (but not the revoked tokens)
    assert_eq!(
        api.admin_patch(&id, json!({"is_active": true})).await,
        StatusCode::OK
    );
    assert_eq!(api.login("alice", PASSWORD).await.0, StatusCode::OK);
}

#[tokio::test]
async fn admin_password_reset_revokes_login_sessions() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (_, body) = api.create_user("alice", "alice@example.org").await;
    let id = body["data"]["id"].as_str().unwrap().to_string();
    let token = api.login_token("alice").await;

    assert_eq!(
        api.admin_patch(&id, json!({"password": "reset by the admin"}))
            .await,
        StatusCode::OK
    );
    assert_eq!(
        api.get_with(&token, "/api/v1/user").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.login("alice", PASSWORD).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        api.login("alice", "reset by the admin").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn validation_and_conflicts() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    assert_eq!(
        api.create_user("alice", "alice@example.org").await.0,
        StatusCode::CREATED
    );

    assert_eq!(
        api.create_user("alice", "other@example.org").await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        api.create_user("bob", "ALICE@example.org").await.0,
        StatusCode::CONFLICT
    );
    for bad_name in ["admin", "Bob", "-bob", "a.b", ""] {
        assert_eq!(
            api.create_user(bad_name, "x@example.org").await.0,
            StatusCode::BAD_REQUEST,
            "{bad_name:?}"
        );
    }
    assert_eq!(
        api.create_user("carol", "not-an-email").await.0,
        StatusCode::BAD_REQUEST
    );

    let short = api
        .client
        .post(format!("{}/api/v1/admin/users", api.base))
        .bearer_auth(&api.admin)
        .json(&json!({"username": "dave", "email": "d@example.org", "password": "short"}))
        .send()
        .await
        .unwrap();
    assert_eq!(short.status(), StatusCode::BAD_REQUEST);

    // a failed creation must not leave a half-made account (namespace) behind
    let ns = api
        .client
        .get(format!("{}/api/v1/admin/namespaces/bob", api.base))
        .bearer_auth(&api.admin)
        .send()
        .await
        .unwrap();
    assert_eq!(ns.status(), StatusCode::NOT_FOUND);

    // only admins can create users
    let token = api.login_token("alice").await;
    let r = api
        .client
        .post(format!("{}/api/v1/admin/users", api.base))
        .bearer_auth(&token)
        .json(&json!({"username": "eve", "email": "e@example.org", "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn profile_updates() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    api.create_user("bob", "bob@example.org").await;
    let token = api.login_token("alice").await;

    let patch = |body: Value| {
        let req = api
            .client
            .patch(format!("{}/api/v1/user", api.base))
            .bearer_auth(&token)
            .json(&body);
        async move { req.send().await.unwrap() }
    };
    let r = patch(json!({"display_name": "Alice L.", "email": "alice.new@example.org"})).await;
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["data"]["display_name"], "Alice L.");
    assert_eq!(body["data"]["email"], "alice.new@example.org");

    assert_eq!(
        patch(json!({"email": "BOB@example.org"})).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        patch(json!({"email": "nope"})).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        patch(json!({"display_name": "x".repeat(101)}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );

    // the admin token is not a user and has no profile
    assert_eq!(
        api.get_with(&api.admin, "/api/v1/user").await,
        StatusCode::FORBIDDEN
    );
}

const ED_PUB: &str = include_str!("fixtures/ssh/ed.pub");
const EC_PUB: &str = include_str!("fixtures/ssh/ec.pub");
const RSA_PUB: &str = include_str!("fixtures/ssh/rsa.pub");
const WEAK_PUB: &str = include_str!("fixtures/ssh/weak.pub");
const ED_FP: &str = include_str!("fixtures/ssh/ed.fingerprint");

impl Api {
    async fn add_key(&self, token: &str, title: Option<&str>, key: &str) -> (StatusCode, Value) {
        let mut body = json!({ "key": key });
        if let Some(t) = title {
            body["title"] = json!(t);
        }
        let r = self
            .client
            .post(format!("{}/api/v1/user/keys", self.base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn ssh_key_lifecycle() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    let token = api.login_token("alice").await;

    // the fingerprint is OpenSSH's (checked against ssh-keygen output), the comment becomes the title
    let (status, body) = api.add_key(&token, None, ED_PUB).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["fingerprint_sha256"], ED_FP.trim());
    assert_eq!(body["data"]["title"], "ed@test");
    assert_eq!(body["data"]["key_type"], "ssh-ed25519");
    assert!(
        !body["data"]["public_key"]
            .as_str()
            .unwrap()
            .contains("ed@test")
    );
    let ed_id = body["data"]["id"].as_str().unwrap().to_string();

    assert_eq!(
        api.add_key(&token, Some("work laptop"), EC_PUB).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        api.add_key(&token, Some("rsa"), RSA_PUB).await.0,
        StatusCode::CREATED
    );

    let list: Value = api
        .client
        .get(format!("{}/api/v1/user/keys", api.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["data"].as_array().unwrap().len(), 3);

    assert_eq!(
        api.get_with(&token, &format!("/api/v1/user/keys/{ed_id}"))
            .await,
        StatusCode::OK
    );
    let r = api
        .client
        .delete(format!("{}/api/v1/user/keys/{ed_id}", api.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        api.get_with(&token, &format!("/api/v1/user/keys/{ed_id}"))
            .await,
        StatusCode::NOT_FOUND
    );

    // once deleted, the same key can be added again
    assert_eq!(
        api.add_key(&token, None, ED_PUB).await.0,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn ssh_key_rejections_and_isolation() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    api.create_user("bob", "bob@example.org").await;
    let alice = api.login_token("alice").await;
    let bob = api.login_token("bob").await;

    // bad input
    assert_eq!(
        api.add_key(&alice, None, WEAK_PUB).await.0,
        StatusCode::BAD_REQUEST,
        "1024-bit RSA"
    );
    assert_eq!(
        api.add_key(&alice, None, "not a key").await.0,
        StatusCode::BAD_REQUEST
    );
    let private = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----";
    let (status, body) = api.add_key(&alice, Some("x"), private).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("PRIVATE"));
    assert_eq!(
        api.add_key(
            &alice,
            Some("   "),
            ED_PUB.trim().rsplit_once(' ').unwrap().0
        )
        .await
        .0,
        StatusCode::BAD_REQUEST,
        "no title and no comment"
    );
    assert_eq!(
        api.add_key(&alice, Some(&"t".repeat(101)), ED_PUB).await.0,
        StatusCode::BAD_REQUEST
    );

    // a key belongs to one account only; the refusal does not say whose
    let (_, body) = api.add_key(&alice, None, ED_PUB).await;
    let alice_key = body["data"]["id"].as_str().unwrap().to_string();
    let (status, body) = api.add_key(&bob, None, ED_PUB).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "This key is already in use");

    // bob cannot see or delete alice's key (404, not 403)
    assert_eq!(
        api.get_with(&bob, &format!("/api/v1/user/keys/{alice_key}"))
            .await,
        StatusCode::NOT_FOUND
    );
    let r = api
        .client
        .delete(format!("{}/api/v1/user/keys/{alice_key}", api.base))
        .bearer_auth(&bob)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        api.get_with(&alice, &format!("/api/v1/user/keys/{alice_key}"))
            .await,
        StatusCode::OK
    );

    // no token, no keys
    let r = api
        .client
        .get(format!("{}/api/v1/user/keys", api.base))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn ssh_key_count_is_capped() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    let token = api.login_token("alice").await;

    // 50 distinct valid keys, generated with ssh-keygen
    let dir = tempfile::tempdir().unwrap();
    for i in 0..51 {
        let path = dir.path().join(format!("k{i}"));
        let st = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                &format!("k{i}"),
                "-f",
            ])
            .arg(&path)
            .status()
            .unwrap();
        assert!(st.success());
        let pubkey = std::fs::read_to_string(path.with_extension("pub")).unwrap();
        let (status, _) = api.add_key(&token, None, &pubkey).await;
        if i < 50 {
            assert_eq!(status, StatusCode::CREATED, "key {i}");
        } else {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "the 51st key must be refused"
            );
        }
    }
}

fn in_days(days: i64) -> String {
    (Timestamp::now() + girust::time::days(days)).to_string()
}

#[tokio::test]
async fn ssh_key_expiry_is_validated_shown_and_editable() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", "alice@example.org").await;
    api.create_user("bob", "bob@example.org").await;
    let alice = api.login_token("alice").await;
    let bob = api.login_token("bob").await;

    let add = |token: String, key: &'static str, expires: Value| {
        let req = api
            .client
            .post(format!("{}/api/v1/user/keys", api.base))
            .bearer_auth(token)
            .json(&json!({ "key": key, "expires_at": expires }));
        async move { req.send().await.unwrap() }
    };

    // rejected: in the past, absurdly far away, not a date
    for bad in [
        json!((Timestamp::now() - girust::time::days(1)).to_string()),
        json!(in_days(365 * 11)),
    ] {
        let r = add(alice.clone(), ED_PUB, bad.clone()).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    assert_eq!(
        add(alice.clone(), ED_PUB, json!("next tuesday"))
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "unparsable dates are rejected by the JSON layer"
    );

    // accepted and reported; not expired
    let r = add(alice.clone(), ED_PUB, json!(in_days(30))).await;
    assert_eq!(r.status(), StatusCode::CREATED);
    let body: Value = r.json().await.unwrap();
    assert!(body["data"]["expires_at"].is_string(), "{body}");
    assert_eq!(body["data"]["expired"], false);
    let id = body["data"]["id"].as_str().unwrap().to_string();

    // a key without expiry says so
    let r = add(alice.clone(), EC_PUB, Value::Null).await;
    let body2: Value = r.json().await.unwrap();
    assert!(
        body2["data"].get("expires_at").is_none(),
        "no expiry => field absent"
    );
    assert_eq!(body2["data"]["expired"], false);
    let ec_id = body2["data"]["id"].as_str().unwrap().to_string();

    let patch = |token: String, id: String, body: Value| {
        let req = api
            .client
            .patch(format!("{}/api/v1/user/keys/{id}", api.base))
            .bearer_auth(token)
            .json(&body);
        async move { req.send().await.unwrap() }
    };

    // extend, then add one to the key that had none, then clear
    let r = patch(
        alice.clone(),
        id.clone(),
        json!({"expires_at": in_days(90)}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = patch(
        alice.clone(),
        ec_id.clone(),
        json!({"expires_at": in_days(1)}),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = patch(alice.clone(), id.clone(), json!({"expires_at": null})).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cleared: Value = r.json().await.unwrap();
    assert!(cleared["data"].get("expires_at").is_none(), "{cleared}");

    // invalid patches
    assert_eq!(
        patch(alice.clone(), id.clone(), json!({})).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        patch(alice.clone(), id.clone(), json!({"expires_at": 12345}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        patch(alice.clone(), id.clone(), json!({"expires_at": "soon"}))
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        patch(
            alice.clone(),
            id.clone(),
            json!({"expires_at": (Timestamp::now() - girust::time::hours(1)).to_string()})
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST,
        "cannot set an expiry in the past"
    );

    // other users cannot touch it (404, not 403)
    assert_eq!(
        patch(bob, id, json!({"expires_at": in_days(1)}))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}
