//! Admin users: ordinary accounts with the admin flag may use the admin API.
mod common;

use std::process::Command;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

struct Api {
    client: Client,
    base: String,
    admin_token: String,
}

impl Api {
    fn new(server: &TestServer) -> Self {
        Self {
            client: Client::new(),
            base: server.base_url.clone(),
            admin_token: server.admin_token.clone(),
        }
    }

    /// Creates a user with the bootstrap admin token and returns (user id, principal id).
    async fn create_user(&self, name: &str, is_admin: bool) -> (String, String) {
        let r: Value = self
            .client
            .post(format!("{}/api/v1/admin/users", self.base))
            .bearer_auth(&self.admin_token)
            .json(
                &json!({"username": name, "email": format!("{name}@example.org"),
                          "password": PASSWORD, "is_admin": is_admin}),
            )
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(r["data"]["is_admin"], is_admin, "{r}");
        (
            r["data"]["id"].as_str().unwrap().to_string(),
            r["data"]["principal_id"].as_str().unwrap().to_string(),
        )
    }

    async fn login(&self, name: &str) -> String {
        let r: Value = self
            .client
            .post(format!("{}/api/v1/auth/login", self.base))
            .json(&json!({"login": name, "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["data"]["token"].as_str().unwrap().to_string()
    }

    async fn get(&self, token: &str, path: &str) -> StatusCode {
        self.client
            .get(format!("{}{path}", self.base))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn patch_user(&self, token: &str, id: &str, body: Value) -> reqwest::Response {
        self.client
            .patch(format!("{}/api/v1/admin/users/{id}", self.base))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn an_admin_user_can_use_the_admin_api_and_a_normal_user_cannot() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.create_user("alice", false).await;
    api.create_user("chief", true).await;
    let alice = api.login("alice").await;
    let root = api.login("chief").await;

    for path in [
        "/api/v1/admin/users",
        "/api/v1/admin/namespaces",
        "/api/v1/admin/principals",
    ] {
        assert_eq!(
            api.get(&root, path).await,
            StatusCode::OK,
            "chief on {path}"
        );
        assert_eq!(
            api.get(&alice, path).await,
            StatusCode::FORBIDDEN,
            "alice on {path}"
        );
    }
    // the profile says so
    let me: Value = api
        .client
        .get(format!("{}/api/v1/user", api.base))
        .bearer_auth(&root)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["data"]["is_admin"], true);

    // an admin user can manage accounts, e.g. create one
    let r = api
        .client
        .post(format!("{}/api/v1/admin/users", api.base))
        .bearer_auth(&root)
        .json(&json!({"username": "carol", "email": "carol@example.org", "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // the bootstrap admin token keeps working
    assert_eq!(
        api.get(&api.admin_token, "/api/v1/admin/users").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn nobody_can_make_themselves_an_admin() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (alice_id, _) = api.create_user("alice", false).await;
    let alice = api.login("alice").await;

    // the self-service profile endpoint has no such field; sending it changes nothing
    let r = api
        .client
        .patch(format!("{}/api/v1/user", api.base))
        .bearer_auth(&alice)
        .json(&json!({"is_admin": true, "display_name": "Alice"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        api.get(&alice, "/api/v1/admin/users").await,
        StatusCode::FORBIDDEN
    );

    // and the admin endpoint refuses her
    let r = api
        .patch_user(&alice, &alice_id, json!({"is_admin": true}))
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        api.get(&alice, "/api/v1/admin/users").await,
        StatusCode::FORBIDDEN
    );

    // a principal that has no user account at all (made through the admin API) is no admin either
    let created: Value = api
        .client
        .post(format!("{}/api/v1/admin/principals", api.base))
        .bearer_auth(&api.admin_token)
        .json(&json!({"namespace_name": "bot"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bot_principal = created["data"]["id"].as_str().unwrap();
    let t: Value = api
        .client
        .post(format!(
            "{}/api/v1/admin/principals/{bot_principal}/tokens",
            api.base
        ))
        .bearer_auth(&api.admin_token)
        .json(&json!({"description": "bot"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bot = t["data"]["token"].as_str().unwrap();
    assert_eq!(
        api.get(bot, "/api/v1/admin/users").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn promotion_and_demotion_take_effect_immediately_for_existing_tokens() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (bob_id, _) = api.create_user("bob", false).await;
    let bob = api.login("bob").await;
    let list = "/api/v1/admin/users";

    assert_eq!(api.get(&bob, list).await, StatusCode::FORBIDDEN);
    let r = api
        .patch_user(&api.admin_token, &bob_id, json!({"is_admin": true}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        api.get(&bob, list).await,
        StatusCode::OK,
        "the SAME token is admin right away"
    );

    let r = api
        .patch_user(&api.admin_token, &bob_id, json!({"is_admin": false}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        api.get(&bob, list).await,
        StatusCode::FORBIDDEN,
        "and loses it right away"
    );
    // demotion does not log him out
    assert_eq!(api.get(&bob, "/api/v1/user").await, StatusCode::OK);
}

#[tokio::test]
async fn disabling_an_admin_ends_their_admin_access() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (root_id, _) = api.create_user("chief", true).await;
    let (_, _) = api.create_user("second", true).await;
    let root = api.login("chief").await;
    let second = api.login("second").await;

    // another admin disables root: all of root's tokens are revoked, so root is out entirely
    let r = api
        .patch_user(&second, &root_id, json!({"is_active": false}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        api.get(&root, "/api/v1/admin/users").await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_admin_cannot_demote_or_disable_themselves_but_others_can() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (root_id, _) = api.create_user("chief", true).await;
    let (second_id, _) = api.create_user("second", true).await;
    let root = api.login("chief").await;

    for body in [json!({"is_admin": false}), json!({"is_active": false})] {
        let r = api.patch_user(&root, &root_id, body.clone()).await;
        assert_eq!(r.status(), StatusCode::CONFLICT, "{body}");
    }
    assert_eq!(
        api.get(&root, "/api/v1/admin/users").await,
        StatusCode::OK,
        "still an admin"
    );

    // changing other things about themselves is fine
    let r = api
        .patch_user(&root, &root_id, json!({"display_name": "Root"}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    // keeping the flag explicitly set is fine too
    let r = api
        .patch_user(&root, &root_id, json!({"is_admin": true}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);

    // but they can demote ANOTHER admin, and the bootstrap token can demote anyone
    let r = api
        .patch_user(&root, &second_id, json!({"is_admin": false}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = api
        .patch_user(&api.admin_token, &root_id, json!({"is_admin": false}))
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        api.get(&root, "/api/v1/admin/users").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_scoped_token_of_an_admin_user_is_never_admin_and_git_still_works() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let (_, root_principal) = api.create_user("chief", true).await;
    let root = api.login("chief").await;

    // root makes a repository and a read-only token limited to it
    let repo: Value = api
        .client
        .post(format!("{}/api/v1/repos", api.base))
        .bearer_auth(&root)
        .json(&json!({"name": "proj"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let repo_id = repo["data"]["id"].as_str().unwrap();
    let scoped: Value = api
        .client
        .post(format!(
            "{}/api/v1/admin/principals/{root_principal}/tokens",
            api.base
        ))
        .bearer_auth(&root)
        .json(&json!({"repo_id": repo_id, "allow": ["repo:read"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scoped = scoped["data"]["token"]
        .as_str()
        .expect("scoped token")
        .to_string();
    assert_eq!(
        api.get(&scoped, "/api/v1/admin/users").await,
        StatusCode::FORBIDDEN,
        "a scoped token must not carry admin rights"
    );

    // an admin user's ordinary token is a normal token for git (unlike the bootstrap admin token)
    let work = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        Command::new("git")
            .current_dir(work.path())
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap()
    };
    assert!(git(&["init", "-q", "-b", "main"]).status.success());
    std::fs::write(work.path().join("f"), "x").unwrap();
    assert!(git(&["add", "."]).status.success());
    assert!(git(&["commit", "-q", "-m", "c"]).status.success());
    let host = api.base.trim_start_matches("http://");
    let push = git(&[
        "push",
        &format!("http://x-token:{root}@{host}/git/chief/proj"),
        "main",
    ]);
    assert!(
        push.status.success(),
        "{}",
        String::from_utf8_lossy(&push.stderr)
    );
}
