//! Limits are configurable (environment and server.toml), validated, and actually applied.
mod common;

use std::path::Path;
use std::process::Command;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

struct Api {
    client: Client,
    base: String,
}

impl Api {
    async fn new(server: &TestServer) -> Self {
        let api = Self {
            client: Client::new(),
            base: server.base_url.clone(),
        };
        let st = api
            .client
            .post(format!("{}/api/v1/admin/users", api.base))
            .bearer_auth(&server.admin_token)
            .json(&json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, StatusCode::CREATED);
        api
    }

    async fn login(&self, login: &str, password: &str) -> reqwest::Response {
        self.client
            .post(format!("{}/api/v1/auth/login", self.base))
            .json(&json!({"login": login, "password": password}))
            .send()
            .await
            .unwrap()
    }

    async fn failures(&self, n: usize) {
        for i in 0..n {
            let r = self.login(&format!("ghost{i}"), "wrong password").await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "failure {i}");
        }
    }
}

#[tokio::test]
async fn the_failed_login_limit_follows_the_environment() {
    let server = TestServer::start_with_env(&[("GIRUST_LOGIN_FAILURES_PER_WINDOW", "3")]).await;
    let api = Api::new(&server).await;
    api.failures(3).await;
    let r = api.login("ghost-x", "wrong password").await;
    assert_eq!(
        r.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the 4th failure must be blocked (default would allow 20)"
    );
}

#[tokio::test]
async fn the_attempt_rate_limit_follows_the_environment() {
    let server = TestServer::start_with_env(&[("GIRUST_LOGIN_ATTEMPTS_PER_MINUTE", "4")]).await;
    let api = Api::new(&server).await;
    for i in 0..4 {
        assert_eq!(
            api.login("alice", PASSWORD).await.status(),
            StatusCode::OK,
            "login {i}"
        );
    }
    assert_eq!(
        api.login("alice", PASSWORD).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn the_account_lockout_threshold_follows_the_environment() {
    let server = TestServer::start_with_env(&[
        ("GIRUST_ACCOUNT_LOCKOUT_FAILURES", "3"),
        ("GIRUST_ACCOUNT_LOCKOUT_MINUTES", "30"),
    ])
    .await;
    let api = Api::new(&server).await;
    for _ in 0..3 {
        assert_eq!(
            api.login("alice", "wrong password").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    // locked after 3 (the default would need 10): even the right password is refused
    let r = api.login("alice", PASSWORD).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        "Invalid credentials"
    );
}

#[tokio::test]
async fn the_session_lifetime_follows_the_environment() {
    let server = TestServer::start_with_env(&[("GIRUST_SESSION_DAYS", "2")]).await;
    let api = Api::new(&server).await;
    let body: Value = api.login("alice", PASSWORD).await.json().await.unwrap();
    let expires: chrono::DateTime<chrono::Utc> = body["data"]["expires_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let hours = (expires - chrono::Utc::now()).num_hours();
    assert!(
        (46..=48).contains(&hours),
        "expected ~2 days, got {hours} hours"
    );
}

fn write_config(dir: &Path, limits: &str) -> String {
    let path = dir.join("server.toml");
    std::fs::write(&path, format!("[limits]\n{limits}\n")).unwrap();
    path.to_string_lossy().into_owned()
}

#[tokio::test]
async fn limits_can_come_from_server_toml_and_the_environment_wins() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        "login_failures_per_window = 2\nsession_days = 3",
    );

    // file only
    let server = TestServer::start_custom(&[], &["--config", &config]).await;
    let api = Api::new(&server).await;
    // the session lifetime comes from the file (checked first, while this client is not yet blocked)
    let body: Value = api.login("alice", PASSWORD).await.json().await.unwrap();
    let expires: chrono::DateTime<chrono::Utc> = body["data"]["expires_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let hours = (expires - chrono::Utc::now()).num_hours();
    assert!(
        (70..=72).contains(&hours),
        "session_days = 3 from the file, got {hours} hours"
    );
    // and so does the failure limit: 2 allowed, the 3rd is blocked
    api.failures(2).await;
    assert_eq!(
        api.login("ghost-x", "wrong password").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(server);

    // file + environment: the environment value (4) replaces the file value (2)
    let server = TestServer::start_custom(
        &[("GIRUST_LOGIN_FAILURES_PER_WINDOW", "4")],
        &["--config", &config],
    )
    .await;
    let api = Api::new(&server).await;
    api.failures(4).await;
    assert_eq!(
        api.login("ghost-x", "wrong password").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

/// Runs `girust serve` and returns (exit success, stderr). The server must refuse to start.
fn serve_refusing(env: &[(&str, &str)], config: Option<&str>) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust");
    let init = Command::new(&bin)
        .args(["admin", "init", "--non-interactive", "--data-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(init.status.success());
    let mut cmd = Command::new(&bin);
    cmd.args(["serve", "--port", "0", "--data-dir"])
        .arg(dir.path());
    if let Some(c) = config {
        cmd.args(["--config", c]);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[tokio::test]
async fn invalid_limits_stop_the_server_with_a_message_naming_the_setting() {
    let _ = TestServer::start().await; // makes sure the release binary is built

    let (ok, err) = serve_refusing(&[("GIRUST_ACCOUNT_LOCKOUT_FAILURES", "0")], None);
    assert!(!ok);
    assert!(err.contains("account_lockout_failures"), "{err}");

    let (ok, err) = serve_refusing(&[("GIRUST_SESSION_DAYS", "a month")], None);
    assert!(!ok);
    assert!(err.contains("GIRUST_SESSION_DAYS"), "{err}");

    let dir = tempfile::tempdir().unwrap();
    let typo = write_config(dir.path(), "session_dayz = 7");
    let (ok, err) = serve_refusing(&[], Some(&typo));
    assert!(!ok);
    assert!(err.contains("session_dayz"), "{err}");

    let zero = write_config(dir.path(), "login_attempts_per_minute = 0");
    let (ok, err) = serve_refusing(&[], Some(&zero));
    assert!(!ok);
    assert!(err.contains("login_attempts_per_minute"), "{err}");
}
