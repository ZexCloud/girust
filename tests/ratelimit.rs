//! Per-client login rate limiting against a real server.
mod common;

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
            .json(&json!({"username": "alice", "email": "alice@example.org", "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, StatusCode::CREATED);
        api
    }

    async fn login(
        &self,
        login: &str,
        password: &str,
        forwarded_for: Option<&str>,
    ) -> reqwest::Response {
        let mut req = self
            .client
            .post(format!("{}/api/v1/auth/login", self.base))
            .json(&json!({"login": login, "password": password}));
        if let Some(xff) = forwarded_for {
            req = req.header("X-Forwarded-For", xff);
        }
        req.send().await.unwrap()
    }

    /// 20 failed logins for different, nonexistent names (so no account lockout is involved).
    async fn burn_failures(&self, n: usize, xff: Option<&str>) {
        for i in 0..n {
            let r = self
                .login(&format!("ghost{i}"), "wrong password", xff)
                .await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
        }
    }
}

#[tokio::test]
async fn failed_logins_are_limited_per_client_and_a_blocked_client_is_refused_outright() {
    let server = TestServer::start().await;
    let api = Api::new(&server).await;

    // a token obtained before the block keeps working: the limit is on logins only
    let token = {
        let r: Value = api
            .login("alice", PASSWORD, None)
            .await
            .json()
            .await
            .unwrap();
        r["data"]["token"].as_str().unwrap().to_string()
    };

    api.burn_failures(20, None).await;

    let blocked = api.login("ghost-final", "wrong password", None).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = blocked
        .headers()
        .get("retry-after")
        .expect("429 must carry Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=900).contains(&retry), "retry-after {retry}");
    let body: Value = blocked.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("Too many"),
        "{body}"
    );

    // even the right password is refused while blocked
    assert_eq!(
        api.login("alice", PASSWORD, None).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );

    // everything that is not a login is unaffected
    let r = api
        .client
        .get(format!("{}/api/v1/user", api.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(
        reqwest::get(format!("{}/health", api.base))
            .await
            .unwrap()
            .status()
            .is_success()
    );
}

#[tokio::test]
async fn the_total_attempt_rate_is_limited_even_when_logins_succeed() {
    let server = TestServer::start().await;
    let api = Api::new(&server).await;

    // `Api::new` made no login attempt; 30 successful logins fit in the minute
    for i in 0..30 {
        let r = api.login("alice", PASSWORD, None).await;
        assert_eq!(r.status(), StatusCode::OK, "login {i}");
    }
    let r = api.login("alice", PASSWORD, None).await;
    assert_eq!(
        r.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "the 31st attempt within a minute"
    );
    assert!(r.headers().get("retry-after").is_some());
}

#[tokio::test]
async fn a_forged_x_forwarded_for_does_not_evade_the_limit_by_default() {
    // no trusted proxies configured: the header must be ignored
    let server = TestServer::start().await;
    let api = Api::new(&server).await;

    for i in 0..20 {
        let xff = format!("203.0.113.{i}");
        let r = api
            .login(&format!("ghost{i}"), "wrong password", Some(&xff))
            .await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let r = api
        .login("ghost-x", "wrong password", Some("203.0.113.200"))
        .await;
    assert_eq!(
        r.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "spoofing the header must not help"
    );
}

#[tokio::test]
async fn behind_a_trusted_proxy_clients_are_told_apart_by_forwarded_for() {
    let server = TestServer::start_with_args(&["--trusted-proxy", "127.0.0.1"]).await;
    let api = Api::new(&server).await;

    // client A exhausts its failures
    api.burn_failures(20, Some("198.51.100.1")).await;
    let a = api
        .login("ghost-a", "wrong password", Some("198.51.100.1"))
        .await;
    assert_eq!(a.status(), StatusCode::TOO_MANY_REQUESTS);

    // client B (another address behind the same proxy) is not affected and can log in
    let b = api.login("alice", PASSWORD, Some("198.51.100.2")).await;
    assert_eq!(b.status(), StatusCode::OK);

    // a forged leading entry does not help client A: the rightmost untrusted address counts
    let a_forged = api
        .login("ghost-a2", "wrong password", Some("9.9.9.9, 198.51.100.1"))
        .await;
    assert_eq!(a_forged.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_client_address_is_recorded_on_login_sessions() {
    // direct connection: the socket peer
    let server = TestServer::start().await;
    let api = Api::new(&server).await;
    let r: Value = api
        .login("alice", PASSWORD, Some("1.2.3.4"))
        .await
        .json()
        .await
        .unwrap();
    let token = r["data"]["token"].as_str().unwrap().to_string();
    let sessions: Value = api
        .client
        .get(format!("{}/api/v1/user/sessions", api.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        sessions["data"][0]["ip"], "127.0.0.1",
        "an untrusted header must not be recorded"
    );

    // behind a trusted proxy: the forwarded client address
    let server = TestServer::start_with_args(&["--trusted-proxy", "127.0.0.1"]).await;
    let api = Api::new(&server).await;
    let r: Value = api
        .login("alice", PASSWORD, Some("198.51.100.77"))
        .await
        .json()
        .await
        .unwrap();
    let token = r["data"]["token"].as_str().unwrap().to_string();
    let sessions: Value = api
        .client
        .get(format!("{}/api/v1/user/sessions", api.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sessions["data"][0]["ip"], "198.51.100.77");
}

#[tokio::test]
async fn an_invalid_trusted_proxy_setting_stops_the_server_with_a_clear_error() {
    // the harness only starts valid servers, so run the binary directly
    let dir = tempfile::tempdir().unwrap();
    let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust");
    let _ = TestServer::start().await; // makes sure the release binary is built
    let init = std::process::Command::new(&bin)
        .args(["admin", "init", "--non-interactive", "--data-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(init.status.success());
    let out = std::process::Command::new(&bin)
        .args([
            "serve",
            "--port",
            "0",
            "--trusted-proxy",
            "not-an-address",
            "--data-dir",
        ])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("invalid trusted proxy 'not-an-address'"),
        "{err}"
    );
}
