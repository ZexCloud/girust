//! Smart-HTTP regression tests: large pushes, size limits, protocol v2.
mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::TestServer;
use serde_json::Value;

struct User {
    name: String,
    token: String,
}

async fn make_user(server: &TestServer, name: &str) -> User {
    let client = reqwest::Client::new();
    let resp: Value = client
        .post(format!("{}/api/v1/admin/principals", server.base_url))
        .bearer_auth(&server.admin_token)
        .json(&serde_json::json!({ "namespace_name": name }))
        .send()
        .await
        .expect("create principal")
        .json()
        .await
        .expect("principal json");
    let id = resp["data"]["id"].as_str().expect("principal id").to_string();
    let resp: Value = client
        .post(format!("{}/api/v1/admin/principals/{id}/tokens", server.base_url))
        .bearer_auth(&server.admin_token)
        .json(&serde_json::json!({ "description": "t" }))
        .send()
        .await
        .expect("create token")
        .json()
        .await
        .expect("token json");
    User {
        name: name.to_string(),
        token: resp["data"]["token"].as_str().expect("token").to_string(),
    }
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

fn ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Creates a local repo with one commit containing `size` pseudo-random bytes.
fn local_repo_with_blob(dir: &Path, size: usize) {
    ok(&git(dir, &["init", "-q", "-b", "main"]), "init");
    // xorshift keeps the data incompressible without pulling in a rand dependency here
    let mut x: u64 = 0x9E3779B97F4A7C15;
    let data: Vec<u8> = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect();
    std::fs::write(dir.join("blob.bin"), data).unwrap();
    ok(&git(dir, &["add", "."]), "add");
    ok(&git(dir, &["commit", "-q", "-m", "blob"]), "commit");
}

fn remote_url(server: &TestServer, user: &User, repo: &str) -> String {
    let host = server.base_url.trim_start_matches("http://");
    format!("http://x-token:{}@{host}/git/{}/{repo}", user.token, user.name)
}

#[tokio::test]
async fn large_push_and_clone_roundtrip() {
    let server = TestServer::start().await;
    let user = make_user(&server, "alice").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 12 * 1024 * 1024); // well over the old 2 MB axum limit

    let url = remote_url(&server, &user, "big");
    ok(&git(&src, &["push", &url, "main"]), "push 12 MB");

    let dst = work.path().join("dst");
    ok(&git(work.path(), &["clone", "-q", &url, "dst"]), "clone");
    assert_eq!(
        std::fs::read(src.join("blob.bin")).unwrap(),
        std::fs::read(dst.join("blob.bin")).unwrap(),
        "cloned blob differs from pushed blob"
    );
}

#[tokio::test]
async fn push_over_configured_limit_is_rejected_but_small_push_works() {
    let server = TestServer::start_with_env(&[("FORGE_MAX_PUSH_BYTES", "1000000")]).await;
    let user = make_user(&server, "bob").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 3 * 1024 * 1024);

    let url = remote_url(&server, &user, "limited");
    let out = git(&src, &["push", &url, "main"]);
    assert!(!out.status.success(), "3 MB push should exceed a 1 MB limit");

    // a small push to another repo still works
    let small = work.path().join("small");
    std::fs::create_dir(&small).unwrap();
    local_repo_with_blob(&small, 10_000);
    ok(
        &git(&small, &["push", &remote_url(&server, &user, "small"), "main"]),
        "small push",
    );
}

#[tokio::test]
async fn protocol_v2_is_served() {
    let server = TestServer::start().await;
    let user = make_user(&server, "carol").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 1000);
    let url = remote_url(&server, &user, "v2");
    ok(&git(&src, &["push", &url, "main"]), "push");

    // advertisement for v2 starts with "version 2" and has no "# service=" preamble
    let resp = reqwest::Client::new()
        .get(format!("{url}/info/refs?service=git-upload-pack"))
        .header("Git-Protocol", "version=2")
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let body = resp.text().await.unwrap();
    assert!(body.contains("version 2"), "no v2 advertisement: {body:?}");
    assert!(!body.contains("# service="), "v2 must not carry service preamble");

    // and a real clone negotiates v2
    let out = Command::new("git")
        .current_dir(work.path())
        .args(["-c", "protocol.version=2", "clone", "-q", &url, "c"])
        .env("GIT_TRACE_PACKET", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    ok(&out, "v2 clone");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("version 2"),
        "clone did not use protocol v2"
    );
}
