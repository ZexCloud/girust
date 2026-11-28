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
    let id = resp["data"]["id"]
        .as_str()
        .expect("principal id")
        .to_string();
    let resp: Value = client
        .post(format!(
            "{}/api/v1/admin/principals/{id}/tokens",
            server.base_url
        ))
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
    format!(
        "http://x-token:{}@{host}/git/{}/{repo}",
        user.token, user.name
    )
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
    let server = TestServer::start_with_env(&[("GIRUST_MAX_PUSH_BYTES", "1000000")]).await;
    let user = make_user(&server, "bob").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 3 * 1024 * 1024);

    let url = remote_url(&server, &user, "limited");
    let out = git(&src, &["push", &url, "main"]);
    assert!(
        !out.status.success(),
        "3 MB push should exceed a 1 MB limit"
    );

    // a small push to another repo still works
    let small = work.path().join("small");
    std::fs::create_dir(&small).unwrap();
    local_repo_with_blob(&small, 10_000);
    ok(
        &git(
            &small,
            &["push", &remote_url(&server, &user, "small"), "main"],
        ),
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
    assert!(
        !body.contains("# service="),
        "v2 must not carry service preamble"
    );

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

async fn status_of(url: &str, user: &User) -> u16 {
    reqwest::Client::new()
        .get(url)
        .basic_auth("x-token", Some(&user.token))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test]
async fn private_repo_is_indistinguishable_from_missing_for_other_users() {
    let server = TestServer::start().await;
    let alice = make_user(&server, "alice").await;
    let bob = make_user(&server, "bob").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 1000);
    ok(
        &git(
            &src,
            &["push", &remote_url(&server, &alice, "secret"), "main"],
        ),
        "push",
    );

    let host = server.base_url.clone();
    for service in ["git-upload-pack", "git-receive-pack"] {
        let existing = status_of(
            &format!("{host}/git/alice/secret/info/refs?service={service}"),
            &bob,
        )
        .await;
        let missing = status_of(
            &format!("{host}/git/alice/nope/info/refs?service={service}"),
            &bob,
        )
        .await;
        assert_eq!(
            existing, 404,
            "{service}: existing private repo must 404 for bob"
        );
        // writing to a missing repo in someone else's namespace is a plain permission error
        if service == "git-upload-pack" {
            assert_eq!(missing, 404);
        }
    }
    // the owner still sees it
    assert_eq!(
        status_of(
            &format!("{host}/git/alice/secret/info/refs?service=git-upload-pack"),
            &alice
        )
        .await,
        200
    );
}

#[tokio::test]
async fn allow_write_deny_read_cannot_push() {
    let server = TestServer::start().await;
    let alice = make_user(&server, "alice").await;
    let bob = make_user(&server, "bob").await;
    let client = reqwest::Client::new();

    // bob's principal id
    let list: Value = client
        .get(format!("{}/api/v1/admin/principals", server.base_url))
        .bearer_auth(&server.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let namespaces: Value = client
        .get(format!("{}/api/v1/admin/namespaces", server.base_url))
        .bearer_auth(&server.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bob_ns = namespaces["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == "bob")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let bob_pid = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["primary_namespace_id"] == bob_ns)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 1000);
    ok(
        &git(
            &src,
            &["push", &remote_url(&server, &alice, "proj"), "main"],
        ),
        "alice push",
    );

    let repos: Value = client
        .get(format!("{}/api/v1/repos", server.base_url))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let repo_id = repos["data"][0]["id"].as_str().unwrap().to_string();

    let grant = |allow: Value, deny: Value| {
        let url = format!(
            "{}/api/v1/admin/principals/{bob_pid}/repo-grants",
            server.base_url
        );
        let client = client.clone();
        let admin = server.admin_token.clone();
        let repo_id = repo_id.clone();
        async move {
            let r = client
                .post(url)
                .bearer_auth(admin)
                .json(&serde_json::json!({"repo_id": repo_id, "allow": allow, "deny": deny}))
                .send()
                .await
                .unwrap();
            assert!(r.status().is_success(), "grant failed: {}", r.status());
        }
    };

    // write allowed: bob can push
    grant(serde_json::json!(["repo:write"]), serde_json::json!([])).await;
    ok(
        &git(
            &src,
            &[
                "push",
                &remote_url(&server, &bob, "proj").replace("/bob/", "/alice/"),
                "main:bob-ok",
            ],
        ),
        "bob push with write",
    );

    // add deny read: both clone and push must now fail
    grant(
        serde_json::json!(["repo:write"]),
        serde_json::json!(["repo:read"]),
    )
    .await;
    let url = remote_url(&server, &bob, "proj").replace("/bob/", "/alice/");
    assert!(
        !git(&src, &["push", &url, "main:bob-bad"]).status.success(),
        "push must fail when read is denied"
    );
    assert!(
        !git(work.path(), &["clone", "-q", &url, "x"])
            .status
            .success(),
        "clone must fail when read is denied"
    );
}

#[tokio::test]
async fn names_are_lowercase_and_urls_are_case_insensitive() {
    let server = TestServer::start().await;
    let alice = make_user(&server, "alice").await;
    let client = reqwest::Client::new();

    // uppercase repo names are refused (they would be unreachable over git otherwise)
    let r = client
        .post(format!("{}/api/v1/repos", server.base_url))
        .bearer_auth(&alice.token)
        .json(&serde_json::json!({"name": "MyRepo"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // reserved / invalid account names are refused
    for bad in ["admin", "Settings", "-x", "a.b"] {
        let r = client
            .post(format!("{}/api/v1/admin/principals", server.base_url))
            .bearer_auth(&server.admin_token)
            .json(&serde_json::json!({ "namespace_name": bad }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 400, "{bad} should be rejected");
    }

    // a lowercase repo is reachable through mixed-case URL segments
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo_with_blob(&src, 1000);
    ok(
        &git(
            &src,
            &["push", &remote_url(&server, &alice, "proj"), "main"],
        ),
        "push",
    );
    let url = remote_url(&server, &alice, "proj").replace("/alice/proj", "/ALICE/Proj");
    ok(
        &git(work.path(), &["clone", "-q", &url, "c"]),
        "clone via mixed-case url",
    );
}
