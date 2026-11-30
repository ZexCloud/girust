//! Namespace limits: repository count and storage.
mod common;

use std::path::Path;
use std::process::Command;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

struct Fixture {
    server: TestServer,
    client: Client,
    token: String,
}

/// A user "alice" who may create repos in the shared namespace "team" (given the limits).
async fn fixture(repo_limit: Option<i64>, storage_limit: Option<i64>) -> Fixture {
    let server = TestServer::start().await;
    let client = Client::new();
    let admin = &server.admin_token;
    let base = &server.base_url;

    let mut ns = json!({"name": "team"});
    if let Some(l) = repo_limit {
        ns["repo_limit"] = json!(l);
    }
    if let Some(l) = storage_limit {
        ns["storage_limit_bytes"] = json!(l);
    }
    let r: Value = client
        .post(format!("{base}/api/v1/admin/namespaces"))
        .bearer_auth(admin)
        .json(&ns)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ns_id = r["data"]["id"].as_str().unwrap().to_string();

    let r: Value = client
        .post(format!("{base}/api/v1/admin/users"))
        .bearer_auth(admin)
        .json(&json!({"username": "alice", "email": "a@example.org", "password": "correct horse battery"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let principal_id = r["data"]["principal_id"].as_str().unwrap().to_string();

    let st = client
        .post(format!(
            "{base}/api/v1/admin/principals/{principal_id}/namespace-grants"
        ))
        .bearer_auth(admin)
        .json(&json!({"namespace_id": ns_id,
            "allow": ["namespace:write", "repo:admin"]}))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::OK);

    let r: Value = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({"login": "alice", "password": "correct horse battery"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = r["data"]["token"].as_str().unwrap().to_string();
    Fixture {
        server,
        client,
        token,
    }
}

impl Fixture {
    async fn create_repo(&self, name: &str) -> (StatusCode, Value) {
        let r = self
            .client
            .post(format!("{}/api/v1/repos", self.server.base_url))
            .bearer_auth(&self.token)
            .json(&json!({"name": name, "namespace": "team"}))
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    fn remote(&self, repo: &str) -> String {
        let host = self.server.base_url.trim_start_matches("http://");
        format!("http://x-token:{}@{host}/git/team/{repo}", self.token)
    }
}

fn local_repo_with(size: usize, dir: &Path) {
    let run = |args: &[&str]| {
        let o = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    run(&["init", "-q", "-b", "main"]);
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
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "c"]);
}

fn push(dir: &Path, url: &str) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .args(["push", url, "main"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap()
}

#[tokio::test]
async fn repository_limit_applies_to_the_api_and_to_push_to_create() {
    let f = fixture(Some(2), None).await;

    assert_eq!(f.create_repo("one").await.0, StatusCode::CREATED);
    assert_eq!(f.create_repo("two").await.0, StatusCode::CREATED);
    let (status, body) = f.create_repo("three").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["error"].as_str().unwrap().contains("limit"), "{body}");

    // push-to-create hits the same limit, and says why
    let work = tempfile::tempdir().unwrap();
    local_repo_with(1000, work.path());
    let out = push(work.path(), &f.remote("four"));
    assert!(
        !out.status.success(),
        "push-to-create must be refused at the limit"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("403") || err.contains("limit"), "{err}");

    // an existing repo can still be pushed to
    assert!(push(work.path(), &f.remote("one")).status.success());

    // deleting a repository frees a slot
    let repos: Value = f
        .client
        .get(format!("{}/api/v1/repos?namespace=team", f.server.base_url))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = repos["data"][0]["id"].as_str().unwrap().to_string();
    let st = f
        .client
        .delete(format!("{}/api/v1/repos/{id}", f.server.base_url))
        .bearer_auth(&f.token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(f.create_repo("three").await.0, StatusCode::CREATED);
}

#[tokio::test]
async fn storage_limit_stops_pushes_once_the_namespace_is_full() {
    // 300 KiB limit; the first push (~400 KiB) is allowed because usage is recorded afterwards,
    // the next one is refused
    let f = fixture(None, Some(300 * 1024)).await;
    let work = tempfile::tempdir().unwrap();
    local_repo_with(400 * 1024, work.path());

    let first = push(work.path(), &f.remote("big"));
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );

    let second = push(work.path(), &f.remote("another"));
    assert!(!second.status.success());
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(
        err.contains("Storage limit") || err.contains("403"),
        "{err}"
    );

    // pushing to the existing repo is refused too, since the namespace is full
    let more = Command::new("git")
        .current_dir(work.path())
        .args(["commit", "-q", "--allow-empty", "-m", "more"])
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap();
    assert!(more.status.success());
    assert!(!push(work.path(), &f.remote("big")).status.success());

    // reading is never blocked by the storage limit
    let dst = tempfile::tempdir().unwrap();
    let clone = Command::new("git")
        .current_dir(dst.path())
        .args(["clone", "-q", &f.remote("big"), "c"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    assert!(
        clone.status.success(),
        "{}",
        String::from_utf8_lossy(&clone.stderr)
    );
}

#[tokio::test]
async fn namespaces_without_limits_are_unaffected() {
    let f = fixture(None, None).await;
    for i in 0..6 {
        assert_eq!(f.create_repo(&format!("r{i}")).await.0, StatusCode::CREATED);
    }
}

// ---------------------------------------------------------------------------------------------
// concurrency: the limit holds when requests arrive together

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_pushes_cannot_all_slip_under_the_storage_limit() {
    // 300 KiB limit, each push ~400 KiB. Sequentially exactly one is let in (usage is recorded
    // when it finishes, the rest are refused). Fired together, every one used to see an empty
    // namespace and succeed.
    let f = fixture(None, Some(300 * 1024)).await;
    let work = tempfile::tempdir().unwrap();
    local_repo_with(400 * 1024, work.path());

    let dir = work.path().to_path_buf();
    let handles: Vec<_> = (0..6)
        .map(|i| {
            let dir = dir.clone();
            let url = f.remote(&format!("r{i}"));
            tokio::task::spawn_blocking(move || push(&dir, &url).status.success())
        })
        .collect();
    let mut accepted = 0;
    for h in handles {
        if h.await.unwrap() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 1, "exactly one concurrent push may fit");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lfs_uploads_cannot_all_claim_the_same_room() {
    // 1,000,000 byte limit, eight distinct 400,000 byte objects at once: two fit, six do not.
    let f = fixture(None, Some(1_000_000)).await;
    assert_eq!(f.create_repo("lfsrepo").await.0, StatusCode::CREATED);

    let mut uploads = Vec::new();
    for i in 0..8u8 {
        let data: Vec<u8> = (0..400_000u32)
            .map(|n| (n.wrapping_mul(2654435761).rotate_left(u32::from(i) + 1) >> 13) as u8)
            .collect();
        let oid = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&data))
        };
        let url = format!(
            "{}/git/team/lfsrepo.git/info/lfs/objects/{oid}",
            f.server.base_url
        );
        let client = f.client.clone();
        let token = f.token.clone();
        uploads.push(tokio::spawn(async move {
            client
                .put(url)
                .bearer_auth(token)
                .body(data)
                .send()
                .await
                .map(|r| r.status())
        }));
    }
    let mut ok = 0;
    let mut refused = 0;
    for u in uploads {
        match u.await.unwrap() {
            Ok(StatusCode::OK) => ok += 1,
            Ok(StatusCode::INSUFFICIENT_STORAGE) => refused += 1,
            // an early refusal can close the connection while the body is still being sent
            Err(_) => refused += 1,
            Ok(other) => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok, 2, "two 400 KB objects fit in 1 MB (refused: {refused})");
    assert_eq!(refused, 6);
}
