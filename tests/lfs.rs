//! Git LFS: large uploads, integrity checks, and namespace storage accounting.
mod common;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PASSWORD: &str = "correct horse battery";

struct Lfs {
    server: TestServer,
    client: Client,
    token: String,
    principal_id: String,
}

fn blob(size: usize, seed: u64) -> Vec<u8> {
    let mut x: u64 = 0x9E3779B97F4A7C15 ^ seed;
    (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn oid_of(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

impl Lfs {
    /// A user "alice" with a repo "r" in her own namespace.
    async fn new() -> Self {
        Self::with_server(TestServer::start().await).await
    }

    async fn with_server(server: TestServer) -> Self {
        // No connection reuse: when the server refuses an upload up front it answers and closes the
        // connection without reading the body; a pooled dead connection would break the NEXT request.
        let client = Client::builder().pool_max_idle_per_host(0).build().unwrap();
        let base = &server.base_url;
        let st = client
            .post(format!("{base}/api/v1/admin/users"))
            .bearer_auth(&server.admin_token)
            .json(&json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, StatusCode::CREATED);
        let login: Value = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({"login": "alice", "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = login["data"]["token"].as_str().unwrap().to_string();
        let created: Value = client
            .get(format!("{base}/api/v1/admin/users"))
            .bearer_auth(&server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let principal_id = created["data"][0]["principal_id"]
            .as_str()
            .unwrap()
            .to_string();
        let lfs = Self {
            server,
            client,
            token,
            principal_id,
        };
        let st = lfs.create_repo("r", "alice").await;
        assert_eq!(st, StatusCode::CREATED);
        lfs
    }

    fn base(&self) -> &str {
        &self.server.base_url
    }

    async fn create_repo(&self, name: &str, namespace: &str) -> StatusCode {
        self.client
            .post(format!("{}/api/v1/repos", self.base()))
            .bearer_auth(&self.token)
            .json(&json!({"name": name, "namespace": namespace}))
            .send()
            .await
            .unwrap()
            .status()
    }

    fn lfs_url(&self, ns: &str, repo: &str, tail: &str) -> String {
        format!("{}/git/{ns}/{repo}/info/lfs/{tail}", self.base())
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.basic_auth("x-token", Some(&self.token))
    }

    async fn batch(&self, ns: &str, repo: &str, op: &str, objects: &[(&str, usize)]) -> Value {
        let objs: Vec<Value> = objects
            .iter()
            .map(|(oid, size)| json!({"oid": oid, "size": size}))
            .collect();
        let r = self
            .auth(self.client.post(self.lfs_url(ns, repo, "objects/batch")))
            .header("Accept", "application/vnd.git-lfs+json")
            .header("Content-Type", "application/vnd.git-lfs+json")
            .json(&json!({"operation": op, "transfers": ["basic"], "objects": objs}))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "batch failed: {}", r.status());
        r.json().await.unwrap()
    }

    async fn put(&self, ns: &str, repo: &str, oid: &str, data: Vec<u8>) -> reqwest::Response {
        self.auth(
            self.client
                .put(self.lfs_url(ns, repo, &format!("objects/{oid}")))
                .body(data),
        )
        .send()
        .await
        .unwrap()
    }

    /// Uploads that the server refuses before reading the body. Depending on timing the client reads
    /// the refusal status or sees the connection close while it is still sending; both are correct.
    /// The invariant checked either way: the object was not stored.
    async fn put_refused(
        &self,
        ns: &str,
        repo: &str,
        oid: &str,
        data: Vec<u8>,
        expected: StatusCode,
    ) {
        let outcome = self
            .auth(
                self.client
                    .put(self.lfs_url(ns, repo, &format!("objects/{oid}")))
                    .body(data),
            )
            .send()
            .await;
        match outcome {
            Ok(resp) => assert_eq!(resp.status(), expected),
            Err(e) => assert!(
                e.is_request() || e.is_body() || e.is_connect(),
                "unexpected client error: {e}"
            ),
        }
        assert_eq!(
            self.get(ns, repo, oid).await.status(),
            StatusCode::NOT_FOUND,
            "a refused upload must not be stored"
        );
    }

    async fn get(&self, ns: &str, repo: &str, oid: &str) -> reqwest::Response {
        self.auth(
            self.client
                .get(self.lfs_url(ns, repo, &format!("objects/{oid}"))),
        )
        .send()
        .await
        .unwrap()
    }
}

#[tokio::test]
async fn objects_larger_than_a_few_megabytes_can_be_uploaded_and_downloaded() {
    let lfs = Lfs::new().await;
    let data = blob(5 * 1024 * 1024, 1); // well above axum's default 2 MB body limit
    let oid = oid_of(&data);

    let resp = lfs
        .batch("alice", "r", "upload", &[(&oid, data.len())])
        .await;
    assert!(
        resp["objects"][0]["actions"]["upload"].is_object(),
        "{resp}"
    );

    let up = lfs.put("alice", "r", &oid, data.clone()).await;
    assert_eq!(up.status(), StatusCode::OK, "5 MB upload was refused");

    let down = lfs.get("alice", "r", &oid).await;
    assert_eq!(down.status(), StatusCode::OK);
    assert_eq!(
        down.bytes().await.unwrap().as_ref(),
        data.as_slice(),
        "downloaded bytes differ"
    );

    // and the batch API now reports it as present
    let again = lfs
        .batch("alice", "r", "upload", &[(&oid, data.len())])
        .await;
    assert!(again["objects"][0].get("actions").is_none(), "{again}");
}

#[tokio::test]
async fn a_very_large_object_streams_through() {
    let lfs = Lfs::new().await;
    let data = blob(64 * 1024 * 1024, 2);
    let oid = oid_of(&data);

    let started = std::time::Instant::now();
    let up = lfs.put("alice", "r", &oid, data.clone()).await;
    assert_eq!(up.status(), StatusCode::OK, "64 MB upload was refused");
    let down = lfs.get("alice", "r", &oid).await;
    assert_eq!(down.status(), StatusCode::OK);
    let got = down.bytes().await.unwrap();
    assert_eq!(got.len(), data.len());
    assert_eq!(oid_of(&got), oid, "downloaded content differs");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "suspiciously slow"
    );
}

#[tokio::test]
async fn a_corrupt_upload_is_rejected_and_leaves_nothing_behind() {
    let lfs = Lfs::new().await;
    let data = blob(100_000, 3);
    let oid = oid_of(&data);
    let mut corrupt = data.clone();
    corrupt[500] ^= 0xff; // same length, different content

    let r = lfs.put("alice", "r", &oid, corrupt).await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert!(r.text().await.unwrap().contains("Hash mismatch"));

    // nothing was stored: the object cannot be downloaded and the server still asks for it
    assert_eq!(
        lfs.get("alice", "r", &oid).await.status(),
        StatusCode::NOT_FOUND
    );
    let batch = lfs
        .batch("alice", "r", "upload", &[(&oid, data.len())])
        .await;
    assert!(
        batch["objects"][0]["actions"]["upload"].is_object(),
        "{batch}"
    );

    // and no temporary file is left in the data directory
    let leftovers: Vec<_> = std::fs::read_dir(lfs.server.temp_dir.path().join("lfs"))
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|repo| {
            std::fs::read_dir(repo.path().join("tmp"))
                .into_iter()
                .flatten()
                .flatten()
        })
        .collect();
    assert!(
        leftovers.is_empty(),
        "temp files left behind: {leftovers:?}"
    );

    // the correct bytes are then accepted
    assert_eq!(
        lfs.put("alice", "r", &oid, data).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn uploads_without_credentials_or_with_a_bad_oid_are_refused() {
    let lfs = Lfs::new().await;
    let data = blob(1000, 4);
    let oid = oid_of(&data);

    let anon = lfs
        .client
        .put(lfs.lfs_url("alice", "r", &format!("objects/{oid}")))
        .body(data.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);

    let bad = lfs.put("alice", "r", "not-an-oid", data).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_per_object_size_cap_applies_to_the_batch_and_to_the_upload() {
    let server = TestServer::start_with_env(&[("GIRUST_MAX_LFS_OBJECT_BYTES", "1000000")]).await;
    let lfs = Lfs::with_server(server).await;

    let small = blob(500_000, 5);
    let big = blob(2_000_000, 6);
    let (small_oid, big_oid) = (oid_of(&small), oid_of(&big));

    // the batch tells the client up front which object is too big
    let batch = lfs
        .batch(
            "alice",
            "r",
            "upload",
            &[(&small_oid, small.len()), (&big_oid, big.len())],
        )
        .await;
    assert!(
        batch["objects"][0]["actions"]["upload"].is_object(),
        "{batch}"
    );
    assert_eq!(batch["objects"][1]["error"]["code"], 413, "{batch}");

    // and a client that ignores that is refused at the upload itself
    assert_eq!(
        lfs.put("alice", "r", &small_oid, small).await.status(),
        StatusCode::OK
    );
    // The server refuses on Content-Length alone, before reading the body. Depending on timing the
    // client either reads the 413 or sees the connection close while it is still sending; both are
    // correct. What must hold either way: the object was not stored (checked below).
    let refused = lfs
        .auth(
            lfs.client
                .put(lfs.lfs_url("alice", "r", &format!("objects/{big_oid}")))
                .body(big),
        )
        .send()
        .await;
    match refused {
        Ok(resp) => assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE),
        Err(e) => assert!(
            e.is_request() || e.is_connect() || e.is_body(),
            "unexpected client error: {e}"
        ),
    }
    // a fresh client: the aborted upload's connection may have been closed by the server, and
    // reusing that pooled connection is the client's problem, not what is being tested here
    let check = reqwest::Client::new()
        .get(lfs.lfs_url("alice", "r", &format!("objects/{big_oid}")))
        .basic_auth("x-token", Some(&lfs.token))
        .send()
        .await
        .unwrap();
    assert_eq!(check.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------------------------
// namespace storage limit

impl Lfs {
    /// alice plus a shared namespace "team" with the given storage limit and a repo "tr" in it.
    async fn with_team_limit(limit: i64) -> Self {
        let lfs = Self::new().await;
        let base = lfs.base().to_string();
        let ns: Value = lfs
            .client
            .post(format!("{base}/api/v1/admin/namespaces"))
            .bearer_auth(&lfs.server.admin_token)
            .json(&json!({"name": "team", "storage_limit_bytes": limit}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let st = lfs
            .client
            .post(format!(
                "{base}/api/v1/admin/principals/{}/namespace-grants",
                lfs.principal_id
            ))
            .bearer_auth(&lfs.server.admin_token)
            .json(&json!({"namespace_id": ns["data"]["id"], "allow": ["namespace:write", "repo:admin"]}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(lfs.create_repo("tr", "team").await, StatusCode::CREATED);
        lfs
    }

    async fn object(&self, size: usize, seed: u64) -> (Vec<u8>, String) {
        let data = blob(size, seed);
        let oid = oid_of(&data);
        (data, oid)
    }
}

fn error_code(batch: &Value, index: usize) -> Option<i64> {
    batch["objects"][index]["error"]["code"].as_i64()
}

#[tokio::test]
async fn lfs_objects_count_against_the_namespace_storage_limit() {
    let lfs = Lfs::with_team_limit(1_000_000).await;

    // 400 KB fits
    let (a, a_oid) = lfs.object(400_000, 10).await;
    assert_eq!(
        lfs.put("team", "tr", &a_oid, a.clone()).await.status(),
        StatusCode::OK
    );

    // a batch is charged cumulatively: 400k used + 500k fits, but + 700k on top does not
    let (b, b_oid) = lfs.object(500_000, 11).await;
    let (c, c_oid) = lfs.object(700_000, 12).await;
    let batch = lfs
        .batch(
            "team",
            "tr",
            "upload",
            &[(&b_oid, b.len()), (&c_oid, c.len())],
        )
        .await;
    assert!(
        batch["objects"][0]["actions"]["upload"].is_object(),
        "{batch}"
    );
    assert_eq!(error_code(&batch, 1), Some(507), "{batch}");
    assert!(
        batch["objects"][1]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Storage limit"),
        "{batch}"
    );

    // a client that ignores the batch answer is refused at the upload, and nothing is stored
    lfs.put_refused("team", "tr", &c_oid, c, StatusCode::INSUFFICIENT_STORAGE)
        .await;

    // an object the repository already has costs nothing, even in a batch next to new ones
    let (d, d_oid) = lfs.object(100_000, 13).await; // 400k + 500k + 100k == the limit exactly
    assert_eq!(
        lfs.put("team", "tr", &b_oid, b).await.status(),
        StatusCode::OK
    );
    let batch = lfs
        .batch(
            "team",
            "tr",
            "upload",
            &[(&a_oid, a.len()), (&d_oid, d.len())],
        )
        .await;
    assert!(
        batch["objects"][0].get("actions").is_none() && batch["objects"][0].get("error").is_none(),
        "{batch}"
    );
    assert!(
        batch["objects"][1]["actions"]["upload"].is_object(),
        "exactly reaching the limit is allowed: {batch}"
    );
    assert_eq!(
        lfs.put("team", "tr", &d_oid, d).await.status(),
        StatusCode::OK
    );

    // the namespace is now exactly full: one more byte is refused, everywhere
    let (e, e_oid) = lfs.object(1, 14).await;
    let batch = lfs.batch("team", "tr", "upload", &[(&e_oid, 1)]).await;
    assert_eq!(error_code(&batch, 0), Some(507), "{batch}");
    lfs.put_refused("team", "tr", &e_oid, e, StatusCode::INSUFFICIENT_STORAGE)
        .await;

    // re-uploading an object it already has is still fine
    assert_eq!(
        lfs.put("team", "tr", &a_oid, a.clone()).await.status(),
        StatusCode::OK
    );

    // git pushes into the full namespace are refused as well (LFS data counts for them too) ...
    let work = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        std::process::Command::new("git")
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
    let host = lfs.base().trim_start_matches("http://");
    let url = format!("http://x-token:{}@{host}/git/team/tr", lfs.token);
    let push = git(&["push", &url, "main"]);
    assert!(
        !push.status.success(),
        "a push into a full namespace must be refused"
    );

    // ... but reading is never blocked
    assert_eq!(lfs.get("team", "tr", &a_oid).await.status(), StatusCode::OK);
    let dl = lfs
        .batch("team", "tr", "download", &[(&a_oid, a.len())])
        .await;
    assert!(dl["objects"][0]["actions"]["download"].is_object(), "{dl}");
}

#[tokio::test]
async fn deleting_a_repository_frees_its_lfs_space() {
    let lfs = Lfs::with_team_limit(1_000_000).await;
    let (a, a_oid) = lfs.object(900_000, 20).await;
    assert_eq!(
        lfs.put("team", "tr", &a_oid, a).await.status(),
        StatusCode::OK
    );

    let (b, b_oid) = lfs.object(500_000, 21).await;
    lfs.put_refused(
        "team",
        "tr",
        &b_oid,
        b.clone(),
        StatusCode::INSUFFICIENT_STORAGE,
    )
    .await;

    // drop the repository that holds the 900 KB object
    let repos: Value = lfs
        .client
        .get(format!("{}/api/v1/repos?namespace=team", lfs.base()))
        .bearer_auth(&lfs.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = repos["data"][0]["id"].as_str().unwrap().to_string();
    let st = lfs
        .client
        .delete(format!("{}/api/v1/repos/{id}", lfs.base()))
        .bearer_auth(&lfs.token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::NO_CONTENT);

    // the space is available again, in a new repository
    assert_eq!(lfs.create_repo("tr2", "team").await, StatusCode::CREATED);
    assert_eq!(
        lfs.put("team", "tr2", &b_oid, b).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_same_object_twice_in_one_batch_is_charged_once() {
    let lfs = Lfs::with_team_limit(1_000_000).await;
    let (a, a_oid) = lfs.object(600_000, 30).await;
    let batch = lfs
        .batch(
            "team",
            "tr",
            "upload",
            &[(&a_oid, a.len()), (&a_oid, a.len())],
        )
        .await;
    for i in 0..2 {
        assert!(
            batch["objects"][i]["actions"]["upload"].is_object(),
            "entry {i}: {batch}"
        );
    }
    // while two DIFFERENT 600 KB objects do not both fit
    let (_, b_oid) = lfs.object(600_000, 31).await;
    let batch = lfs
        .batch(
            "team",
            "tr",
            "upload",
            &[(&a_oid, 600_000), (&b_oid, 600_000)],
        )
        .await;
    assert!(batch["objects"][0]["actions"]["upload"].is_object());
    assert_eq!(error_code(&batch, 1), Some(507), "{batch}");
}

#[tokio::test]
async fn namespaces_without_a_limit_accept_any_amount_of_lfs_data() {
    let lfs = Lfs::new().await;
    for seed in 40..44 {
        let (data, oid) = lfs.object(1_500_000, seed).await;
        let batch = lfs
            .batch("alice", "r", "upload", &[(&oid, data.len())])
            .await;
        assert!(
            batch["objects"][0]["actions"]["upload"].is_object(),
            "{batch}"
        );
        assert_eq!(
            lfs.put("alice", "r", &oid, data).await.status(),
            StatusCode::OK
        );
    }
}
