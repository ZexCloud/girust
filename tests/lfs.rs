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
        let client = Client::new();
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
        let lfs = Self {
            server,
            client,
            token,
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
