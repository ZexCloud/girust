//! Graceful shutdown of a real server process.
#![cfg(unix)]
mod common;

use std::time::{Duration, Instant};

use bytes::Bytes;
use common::TestServer;
use serde_json::{Value, json};

#[tokio::test]
async fn idle_server_exits_cleanly_on_sigterm() {
    let mut server = TestServer::start().await;
    let started = Instant::now();
    server.send_sigterm();
    let status = server
        .wait_for_exit(Duration::from_secs(10))
        .await
        .expect("server did not exit after SIGTERM");
    assert!(status.success(), "unclean exit: {status:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "idle shutdown should be quick"
    );

    // and the port really is released
    assert!(
        reqwest::get(format!("{}/health", server.base_url))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn in_flight_upload_finishes_before_the_server_exits() {
    let mut server = TestServer::start().await;
    let client = reqwest::Client::new();

    let created: Value = client
        .post(format!("{}/api/v1/admin/users", server.base_url))
        .bearer_auth(&server.admin_token)
        .json(&json!({"username": "alice", "email": "a@example.org", "password": "correct horse battery"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(created["data"]["id"].is_string(), "{created}");
    let login: Value = client
        .post(format!("{}/api/v1/auth/login", server.base_url))
        .json(&json!({"login": "alice", "password": "correct horse battery"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = login["data"]["token"].as_str().unwrap().to_string();

    // a request that takes ~2 s to upload: four chunks, half a second apart
    let body = reqwest::Body::wrap_stream(futures_util::stream::unfold(0, |i| async move {
        if i >= 4 {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        Some((Ok::<_, std::io::Error>(Bytes::from_static(b"0000")), i + 1))
    }));
    let url = format!("{}/git/alice/slow/git-receive-pack", server.base_url);
    let upload = tokio::spawn(async move {
        client
            .post(url)
            .basic_auth("x-token", Some(token))
            .header("Content-Type", "application/x-git-receive-pack-request")
            .body(body)
            .send()
            .await
    });

    tokio::time::sleep(Duration::from_millis(800)).await; // mid-upload
    server.send_sigterm();

    // the request in flight must still get an HTTP answer (not a reset connection)
    let response = upload
        .await
        .unwrap()
        .expect("the in-flight request was cut off by the shutdown");
    assert!(response.status().as_u16() < 600);

    let status = server
        .wait_for_exit(Duration::from_secs(15))
        .await
        .expect("server did not exit after the request finished");
    assert!(status.success(), "unclean exit: {status:?}");
}
