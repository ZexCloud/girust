//! Racing requests must produce a clean conflict, never a server error.
mod common;

use common::TestServer;
use futures_util::future::join_all;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

async fn tally(responses: Vec<StatusCode>) -> (usize, usize, usize) {
    let created = responses
        .iter()
        .filter(|s| **s == StatusCode::CREATED)
        .count();
    let conflict = responses
        .iter()
        .filter(|s| **s == StatusCode::CONFLICT)
        .count();
    let other = responses.len() - created - conflict;
    if other > 0 {
        // shown when the assertion that follows fails
        eprintln!("statuses that were neither 201 nor 409: {responses:?}");
    }
    (created, conflict, other)
}

#[tokio::test]
async fn racing_user_creation_gives_one_winner_and_clean_conflicts() {
    let server = TestServer::start().await;
    let client = Client::new();

    let attempts = (0..16).map(|i| {
        let client = client.clone();
        let base = server.base_url.clone();
        let admin = server.admin_token.clone();
        async move {
            client
                .post(format!("{base}/api/v1/admin/users"))
                .bearer_auth(admin)
                // same username every time; different emails so only the username can clash
                .json(&json!({"username": "alice", "email": format!("a{i}@example.org"), "password": PASSWORD}))
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let (created, conflict, other) = tally(join_all(attempts).await).await;
    assert_eq!(created, 1, "exactly one creation may win");
    assert_eq!(conflict, 15, "everyone else must get a 409");
    assert_eq!(other, 0, "no 5xx or other statuses");

    // and exactly one account exists
    let list: Value = client
        .get(format!("{}/api/v1/admin/users", server.base_url))
        .bearer_auth(&server.admin_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn racing_repository_creation_gives_one_winner_and_clean_conflicts() {
    let server = TestServer::start().await;
    let client = Client::new();
    let st = client
        .post(format!("{}/api/v1/admin/users", server.base_url))
        .bearer_auth(&server.admin_token)
        .json(&json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::CREATED);
    let login: Value = client
        .post(format!("{}/api/v1/auth/login", server.base_url))
        .json(&json!({"login": "alice", "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = login["data"]["token"].as_str().unwrap().to_string();

    // several rounds, each on its own name, to give the race more chances to happen
    for round in 0..6 {
        let name = format!("contested-{round}");
        let attempts = (0..16).map(|_| {
            let client = client.clone();
            let base = server.base_url.clone();
            let token = token.clone();
            let name = name.clone();
            async move {
                client
                    .post(format!("{base}/api/v1/repos"))
                    .bearer_auth(token)
                    .json(&json!({"name": name}))
                    .send()
                    .await
                    .unwrap()
                    .status()
            }
        });
        let (created, conflict, other) = tally(join_all(attempts).await).await;
        assert_eq!(created, 1, "round {round}: exactly one creation may win");
        assert_eq!(conflict, 15, "round {round}");
        assert_eq!(
            other, 0,
            "round {round}: the losers of the race must not see a server error"
        );
    }
}

#[tokio::test]
async fn racing_repository_creation_respects_the_namespace_limit_exactly() {
    let server = TestServer::start().await;
    let client = Client::new();
    let admin = &server.admin_token;
    let base = &server.base_url;

    let ns: Value = client
        .post(format!("{base}/api/v1/admin/namespaces"))
        .bearer_auth(admin)
        .json(&json!({"name": "team", "repo_limit": 3}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let user: Value = client
        .post(format!("{base}/api/v1/admin/users"))
        .bearer_auth(admin)
        .json(&json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st = client
        .post(format!(
            "{base}/api/v1/admin/principals/{}/namespace-grants",
            user["data"]["principal_id"].as_str().unwrap()
        ))
        .bearer_auth(admin)
        .json(
            &json!({"namespace_id": ns["data"]["id"], "allow": ["namespace:write", "repo:admin"]}),
        )
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::OK);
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

    // 12 different repository names racing for 3 slots
    let attempts = (0..12).map(|i| {
        let client = client.clone();
        let base = base.clone();
        let token = token.clone();
        async move {
            client
                .post(format!("{base}/api/v1/repos"))
                .bearer_auth(token)
                .json(&json!({"name": format!("r{i}"), "namespace": "team"}))
                .send()
                .await
                .unwrap()
                .status()
        }
    });
    let statuses = join_all(attempts).await;
    let created = statuses
        .iter()
        .filter(|s| **s == StatusCode::CREATED)
        .count();
    let refused = statuses
        .iter()
        .filter(|s| **s == StatusCode::FORBIDDEN)
        .count();
    assert_eq!(created, 3, "exactly the limit, no overshoot: {statuses:?}");
    assert_eq!(refused, 9, "{statuses:?}");
}
