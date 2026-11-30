//! Admin audit log: who did what through the admin API.
mod common;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

struct Api {
    c: Client,
    base: String,
    boot: String,
}

impl Api {
    fn new(s: &TestServer) -> Self {
        Self {
            c: Client::new(),
            base: s.base_url.clone(),
            boot: s.admin_token.clone(),
        }
    }
    async fn send(
        &self,
        tok: &str,
        m: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut r = self
            .c
            .request(m, format!("{}{path}", self.base))
            .bearer_auth(tok);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let r = r.send().await.unwrap();
        let st = r.status();
        (st, r.json().await.unwrap_or(Value::Null))
    }
    async fn make_user(&self, name: &str, admin: bool) -> String {
        let (st, r) = self
            .send(
                &self.boot,
                reqwest::Method::POST,
                "/api/v1/admin/users",
                Some(
                    json!({"username": name, "email": format!("{name}@example.org"),
                            "password": PASSWORD, "is_admin": admin}),
                ),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
        r["data"]["id"].as_str().unwrap().into()
    }
    async fn login(&self, name: &str) -> String {
        let r: Value = self
            .c
            .post(format!("{}/api/v1/auth/login", self.base))
            .json(&json!({"login": name, "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["data"]["token"].as_str().unwrap().into()
    }
    async fn audit(&self, query: &str) -> Vec<Value> {
        let (st, r) = self
            .send(
                &self.boot,
                reqwest::Method::GET,
                &format!("/api/v1/admin/audit{query}"),
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{r}");
        r["data"].as_array().unwrap().clone()
    }
}

#[tokio::test]
async fn admin_actions_are_recorded_with_actor_path_status_and_never_secrets() {
    let server = TestServer::start().await;
    let api = Api::new(&server);

    // bootstrap token creates an admin and a normal user; the body holds a password
    let boss_id = api.make_user("boss", true).await;
    api.make_user("mallory", false).await;

    // the admin user acts with an ordinary login: a failing change (unknown user) and a good one
    let boss = api.login("boss").await;
    let (st, _) = api
        .send(
            &boss,
            reqwest::Method::PATCH,
            "/api/v1/admin/users/nope",
            Some(json!({"is_active": false})),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = api
        .send(
            &boss,
            reqwest::Method::PATCH,
            &format!("/api/v1/admin/users/{boss_id}"),
            Some(json!({"display_name": "Boss"})),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // reads, and attempts by non-admins or without credentials, are not recorded
    api.send(&boss, reqwest::Method::GET, "/api/v1/admin/users", None)
        .await;
    let mallory = api.login("mallory").await;
    let (st, _) = api
        .send(
            &mallory,
            reqwest::Method::POST,
            "/api/v1/admin/users",
            Some(json!({"username": "x"})),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = api
        .send(
            "garbage",
            reqwest::Method::POST,
            "/api/v1/admin/users",
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let log = api.audit("").await; // newest first
    assert_eq!(log.len(), 4, "{log:#?}");
    let e = |i: usize, k: &str| log[i][k].clone();
    assert_eq!(
        (e(0, "actor_name"), e(0, "method"), e(0, "status")),
        (json!("boss"), json!("PATCH"), json!(200))
    );
    assert_eq!(
        e(0, "path"),
        json!(format!("/api/v1/admin/users/{boss_id}")),
        "full original path, not the nested one"
    );
    assert_eq!(
        (e(1, "actor_name"), e(1, "status")),
        (json!("boss"), json!(404))
    );
    assert_eq!(
        (e(2, "actor_name"), e(2, "method"), e(2, "path")),
        (
            json!("bootstrap-token"),
            json!("POST"),
            json!("/api/v1/admin/users")
        )
    );
    assert!(log[2]["actor_user_id"].is_null());
    assert_eq!(log[0]["actor_user_id"], json!(boss_id));
    assert!(log[0]["ip"].as_str().is_some());

    // nothing sensitive is stored
    let text = serde_json::to_string(&log).unwrap();
    assert!(
        !text.contains(PASSWORD) && !text.contains("example.org"),
        "{text}"
    );
}

#[tokio::test]
async fn the_log_is_admin_only_filterable_and_pages() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    api.make_user("boss", true).await;
    api.make_user("pleb", false).await;
    let pleb = api.login("pleb").await;
    let (st, _) = api
        .send(&pleb, reqwest::Method::GET, "/api/v1/admin/audit", None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let boss = api.login("boss").await;
    for i in 0..3 {
        api.send(&boss, reqwest::Method::POST, "/api/v1/admin/users",
            Some(json!({"username": format!("u{i}"), "email": format!("u{i}@example.org"), "password": PASSWORD}))).await;
    }
    assert_eq!(api.audit("?actor=boss").await.len(), 3);
    assert_eq!(api.audit("?actor=bootstrap-token").await.len(), 2);
    assert_eq!(api.audit("?actor=nobody").await.len(), 0);

    // paging: 5 entries in pages of 2
    let (_, p1) = api
        .send(
            &api.boot,
            reqwest::Method::GET,
            "/api/v1/admin/audit?limit=2",
            None,
        )
        .await;
    assert_eq!(p1["data"].as_array().unwrap().len(), 2);
    assert_eq!(p1["has_more"], true);
    let cur = p1["next_cursor"].as_str().unwrap();
    let (_, p2) = api
        .send(
            &api.boot,
            reqwest::Method::GET,
            &format!("/api/v1/admin/audit?limit=2&cursor={cur}"),
            None,
        )
        .await;
    let (_, p3) = api
        .send(
            &api.boot,
            reqwest::Method::GET,
            &format!(
                "/api/v1/admin/audit?limit=2&cursor={}",
                p2["next_cursor"].as_str().unwrap()
            ),
            None,
        )
        .await;
    assert_eq!(p3["data"].as_array().unwrap().len(), 1);
    assert_eq!(p3["has_more"], false);
    let ids: Vec<i64> = [&p1, &p2, &p3]
        .iter()
        .flat_map(|p| {
            p["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["id"].as_i64().unwrap())
        })
        .collect();
    assert!(
        ids.windows(2).all(|w| w[0] > w[1]),
        "strictly newest-first, no repeats: {ids:?}"
    );
    let (st, _) = api
        .send(
            &api.boot,
            reqwest::Method::GET,
            "/api/v1/admin/audit?cursor=abc",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn entries_outlive_the_user_they_name() {
    let server = TestServer::start().await;
    let api = Api::new(&server);
    let id = api.make_user("temp", true).await;
    let temp = api.login("temp").await;
    api.send(
        &temp,
        reqwest::Method::POST,
        "/api/v1/admin/users",
        Some(json!({"username": "kid", "email": "kid@example.org", "password": PASSWORD})),
    )
    .await;
    // deactivate the admin: its token stops working for the admin API, its log entry stays
    api.send(
        &api.boot,
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/users/{id}"),
        Some(json!({"is_active": false})),
    )
    .await;
    let (st, _) = api
        .send(
            &temp,
            reqwest::Method::POST,
            "/api/v1/admin/users",
            Some(json!({})),
        )
        .await;
    assert_ne!(st, StatusCode::CREATED);
    let mine = api.audit("?actor=temp").await;
    assert_eq!(mine.len(), 1, "only the action it actually performed");
}
