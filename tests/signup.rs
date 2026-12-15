//! Creating an account yourself: closed by default, open on request, with the same rules as an
//! administrator-made account, no way to become an administrator, and limits against abuse.
mod common;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

async fn post(
    c: &Client,
    s: &TestServer,
    path: &str,
    body: Value,
) -> (StatusCode, Value, reqwest::header::HeaderMap) {
    let r = c
        .post(format!("{}{path}", s.base_url))
        .json(&body)
        .send()
        .await
        .unwrap();
    let st = r.status();
    let h = r.headers().clone();
    (st, r.json().await.unwrap_or(Value::Null), h)
}

fn reg(name: &str, email: &str) -> Value {
    json!({"username": name, "email": email, "password": PASSWORD})
}

async fn instance(c: &Client, s: &TestServer) -> Value {
    c.get(format!("{}/api/v1/instance", s.base_url))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap()["data"]
        .clone()
}

async fn login(c: &Client, s: &TestServer, who: &str, pw: &str) -> StatusCode {
    post(
        c,
        s,
        "/api/v1/auth/login",
        json!({"login": who, "password": pw}),
    )
    .await
    .0
}

#[tokio::test]
async fn closed_is_the_default_and_nothing_gets_created() {
    let s = TestServer::start().await;
    let c = Client::new();
    assert_eq!(instance(&c, &s).await["signup_open"], false);
    for path in ["/api/v1/auth/register", "/api/v1/web/register"] {
        let (st, b, _) = post(&c, &s, path, reg("mallory", "m@example.org")).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}: {b}");
        assert_eq!(b["code"], "signup_disabled", "{b}");
    }
    assert_eq!(
        login(&c, &s, "mallory", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    // an administrator can still make accounts
    let r = c
        .post(format!("{}/api/v1/admin/users", s.base_url))
        .bearer_auth(&s.admin_token)
        .json(&reg("carol", "c@example.org"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn open_signup_makes_an_ordinary_account_you_can_sign_in_to_by_name_or_email() {
    let s = TestServer::start_custom(
        &[("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "1000")],
        &["--signup", "open"],
    )
    .await;
    let c = Client::new();
    assert_eq!(instance(&c, &s).await["signup_open"], true);

    // the person cannot ask for admin rights; a typed-in capital letter is made lowercase
    let (st, b, _) = post(&c, &s, "/api/v1/auth/register", json!({"username": " Alice ", "email": "Alice@Example.org", "password": PASSWORD, "display_name": "Alice A", "is_admin": true})).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let u = &b["data"]["user"];
    assert_eq!(
        (
            u["username"].as_str(),
            u["is_admin"].clone(),
            u["email_verified"].clone()
        ),
        (Some("alice"), json!(false), json!(false)),
        "{b}"
    );
    assert_eq!(u["display_name"], "Alice A");
    let text = b.to_string();
    assert!(
        !text.contains("password") && !text.contains("hash"),
        "nothing secret comes back: {text}"
    );

    // sign in with the username or the email, and only with the right password
    assert_eq!(login(&c, &s, "alice", PASSWORD).await, StatusCode::OK);
    assert_eq!(
        login(&c, &s, "alice@example.org", PASSWORD).await,
        StatusCode::OK
    );
    assert_eq!(
        login(&c, &s, "alice", "wrong password!").await,
        StatusCode::UNAUTHORIZED
    );

    // the account is not an administrator: admin routes refuse its token
    let tok = post(
        &c,
        &s,
        "/api/v1/auth/login",
        json!({"login": "alice", "password": PASSWORD}),
    )
    .await
    .1["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let r = c
        .get(format!("{}/api/v1/admin/users", s.base_url))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert!(
        matches!(r.status(), StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
        "{}",
        r.status()
    );
    // and it works like any account: it can make a repository
    let r = c
        .post(format!("{}/api/v1/repos", s.base_url))
        .bearer_auth(&tok)
        .json(&json!({"name": "mine"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn the_rules_are_the_same_as_for_an_account_an_administrator_makes() {
    let s = TestServer::start_custom(
        &[("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "1000")],
        &["--signup", "open"],
    )
    .await;
    let c = Client::new();
    assert_eq!(
        post(
            &c,
            &s,
            "/api/v1/auth/register",
            reg("bob", "bob@example.org")
        )
        .await
        .0,
        StatusCode::CREATED
    );

    let bad: Vec<(Value, StatusCode, &str)> = vec![
        (
            reg("bob", "other@example.org"),
            StatusCode::CONFLICT,
            "same username",
        ),
        (
            reg("bobby", "bob@example.org"),
            StatusCode::CONFLICT,
            "same email",
        ),
        (
            reg("bobby", "BOB@EXAMPLE.ORG"),
            StatusCode::CONFLICT,
            "same email in capitals",
        ),
        (
            reg("BOB", "third@example.org"),
            StatusCode::CONFLICT,
            "same username in capitals",
        ),
        (
            reg("admin", "a@example.org"),
            StatusCode::BAD_REQUEST,
            "reserved name",
        ),
        (
            reg("explore", "e@example.org"),
            StatusCode::BAD_REQUEST,
            "reserved name",
        ),
        (
            reg("bad name!", "b@example.org"),
            StatusCode::BAD_REQUEST,
            "characters",
        ),
        (
            reg("", "b@example.org"),
            StatusCode::BAD_REQUEST,
            "empty name",
        ),
        (
            reg("x".repeat(80).as_str(), "b@example.org"),
            StatusCode::BAD_REQUEST,
            "long name",
        ),
        (
            reg("dave", "not-an-email"),
            StatusCode::BAD_REQUEST,
            "email",
        ),
        (reg("dave", ""), StatusCode::BAD_REQUEST, "no email"),
        (
            json!({"username": "dave", "email": "d@example.org", "password": "short"}),
            StatusCode::BAD_REQUEST,
            "short password",
        ),
        (
            json!({"username": "dave", "email": "d@example.org", "password": PASSWORD, "display_name": "d".repeat(500)}),
            StatusCode::BAD_REQUEST,
            "long display name",
        ),
        (
            json!({"username": "dave"}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "missing fields",
        ),
    ];
    for (body, want, why) in bad {
        let (st, b, _) = post(&c, &s, "/api/v1/auth/register", body).await;
        assert_eq!(st, want, "{why}: {b}");
    }
    // none of the refused ones made an account
    assert_eq!(
        login(&c, &s, "dave", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login(&c, &s, "bobby", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_web_form_signs_the_new_account_in_with_cookies_and_no_token_in_the_body() {
    let s = TestServer::start_custom(
        &[("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "1000")],
        &["--signup", "open"],
    )
    .await;
    let c = Client::new();
    let (st, b, h) = post(
        &c,
        &s,
        "/api/v1/web/register",
        reg("erin", "erin@example.org"),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["user"]["username"], "erin");
    assert!(
        b["data"].get("token").is_none() && !b.to_string().contains("girust_"),
        "the session token is not in the body: {b}"
    );
    let cookies: Vec<String> = h
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let session = cookies
        .iter()
        .find(|c| c.starts_with("girust_session="))
        .expect("a session cookie");
    assert!(
        session.contains("HttpOnly") && session.contains("SameSite=Strict"),
        "{session}"
    );
    assert!(cookies.iter().any(|c| c.starts_with("girust_csrf=")));
    // and that cookie really is a session
    let value = session.split(';').next().unwrap();
    let me: Value = c
        .get(format!("{}/api/v1/user", s.base_url))
        .header("cookie", value)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["data"]["username"], "erin");
}

#[tokio::test]
async fn one_client_address_cannot_flood_sign_up_and_invalid_attempts_count_too() {
    let s = TestServer::start_custom(
        &[("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "3")],
        &["--signup", "open"],
    )
    .await;
    let c = Client::new();
    // two invalid attempts and one good one use the three slots
    assert_eq!(
        post(
            &c,
            &s,
            "/api/v1/auth/register",
            reg("bad name!", "x@example.org")
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(&c, &s, "/api/v1/auth/register", reg("dave", "no-at-sign"))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        post(
            &c,
            &s,
            "/api/v1/auth/register",
            reg("dave", "dave@example.org")
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (st, b, h) = post(
        &c,
        &s,
        "/api/v1/auth/register",
        reg("frank", "frank@example.org"),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{b}");
    assert!(h.get("retry-after").is_some());
    assert_eq!(
        login(&c, &s, "frank", PASSWORD).await,
        StatusCode::UNAUTHORIZED,
        "the limited request made nothing"
    );
    // the closed-door message does not depend on the limit, and signing in still works
    assert_eq!(login(&c, &s, "dave", PASSWORD).await, StatusCode::OK);
}

#[tokio::test]
async fn the_whole_server_has_a_daily_cap() {
    let s = TestServer::start_custom(
        &[
            ("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "1000"),
            ("GIRUST_SIGNUPS_PER_DAY", "2"),
        ],
        &["--signup", "open"],
    )
    .await;
    let c = Client::new();
    assert_eq!(
        post(&c, &s, "/api/v1/auth/register", reg("g1", "g1@example.org"))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        post(&c, &s, "/api/v1/auth/register", reg("g2", "g2@example.org"))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        post(&c, &s, "/api/v1/auth/register", reg("g3", "g3@example.org"))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn the_mode_can_come_from_the_environment_and_the_flag_wins() {
    let s = TestServer::start_with_env(&[("GIRUST_SIGNUP", "open")]).await;
    assert_eq!(instance(&Client::new(), &s).await["signup_open"], true);
    // the flag beats the environment
    let s = TestServer::start_custom(&[("GIRUST_SIGNUP", "open")], &["--signup", "closed"]).await;
    assert_eq!(instance(&Client::new(), &s).await["signup_open"], false);
}
