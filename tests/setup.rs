//! The first-run setup: a server with no accounts offers it, the bootstrap admin token is the
//! proof, it makes exactly one administrator, and its choices survive a restart.
mod common;

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

async fn post(c: &Client, s: &TestServer, path: &str, body: Value) -> (StatusCode, Value) {
    let r = c
        .post(format!("{}{path}", s.base_url))
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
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

fn first(s: &TestServer, token: &str) -> Value {
    let _ = s;
    json!({"token": token, "username": "Boss", "email": "boss@example.org", "password": PASSWORD,
           "signup": "open", "email_verification": "off"})
}

#[tokio::test]
async fn the_first_run_setup_makes_one_administrator_and_keeps_its_choices() {
    let mut s = TestServer::start().await;
    let c = Client::new();
    assert_eq!(instance(&c, &s).await["setup_needed"], true);

    // the token is the proof; a wrong one makes nothing
    let mut body = first(&s, "not-a-token");
    let (st, b) = post(&c, &s, "/api/v1/setup", body.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{b}");
    assert_eq!(b["code"], "bad_setup_token");
    assert_eq!(instance(&c, &s).await["setup_needed"], true);

    // a mistake in the choices leaves the server ready to be set up again
    body = first(&s, &s.admin_token);
    body["signup"] = json!("sometimes");
    let (st, _) = post(&c, &s, "/api/v1/setup", body.clone()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    body["signup"] = json!("open");
    body["email_verification"] = json!("required");
    let (st, b) = post(&c, &s, "/api/v1/setup", body.clone()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "no mail is set up: {b}");
    body["email_verification"] = json!("off");
    body["password"] = json!("short");
    let (st, _) = post(&c, &s, "/api/v1/setup", body.clone()).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "the password rules apply");
    assert_eq!(instance(&c, &s).await["setup_needed"], true);

    // the real thing: an administrator, signed in, and the choice applied
    body["password"] = json!(PASSWORD);
    let (st, b) = post(&c, &s, "/api/v1/setup", body.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let i = instance(&c, &s).await;
    assert_eq!(
        (i["setup_needed"].clone(), i["signup_open"].clone()),
        (json!(false), json!(true))
    );

    // only once, and not by anyone with the token either
    let (st, b) = post(&c, &s, "/api/v1/setup", body).await;
    assert_eq!(st, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["code"], "already_set_up");

    // the account is an administrator
    let (st, b) = post(
        &c,
        &s,
        "/api/v1/auth/login",
        json!({"login": "boss", "password": PASSWORD}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let token = b["data"]["token"].as_str().unwrap().to_string();
    let get = |path: &'static str| {
        let (c, url, token) = (c.clone(), format!("{}{path}", s.base_url), token.clone());
        async move {
            let r = c.get(url).bearer_auth(token).send().await.unwrap();
            (r.status(), r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let (st, b) = get("/api/v1/admin/instance").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["signup"], "open");

    // an administrator changes the choice later; ordinary users cannot
    let put = |token: String, body: Value| {
        let (c, url) = (c.clone(), format!("{}/api/v1/admin/instance", s.base_url));
        async move {
            c.put(url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    let (st, _) = post(
        &c,
        &s,
        "/api/v1/auth/register",
        json!({"username": "ann", "email": "ann@example.org", "password": PASSWORD}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "sign-up is open");
    let (_, b) = post(
        &c,
        &s,
        "/api/v1/auth/login",
        json!({"login": "ann", "password": PASSWORD}),
    )
    .await;
    let ann = b["data"]["token"].as_str().unwrap().to_string();
    let closed = json!({"signup": "closed", "email_verification": "off"});
    assert_eq!(put(ann, closed.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(put(token, closed).await, StatusCode::OK);
    assert_eq!(instance(&c, &s).await["signup_open"], false);

    // and it is still so after a restart
    s.stop();
    s.start_again().await;
    let i = instance(&c, &s).await;
    assert_eq!(
        (i["setup_needed"].clone(), i["signup_open"].clone()),
        (json!(false), json!(false))
    );
}

#[tokio::test]
async fn serve_alone_prepares_a_new_data_directory() {
    // no `admin init`: the server makes the database and the admin token itself
    let dir = tempfile::tempdir().unwrap();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_girust"))
        .args(["serve", "--data-dir"])
        .arg(dir.path())
        .args(["--host", "127.0.0.1", "--port", &port.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}/api/v1/instance");
    let mut answer = None;
    for _ in 0..100 {
        if let Ok(r) = reqwest::get(&url).await {
            answer = r.json::<Value>().await.ok();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        answer.expect("the server came up")["data"]["setup_needed"],
        true
    );
    assert!(dir.path().join(".admin_token").exists());
}
