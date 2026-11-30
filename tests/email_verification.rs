//! Email verification, end to end against a real server writing mail to an outbox directory.
mod common;

use std::path::{Path, PathBuf};

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

pub struct Env {
    pub server: TestServer,
    pub c: Client,
    pub outbox: tempfile::TempDir,
}

impl Env {
    pub async fn with_mail() -> Self {
        let outbox = tempfile::tempdir().unwrap();
        let dir = outbox.path().join("out");
        let server =
            TestServer::start_with_args(&["--mail-outbox-dir", dir.to_str().unwrap()]).await;
        Self {
            server,
            c: Client::new(),
            outbox,
        }
    }
    pub fn url(&self, p: &str) -> String {
        format!("{}{p}", self.server.base_url)
    }
    pub async fn user(&self, name: &str) -> String {
        let r = self.c.post(self.url("/api/v1/admin/users")).bearer_auth(&self.server.admin_token)
            .json(&json!({"username": name, "email": format!("{name}@example.org"), "password": PASSWORD}))
            .send().await.unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        self.login(name, PASSWORD).await
    }
    pub async fn login(&self, name: &str, pw: &str) -> String {
        let r: Value = self
            .c
            .post(self.url("/api/v1/auth/login"))
            .json(&json!({"login": name, "password": pw}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["data"]["token"].as_str().unwrap_or_default().to_string()
    }
    pub async fn me(&self, tok: &str) -> Value {
        self.c
            .get(self.url("/api/v1/user"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["data"]
            .clone()
    }
    pub async fn post(&self, tok: Option<&str>, path: &str, body: Value) -> (StatusCode, Value) {
        let mut r = self.c.post(self.url(path)).json(&body);
        if let Some(t) = tok {
            r = r.bearer_auth(t);
        }
        let r = r.send().await.unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }
    /// All mails so far, oldest first, as (to, full text).
    pub fn mails(&self) -> Vec<(String, String)> {
        let dir: PathBuf = self.outbox.path().join("out");
        let Ok(rd) = std::fs::read_dir(&dir) else {
            return vec![];
        };
        let mut files: Vec<_> = rd.map(|e| e.unwrap().path()).collect();
        files.sort();
        files.iter().map(|p| read_mail(p)).collect()
    }
}

fn read_mail(p: &Path) -> (String, String) {
    let text = std::fs::read_to_string(p).unwrap();
    let to = text
        .lines()
        .find_map(|l| l.strip_prefix("To: "))
        .unwrap()
        .to_string();
    (to, text)
}

pub fn token_in(mail: &str) -> String {
    mail.lines()
        .find_map(|l| l.strip_prefix("Token: "))
        .expect("a Token: line")
        .trim()
        .to_string()
}

#[tokio::test]
async fn without_a_mail_setup_the_request_says_so_instead_of_pretending() {
    let server = TestServer::start().await;
    let e = Env {
        server,
        c: Client::new(),
        outbox: tempfile::tempdir().unwrap(),
    };
    let tok = e.user("alice").await;
    let (st, body) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED, "{body}");
}

#[tokio::test]
async fn the_whole_verification_flow() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;
    assert_eq!(e.me(&tok).await["email_verified"], false);

    // asking requires a login
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mails = e.mails();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].0, "alice@example.org");
    let token = token_in(&mails[0].1);
    assert!(token.len() >= 40, "256 bits of randomness, got {token:?}");

    // wrong token: refused, and the right one still works afterwards
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/verify-email",
            json!({"token": "nonsense"}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(e.me(&tok).await["email_verified"], false);

    // the token works without being logged in (the link is opened from the mailbox)
    let (st, body) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": token}))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(e.me(&tok).await["email_verified"], true);

    // single use
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": token}))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // already verified: no second mail
    let (st, body) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(
        (st, &body["data"]["already_verified"]),
        (StatusCode::OK, &json!(true))
    );
    assert_eq!(e.mails().len(), 1);
}

#[tokio::test]
async fn a_token_is_bound_to_the_address_it_was_sent_to() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;
    e.post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    let old = token_in(&e.mails()[0].1);

    // the address changes before the mail is acted on
    let r =
        e.c.patch(e.url("/api/v1/user"))
            .bearer_auth(&tok)
            .json(&json!({"email": "new@example.org"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": old}))
        .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "a token for the old address must not verify the new one"
    );
    assert_eq!(e.me(&tok).await["email_verified"], false);

    // verifying the new address works, and changing it again undoes it
    e.post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    let mails = e.mails();
    assert_eq!(mails[1].0, "new@example.org");
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/verify-email",
            json!({"token": token_in(&mails[1].1)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(e.me(&tok).await["email_verified"], true);
    e.c.patch(e.url("/api/v1/user"))
        .bearer_auth(&tok)
        .json(&json!({"email": "third@example.org"}))
        .send()
        .await
        .unwrap();
    assert_eq!(e.me(&tok).await["email_verified"], false);
}

#[tokio::test]
async fn newer_requests_supersede_older_ones_and_flooding_is_capped() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;
    for _ in 0..2 {
        let (st, _) = e
            .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
            .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }
    let mails = e.mails();
    let (first, second) = (token_in(&mails[0].1), token_in(&mails[1].1));
    assert_ne!(first, second);
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": first}))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "superseded");
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": second}))
        .await;
    assert_eq!(st, StatusCode::OK);

    // a second user hammers the endpoint: 5 mails per hour, then 429
    let tok2 = e.user("bob").await;
    let mut codes = vec![];
    for _ in 0..7 {
        codes.push(
            e.post(Some(&tok2), "/api/v1/auth/verify-email/request", json!({}))
                .await
                .0,
        );
    }
    assert_eq!(
        codes.iter().filter(|c| **c == StatusCode::ACCEPTED).count(),
        5,
        "{codes:?}"
    );
    assert!(
        codes[5..]
            .iter()
            .all(|c| *c == StatusCode::TOO_MANY_REQUESTS),
        "{codes:?}"
    );
    assert_eq!(
        e.mails()
            .iter()
            .filter(|(to, _)| to == "bob@example.org")
            .count(),
        5
    );
}
