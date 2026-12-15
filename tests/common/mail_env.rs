//! A server with a mail outbox, plus helpers for the account/mail flows.
use std::path::{Path, PathBuf};

use super::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

pub const PASSWORD: &str = "correct horse battery";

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
    /// Like [`Env::with_mail`] with extra server arguments and environment variables.
    pub async fn with_mail_args(extra: &[&str], env: &[(&str, &str)]) -> Self {
        let outbox = tempfile::tempdir().unwrap();
        let dir = outbox.path().join("out");
        let mut args = vec!["--mail-outbox-dir", dir.to_str().unwrap()];
        args.extend_from_slice(extra);
        let server = TestServer::start_custom(env, &args).await;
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
        let mut files: Vec<_> = rd
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "eml"))
            .collect();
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

impl Env {
    /// Waits for the n-th mail to arrive (some flows send in the background).
    pub async fn wait_for_mails(&self, n: usize) -> Vec<(String, String)> {
        for _ in 0..100 {
            let m = self.mails();
            if m.len() >= n {
                return m;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("expected {n} mail(s), found {}", self.mails().len());
    }
}
