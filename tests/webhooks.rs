//! Webhooks: who may set them up, that a server cannot be turned against its own network, that
//! requests are signed, and that the right events arrive (and only those).
mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::mail_env::Env;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn call(
    e: &Env,
    method: Method,
    tok: Option<&str>,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = e.c.request(method, e.url(&format!("/api/v1{path}")));
    if let Some(t) = tok {
        r = r.bearer_auth(t);
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

#[derive(Clone, Debug)]
struct Received {
    event: String,
    signature: Option<String>,
    delivery: String,
    body: String,
}

/// A receiver on the loopback that answers `status` and remembers what it was sent.
struct Receiver {
    url: String,
    got: Arc<Mutex<Vec<Received>>>,
}

async fn receiver(status: u16) -> Receiver {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    let got = Arc::new(Mutex::new(Vec::new()));
    let seen = got.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head_end, len) = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let header = |name: &str| {
                    head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case(name)
                            .then(|| v.trim().to_string())
                    })
                };
                seen.lock().unwrap().push(Received {
                    event: header("x-girust-event").unwrap_or_default(),
                    signature: header("x-girust-signature-256"),
                    delivery: header("x-girust-delivery").unwrap_or_default(),
                    body: String::from_utf8_lossy(&buf[head_end..head_end + len]).to_string(),
                });
                let reply = if status == 302 {
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    Receiver { url, got }
}

impl Receiver {
    async fn wait(&self, n: usize) -> Vec<Received> {
        for _ in 0..100 {
            let g = self.got.lock().unwrap().clone();
            if g.len() >= n {
                return g;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "expected {n} delivery(ies), got {:?}",
            self.got.lock().unwrap()
        );
    }
    async fn quiet(&self) -> usize {
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.got.lock().unwrap().len()
    }
}

#[tokio::test]
async fn setting_up_webhooks_follows_the_rules_and_refuses_private_targets() {
    let e = Env::with_mail().await;
    let (alice, bob) = (e.user("alice").await, e.user("bob").await);
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    let hooks = format!("/repos/{repo}/hooks");
    let good = json!({"url": "https://example.org/hook", "events": ["push", "issues"], "secret": "s3cret"});

    // only the repository's admin, and only signed in
    let (st, _) = call(&e, Method::GET, None, &hooks, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(&e, Method::GET, Some(&bob), &hooks, None).await;
    assert!(
        st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
        "{st}"
    );
    let (st, _) = call(&e, Method::POST, Some(&bob), &hooks, Some(good.clone())).await;
    assert!(
        st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
        "{st}"
    );

    // what can be asked for
    for bad in [
        json!({"url": "ftp://example.org/", "events": ["push"]}),
        json!({"url": "file:///etc/passwd", "events": ["push"]}),
        json!({"url": "https://user:pw@example.org/", "events": ["push"]}),
        json!({"url": "https://example.org/", "events": []}),
        json!({"url": "https://example.org/", "events": ["everything"]}),
        json!({"url": "", "events": ["push"]}),
        // addresses on private networks, written out
        json!({"url": "http://127.0.0.1:8080/", "events": ["push"]}),
        json!({"url": "http://[::1]/", "events": ["push"]}),
        json!({"url": "http://10.1.2.3/", "events": ["push"]}),
        json!({"url": "http://169.254.169.254/latest/meta-data/", "events": ["push"]}),
        json!({"url": "http://[::ffff:192.168.0.1]/", "events": ["push"]}),
    ] {
        let (st, b) = call(&e, Method::POST, Some(&alice), &hooks, Some(bad.clone())).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}: {b}");
    }

    // a good one; the secret is never shown again
    let (st, b) = call(&e, Method::POST, Some(&alice), &hooks, Some(good)).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["has_secret"], true);
    assert!(!b.to_string().contains("s3cret"));
    let id = b["data"]["id"].as_str().unwrap().to_string();
    let (_, b) = call(&e, Method::GET, Some(&alice), &hooks, None).await;
    assert_eq!(b["data"].as_array().unwrap().len(), 1);
    assert!(
        !b.to_string().contains("s3cret") && !b.to_string().contains("\"secret\""),
        "{b}"
    );

    // a name that points at the loopback is accepted but refused when called, and the log says so
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &hooks,
        Some(json!({"url": "http://localhost:9/x", "events": ["push"]})),
    )
    .await;
    let local = b["data"]["id"].as_str().unwrap().to_string();
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("{hooks}/{local}/ping"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert!(b["data"]["status"].is_null(), "{b}");
    assert!(
        b["data"]["error"]
            .as_str()
            .unwrap()
            .contains("private network"),
        "{b}"
    );

    // changing it: events, url (checked again), switching off, removing the secret
    let one = format!("{hooks}/{id}");
    let (st, _) = call(
        &e,
        Method::PATCH,
        Some(&alice),
        &one,
        Some(json!({"url": "http://127.0.0.1/"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, b) = call(
        &e,
        Method::PATCH,
        Some(&alice),
        &one,
        Some(json!({"events": ["issue_comment"], "active": false, "secret": ""})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(
        (
            b["data"]["events"].clone(),
            b["data"]["active"].clone(),
            b["data"]["has_secret"].clone()
        ),
        (json!(["issue_comment"]), json!(false), json!(false))
    );

    // at most 20 per repository
    for i in 0..18 {
        let (st, _) = call(
            &e,
            Method::POST,
            Some(&alice),
            &hooks,
            Some(json!({"url": format!("https://example.org/{i}"), "events": ["push"]})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{i}");
    }
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&alice),
        &hooks,
        Some(json!({"url": "https://example.org/x", "events": ["push"]})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // removing
    let (st, _) = call(&e, Method::DELETE, Some(&alice), &one, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = call(&e, Method::DELETE, Some(&alice), &one, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn events_arrive_signed_and_only_the_wanted_ones() {
    // the operator allows the loopback, so a local receiver can stand in for the outside world
    let e = Env::with_mail_args(&[], &[("GIRUST_WEBHOOKS_ALLOW_PRIVATE", "1")]).await;
    let (alice, bob) = (e.user("alice").await, e.user("bob").await);
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    let hooks = format!("/repos/{repo}/hooks");
    let rx = receiver(200).await;
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &hooks,
        Some(json!({
            "url": rx.url, "secret": "topsecret", "events": ["issues", "issue_comment", "push"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let id = b["data"]["id"].as_str().unwrap().to_string();

    // ping: delivered whatever the events
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("{hooks}/{id}/ping"),
        None,
    )
    .await;
    assert_eq!(b["data"]["status"], 200, "{b}");
    let got = rx.wait(1).await;
    assert_eq!(got[0].event, "ping");

    // an issue by bob arrives signed with the right body
    call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/repos/{repo}/issues"),
        Some(json!({"title": "Crash", "body": "It crashes"})),
    )
    .await;
    let got = rx.wait(2).await;
    let d = &got[1];
    assert_eq!(d.event, "issues");
    assert_eq!(
        d.signature.as_deref(),
        Some(girust::server::webhooks::sign("topsecret", d.body.as_bytes()).as_str())
    );
    assert!(!d.delivery.is_empty());
    let p: Value = serde_json::from_str(&d.body).unwrap();
    assert_eq!(
        (p["action"].as_str(), p["sender"].as_str()),
        (Some("opened"), Some("bob"))
    );
    assert_eq!(p["issue"]["title"], "Crash");
    assert_eq!(p["issue"]["number"], 1);
    assert_eq!(p["repository"]["full_name"], "alice/proj");
    assert_eq!(p["repository"]["private"], false);

    // a comment
    call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/repos/{repo}/issues/1/comments"),
        Some(json!({"body": "me too"})),
    )
    .await;
    let got = rx.wait(3).await;
    assert_eq!(got[2].event, "issue_comment");
    let p: Value = serde_json::from_str(&got[2].body).unwrap();
    assert_eq!(p["comment"]["body"], "me too");

    // closing is an issues event; a pull request event nobody asked for never arrives
    call(
        &e,
        Method::PATCH,
        Some(&alice),
        &format!("/repos/{repo}/issues/1"),
        Some(json!({"state": "closed"})),
    )
    .await;
    let got = rx.wait(4).await;
    let p: Value = serde_json::from_str(&got[3].body).unwrap();
    assert_eq!(
        (got[3].event.as_str(), p["action"].as_str()),
        ("issues", Some("closed"))
    );

    // a push over HTTP: created branch, with its commits
    let work = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let o = std::process::Command::new("git")
            .current_dir(work.path())
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Ann")
            .env("GIT_AUTHOR_EMAIL", "a@x")
            .env("GIT_COMMITTER_NAME", "Ann")
            .env("GIT_COMMITTER_EMAIL", "a@x")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    run(&["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("a.txt"), "a\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "first commit"]);
    let host = e.server.base_url.trim_start_matches("http://");
    run(&[
        "push",
        "-q",
        &format!("http://x-token:{alice}@{host}/git/alice/proj"),
        "main",
    ]);
    let got = rx.wait(5).await;
    assert_eq!(got[4].event, "push");
    let p: Value = serde_json::from_str(&got[4].body).unwrap();
    assert_eq!(p["sender"], "alice");
    assert_eq!(p["changes"][0]["ref"], "refs/heads/main");
    assert_eq!(p["changes"][0]["kind"], "created");
    assert_eq!(p["changes"][0]["commits"][0]["message"], "first commit");
    // a push that changes nothing says nothing
    run(&[
        "push",
        "-q",
        &format!("http://x-token:{alice}@{host}/git/alice/proj"),
        "main",
    ]);
    assert_eq!(rx.quiet().await, 5);

    // an inactive webhook is silent, and the log has the attempts
    call(
        &e,
        Method::PATCH,
        Some(&alice),
        &format!("{hooks}/{id}"),
        Some(json!({"active": false})),
    )
    .await;
    call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/repos/{repo}/issues"),
        Some(json!({"title": "Second"})),
    )
    .await;
    assert_eq!(rx.quiet().await, 5);
    let (_, b) = call(
        &e,
        Method::GET,
        Some(&alice),
        &format!("{hooks}/{id}/deliveries"),
        None,
    )
    .await;
    let log = b["data"].as_array().unwrap();
    assert_eq!(log.len(), 5);
    assert!(
        log.iter().all(|d| d["status"] == 200 && d["error"] == ""),
        "{b}"
    );
}

#[tokio::test]
async fn a_failing_receiver_is_logged_and_redirects_are_not_followed() {
    let e = Env::with_mail_args(&[], &[("GIRUST_WEBHOOKS_ALLOW_PRIVATE", "1")]).await;
    let alice = e.user("alice").await;
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    let hooks = format!("/repos/{repo}/hooks");

    let broken = receiver(500).await;
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &hooks,
        Some(json!({"url": broken.url, "events": ["issues"]})),
    )
    .await;
    let id = b["data"]["id"].as_str().unwrap().to_string();
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("{hooks}/{id}/ping"),
        None,
    )
    .await;
    assert_eq!(b["data"]["status"], 500);
    assert!(b["data"]["error"].as_str().unwrap().contains("500"), "{b}");

    // a redirect is a response, not an instruction
    let redirecting = receiver(302).await;
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &hooks,
        Some(json!({"url": redirecting.url, "events": ["issues"]})),
    )
    .await;
    let id = b["data"]["id"].as_str().unwrap().to_string();
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("{hooks}/{id}/ping"),
        None,
    )
    .await;
    assert_eq!(b["data"]["status"], 302, "{b}");
    assert_eq!(redirecting.wait(1).await.len(), 1);

    // nothing listening at all
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &hooks,
        Some(json!({"url": "http://127.0.0.1:1/x", "events": ["issues"]})),
    )
    .await;
    let id = b["data"]["id"].as_str().unwrap().to_string();
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("{hooks}/{id}/ping"),
        None,
    )
    .await;
    assert!(
        b["data"]["status"].is_null() && b["data"]["error"].as_str().unwrap().contains("connect"),
        "{b}"
    );
}
