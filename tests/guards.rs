//! Protection against load: request limits per client, caps on expensive work, streamed archives,
//! a time limit for slow API bodies, and refusing writes when the disk is nearly full.
mod common;

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

struct Api {
    c: Client,
    base: String,
    admin: String,
}

impl Api {
    fn new(s: &TestServer) -> Self {
        Self {
            c: Client::new(),
            base: s.base_url.clone(),
            admin: s.admin_token.clone(),
        }
    }

    async fn user_token(&self, name: &str) -> String {
        let r = self.c.post(format!("{}/api/v1/admin/users", self.base)).bearer_auth(&self.admin).json(&json!({"username": name, "email": format!("{name}@example.org"), "password": PASSWORD})).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
        let b: Value = self
            .c
            .post(format!("{}/api/v1/auth/login", self.base))
            .json(&json!({"login": name, "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        b["data"]["token"].as_str().unwrap().to_string()
    }

    async fn repo(&self, tok: &str, name: &str, public: bool) -> String {
        let r = self
            .c
            .post(format!("{}/api/v1/repos", self.base))
            .bearer_auth(tok)
            .json(&json!({"name": name, "public": public}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::CREATED,
            "{}",
            r.text().await.unwrap()
        );
        let b: Value = self
            .c
            .get(format!("{}/api/v1/repos", self.base))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        b["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    }
}

fn git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, args: &[&str]) {
    let o = git(dir, args);
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut x: u64 = 0xD1B5_4A32_D192_ED03;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect()
}

/// Pushes a repository with `mib` MiB of incompressible data; returns the working directory.
fn push_repo(s: &TestServer, tok: &str, owner: &str, name: &str, mib: usize) -> tempfile::TempDir {
    let work = tempfile::tempdir().unwrap();
    git_ok(work.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("big.bin"), random_bytes(mib * 1024 * 1024)).unwrap();
    std::fs::write(work.path().join("a.txt"), "hi").unwrap();
    git_ok(work.path(), &["add", "."]);
    git_ok(work.path(), &["commit", "-q", "-m", "one"]);
    let host = s.base_url.trim_start_matches("http://");
    git_ok(
        work.path(),
        &[
            "push",
            "-q",
            &format!("http://x-token:{tok}@{host}/git/{owner}/{name}"),
            "main",
        ],
    );
    work
}

#[tokio::test]
async fn visitors_without_credentials_have_a_smaller_allowance_than_signed_in_clients() {
    let s = TestServer::start_custom(
        &[("GIRUST_ANONYMOUS_REQUESTS_PER_MINUTE", "5")],
        &["--trusted-proxy", "127.0.0.1"],
    )
    .await;
    let a = Api::new(&s);
    let tok = a.user_token("alice").await; // signing in is itself an anonymous request or two
    let from = |ip: &str| {
        a.c.get(format!("{}/api/v1/instance", a.base))
            .header("x-forwarded-for", ip.to_string())
    };

    // client 1.1.1.1 gets 5 anonymous requests, then is told to slow down
    let mut first_refused = None;
    for i in 0..8 {
        let r = from("1.1.1.1").send().await.unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            assert!(r.headers().get("retry-after").is_some());
            assert_eq!(r.json::<Value>().await.unwrap()["code"], "rate_limited");
            first_refused = Some(i);
            break;
        }
        assert_eq!(r.status(), StatusCode::OK);
    }
    assert_eq!(first_refused, Some(5), "five allowed, the sixth refused");
    // another client is not affected, and the first one still can use its credentials
    assert_eq!(
        from("2.2.2.2").send().await.unwrap().status(),
        StatusCode::OK
    );
    let r =
        a.c.get(format!("{}/api/v1/user", a.base))
            .bearer_auth(&tok)
            .header("x-forwarded-for", "1.1.1.1")
            .send()
            .await
            .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "credentials get the larger allowance"
    );
    // the app's own files and the health check are never counted
    for path in ["/health", "/", "/robots.txt"] {
        let r =
            a.c.get(format!("{}{path}", a.base))
                .header("x-forwarded-for", "1.1.1.1")
                .send()
                .await
                .unwrap();
        assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
}

#[tokio::test]
async fn a_client_cannot_dodge_the_limit_by_forging_a_forwarded_header_unless_the_proxy_is_trusted()
{
    let s = TestServer::start_with_env(&[("GIRUST_ANONYMOUS_REQUESTS_PER_MINUTE", "3")]).await;
    let a = Api::new(&s);
    let mut refused = 0;
    for i in 0..6 {
        let r =
            a.c.get(format!("{}/api/v1/instance", a.base))
                .header("x-forwarded-for", format!("9.9.9.{i}"))
                .send()
                .await
                .unwrap();
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            refused += 1;
        }
    }
    assert_eq!(
        refused, 3,
        "no trusted proxy: the header is ignored and all six count against one client"
    );
}

#[tokio::test]
async fn the_total_allowance_applies_to_signed_in_clients_too() {
    let s = TestServer::start_with_env(&[("GIRUST_REQUESTS_PER_MINUTE", "6")]).await;
    let a = Api::new(&s);
    let r =
        a.c.get(format!("{}/api/v1/user", a.base))
            .bearer_auth(&a.admin)
            .send()
            .await
            .unwrap();
    let _ = r;
    let mut seen_429 = false;
    for _ in 0..10 {
        let r =
            a.c.get(format!("{}/api/v1/instance", a.base))
                .bearer_auth(&a.admin)
                .send()
                .await
                .unwrap();
        seen_429 |= r.status() == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(
        seen_429,
        "even with credentials a client cannot make unlimited requests"
    );
}

#[tokio::test]
async fn archives_are_streamed_a_few_at_a_time_and_are_complete() {
    let s = TestServer::start_with_env(&[("GIRUST_MAX_CONCURRENT_ARCHIVES", "1")]).await;
    let a = Api::new(&s);
    let tok = a.user_token("alice").await;
    let id = a.repo(&tok, "r", true).await;
    let work = push_repo(&s, &tok, "alice", "r", 40);

    // the archive is complete and valid in both formats
    for (fmt, name) in [("zip", "a.zip"), ("tar.gz", "a.tar.gz")] {
        let r =
            a.c.get(format!(
                "{}/api/v1/repos/{id}/archive/main?format={fmt}",
                a.base
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{fmt}");
        let bytes = r.bytes().await.unwrap();
        assert!(
            bytes.len() > 40 * 1024 * 1024,
            "{fmt}: {} bytes",
            bytes.len()
        );
        let f = work.path().join(name);
        std::fs::write(&f, &bytes).unwrap();
        let ok = if fmt == "zip" {
            let z = zip_listing(&f);
            z.contains("big.bin") && z.contains("a.txt")
        } else {
            Command::new("tar")
                .arg("tzf")
                .arg(&f)
                .output()
                .is_ok_and(|o| {
                    o.status.success() && String::from_utf8_lossy(&o.stdout).contains("big.bin")
                })
        };
        assert!(ok, "{fmt} archive is valid");
    }

    // one download that is not being read holds the only slot: a second one is turned away
    // (if the archive were built in memory first, the slot would already be free)
    let held =
        a.c.get(format!(
            "{}/api/v1/repos/{id}/archive/main?format=zip",
            a.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(held.status(), StatusCode::OK);
    let started = Instant::now();
    let second =
        a.c.get(format!(
            "{}/api/v1/repos/{id}/archive/main?format=zip",
            a.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE, "busy");
    assert!(second.headers().get("retry-after").is_some());
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "it waited a while for a slot before giving up"
    );
    // when the first client goes away its slot comes back
    drop(held);
    let mut ok = false;
    for _ in 0..30 {
        let r =
            a.c.get(format!(
                "{}/api/v1/repos/{id}/archive/main?format=tar.gz",
                a.base
            ))
            .send()
            .await
            .unwrap();
        if r.status() == StatusCode::OK {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(ok, "the slot was given back");
}

fn zip_listing(path: &Path) -> String {
    let out = Command::new("python3").args(["-c", "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print('\\n'.join(z.namelist()))"]).arg(path).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[tokio::test]
async fn git_slots_and_heavy_slots_are_given_back_so_nothing_gets_stuck() {
    let s = TestServer::start_with_env(&[
        ("GIRUST_MAX_CONCURRENT_GIT", "1"),
        ("GIRUST_MAX_CONCURRENT_HEAVY", "1"),
    ])
    .await;
    let a = Api::new(&s);
    let tok = a.user_token("alice").await;
    let id = a.repo(&tok, "r", true).await;
    let work = push_repo(&s, &tok, "alice", "r", 1);
    // many fetches and pushes one after another through a single slot
    let host = s.base_url.trim_start_matches("http://").to_string();
    for i in 0..4 {
        let dir = tempfile::tempdir().unwrap();
        git_ok(
            dir.path(),
            &["clone", "-q", &format!("http://{host}/git/alice/r"), "c"],
        );
        std::fs::write(work.path().join("a.txt"), format!("v{i}")).unwrap();
        git_ok(work.path(), &["commit", "-qam", &format!("c{i}")]);
        git_ok(
            work.path(),
            &[
                "push",
                "-q",
                &format!("http://x-token:{tok}@{host}/git/alice/r"),
                "main",
            ],
        );
    }
    // many expensive reads at once all finish, in turn
    let url = format!("{}/api/v1/repos/{id}/tree/main?last_commit=true", a.base);
    let calls: Vec<_> = (0..12).map(|_| a.c.get(&url).send()).collect();
    for r in futures_util::future::join_all(calls).await {
        assert_eq!(r.unwrap().status(), StatusCode::OK);
    }
    let r =
        a.c.get(format!(
            "{}/api/v1/repos/{id}/search?q=a&mode=files",
            a.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn nothing_new_is_written_when_the_disk_is_nearly_full_but_reading_still_works() {
    // "100 TB must be free" is never true, so this stands in for a full disk
    let s = TestServer::start_with_env(&[("GIRUST_MIN_FREE_DISK_MB", "100000000")]).await;
    let a = Api::new(&s);
    let tok = a.user_token("alice").await;
    let r =
        a.c.post(format!("{}/api/v1/repos", a.base))
            .bearer_auth(&tok)
            .json(&json!({"name": "r"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::INSUFFICIENT_STORAGE);
    let b: Value = r.json().await.unwrap();
    assert_eq!(b["code"], "disk_full");
    assert!(
        b["error"].as_str().unwrap().contains("out of disk space"),
        "{b}"
    );
    // a push is refused, with a status git can show
    let work = tempfile::tempdir().unwrap();
    git_ok(work.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("f"), "x").unwrap();
    git_ok(work.path(), &["add", "."]);
    git_ok(work.path(), &["commit", "-q", "-m", "m"]);
    let host = s.base_url.trim_start_matches("http://");
    let o = git(
        work.path(),
        &[
            "push",
            &format!("http://x-token:{tok}@{host}/git/alice/new"),
            "main",
        ],
    );
    assert!(!o.status.success(), "the push is refused");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("507"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    // reading and signing in go on
    assert_eq!(
        a.c.get(format!("{}/api/v1/user", a.base))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        a.c.get(format!("{}/api/v1/explore/repos", a.base))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_client_that_sends_an_api_body_one_byte_at_a_time_is_cut_off() {
    let s = TestServer::start_with_env(&[("GIRUST_API_CALL_TIMEOUT_SECS", "2")]).await;
    let port: u16 = s.base_url.rsplit(':').next().unwrap().parse().unwrap();
    let took = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let mut c = StdStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        // promises 100 bytes of JSON, sends 5 and goes quiet
        c.write_all(b"POST /api/v1/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"log").unwrap();
        let mut buf = [0u8; 512];
        let n = c.read(&mut buf).unwrap_or(0);
        let reply = String::from_utf8_lossy(&buf[..n]).to_string();
        (started.elapsed(), reply)
    })
    .await
    .unwrap();
    assert!(
        took.0 >= Duration::from_millis(1500) && took.0 < Duration::from_secs(8),
        "{:?}",
        took.0
    );
    assert!(
        took.1.starts_with("HTTP/1.1 408"),
        "a 408 is sent: {:?}",
        took.1
    );
    // and the server is fine
    assert_eq!(
        reqwest::get(format!("{}/health", s.base_url))
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
}
