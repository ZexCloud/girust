//! HTTPS served by the server itself, and the protections of its accept loop.
mod common;

use std::io::{Read, Write};
use std::net::TcpStream as StdStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::TestServer;
use reqwest::StatusCode;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const BIN: &str = env!("CARGO_BIN_EXE_girust");
const PASSWORD: &str = "correct horse battery";

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// A fresh self-signed certificate for 127.0.0.1 as (certificate PEM, key PEM).
fn make_cert() -> (String, String) {
    let ck =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    (ck.cert.pem(), ck.signing_key.serialize_pem())
}

struct Tls {
    child: Option<Child>,
    dir: tempfile::TempDir,
    port: u16,
    cert_pem: String,
    cert_path: PathBuf,
    key_path: PathBuf,
    admin_token: String,
}

impl Drop for Tls {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn init_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let o = Command::new(BIN)
        .args(["admin", "init", "--non-interactive", "--data-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    dir
}

fn serve_args(dir: &Path, port: u16) -> Vec<String> {
    vec![
        "serve".into(),
        "--data-dir".into(),
        dir.display().to_string(),
        "--host".into(),
        "127.0.0.1".into(),
        "--port".into(),
        port.to_string(),
        "--public-base-url".into(),
        format!("https://127.0.0.1:{port}"),
    ]
}

impl Tls {
    async fn start(extra: &[String], env: &[(&str, &str)]) -> Self {
        let dir = init_dir();
        let port = free_port();
        let (cert_pem, key_pem) = make_cert();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let mut args = serve_args(dir.path(), port);
        args.extend([
            "--tls-cert".into(),
            cert_path.display().to_string(),
            "--tls-key".into(),
            key_path.display().to_string(),
        ]);
        args.extend_from_slice(extra);
        let child = Command::new(BIN)
            .args(&args)
            .envs(env.iter().copied())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let admin_token = std::fs::read_to_string(dir.path().join(".admin_token"))
            .unwrap()
            .trim()
            .to_string();
        let s = Self {
            child: Some(child),
            dir,
            port,
            cert_pem,
            cert_path,
            key_path,
            admin_token,
        };
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the TLS server did not start");
    }

    fn url(&self, p: &str) -> String {
        format!("https://127.0.0.1:{}{p}", self.port)
    }

    /// A client that trusts the given certificates (and does not follow redirects).
    fn client(&self, trust: &[&str]) -> reqwest::Client {
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20));
        for pem in trust {
            b = b.add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap());
        }
        b.build().unwrap()
    }
}

/// Connects with TLS, trusting `trust`, offering `alpn`; returns the negotiated protocol and the
/// DER of the certificate the server presented.
async fn tls_connect(
    port: u16,
    trust: &[&str],
    alpn: &[&[u8]],
) -> Result<(Option<Vec<u8>>, Vec<u8>), String> {
    let mut roots = rustls::RootCertStore::empty();
    for pem in trust {
        for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .map_err(|e| e.to_string())?;
    let (_, conn) = tls.get_ref();
    Ok((
        conn.alpn_protocol().map(<[u8]>::to_vec),
        conn.peer_certificates().unwrap()[0].to_vec(),
    ))
}

async fn admin_post(s: &Tls, c: &reqwest::Client, path: &str, body: Value) -> (StatusCode, Value) {
    let r = c
        .post(s.url(path))
        .bearer_auth(&s.admin_token)
        .json(&body)
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn https_serves_the_app_and_the_api_with_secure_cookies_and_hsts() {
    let s = Tls::start(&[], &[]).await;
    let c = s.client(&[&s.cert_pem]);
    let r = c.get(s.url("/health")).send().await.unwrap();
    assert_eq!(
        (r.status(), r.text().await.unwrap().as_str()),
        (StatusCode::OK, "OK")
    );
    let r = c.get(s.url("/")).send().await.unwrap();
    // the app itself when it was built into the binary, else the "not built" page (501): the
    // security headers are the same either way
    assert!(
        matches!(r.status(), StatusCode::OK | StatusCode::NOT_IMPLEMENTED),
        "{}",
        r.status()
    );
    assert!(
        r.headers().get("strict-transport-security").is_some(),
        "HSTS is sent over https"
    );
    assert!(r.headers().get("content-security-policy").is_some());

    // a web sign-in over https gets Secure, __Host- prefixed, HttpOnly cookies
    let (st, b) = admin_post(
        &s,
        &c,
        "/api/v1/admin/users",
        json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let r = c
        .post(s.url("/api/v1/web/login"))
        .json(&json!({"login": "alice", "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cookies: Vec<String> = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let session = cookies
        .iter()
        .find(|c| c.starts_with("__Host-girust_session="))
        .expect("a __Host- session cookie");
    assert!(
        session.contains("Secure")
            && session.contains("HttpOnly")
            && session.contains("Path=/")
            && !session.contains("Domain"),
        "{session}"
    );

    // the same port does not speak plain http
    let plain = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let res = plain
        .get(format!("http://127.0.0.1:{}/health", s.port))
        .send()
        .await;
    assert!(
        res.is_err() || res.unwrap().status() != StatusCode::OK,
        "plain http must not be answered on the https port"
    );
    // and a client that does not trust the certificate refuses it
    let strict = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert!(
        strict.get(s.url("/health")).send().await.is_err(),
        "an untrusted certificate is refused"
    );
}

#[tokio::test]
async fn http2_and_http11_are_both_offered() {
    let s = Tls::start(&[], &[]).await;
    let (alpn, _) = tls_connect(s.port, &[&s.cert_pem], &[b"h2", b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
    let (alpn, _) = tls_connect(s.port, &[&s.cert_pem], &[b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(alpn.as_deref(), Some(&b"http/1.1"[..]));
    // a real HTTP/2 request works end to end when curl is there to make one
    if Command::new("curl")
        .arg("--version")
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP2"))
    {
        let o = Command::new("curl")
            .args(["-sS", "--http2", "--cacert"])
            .arg(&s.cert_path)
            .args([
                "-o",
                "/dev/null",
                "-w",
                "%{http_version} %{http_code}",
                &s.url("/health"),
            ])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&o.stdout),
            "2 200",
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[tokio::test]
async fn a_renewed_certificate_is_picked_up_without_a_restart_and_a_bad_file_changes_nothing() {
    let s = Tls::start(&[], &[("GIRUST_TLS_RELOAD_SECS", "1")]).await;
    let (_, first) = tls_connect(s.port, &[&s.cert_pem], &[]).await.unwrap();

    // a renewal: new files at the same paths
    let (cert2, key2) = make_cert();
    std::fs::write(&s.key_path, &key2).unwrap();
    std::fs::write(&s.cert_path, &cert2).unwrap();
    let mut second = first.clone();
    for _ in 0..80 {
        second = tls_connect(s.port, &[&s.cert_pem, &cert2], &[])
            .await
            .unwrap()
            .1;
        if second != first {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_ne!(
        second, first,
        "the new certificate is served after the files changed"
    );
    // a client that trusts only the new certificate can talk to it
    let c = s.client(&[&cert2]);
    assert_eq!(
        c.get(s.url("/health")).send().await.unwrap().status(),
        StatusCode::OK
    );

    // a broken replacement (garbage, or a key that does not match) is refused and logged; the
    // server keeps serving the certificate it has
    std::fs::write(&s.cert_path, "not a certificate").unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let (_, still) = tls_connect(s.port, &[&cert2], &[]).await.unwrap();
    assert_eq!(
        still, second,
        "a bad file does not replace the working certificate"
    );
    let (cert3, _other_key) = make_cert();
    std::fs::write(&s.cert_path, &cert3).unwrap(); // cert of one pair, key of another
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let (_, still) = tls_connect(s.port, &[&cert2], &[]).await.unwrap();
    assert_eq!(
        still, second,
        "a certificate that does not match the key is refused"
    );
    assert_eq!(
        c.get(s.url("/health")).send().await.unwrap().status(),
        StatusCode::OK
    );
    let _ = (&s.dir,);
}

#[tokio::test]
async fn the_plain_port_only_redirects_to_the_configured_https_address() {
    let redirect = free_port();
    let s = Tls::start(&["--http-redirect-port".into(), redirect.to_string()], &[]).await;
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", redirect)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let c = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let want = format!("https://127.0.0.1:{}/a/b?x=1&y=%20z", s.port);
    let r = c
        .get(format!("http://127.0.0.1:{redirect}/a/b?x=1&y=%20z"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(r.headers()["location"], want.as_str());
    // a forged Host header cannot point the redirect anywhere else
    let r = c
        .get(format!("http://127.0.0.1:{redirect}/a/b?x=1&y=%20z"))
        .header("host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers()["location"],
        want.as_str(),
        "the target comes from the configuration"
    );
    // a POST stays a POST (308), and nothing else is served on the plain port
    let r = c
        .post(format!("http://127.0.0.1:{redirect}/api/v1/auth/login"))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PERMANENT_REDIRECT);
    let r = c
        .get(format!("http://127.0.0.1:{redirect}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers()["location"],
        format!("https://127.0.0.1:{}/", s.port).as_str()
    );
}

#[test]
fn a_tls_setup_that_cannot_work_stops_the_server_with_a_reason() {
    let dir = init_dir();
    let (cert, key) = make_cert();
    let (cert_b, key_b) = make_cert();
    let write = |name: &str, text: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };
    let (c, k, cb, kb) = (
        write("c.pem", &cert),
        write("k.pem", &key),
        write("cb.pem", &cert_b),
        write("kb.pem", &key_b),
    );
    let junk = write("junk.pem", "garbage");
    let _ = kb;
    let port = free_port();
    let run = |args: Vec<String>| {
        let mut a = vec![
            "serve".to_string(),
            "--data-dir".into(),
            dir.path().display().to_string(),
            "--host".into(),
            "127.0.0.1".into(),
            "--port".into(),
            port.to_string(),
        ];
        a.extend(args);
        let o = Command::new(BIN).args(&a).output().unwrap();
        assert!(!o.status.success(), "{a:?} should not start");
        String::from_utf8_lossy(&o.stderr).to_string()
    };
    let https = [
        "--public-base-url".to_string(),
        format!("https://127.0.0.1:{port}"),
    ];
    let with = |extra: &[&str]| -> Vec<String> {
        https
            .iter()
            .cloned()
            .chain(extra.iter().map(|s| (*s).to_string()))
            .collect()
    };

    assert!(run(with(&["--tls-cert", &c])).contains("--tls-cert and --tls-key go together"));
    assert!(
        run(vec![
            "--tls-cert".into(),
            c.clone(),
            "--tls-key".into(),
            k.clone()
        ])
        .contains("public_base_url must be the https address")
    );
    assert!(
        run(vec![
            "--public-base-url".into(),
            format!("http://127.0.0.1:{port}"),
            "--tls-cert".into(),
            c.clone(),
            "--tls-key".into(),
            k.clone()
        ])
        .contains("public_base_url must be the https address")
    );
    assert!(
        run(with(&["--tls-cert", "/nonexistent.pem", "--tls-key", &k]))
            .contains("cannot read the certificate")
    );
    assert!(run(with(&["--tls-cert", &junk, "--tls-key", &k])).contains("contains no certificate"));
    assert!(run(with(&["--tls-cert", &c, "--tls-key", &junk])).contains("private key"));
    assert!(run(with(&["--tls-cert", &cb, "--tls-key", &k])).contains("do not belong together"));
    assert!(
        run(with(&[
            "--tls-cert",
            &c,
            "--tls-key",
            &k,
            "--http-redirect-port",
            &port.to_string()
        ]))
        .contains("must differ from the main port")
    );
    assert!(run(with(&["--http-redirect-port", "8081"])).contains("needs TLS"));
}

#[tokio::test]
async fn git_pushes_and_clones_work_over_https_including_a_large_one() {
    let s = Tls::start(&[], &[]).await;
    let c = s.client(&[&s.cert_pem]);
    let (st, b) = admin_post(
        &s,
        &c,
        "/api/v1/admin/users",
        json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let login: Value = c
        .post(s.url("/api/v1/auth/login"))
        .json(&json!({"login": "alice", "password": PASSWORD}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = login["data"]["token"].as_str().unwrap().to_string();
    let made = c
        .post(s.url("/api/v1/repos"))
        .bearer_auth(&token)
        .json(&json!({"name": "r"}))
        .send()
        .await
        .unwrap();
    assert_eq!(made.status(), StatusCode::CREATED);

    let work = tempfile::tempdir().unwrap();
    let git = |dir: &Path, args: &[&str]| {
        let o = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_SSL_CAINFO", &s.cert_path)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    git(work.path(), &["init", "-q", "-b", "main"]);
    // incompressible data, so the pack really is about this big
    let mut data = vec![0u8; 12 * 1024 * 1024];
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    for b in &mut data {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xff) as u8;
    }
    std::fs::write(work.path().join("big.bin"), &data).unwrap();
    std::fs::write(work.path().join("a.txt"), "hello").unwrap();
    git(work.path(), &["add", "."]);
    git(work.path(), &["commit", "-q", "-m", "big"]);
    let url = format!("https://x-token:{token}@127.0.0.1:{}/git/alice/r", s.port);
    git(work.path(), &["push", "-q", &url, "main"]);
    let clone = tempfile::tempdir().unwrap();
    git(clone.path(), &["clone", "-q", &url, "out"]);
    assert_eq!(
        std::fs::read(clone.path().join("out/big.bin")).unwrap(),
        data,
        "the pushed and cloned bytes are identical"
    );
}

fn slow_header_closed_within(addr: (&str, u16), limit: Duration) -> Duration {
    let started = Instant::now();
    let mut s = StdStream::connect(addr).unwrap();
    s.set_read_timeout(Some(limit)).unwrap();
    // an unfinished request header: no blank line ends it
    s.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n").unwrap();
    let mut buf = [0u8; 256];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return started.elapsed(), // the server hung up
            Ok(_) => continue,                 // maybe an error response, then it closes
            Err(e) => panic!("the server did not hang up within {limit:?}: {e}"),
        }
    }
}

#[tokio::test]
async fn a_client_that_never_finishes_its_header_is_cut_off_and_others_are_not_affected() {
    let s = TestServer::start_with_env(&[("GIRUST_HEADER_READ_TIMEOUT_SECS", "2")]).await;
    let port: u16 = s.base_url.rsplit(':').next().unwrap().parse().unwrap();
    let stalled = tokio::task::spawn_blocking(move || {
        slow_header_closed_within(("127.0.0.1", port), Duration::from_secs(10))
    });
    // meanwhile an ordinary request is answered at once
    let r = reqwest::get(format!("{}/health", s.base_url))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let took = stalled.await.unwrap();
    assert!(
        took >= Duration::from_millis(1500) && took < Duration::from_secs(8),
        "cut off after about the limit, not at once and not never: {took:?}"
    );
}

#[tokio::test]
async fn a_client_that_never_finishes_the_tls_handshake_is_cut_off() {
    let s = Tls::start(&[], &[("GIRUST_HEADER_READ_TIMEOUT_SECS", "2")]).await;
    let port = s.port;
    let took = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let mut c = StdStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(&[0x16, 0x03, 0x01]).unwrap(); // the start of a TLS record, then silence
        let mut buf = [0u8; 16];
        loop {
            match c.read(&mut buf) {
                Ok(0) | Err(_) => return started.elapsed(),
                Ok(_) => continue,
            }
        }
    })
    .await
    .unwrap();
    assert!(
        took < Duration::from_secs(8),
        "the half-open handshake is dropped: {took:?}"
    );
}

#[tokio::test]
async fn the_connection_cap_makes_new_clients_wait_instead_of_exhausting_the_server() {
    let s = TestServer::start_with_env(&[
        ("GIRUST_MAX_CONNECTIONS", "2"),
        ("GIRUST_HEADER_READ_TIMEOUT_SECS", "60"),
    ])
    .await;
    let port: u16 = s.base_url.rsplit(':').next().unwrap().parse().unwrap();
    let r = tokio::task::spawn_blocking(move || {
        // two connections occupy both slots (idle: they send nothing)
        let a = StdStream::connect(("127.0.0.1", port)).unwrap();
        let b = StdStream::connect(("127.0.0.1", port)).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        // a third asks for something and is not served while the cap is reached
        let mut c = StdStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_millis(1500)))
            .unwrap();
        c.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 512];
        let waited = c.read(&mut buf);
        let blocked = waited.is_err(); // a read timeout: nothing came back
        // freeing a slot lets it through
        drop(a);
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let n = c.read(&mut buf).unwrap_or(0);
        let served = String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200");
        drop(b);
        (blocked, served)
    })
    .await
    .unwrap();
    assert_eq!(
        r,
        (true, true),
        "(held back while full, served once a slot freed)"
    );
}
