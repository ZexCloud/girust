//! Serving the web app: files, the single-page-app fallback, caching, security headers and the
//! limits of what can be read from the app directory.
mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use common::TestServer;
use reqwest::StatusCode;

const INDEX: &str = "<!doctype html><title>girust</title><script type=\"module\" src=\"/assets/app-abc123.js\"></script>";
const SECRET: &str = "TOPSECRET-outside-the-web-root";

/// A site directory next to a secret file that must never be served.
struct Site {
    _root: tempfile::TempDir,
    dir: std::path::PathBuf,
}

fn site() -> Site {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("site");
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("index.html"), INDEX).unwrap();
    std::fs::write(dir.join("assets/app-abc123.js"), "console.log('app')").unwrap();
    std::fs::write(dir.join("assets/style.css"), "body{}").unwrap();
    std::fs::write(
        dir.join("favicon.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
    )
    .unwrap();
    std::fs::write(root.path().join("secret.txt"), SECRET).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../secret.txt", dir.join("link.txt")).unwrap();
    Site { _root: root, dir }
}

async fn server(site: &Site) -> TestServer {
    TestServer::start_with_args(&["--web-dir", site.dir.to_str().unwrap()]).await
}

fn h(r: &reqwest::Response, name: &str) -> String {
    r.headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

/// A request with the path sent exactly as given (an HTTP client would tidy `..` away).
fn raw_get(base: &str, path: &str) -> (u16, String) {
    let addr = base.trim_start_matches("http://");
    let mut s = TcpStream::connect(addr).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (
        status,
        text.split("\r\n\r\n").nth(1).unwrap_or("").to_string(),
    )
}

#[tokio::test]
async fn the_app_and_its_assets_are_served_with_the_right_headers() {
    let s = site();
    let srv = server(&s).await;
    let c = reqwest::Client::new();

    let r = c.get(format!("{}/", srv.base_url)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(h(&r, "content-type"), "text/html; charset=utf-8");
    assert_eq!(
        h(&r, "cache-control"),
        "no-cache",
        "the page itself is always revalidated"
    );
    let csp = h(&r, "content-security-policy");
    assert!(
        csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"),
        "{csp}"
    );
    assert!(
        !csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"),
        "{csp}"
    );
    assert_eq!(r.text().await.unwrap(), INDEX);

    // hashed build output never changes, so it may be cached for good
    let r = c
        .get(format!("{}/assets/app-abc123.js", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(h(&r, "content-type"), "text/javascript; charset=utf-8");
    assert_eq!(
        h(&r, "cache-control"),
        "public, max-age=31536000, immutable"
    );
    assert_eq!(r.text().await.unwrap(), "console.log('app')");
    assert_eq!(
        h(
            &c.get(format!("{}/assets/style.css", srv.base_url))
                .send()
                .await
                .unwrap(),
            "content-type"
        ),
        "text/css; charset=utf-8"
    );
    assert_eq!(
        h(
            &c.get(format!("{}/favicon.svg", srv.base_url))
                .send()
                .await
                .unwrap(),
            "content-type"
        ),
        "image/svg+xml"
    );
}

#[tokio::test]
async fn unknown_addresses_belong_to_the_app_but_missing_files_and_api_paths_are_real_404s() {
    let s = site();
    let srv = server(&s).await;
    let c = reqwest::Client::new();

    // an address the app routes itself (a repository page, a deep link)
    for path in ["/alice/r", "/alice/r/tree/main/src", "/settings/security"] {
        let r = c
            .get(format!("{}{path}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
        assert_eq!(r.text().await.unwrap(), INDEX, "{path} gets the app");
    }
    // a file that is not there is not the app
    assert_eq!(
        c.get(format!("{}/assets/gone.js", srv.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        c.get(format!("{}/nothing.png", srv.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    // API, git and health addresses never fall through to HTML
    for path in [
        "/api/v1/nothing",
        "/api/nothing",
        "/api",
        "/git/x/y",
        "/git",
    ] {
        let r = c
            .get(format!("{}{path}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(h(&r, "content-type"), "application/json", "{path}");
        assert!(r.text().await.unwrap().contains("\"error\""), "{path}");
    }
    assert_eq!(
        c.get(format!("{}/health", srv.base_url))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "OK"
    );
}

#[tokio::test]
async fn conditional_requests_head_and_other_methods() {
    let s = site();
    let srv = server(&s).await;
    let c = reqwest::Client::new();
    let url = format!("{}/assets/app-abc123.js", srv.base_url);
    let first = c.get(&url).send().await.unwrap();
    let etag = h(&first, "etag");
    assert!(etag.starts_with('"') && etag.len() > 10, "{etag}");
    let again = c
        .get(&url)
        .header("If-None-Match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
    assert!(again.bytes().await.unwrap().is_empty());
    let other = c
        .get(&url)
        .header("If-None-Match", "\"something-else\"")
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::OK);

    let head = c.head(format!("{}/", srv.base_url)).send().await.unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert!(head.bytes().await.unwrap().is_empty());
    assert_eq!(
        c.post(format!("{}/", srv.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        c.delete(format!("{}/index.html", srv.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn nothing_outside_the_app_directory_can_be_read() {
    let s = site();
    let srv = server(&s).await;
    for path in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/%2E%2E/secret.txt",
        "/assets/../../secret.txt",
        "/assets/%2e%2e/%2e%2e/secret.txt",
        "/..%2fsecret.txt",
        "/%2e%2e%2fsecret.txt",
        "/assets/..%5c..%5csecret.txt",
        "/..\\secret.txt",
        "//secret.txt",
        "/./../secret.txt",
        "/link.txt", // a symlink out of the directory
        "/assets/../link.txt",
    ] {
        let (status, body) = raw_get(&srv.base_url, path);
        assert!(
            !body.contains(SECRET),
            "{path} leaked the file outside the app directory"
        );
        assert!(matches!(status, 200 | 400 | 404), "{path} -> {status}");
        if status == 200 {
            assert_eq!(body, INDEX, "{path}: only the app page may answer 200");
        }
    }
}

#[tokio::test]
async fn a_directory_without_an_app_says_so_instead_of_pretending() {
    let empty = tempfile::tempdir().unwrap();
    let srv = TestServer::start_with_args(&["--web-dir", empty.path().to_str().unwrap()]).await;
    let c = reqwest::Client::new();
    let r = c.get(format!("{}/", srv.base_url)).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_IMPLEMENTED);
    assert!(r.text().await.unwrap().contains("not built"));
    // the API is unaffected
    assert_eq!(
        c.get(format!("{}/health", srv.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        c.get(format!("{}/x.js", srv.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn every_response_carries_the_security_headers_and_https_sites_get_hsts() {
    let s = site();
    let srv = server(&s).await;
    let c = reqwest::Client::new();
    for path in [
        "/",
        "/health",
        "/api/v1/nothing",
        "/assets/app-abc123.js",
        "/alice/r",
    ] {
        let r = c
            .get(format!("{}{path}", srv.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(h(&r, "x-content-type-options"), "nosniff", "{path}");
        assert_eq!(h(&r, "referrer-policy"), "same-origin", "{path}");
        assert_eq!(h(&r, "x-frame-options"), "DENY", "{path}");
        assert_eq!(h(&r, "cross-origin-opener-policy"), "same-origin", "{path}");
        assert!(
            h(&r, "content-security-policy").contains("frame-ancestors 'none'"),
            "{path}"
        );
        assert_eq!(
            h(&r, "strict-transport-security"),
            "",
            "{path}: no HSTS for an http site"
        );
    }
    // anything that is not the app may load nothing at all
    let api = c
        .get(format!("{}/api/v1/nothing", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(
        h(&api, "content-security-policy"),
        "default-src 'none'; frame-ancestors 'none'"
    );

    let tls_site = TestServer::start_with_args(&[
        "--public-base-url",
        "https://git.example.org",
        "--web-dir",
        s.dir.to_str().unwrap(),
    ])
    .await;
    let r = c
        .get(format!("{}/health", tls_site.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(h(&r, "strict-transport-security"), "max-age=31536000");
}

#[test]
fn the_embedded_copy_never_serves_paths_it_should_not() {
    use girust::server::web::WebAssets;
    let w = WebAssets::Embedded;
    for bad in [
        "",
        "..",
        "../Cargo.toml",
        "a/../../Cargo.toml",
        "/etc/passwd/..",
        "Cargo.toml",
    ] {
        assert!(w.get(bad).is_none(), "{bad:?}");
    }
    let _ = Path::new("");
}
