//! Raw repository files must never be served in a way a browser would run or render as a page.
//!
//! The web app and the API share one origin, so a file in a repository (written by whoever may push)
//! served as `text/html` would be script running next to the user's session.
mod common;

use common::mail_env::Env;
use reqwest::{Client, StatusCode};
use serde_json::Value;

const HOSTILE: &[(&str, &str)] = &[
    (
        "evil.html",
        "<html><script>fetch('/api/v1/user')</script></html>",
    ),
    ("evil.htm", "<script>alert(1)</script>"),
    (
        "evil.xhtml",
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"><script>alert(1)</script></html>",
    ),
    ("evil.js", "alert(document.cookie)"),
    ("evil.mjs", "alert(1)"),
    ("evil.css", "body{background:url(javascript:alert(1))}"),
    (
        "evil.xml",
        "<?xml version=\"1.0\"?><a xmlns=\"http://www.w3.org/1999/xhtml\"><script>alert(1)</script></a>",
    ),
    ("noext", "<script>alert(1)</script>"),
    ("EVIL.HTML", "<script>alert(1)</script>"),
];

fn git(dir: &std::path::Path, args: &[&str]) {
    let o = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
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
}

struct Fixture {
    e: Env,
    session: String,
    repo_id: String,
}

async fn fixture() -> Fixture {
    let e = Env::with_mail().await;
    let session = e.user("alice").await;
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    for (name, body) in HOSTILE {
        std::fs::write(dir.path().join(name), body).unwrap();
    }
    std::fs::write(
        dir.path().join("evil.svg"),
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>",
    )
    .unwrap();
    // the 8-byte PNG signature and a NUL are enough for a binary file
    std::fs::write(dir.path().join("pic.png"), b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR").unwrap();
    std::fs::write(dir.path().join("blob.bin"), b"\x00\x01\x02binary").unwrap();
    std::fs::write(dir.path().join("data.json"), "{\"a\":1}").unwrap();
    std::fs::write(dir.path().join("notes.txt"), "plain words").unwrap();
    std::fs::write(dir.path().join("readme.md"), "# title").unwrap();
    std::fs::write(dir.path().join("conf.yaml"), "a: 1").unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-q", "-m", "files"]);
    let host = e.server.base_url.trim_start_matches("http://");
    git(
        dir.path(),
        &[
            "push",
            "-q",
            &format!("http://x-token:{session}@{host}/git/alice/r"),
            "main",
        ],
    );
    let list: Value =
        e.c.get(e.url("/api/v1/repos"))
            .bearer_auth(&session)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let repo_id = list["data"][0]["id"].as_str().unwrap().to_string();
    Fixture {
        e,
        session,
        repo_id,
    }
}

async fn raw(f: &Fixture, file: &str) -> reqwest::Response {
    f.e.c
        .get(f.e.url(&format!(
            "/api/v1/repos/{}/blob/main/{file}?raw=true",
            f.repo_id
        )))
        .bearer_auth(&f.session)
        .send()
        .await
        .unwrap()
}

fn h(r: &reqwest::Response, name: &str) -> String {
    r.headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

#[tokio::test]
async fn files_a_browser_would_run_or_render_are_served_as_plain_text() {
    let f = fixture().await;
    for (name, body) in HOSTILE {
        let r = raw(&f, name).await;
        assert_eq!(r.status(), StatusCode::OK, "{name}");
        let ct = h(&r, "content-type");
        assert!(ct.starts_with("text/plain"), "{name} was served as {ct}");
        assert_eq!(h(&r, "x-content-type-options"), "nosniff", "{name}");
        assert!(
            h(&r, "content-security-policy").contains("sandbox"),
            "{name}"
        );
        assert_eq!(
            r.text().await.unwrap(),
            *body,
            "{name}: the content itself is unchanged"
        );
    }
}

#[tokio::test]
async fn every_raw_response_is_sandboxed_and_not_sniffable_including_images() {
    let f = fixture().await;
    for name in ["evil.svg", "pic.png", "data.json", "blob.bin", "notes.txt"] {
        let r = raw(&f, name).await;
        assert_eq!(r.status(), StatusCode::OK, "{name}");
        assert_eq!(h(&r, "x-content-type-options"), "nosniff", "{name}");
        let csp = h(&r, "content-security-policy");
        assert!(
            csp.contains("sandbox") && csp.contains("default-src 'none'"),
            "{name}: {csp}"
        );
    }
}

#[tokio::test]
async fn images_data_and_binaries_keep_a_sensible_type() {
    let f = fixture().await;
    assert_eq!(h(&raw(&f, "pic.png").await, "content-type"), "image/png");
    // an SVG can carry script; it is shown as an image, and the sandbox is what stops the script
    assert_eq!(
        h(&raw(&f, "evil.svg").await, "content-type"),
        "image/svg+xml"
    );
    assert_eq!(
        h(&raw(&f, "data.json").await, "content-type"),
        "application/json"
    );
    assert!(h(&raw(&f, "notes.txt").await, "content-type").starts_with("text/plain"));
    // documents a browser neither runs nor renders keep their own type
    assert!(h(&raw(&f, "readme.md").await, "content-type").starts_with("text/markdown"));
    assert!(h(&raw(&f, "conf.yaml").await, "content-type").starts_with("text/yaml"));
    let bin = raw(&f, "blob.bin").await;
    assert_eq!(h(&bin, "content-type"), "application/octet-stream");
    assert!(
        h(&bin, "content-disposition").starts_with("attachment"),
        "binaries download"
    );
    let _ = Client::new();
}
