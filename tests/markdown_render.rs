//! Markdown files and READMEs rendered to HTML by the server (`render=html`): what comes back
//! must be safe to put in a page, links must point into the repository, and the access rules of
//! the content API still apply.
mod common;

use common::mail_env::Env;
use reqwest::StatusCode;
use serde_json::Value;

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

const README: &str = "# Hello\n\n\
<script>window.pwned=1</script>\n\n\
<img src=x onerror=\"window.pwned=1\">\n\n\
[js](javascript:alert(1)) [ok](docs/guide.md) [out](../../../etc/passwd)\n\n\
![remote](https://tracker.example/p.gif) ![local](img/logo.png)\n\n\
[site](https://example.org)\n\n- [x] done\n";

struct Fixture {
    e: Env,
    session: String,
    repo_id: String,
}

async fn fixture(public: bool) -> Fixture {
    let e = Env::with_mail().await;
    let session = e.user("alice").await;
    let list: Value =
        e.c.get(e.url("/api/v1/repos"))
            .bearer_auth(&session)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert!(list["data"].as_array().unwrap().is_empty());
    let made: Value =
        e.c.post(e.url("/api/v1/repos"))
            .bearer_auth(&session)
            .json(&serde_json::json!({"name": "r", "public": public}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let repo_id = made["data"]["id"].as_str().unwrap().to_string();

    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(dir.path().join("README.md"), README).unwrap();
    std::fs::create_dir(dir.path().join("docs")).unwrap();
    std::fs::write(
        dir.path().join("docs/guide.md"),
        "# Guide\n\n[up](../README.md) [sib](other.md) ![p](pic.png)\n",
    )
    .unwrap();
    std::fs::write(dir.path().join("notes.txt"), "# not markdown <b>x</b>").unwrap();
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
    Fixture {
        e,
        session,
        repo_id,
    }
}

async fn get(f: &Fixture, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut r =
        f.e.c
            .get(f.e.url(&format!("/api/v1/repos/{}/{path}", f.repo_id)));
    if let Some(t) = token {
        r = r.bearer_auth(t);
    }
    let r = r.send().await.unwrap();
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

fn no_danger(html: &str) {
    let l = html.to_ascii_lowercase();
    for bad in [
        "<script",
        "<img src=\"x\"",
        "<iframe",
        "href=\"javascript:",
        "<a href=\"\"",
    ] {
        assert!(!l.contains(bad), "{bad} in {html}");
    }
    // the only tags that carry an attribute named like an event handler would start with `<`;
    // escaped text (`&lt;img ... onerror=`) is harmless
    for tag in l.split('<').skip(1) {
        let head = tag.split('>').next().unwrap_or("");
        assert!(
            !head.contains(" on"),
            "event handler attribute in <{head}> of {html}"
        );
    }
    assert!(!l.contains("src=\"https://"), "{html}");
    assert!(!l.contains("src=\"http://"), "{html}");
}

#[tokio::test]
async fn readme_is_rendered_safely_with_links_into_the_repository() {
    let f = fixture(false).await;
    let (st, b) = get(&f, "readme?render=html", Some(&f.session)).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let html = b["data"]["html"].as_str().expect("html present");
    no_danger(html);
    assert!(html.contains("<h1>Hello</h1>"), "{html}");
    // the author's markup is shown as text
    assert!(html.contains("&lt;script&gt;"), "{html}");
    // relative link and image go to the app page and the sandboxed raw URL
    assert!(
        html.contains("href=\"/alice/r?ref=main&amp;path=docs%2Fguide.md\""),
        "{html}"
    );
    assert!(
        html.contains(&format!(
            "src=\"/api/v1/repos/{}/blob/main/img/logo.png?raw=true\"",
            f.repo_id
        )),
        "{html}"
    );
    // a remote image is only a link, a path out of the repository is only text
    assert!(
        html.contains("<a href=\"https://tracker.example/p.gif\""),
        "{html}"
    );
    assert!(!html.contains("etc"), "{html}");
    assert!(
        html.contains("rel=\"noopener noreferrer nofollow\""),
        "{html}"
    );
    // the original text is still there for clients that want it
    assert!(b["data"]["content"].as_str().unwrap().contains("# Hello"));
}

#[tokio::test]
async fn markdown_files_resolve_links_from_their_own_directory() {
    let f = fixture(false).await;
    let (st, b) = get(&f, "blob/main/docs/guide.md?render=html", Some(&f.session)).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let html = b["data"]["html"].as_str().unwrap();
    assert!(html.contains("path=README.md\""), "{html}");
    assert!(html.contains("path=docs%2Fother.md\""), "{html}");
    assert!(html.contains("/blob/main/docs/pic.png?raw=true"), "{html}");
}

#[tokio::test]
async fn nothing_is_rendered_unless_asked_or_for_other_files() {
    let f = fixture(false).await;
    let (_, b) = get(&f, "readme", Some(&f.session)).await;
    assert!(b["data"].get("html").is_none(), "{b}");
    let (_, b) = get(&f, "blob/main/README.md", Some(&f.session)).await;
    assert!(b["data"].get("html").is_none(), "{b}");
    let (_, b) = get(&f, "blob/main/notes.txt?render=html", Some(&f.session)).await;
    assert!(
        b["data"].get("html").is_none(),
        "a .txt file is not markdown: {b}"
    );
    let (_, b) = get(&f, "blob/main/notes.txt?render=other", Some(&f.session)).await;
    assert!(b["data"].get("html").is_none(), "{b}");
}

#[tokio::test]
async fn rendering_does_not_bypass_access_rules() {
    let f = fixture(false).await;
    for p in ["readme?render=html", "blob/main/README.md?render=html"] {
        let (st, b) = get(&f, p, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{p}: {b}");
        assert!(b["data"].is_null(), "{p}: {b}");
    }
    let stranger = f.e.user("mallory").await;
    for p in ["readme?render=html", "blob/main/README.md?render=html"] {
        // a signed-in stranger is refused exactly as without `render`
        let (st, b) = get(&f, p, Some(&stranger)).await;
        let plain = p.split('?').next().unwrap();
        let (st0, _) = get(&f, plain, Some(&stranger)).await;
        assert_eq!(st, st0, "{p}: {b}");
        assert!(st.is_client_error(), "{p}: {st}");
        assert!(b["data"].is_null(), "{p}: {b}");
    }
    // a public repository renders for anonymous visitors
    let g = fixture(true).await;
    let (st, b) = get(&g, "readme?render=html", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(b["data"]["html"].is_string());
}
