//! Issues and pull requests over HTTP with real `git`: who may do what, the text safety of what is
//! stored, the lifecycle (open, close, reopen, merge), and that a merge really lands in the
//! repository a clone sees.
mod common;

use std::path::Path;
use std::process::Command;

use common::mail_env::Env;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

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

fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "Ann")
        .env("GIT_AUTHOR_EMAIL", "a@x")
        .env("GIT_COMMITTER_NAME", "Ann")
        .env("GIT_COMMITTER_EMAIL", "a@x")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

fn write(dir: &Path, file: &str, body: &str) {
    let p = dir.join(file);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

struct World {
    e: Env,
    alice: String,
    bob: String,
    carol: String,
    repo: String,
    work: tempfile::TempDir,
}

impl World {
    fn remote(&self, tok: &str) -> String {
        let host = self.e.server.base_url.trim_start_matches("http://");
        format!("http://x-token:{tok}@{host}/git/alice/proj")
    }

    /// A branch with one commit changing `file` (created from main).
    fn branch(&self, name: &str, file: &str, body: &str) {
        let d = self.work.path();
        git(d, &["checkout", "-q", "main"]);
        git(d, &["checkout", "-q", "-B", name]);
        write(d, file, body);
        git(d, &["add", "."]);
        git(d, &["commit", "-q", "-m", &format!("change {file}")]);
        git(d, &["push", "-q", "-f", &self.remote(&self.alice), name]);
        git(d, &["checkout", "-q", "main"]);
    }
}

async fn world() -> World {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let carol = e.user("carol").await;
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    let work = tempfile::tempdir().unwrap();
    let w = World {
        e,
        alice,
        bob,
        carol,
        repo,
        work,
    };
    let d = w.work.path();
    git(d, &["init", "-q", "-b", "main"]);
    write(d, "README.md", "# proj\n");
    write(d, "shared.txt", "line one\nline two\nline three\n");
    git(d, &["add", "."]);
    git(d, &["commit", "-q", "-m", "start"]);
    git(d, &["push", "-q", &w.remote(&w.alice), "main"]);
    w
}

#[tokio::test]
async fn issues_follow_the_permission_rules_and_never_become_markup() {
    let w = world().await;
    let (e, repo) = (&w.e, &w.repo);
    let issues = format!("/repos/{repo}/issues");

    // anyone can read; only a signed-in user can write
    let (st, b) = call(e, Method::GET, None, &issues, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b["data"]["items"], json!([]));
    let (st, _) = call(e, Method::POST, None, &issues, Some(json!({"title": "x"}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // a stranger on a public repository can open an issue
    let hostile = "see [x](javascript:alert(1)) and ![t](https://tracker.example/p.gif)\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(1)>";
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "  It breaks  ", "body": hostile})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["number"], 1);
    assert_eq!(b["data"]["title"], "It breaks");
    assert_eq!(b["data"]["author"], "bob");
    assert_eq!(b["data"]["state"], "open");

    // the stored text is exactly what was written; the rendering holds no live markup
    let one = format!("{issues}/1");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(b["data"]["body"], hostile);
    let html = b["data"]["body_html"].as_str().unwrap();
    assert!(
        !html.contains("<script") && !html.contains("javascript:"),
        "{html}"
    );
    assert!(
        !html.contains("<img"),
        "remote images are never loaded: {html}"
    );
    // an anonymous viewer has no rights; the author has some
    assert_eq!(b["data"]["rights"]["can_close"], false);
    let (_, b) = call(e, Method::GET, Some(&w.bob), &one, None).await;
    assert_eq!(
        (
            b["data"]["rights"]["can_edit"].clone(),
            b["data"]["rights"]["can_close"].clone()
        ),
        (json!(true), json!(true))
    );
    let (_, b) = call(e, Method::GET, Some(&w.carol), &one, None).await;
    assert_eq!(b["data"]["rights"]["can_edit"], false);

    // validation
    for bad in [
        json!({"title": ""}),
        json!({"title": "a\nb"}),
        json!({"title": "x".repeat(201)}),
    ] {
        let (st, _) = call(e, Method::POST, Some(&w.bob), &issues, Some(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "big", "body": "x".repeat(70 * 1024)})),
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // only the author (or a writer) edits; carol cannot
    let patch = |t: &str| Some(json!({ "title": t }));
    let (st, _) = call(e, Method::PATCH, Some(&w.carol), &one, patch("hijack")).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, b) = call(
        e,
        Method::PATCH,
        Some(&w.bob),
        &one,
        patch("It really breaks"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["title"], "It really breaks");

    // comments, edited and deleted only by their author (or an administrator)
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &format!("{one}/comments"),
        Some(json!({"body": "same here **bold**"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert!(
        b["data"]["body_html"]
            .as_str()
            .unwrap()
            .contains("<strong>bold</strong>")
    );
    let cid = b["data"]["id"].as_str().unwrap().to_string();
    let c_path = format!("/repos/{repo}/comments/{cid}");
    let (st, _) = call(
        e,
        Method::PATCH,
        Some(&w.bob),
        &c_path,
        Some(json!({"body": "edited by bob"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        e,
        Method::PATCH,
        Some(&w.carol),
        &c_path,
        Some(json!({"body": "me too"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &format!("{one}/comments"),
        Some(json!({"body": "   "})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // close and reopen leave events in the timeline; the counts follow
    let (st, _) = call(
        e,
        Method::PATCH,
        Some(&w.carol),
        &one,
        Some(json!({"state": "closed"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, b) = call(
        e,
        Method::PATCH,
        Some(&w.alice),
        &one,
        Some(json!({"state": "closed"})),
    )
    .await;
    assert_eq!(
        (st, b["data"]["state"].clone()),
        (StatusCode::OK, json!("closed"))
    );
    let (_, b) = call(e, Method::GET, None, &format!("{issues}?state=open"), None).await;
    assert_eq!(
        (
            b["data"]["items"].as_array().unwrap().len(),
            b["data"]["counts"].clone()
        ),
        (0, json!({"open": 0, "closed": 1}))
    );
    let (_, b) = call(
        e,
        Method::GET,
        None,
        &format!("{issues}?state=closed&q=breaks"),
        None,
    )
    .await;
    assert_eq!(b["data"]["items"][0]["comments"], 1);
    let (st, _) = call(
        e,
        Method::PATCH,
        Some(&w.bob),
        &one,
        Some(json!({"state": "open"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    let events: Vec<_> = b["data"]["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events, ["comment", "closed", "reopened"]);

    // alice (the owner) may delete carol's comment; the deletion is real
    let (st, _) = call(e, Method::DELETE, Some(&w.alice), &c_path, None).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(
        b["data"]["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["event"] == "comment")
            .count(),
        0
    );

    // the same number is not a pull request, and unknown numbers are 404
    let (st, _) = call(
        e,
        Method::GET,
        None,
        &format!("/repos/{repo}/pulls/1"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(e, Method::GET, None, &format!("{issues}/99"), None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // a private repository stays closed to people without access, for reading and writing
    let (_, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        "/repos",
        Some(json!({"name": "secret", "public": false})),
    )
    .await;
    let sid = b["data"]["id"].as_str().unwrap().to_string();
    let spath = format!("/repos/{sid}/issues");
    let (st, _) = call(e, Method::GET, None, &spath, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(e, Method::GET, Some(&w.carol), &spath, None).await;
    assert!(
        st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
        "{st}"
    );
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &spath,
        Some(json!({"title": "peek"})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    // once shared with read access she can take part, but not manage
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("/repos/{sid}/collaborators/carol"),
        Some(json!({"role": "read"})),
    )
    .await;
    assert!(st.is_success(), "{st}");
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &spath,
        Some(json!({"title": "now I can"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
}

#[tokio::test]
async fn a_user_cannot_flood_a_repository() {
    let w = world().await;
    let path = format!("/repos/{}/issues", w.repo);
    for i in 0..60 {
        let (st, b) = call(
            &w.e,
            Method::POST,
            Some(&w.bob),
            &path,
            Some(json!({"title": format!("spam {i}")})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{i}: {b}");
    }
    let (st, _) = call(
        &w.e,
        Method::POST,
        Some(&w.bob),
        &path,
        Some(json!({"title": "one more"})),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    // other people are not affected
    let (st, _) = call(
        &w.e,
        Method::POST,
        Some(&w.carol),
        &path,
        Some(json!({"title": "fine"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
}

#[tokio::test]
async fn a_pull_request_is_opened_reviewed_and_merged_into_the_real_repository() {
    let w = world().await;
    let (e, repo) = (&w.e, &w.repo);
    let pulls = format!("/repos/{repo}/pulls");
    w.branch("feature", "feature.txt", "a feature\n");

    // opening one needs write access: bob (a reader) cannot, alice can
    let body = json!({"title": "Add the feature", "body": "Closes nothing.", "base": "main", "head": "feature"});
    let (st, _) = call(e, Method::POST, Some(&w.bob), &pulls, Some(body.clone())).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, b) = call(e, Method::POST, Some(&w.alice), &pulls, Some(body.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["number"], 1);
    assert_eq!(
        (b["data"]["base_ref"].clone(), b["data"]["head_ref"].clone()),
        (json!("main"), json!("feature"))
    );
    // not twice, not from a branch that is not there, not from a branch into itself or with nothing new
    let (st, _) = call(e, Method::POST, Some(&w.alice), &pulls, Some(body)).await;
    assert_eq!(st, StatusCode::CONFLICT);
    for (base, head) in [("main", "nope"), ("main", "main"), ("../x", "feature")] {
        let (st, _) = call(
            e,
            Method::POST,
            Some(&w.alice),
            &pulls,
            Some(json!({"title": "t", "base": base, "head": head})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{base}...{head}");
    }

    // the page data: one commit ahead, mergeable, and what it changes
    let one = format!("{pulls}/1");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    let d = &b["data"];
    assert_eq!(d["pull"]["ahead"], 1);
    assert_eq!(d["pull"]["behind"], 0);
    assert_eq!(d["pull"]["mergeable"], true);
    assert_eq!(d["rights"]["can_merge"], false);
    let (_, b) = call(e, Method::GET, Some(&w.alice), &one, None).await;
    assert_eq!(b["data"]["rights"]["can_merge"], true);
    let (_, b) = call(e, Method::GET, None, &format!("{one}/diff"), None).await;
    assert!(
        b["data"]["patch"].as_str().unwrap().contains("+a feature"),
        "{b}"
    );
    assert_eq!(b["data"]["stats"]["files_changed"], 1);
    let (_, b) = call(e, Method::GET, None, &format!("{one}/commits"), None).await;
    assert_eq!(b["data"]["commits"].as_array().unwrap().len(), 1);
    assert_eq!(b["data"]["commits"][0]["message"], "change feature.txt\n");

    // a reader cannot merge; neither can an outsider
    for t in [&w.bob, &w.carol] {
        let (st, _) = call(
            e,
            Method::POST,
            Some(t),
            &format!("{one}/merge"),
            Some(json!({})),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    // a collaborator with write access can; merge as a squash, and delete the branch
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("/repos/{repo}/collaborators/bob"),
        Some(json!({"role": "write"})),
    )
    .await;
    assert!(st.is_success());
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &format!("{one}/merge"),
        Some(json!({"method": "squash", "delete_branch": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(
        (b["data"]["state"].clone(), b["data"]["merged_by"].clone()),
        (json!("merged"), json!("bob"))
    );
    let merge_sha = b["data"]["merge_sha"].as_str().unwrap().to_string();

    // it is really on main in the repository: a fresh clone has the file and one squash commit
    let clone = tempfile::tempdir().unwrap();
    git(clone.path(), &["clone", "-q", &w.remote(&w.alice), "c"]);
    let c = clone.path().join("c");
    assert_eq!(
        std::fs::read_to_string(c.join("feature.txt")).unwrap(),
        "a feature\n"
    );
    let log = Command::new("git")
        .current_dir(&c)
        .args(["log", "--format=%H %an <%ae> %s", "-1"])
        .output()
        .unwrap();
    let log = String::from_utf8_lossy(&log.stdout).to_string();
    assert!(log.starts_with(&merge_sha), "{log}");
    assert!(
        log.contains("bob <bob@users.noreply.girust> Add the feature (#1)"),
        "{log}"
    );
    // the branch is gone, yet the merged request still shows what it changed
    let refs = Command::new("git")
        .current_dir(&c)
        .args(["branch", "-r"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&refs.stdout).contains("feature"));
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(b["data"]["state"], "merged");
    assert_eq!(b["data"]["pull"]["mergeable"], Value::Null);
    let (st, b) = call(e, Method::GET, None, &format!("{one}/diff"), None).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert!(b["data"]["patch"].as_str().unwrap().contains("+a feature"));
    let events: Vec<_> = b["data"].get("timeline").into_iter().collect();
    assert!(events.is_empty());
    // a merged request cannot be merged again, closed or reopened
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{one}/merge"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        e,
        Method::PATCH,
        Some(&w.alice),
        &one,
        Some(json!({"state": "closed"})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    // and it is listed as closed (merged) in counts
    let (_, b) = call(e, Method::GET, None, &format!("{pulls}?state=closed"), None).await;
    assert_eq!(b["data"]["items"][0]["state"], "merged");
    assert_eq!(b["data"]["counts"], json!({"open": 0, "closed": 1}));
    let (_, b) = call(e, Method::GET, None, "/lookup/alice/proj", None).await;
    assert_eq!(
        (
            b["data"]["open_issues"].clone(),
            b["data"]["open_pulls"].clone()
        ),
        (json!(0), json!(0))
    );
}

#[tokio::test]
async fn conflicts_block_a_merge_and_a_closed_request_can_come_back() {
    let w = world().await;
    let (e, repo) = (&w.e, &w.repo);
    let pulls = format!("/repos/{repo}/pulls");
    // both branches rewrite the same line
    w.branch("left", "shared.txt", "line one\nLEFT\nline three\n");
    w.branch("right", "shared.txt", "line one\nRIGHT\nline three\n");
    let open =
        |head: &'static str| json!({"title": format!("from {head}"), "base": "main", "head": head});
    let (st, _) = call(e, Method::POST, Some(&w.alice), &pulls, Some(open("left"))).await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _) = call(e, Method::POST, Some(&w.alice), &pulls, Some(open("right"))).await;
    assert_eq!(st, StatusCode::CREATED);

    // merging the first is fine (a real merge commit); the second now conflicts
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{pulls}/1/merge"),
        Some(json!({"method": "merge"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (_, b) = call(e, Method::GET, None, &format!("{pulls}/2"), None).await;
    assert_eq!(b["data"]["pull"]["mergeable"], false);
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{pulls}/2/merge"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(b["code"], "merge_conflict", "{b}");
    // nothing changed on main: it still has the left side
    let clone = tempfile::tempdir().unwrap();
    git(clone.path(), &["clone", "-q", &w.remote(&w.alice), "c"]);
    let text = std::fs::read_to_string(clone.path().join("c/shared.txt")).unwrap();
    assert!(text.contains("LEFT") && !text.contains("RIGHT"), "{text}");
    let parents = Command::new("git")
        .current_dir(clone.path().join("c"))
        .args(["log", "--format=%p", "-1"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&parents.stdout)
            .trim()
            .split(' ')
            .count(),
        2,
        "a merge commit has two parents"
    );

    // close the conflicting one; its page still works; it can be reopened while the branches exist
    let two = format!("{pulls}/2");
    let (st, _) = call(
        e,
        Method::PATCH,
        Some(&w.alice),
        &two,
        Some(json!({"state": "closed"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(e, Method::GET, None, &format!("{two}/diff"), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{two}/merge"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "a closed request is not merged");
    let (st, b) = call(
        e,
        Method::PATCH,
        Some(&w.alice),
        &two,
        Some(json!({"state": "open"})),
    )
    .await;
    assert_eq!(
        (st, b["data"]["state"].clone()),
        (StatusCode::OK, json!("open"))
    );
    // comments work on a pull request too, under its own number
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &format!("{two}/comments"),
        Some(json!({"body": "rebase please"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
}

#[tokio::test]
async fn labels_and_assignees_are_managed_by_writers_and_filter_the_lists() {
    let w = world().await;
    let (e, repo) = (&w.e, &w.repo);
    let labels = format!("/repos/{repo}/labels");
    let issues = format!("/repos/{repo}/issues");

    // anyone can see the labels; creating one needs write access
    let (st, b) = call(e, Method::GET, None, &labels, None).await;
    assert_eq!(st, StatusCode::OK);
    let names: Vec<_> = b["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names.len(),
        8,
        "a new repository starts with the usual labels"
    );
    assert!(names.contains(&"bug".to_string()));
    let bug = json!({"name": "Priority", "color": "#D73A4A", "description": "broken"});
    let (st, _) = call(e, Method::POST, Some(&w.bob), &labels, Some(bug.clone())).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, b) = call(e, Method::POST, Some(&w.alice), &labels, Some(bug.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(
        b["data"]["color"], "#d73a4a",
        "colours are stored in lower case"
    );
    // the rest of the test works on the stock bug label
    let (_, all) = call(e, Method::GET, None, &labels, None).await;
    let bug_id = all["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == "bug")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    // names are unique ignoring case; bad input is refused
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &labels,
        Some(json!({"name": "bug", "color": "#000000"})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    for bad in [
        json!({"name": "", "color": "#000000"}),
        json!({"name": "x", "color": "red"}),
        json!({"name": "x", "color": "#12345"}),
        json!({"name": "a\nb", "color": "#000000"}),
    ] {
        let (st, _) = call(e, Method::POST, Some(&w.alice), &labels, Some(bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{labels}/defaults"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(
        b["data"].as_array().unwrap().len(),
        9,
        "asking for the defaults again adds nothing"
    );

    // two issues; alice labels and assigns one of them
    let (_, b) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "first"})),
    )
    .await;
    assert_eq!(b["data"]["labels"], json!([]));
    call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "second"})),
    )
    .await;
    let one = format!("{issues}/1");
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.bob),
        &format!("{one}/labels"),
        Some(json!({"labels": ["bug"]})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "the author of a thread may label it by default"
    );
    let (st, b) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("{one}/labels"),
        Some(json!({"labels": ["BUG", "question"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let names: Vec<_> = b["data"]["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["bug", "question"]);
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("{one}/labels"),
        Some(json!({"labels": ["nope"]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // assignees: must exist and be able to see the repository
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("{one}/assignees"),
        Some(json!({"users": ["ghosty"]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, b) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("{one}/assignees"),
        Some(json!({"users": ["bob", "alice"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["assignees"], json!(["alice", "bob"]));
    let (_, b) = call(
        e,
        Method::GET,
        Some(&w.alice),
        &format!("/repos/{repo}/assignable"),
        None,
    )
    .await;
    assert!(b["data"].as_array().unwrap().iter().any(|n| n == "alice"));

    // the lists filter by both, show them, and count the label's open issues
    let (_, b) = call(e, Method::GET, None, &format!("{issues}?label=bug"), None).await;
    assert_eq!(b["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(b["data"]["items"][0]["labels"][0]["color"], "#d73a4a");
    assert_eq!(b["data"]["items"][0]["assignees"], json!(["alice", "bob"]));
    let (_, b) = call(
        e,
        Method::GET,
        None,
        &format!("{issues}?assignee=bob"),
        None,
    )
    .await;
    assert_eq!(b["data"]["items"][0]["number"], 1);
    let (_, b) = call(
        e,
        Method::GET,
        None,
        &format!("{issues}?assignee=carol"),
        None,
    )
    .await;
    assert_eq!(b["data"]["items"], json!([]));
    let (_, b) = call(
        e,
        Method::GET,
        None,
        &format!("{issues}?label=question&assignee=nobody"),
        None,
    )
    .await;
    assert_eq!(
        b["data"]["items"],
        json!([]),
        "an unknown user matches nothing"
    );
    let (_, b) = call(e, Method::GET, None, &labels, None).await;
    let bugs = b["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["name"] == "bug")
        .unwrap()
        .clone();
    assert_eq!(bugs["open"], 1);

    // rename and recolour; deleting a label takes it off the issues
    let (st, b) = call(
        e,
        Method::PATCH,
        Some(&w.alice),
        &format!("{labels}/{bug_id}"),
        Some(json!({"name": "defect", "color": "#112233"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert!(
        b["data"]["labels"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "defect" && l["color"] == "#112233")
    );
    let (st, _) = call(
        e,
        Method::DELETE,
        Some(&w.bob),
        &format!("{labels}/{bug_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        e,
        Method::DELETE,
        Some(&w.alice),
        &format!("{labels}/{bug_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert!(
        b["data"]["labels"]
            .as_array()
            .unwrap()
            .iter()
            .all(|l| l["name"] != "defect")
    );
    assert_eq!(b["data"]["rights"]["can_triage"], false);

    // pull requests take labels too
    w.branch("feat", "f.txt", "x\n");
    let (_, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("/repos/{repo}/pulls"),
        Some(json!({"title": "p", "base": "main", "head": "feat"})),
    )
    .await;
    let pn = b["data"]["number"].as_i64().unwrap();
    let (st, b) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("/repos/{repo}/pulls/{pn}/labels"),
        Some(json!({"labels": ["enhancement"]})),
    )
    .await;
    assert_eq!(
        (st, b["data"]["labels"][0]["name"].clone()),
        (StatusCode::OK, json!("enhancement"))
    );
    // an issue number is not a pull request number
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("/repos/{repo}/pulls/1/labels"),
        Some(json!({"labels": []})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // a reader may label their own new issue, and their own thread later, but nobody else's
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "mine", "labels": ["question", "question"]})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let mine = format!("{issues}/{}", b["data"]["number"]);
    let (_, b) = call(e, Method::GET, Some(&w.bob), &mine, None).await;
    assert_eq!(b["data"]["labels"][0]["name"], "question");
    assert_eq!(b["data"]["rights"]["can_label"], true);
    assert_eq!(b["data"]["rights"]["can_triage"], false);
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.bob),
        &format!("{mine}/labels"),
        Some(json!({"labels": ["wontfix"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &issues,
        Some(json!({"title": "alice's"})),
    )
    .await;
    let hers = format!("{issues}/{}", b["data"]["number"]);
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.bob),
        &format!("{hers}/labels"),
        Some(json!({"labels": ["wontfix"]})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "not their thread");
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "bad", "labels": ["nope"]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // only an admin changes the rule; "writers" takes the right away from authors
    let policy = format!("/repos/{repo}/label-policy");
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.bob),
        &policy,
        Some(json!({"policy": "writers"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &policy,
        Some(json!({"policy": "everyone"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.alice),
        &policy,
        Some(json!({"policy": "writers"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, b) = call(e, Method::GET, Some(&w.bob), &policy, None).await;
    assert_eq!(b["data"]["policy"], "writers");
    let (st, _) = call(
        e,
        Method::PUT,
        Some(&w.bob),
        &format!("{mine}/labels"),
        Some(json!({"labels": ["bug"]})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "no labels", "labels": ["bug"]})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &issues,
        Some(json!({"title": "plain"})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "an unlabelled issue is always fine"
    );
    let (_, b) = call(e, Method::GET, Some(&w.bob), &mine, None).await;
    assert_eq!(b["data"]["rights"]["can_label"], false);
}

#[tokio::test]
async fn a_fork_is_a_private_copy_and_can_propose_changes_back() {
    let w = world().await;
    let (e, repo) = (&w.e, &w.repo);
    let forks = format!("/repos/{repo}/forks");

    // anonymous callers cannot fork; a signed-in reader can, once per name
    let (st, _) = call(e, Method::POST, None, &forks, Some(json!({}))).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, b) = call(e, Method::POST, Some(&w.bob), &forks, Some(json!({}))).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let fork = b["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(
        (b["data"]["owner"].as_str(), b["data"]["name"].as_str()),
        (Some("bob"), Some("proj"))
    );
    assert_eq!(b["data"]["public"], true);
    let (st, _) = call(e, Method::POST, Some(&w.bob), &forks, Some(json!({}))).await;
    assert_eq!(st, StatusCode::CONFLICT, "the name is taken");
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &forks,
        Some(json!({"name": "../x"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &forks,
        Some(json!({"namespace": "alice", "name": "mine"})),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "not into someone else's namespace"
    );

    // the list shows it; the fork has the history
    let (_, b) = call(e, Method::GET, None, &forks, None).await;
    assert_eq!(b["data"].as_array().unwrap().len(), 1);
    assert_eq!(b["data"][0]["owner"], "bob");
    assert_eq!(b["data"][0]["can_write"], false);
    let (_, b) = call(e, Method::GET, Some(&w.bob), &forks, None).await;
    assert_eq!(b["data"][0]["can_write"], true);
    let (st, b) = call(
        e,
        Method::GET,
        Some(&w.bob),
        &format!("/repos/{fork}/commits?limit=5"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");

    // bob pushes a branch to his fork
    let d = w.work.path();
    git(d, &["checkout", "-q", "-B", "from-bob", "main"]);
    write(d, "bob.txt", "bob was here\n");
    git(d, &["add", "."]);
    git(d, &["commit", "-q", "-m", "bob's change"]);
    let host = e.server.base_url.trim_start_matches("http://");
    git(
        d,
        &[
            "push",
            "-q",
            &format!("http://x-token:{}@{host}/git/bob/proj", w.bob),
            "from-bob",
        ],
    );
    git(d, &["checkout", "-q", "main"]);

    // a branch of the fork cannot be named as the head of a request in someone else's repository
    let pulls = format!("/repos/{repo}/pulls");
    let ask = |head_repo: &str, head: &str| json!({"title": "Bob's change", "base": "main", "head": head, "head_repo": head_repo});
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &pulls,
        Some(ask(&fork, "from-bob")),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "carol cannot push to bob's fork"
    );
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &pulls,
        Some(ask(&fork, "nope")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "no such branch");
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &pulls,
        Some(ask(repo, "from-bob")),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "without a fork, a reader cannot open one"
    );
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &pulls,
        Some(ask("not-a-repo", "from-bob")),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // from the fork it works, once
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &pulls,
        Some(ask(&fork, "from-bob")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let n = b["data"]["number"].as_i64().unwrap();
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &pulls,
        Some(ask(&fork, "from-bob")),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let one = format!("{pulls}/{n}");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(b["data"]["pull"]["head_repo"], "bob/proj");
    assert_eq!(b["data"]["pull"]["ahead"], 1);
    assert_eq!(b["data"]["pull"]["mergeable"], true);
    let (_, b) = call(e, Method::GET, None, &format!("{one}/diff"), None).await;
    assert!(
        b["data"]["patch"]
            .as_str()
            .unwrap()
            .contains("+bob was here"),
        "{b}"
    );
    // no branch appeared in the original
    let (_, b) = call(e, Method::GET, None, &format!("/repos/{repo}/refs"), None).await;
    assert!(!b.to_string().contains("from-bob"), "{b}");

    // bob adds a second commit to the fork: the request follows it
    git(d, &["checkout", "-q", "from-bob"]);
    write(d, "bob2.txt", "again\n");
    git(d, &["add", "."]);
    git(d, &["commit", "-q", "-m", "second"]);
    git(
        d,
        &[
            "push",
            "-q",
            &format!("http://x-token:{}@{host}/git/bob/proj", w.bob),
            "from-bob",
        ],
    );
    git(d, &["checkout", "-q", "main"]);
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(b["data"]["pull"]["ahead"], 2);

    // bob may not merge into alice's repository; alice can, and the commits land
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &format!("{one}/merge"),
        Some(json!({"method": "merge"})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{one}/merge"),
        Some(json!({"method": "merge", "delete_branch": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let (_, b) = call(
        e,
        Method::GET,
        None,
        &format!("/repos/{repo}/tree/main"),
        None,
    )
    .await;
    let tree = b.to_string();
    assert!(
        tree.contains("bob.txt") && tree.contains("bob2.txt"),
        "{tree}"
    );
    // the branch lives in bob's fork: merging never deleted it
    let (_, b) = call(e, Method::GET, None, &format!("/repos/{fork}/refs"), None).await;
    assert!(b.to_string().contains("from-bob"), "{b}");

    // a private repository cannot be forked by a stranger (it looks like it is not there)
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        "/repos",
        Some(json!({"name": "secret", "public": false})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let secret = b["data"]["id"].as_str().unwrap();
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &format!("/repos/{secret}/forks"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = call(
        e,
        Method::GET,
        Some(&w.carol),
        &format!("/repos/{secret}/forks"),
        None,
    )
    .await;
    assert!(
        st == StatusCode::FORBIDDEN
            || st == StatusCode::NOT_FOUND
            || st == StatusCode::UNAUTHORIZED,
        "{st}"
    );
}

#[tokio::test]
async fn reviews_have_rules_count_only_for_writers_and_go_stale_when_the_branch_moves() {
    let w = world().await;
    let (e, repo) = (&w.e, &w.repo);
    let pulls = format!("/repos/{repo}/pulls");
    w.branch("feature", "feature.txt", "one\n");
    // bob (a reader) wrote the code? no: alice opens it; carol is a writer, bob a reader
    call(
        e,
        Method::PUT,
        Some(&w.alice),
        &format!("/repos/{repo}/collaborators/carol"),
        Some(json!({"role": "write"})),
    )
    .await;
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &pulls,
        Some(json!({"title": "Add it", "base": "main", "head": "feature"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let one = format!("{pulls}/1");
    let reviews = format!("{one}/reviews");

    // sign-in required, an issue number is not a pull request, the state is checked
    let ok = json!({"state": "approved"});
    let (st, _) = call(e, Method::POST, None, &reviews, Some(ok.clone())).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &reviews,
        Some(json!({"state": "lgtm"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // the author cannot approve or ask for changes, only comment
    let (st, _) = call(e, Method::POST, Some(&w.alice), &reviews, Some(ok.clone())).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &reviews,
        Some(json!({"state": "commented", "body": "Notes to self"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    // changes or comments need words
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &reviews,
        Some(json!({"state": "changes_requested"})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // line comments are validated
    for bad in [
        json!({"path": "", "side": "new", "line": 1, "body": "x"}),
        json!({"path": "a", "side": "middle", "line": 1, "body": "x"}),
        json!({"path": "a", "side": "new", "line": 0, "body": "x"}),
        json!({"path": "a", "side": "new", "line": 1, "body": "  "}),
    ] {
        let (st, _) = call(
            e,
            Method::POST,
            Some(&w.bob),
            &reviews,
            Some(json!({"state": "commented", "comments": [bad]})),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // a reader's approval is shown but does not count; a writer's does
    let (st, b) = call(
        e,
        Method::POST,
        Some(&w.bob),
        &reviews,
        Some(json!({"state": "approved", "body": "Looks fine <script>x</script>"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(b["data"]["reviews"]["approved_by"], json!([]));
    let (st, b) = call(e, Method::POST, Some(&w.carol), &reviews, Some(json!({
        "state": "changes_requested",
        "body": "Please rename it",
        "comments": [{"path": "feature.txt", "side": "new", "line": 1, "body": "Name this `better`"}]
    }))).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    let d = &b["data"];
    assert_eq!(d["reviews"]["changes_requested_by"], json!(["carol"]));
    assert_eq!(d["reviews"]["approved_by"], json!([]));
    // in the timeline, in time order, rendered safely, with the line comment on it and in the flat list
    let timeline = d["timeline"].as_array().unwrap();
    let reviews_seen: Vec<_> = timeline.iter().filter(|t| t["event"] == "review").collect();
    assert_eq!(reviews_seen.len(), 3);
    assert_eq!(reviews_seen[2]["review_state"], "changes_requested");
    assert!(
        reviews_seen[2]["line_comments"][0]["body_html"]
            .as_str()
            .unwrap()
            .contains("<code>better</code>")
    );
    assert!(
        !reviews_seen[1]["body_html"]
            .as_str()
            .unwrap()
            .contains("<script"),
        "{}",
        reviews_seen[1]
    );
    assert_eq!(d["line_comments"][0]["path"], "feature.txt");
    assert_eq!(d["line_comments"][0]["outdated"], false);

    // carol approves later: her latest verdict replaces the earlier one
    let (st, _) = call(e, Method::POST, Some(&w.carol), &reviews, Some(ok.clone())).await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    assert_eq!(b["data"]["reviews"]["approved_by"], json!(["carol"]));
    assert_eq!(b["data"]["reviews"]["changes_requested_by"], json!([]));

    // the author was told, the reviewer was not
    let (_, b) = call(e, Method::GET, Some(&w.alice), "/notifications", None).await;
    assert!(
        b["data"]["items"][0]["summary"]
            .as_str()
            .unwrap()
            .contains("approved"),
        "{b}"
    );

    // a new commit on the branch makes the reviews outdated
    w.branch("feature", "feature.txt", "one\ntwo\n");
    let (_, b) = call(e, Method::GET, None, &one, None).await;
    let timeline = b["data"]["timeline"].as_array().unwrap();
    assert!(
        timeline
            .iter()
            .filter(|t| t["event"] == "review")
            .all(|t| t["outdated"] == true),
        "{b}"
    );
    assert_eq!(b["data"]["line_comments"][0]["outdated"], true);

    // after the merge only comments are possible, and an issue number is not a pull request
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("{one}/merge"),
        Some(json!({"method": "merge"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = call(e, Method::POST, Some(&w.carol), &reviews, Some(ok)).await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &reviews,
        Some(json!({"state": "commented", "body": "Late thanks"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (_, b) = call(
        e,
        Method::POST,
        Some(&w.alice),
        &format!("/repos/{repo}/issues"),
        Some(json!({"title": "an issue"})),
    )
    .await;
    let n = b["data"]["number"].as_i64().unwrap();
    let (st, _) = call(
        e,
        Method::POST,
        Some(&w.carol),
        &format!("{pulls}/{n}/reviews"),
        Some(json!({"state": "commented", "body": "x"})),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}
