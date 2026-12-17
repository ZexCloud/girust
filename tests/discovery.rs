//! The endpoints the web interface browses with: `lookup/{owner}/{name}`, `profiles/{name}`,
//! `explore/repos`, and `last_commit` in directory listings. None of them may show more than the
//! content API would, and a private repository must look exactly like a missing one.
mod common;

use common::mail_env::Env;
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn get(e: &Env, tok: Option<&str>, path: &str) -> (StatusCode, Value) {
    let mut r = e.c.get(e.url(path));
    if let Some(t) = tok {
        r = r.bearer_auth(t);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

async fn make_repo(e: &Env, tok: &str, name: &str, public: bool, desc: &str) -> String {
    let r: Value =
        e.c.post(e.url("/api/v1/repos"))
            .bearer_auth(tok)
            .json(&json!({"name": name, "public": public, "description": desc}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    r["data"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{r}"))
        .to_string()
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let o = std::process::Command::new("git")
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

fn push(e: &Env, tok: &str, owner: &str, repo: &str, commits: &[(&str, &str, &str)], tag: bool) {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-q", "-b", "main"]);
    for (file, body, msg) in commits {
        let p = dir.path().join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-q", "-m", msg]);
    }
    if tag {
        git(dir.path(), &["tag", "v1"]);
    }
    let host = e.server.base_url.trim_start_matches("http://");
    let mut args = vec!["push", "-q"];
    let url = format!("http://x-token:{tok}@{host}/git/{owner}/{repo}");
    args.push(&url);
    args.push("main");
    if tag {
        args.push("v1");
    }
    git(dir.path(), &args);
}

#[tokio::test]
async fn lookup_resolves_by_name_and_hides_what_the_caller_may_not_read() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    make_repo(&e, &alice, "open", true, "an open one").await;
    make_repo(&e, &alice, "secret", false, "").await;
    push(&e, &alice, "alice", "open", &[("a.txt", "1", "one")], true);

    // anonymous: a public repository, read only, with what is on disk
    let (st, b) = get(&e, None, "/api/v1/lookup/alice/open").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let d = &b["data"];
    assert_eq!(d["repo"]["name"], "open");
    assert_eq!(d["owner"]["name"], "alice");
    assert_eq!(d["owner"]["is_user"], true);
    assert_eq!(
        d["viewer"],
        json!({"can_read": true, "can_write": false, "can_admin": false})
    );
    assert_eq!(
        (d["empty"].clone(), d["default_branch"].clone()),
        (json!(false), json!("main"))
    );
    assert_eq!(
        (d["branches"].clone(), d["tags"].clone()),
        (json!(1), json!(1))
    );
    assert!(d["owner"].get("email").is_none() && !b.to_string().contains("alice@example.org"));

    // names are case-insensitive
    assert_eq!(
        get(&e, None, "/api/v1/lookup/ALICE/Open").await.0,
        StatusCode::OK
    );

    // the owner can administer; a stranger sees only the public one
    let (_, b) = get(&e, Some(&alice), "/api/v1/lookup/alice/open").await;
    assert_eq!(
        b["data"]["viewer"],
        json!({"can_read": true, "can_write": true, "can_admin": true})
    );
    let (_, b) = get(&e, Some(&bob), "/api/v1/lookup/alice/open").await;
    assert_eq!(b["data"]["viewer"]["can_write"], false);

    // private: the owner sees it; anonymous and strangers get the very same 404 as for a missing one
    assert_eq!(
        get(&e, Some(&alice), "/api/v1/lookup/alice/secret").await.0,
        StatusCode::OK
    );
    let missing = get(&e, Some(&bob), "/api/v1/lookup/alice/nothing").await;
    for tok in [None, Some(bob.as_str())] {
        let hidden = get(&e, tok, "/api/v1/lookup/alice/secret").await;
        assert_eq!(
            hidden, missing,
            "a private repository must look like a missing one"
        );
        assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(
        get(&e, None, "/api/v1/lookup/nobody/x").await.0,
        StatusCode::NOT_FOUND
    );

    // an empty repository says so
    make_repo(&e, &alice, "blank", true, "").await;
    let (_, b) = get(&e, None, "/api/v1/lookup/alice/blank").await;
    assert_eq!(b["data"]["empty"], true);
    assert!(b["data"].get("default_branch").is_none());
}

#[tokio::test]
async fn profiles_list_only_what_the_viewer_may_read() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    make_repo(&e, &alice, "pub1", true, "").await;
    make_repo(&e, &alice, "priv1", false, "").await;

    let names = |b: &Value| -> Vec<String> {
        b["data"]["repos"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect()
    };
    let (st, b) = get(&e, None, "/api/v1/profiles/alice").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(names(&b), ["pub1"]);
    assert_eq!(b["data"]["name"], "alice");
    assert_eq!(b["data"]["is_user"], true);
    let (_, b) = get(&e, Some(&bob), "/api/v1/profiles/alice").await;
    assert_eq!(names(&b), ["pub1"]);
    let (_, b) = get(&e, Some(&alice), "/api/v1/profiles/ALICE").await;
    assert_eq!(names(&b), ["priv1", "pub1"]);
    assert_eq!(
        get(&e, None, "/api/v1/profiles/ghost").await.0,
        StatusCode::NOT_FOUND
    );
    assert!(
        !get(&e, None, "/api/v1/profiles/alice")
            .await
            .1
            .to_string()
            .contains("example.org")
    );
}

#[tokio::test]
async fn explore_lists_public_repositories_only_searches_and_pages() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    make_repo(&e, &alice, "widgets", true, "makes widgets").await;
    make_repo(&e, &alice, "hidden", false, "widgets too, but private").await;
    make_repo(&e, &bob, "gadgets", true, "").await;
    // activity decides the order: push to widgets last
    push(&e, &bob, "bob", "gadgets", &[("a", "1", "m")], false);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    push(&e, &alice, "alice", "widgets", &[("a", "1", "m")], false);

    let (st, b) = get(&e, None, "/api/v1/explore/repos").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let list: Vec<(String, String)> = b["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["owner"].as_str().unwrap().into(),
                r["name"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert_eq!(
        list,
        [
            ("alice".into(), "widgets".into()),
            ("bob".into(), "gadgets".into())
        ],
        "newest activity first, no private ones: {b}"
    );
    // signed in or not, the same list: it is the public one (compared by what is listed and in
    // what order; fields such as the size are updated in the background after a push)
    let names = |v: &Value| -> Vec<String> {
        v["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{}/{}",
                    r["owner"].as_str().unwrap(),
                    r["name"].as_str().unwrap()
                )
            })
            .collect()
    };
    let signed_in = get(&e, Some(&alice), "/api/v1/explore/repos").await.1;
    assert_eq!(names(&signed_in), names(&b));

    // search by name, description and owner; never finds the private one
    for (q, want) in [
        ("widg", vec!["widgets"]),
        ("gadget", vec!["gadgets"]),
        ("bob", vec!["gadgets"]),
        ("makes", vec!["widgets"]),
        ("nothing", vec![]),
    ] {
        let (_, r) = get(&e, None, &format!("/api/v1/explore/repos?q={q}")).await;
        let got: Vec<&str> = r["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert_eq!(got, want, "q={q}");
    }
    // LIKE wildcards in the query are plain characters
    for q in ["%25", "_", "%25%25"] {
        let (_, r) = get(&e, None, &format!("/api/v1/explore/repos?q={q}")).await;
        assert!(
            r["data"].as_array().unwrap().is_empty(),
            "q={q} must not match everything: {r}"
        );
    }
    // a hostile query is just text
    let (st, _) = get(
        &e,
        None,
        "/api/v1/explore/repos?q=%27%3B%20DROP%20TABLE%20repos%3B--",
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        get(&e, None, "/api/v1/explore/repos").await.1["data"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn explore_pages_without_repeating_or_skipping() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    for i in 0..35 {
        make_repo(&e, &alice, &format!("r{i:02}"), true, "").await;
    }
    let mut seen = Vec::new();
    let mut path = "/api/v1/explore/repos".to_string();
    for _ in 0..5 {
        let (_, b) = get(&e, None, &path).await;
        seen.extend(
            b["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["name"].as_str().unwrap().to_string()),
        );
        match b["next_cursor"].as_str() {
            Some(c) if b["has_more"] == true => {
                path = format!("/api/v1/explore/repos?cursor={}", c.replace('\t', "%09"));
            }
            _ => break,
        }
    }
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(seen.len(), 35, "{seen:?}");
    assert_eq!(sorted.len(), 35, "no repeats: {seen:?}");
}

#[tokio::test]
async fn directory_listings_can_carry_the_last_commit_of_each_entry() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let id = make_repo(&e, &alice, "r", true, "").await;
    push(
        &e,
        &alice,
        "alice",
        "r",
        &[
            ("a.txt", "a1", "add a"),
            ("src/x.rs", "x1", "add x"),
            ("b.txt", "b1", "add b"),
            ("a.txt", "a2", "change a again"),
            ("src/y.rs", "y1", "add y"),
        ],
        false,
    );
    let (st, b) = get(
        &e,
        None,
        &format!("/api/v1/repos/{id}/tree/main?last_commit=true"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let msg = |n: &str| -> String {
        b["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == n)
            .unwrap()["last_commit"]["message"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(msg("a.txt"), "change a again");
    assert_eq!(msg("b.txt"), "add b");
    assert_eq!(
        msg("src"),
        "add y",
        "a directory is dated by its newest change"
    );
    let first = &b["data"][0]["last_commit"];
    assert_eq!(first["author_name"], "Ann");
    assert!(first["sha"].as_str().unwrap().len() == 40 && first["date"].is_string());

    // inside a directory
    let (_, b) = get(
        &e,
        None,
        &format!("/api/v1/repos/{id}/tree/main/src?last_commit=true"),
    )
    .await;
    let m = |n: &str| {
        b["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == n)
            .unwrap()["last_commit"]["message"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        (m("x.rs"), m("y.rs")),
        ("add x".to_string(), "add y".to_string())
    );

    // not asked for, not computed
    let (_, b) = get(&e, None, &format!("/api/v1/repos/{id}/tree/main")).await;
    assert!(b["data"][0].get("last_commit").is_none());
}

#[tokio::test]
async fn file_search_in_files_mode_is_a_ranked_case_insensitive_substring_match() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let id = make_repo(&e, &alice, "r", true, "").await;
    push(
        &e,
        &alice,
        "alice",
        "r",
        &[
            ("docs/deep/Notes.txt", "1", "a"),
            ("notes.md", "2", "b"),
            ("src/notes-archive/readme.txt", "3", "c"),
            ("src/main.rs", "4", "d"),
        ],
        false,
    );
    let q = |q: &str, extra: &str| format!("/api/v1/repos/{id}/search?q={q}&ref=main{extra}");
    let (st, b) = get(&e, None, &q("notes", "&mode=files")).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let got: Vec<&str> = b["data"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    // the file named notes.md leads (name starts with the text), then Notes.txt (name matches),
    // then the file that only sits in a matching directory name; no directories are returned
    assert_eq!(
        got,
        [
            "notes.md",
            "docs/deep/Notes.txt",
            "src/notes-archive/readme.txt"
        ],
        "{b}"
    );
    // case-insensitive, and the text is not a glob: wildcards are plain characters
    assert_eq!(
        get(&e, None, &q("MAIN", "&mode=files")).await.1["data"]["matches"],
        json!(["src/main.rs"])
    );
    for wild in ["*", "%2A", "%3F", "%5B"] {
        let (_, b) = get(&e, None, &q(wild, "&mode=files")).await;
        assert!(
            b["data"]["matches"].as_array().unwrap().is_empty(),
            "{wild}: {b}"
        );
    }
    // limit, and the old glob behaviour without the mode
    let (_, b) = get(&e, None, &q("notes", "&mode=files&limit=1")).await;
    assert_eq!(b["data"]["matches"].as_array().unwrap().len(), 1);
    let (_, b) = get(&e, None, &q("*main*", "")).await;
    assert_eq!(b["data"]["matches"], json!(["src/main.rs"]));
    // private repositories stay private
    let pid = make_repo(&e, &alice, "p", false, "").await;
    let (st, _) = get(
        &e,
        None,
        &format!("/api/v1/repos/{pid}/search?q=x&mode=files"),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn languages_are_counted_by_size_and_follow_repository_visibility() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let open = make_repo(&e, &alice, "polyglot", true, "").await;
    let secret = make_repo(&e, &alice, "hidden", false, "").await;
    let rust = "fn main() {}\n".repeat(60);
    let sh = "echo hi\n".repeat(30);
    push(
        &e,
        &alice,
        "alice",
        "polyglot",
        &[
            ("src/main.rs", &rust, "rust"),
            ("run.sh", &sh, "shell"),
            ("notes.md", &"words ".repeat(5000), "prose"),
            ("node_modules/x/i.js", &rust, "vendored"),
        ],
        false,
    );
    push(
        &e,
        &alice,
        "alice",
        "hidden",
        &[("a.py", "print(1)\n", "py")],
        false,
    );

    let (st, b) = get(&e, None, &format!("/api/v1/repos/{open}/languages")).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let langs = b["data"].as_array().unwrap();
    let names: Vec<_> = langs.iter().map(|l| l["name"].as_str().unwrap()).collect();
    // prose and vendored code are not counted; the larger language comes first
    assert_eq!(names, ["Rust", "Shell"], "{b}");
    let total: f64 = langs.iter().map(|l| l["percent"].as_f64().unwrap()).sum();
    assert!((total - 100.0).abs() < 0.2, "{total}");
    assert_eq!(langs[0]["bytes"], 13 * 60);
    assert!(langs[0]["color"].as_str().unwrap().starts_with('#'));

    // a private repository is closed to anonymous callers and to other users
    let (anon, b) = get(&e, None, &format!("/api/v1/repos/{secret}/languages")).await;
    assert_eq!(anon, StatusCode::UNAUTHORIZED);
    assert!(b["data"].is_null());
    let (st, _) = get(&e, Some(&bob), &format!("/api/v1/repos/{secret}/languages")).await;
    assert!(
        st == StatusCode::FORBIDDEN || st == StatusCode::NOT_FOUND,
        "{st}"
    );
    let (st, b) = get(
        &e,
        Some(&alice),
        &format!("/api/v1/repos/{secret}/languages"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b["data"][0]["name"], "Python");
}
