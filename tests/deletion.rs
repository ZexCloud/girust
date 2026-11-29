//! Deleting a repository must delete its files, not just its database row.
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PASSWORD: &str = "correct horse battery";

struct Env {
    server: TestServer,
    client: Client,
    token: String,
    namespace_id: String,
}

impl Env {
    async fn new() -> Self {
        let server = TestServer::start().await;
        let client = Client::new();
        let base = &server.base_url;
        let created: Value = client
            .post(format!("{base}/api/v1/admin/users"))
            .bearer_auth(&server.admin_token)
            .json(&json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let principal_id = created["data"]["principal_id"]
            .as_str()
            .unwrap()
            .to_string();
        let principals: Value = client
            .get(format!("{base}/api/v1/admin/principals/{principal_id}"))
            .bearer_auth(&server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let namespace_id = principals["data"]["primary_namespace_id"]
            .as_str()
            .unwrap()
            .to_string();
        let login: Value = client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({"login": "alice", "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        Self {
            token: login["data"]["token"].as_str().unwrap().to_string(),
            server,
            client,
            namespace_id,
        }
    }

    fn remote(&self, repo: &str) -> String {
        let host = self.server.base_url.trim_start_matches("http://");
        format!("http://x-token:{}@{host}/git/alice/{repo}", self.token)
    }

    fn git_dir(&self, repo: &str) -> PathBuf {
        self.server
            .temp_dir
            .path()
            .join("repos")
            .join(&self.namespace_id)
            .join(format!("{repo}.git"))
    }

    fn lfs_dir(&self, repo_id: &str) -> PathBuf {
        self.server.temp_dir.path().join("lfs").join(repo_id)
    }

    async fn repo_id(&self, name: &str) -> String {
        let repos: Value = self
            .client
            .get(format!("{}/api/v1/repos", self.server.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        repos["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("no repo {name}"))["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn delete_repo(&self, id: &str) -> StatusCode {
        self.client
            .delete(format!("{}/api/v1/repos/{id}", self.server.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .status()
    }

    async fn upload_lfs(&self, repo: &str, data: &[u8]) {
        let oid = hex::encode(Sha256::digest(data));
        let r = self
            .client
            .put(format!(
                "{}/git/alice/{repo}/info/lfs/objects/{oid}",
                self.server.base_url
            ))
            .basic_auth("x-token", Some(&self.token))
            .body(data.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
}

fn git(dir: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .output()
        .unwrap()
}

fn ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A local repo with one commit containing `file` = `content`.
fn local_repo(file: &str, content: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    ok(&git(dir.path(), &["init", "-q", "-b", "main"]), "init");
    std::fs::write(dir.path().join(file), content).unwrap();
    ok(&git(dir.path(), &["add", "."]), "add");
    ok(&git(dir.path(), &["commit", "-q", "-m", "c"]), "commit");
    dir
}

#[tokio::test]
async fn deleting_a_repository_removes_its_git_and_lfs_files() {
    let env = Env::new().await;
    let old = local_repo("secret.txt", "old private content");
    ok(
        &git(old.path(), &["push", &env.remote("gone"), "main"]),
        "push",
    );
    let id = env.repo_id("gone").await;
    env.upload_lfs("gone", b"some large object").await;

    assert!(
        env.git_dir("gone").exists(),
        "setup: git directory must exist"
    );
    assert!(env.lfs_dir(&id).exists(), "setup: lfs directory must exist");

    assert_eq!(env.delete_repo(&id).await, StatusCode::NO_CONTENT);

    assert!(
        !env.git_dir("gone").exists(),
        "the git directory survived the deletion"
    );
    assert!(
        !env.lfs_dir(&id).exists(),
        "the LFS objects survived the deletion"
    );
}

#[tokio::test]
async fn a_recreated_repository_starts_empty_instead_of_resurrecting_the_old_one() {
    let env = Env::new().await;
    let old = local_repo("secret.txt", "old private content");
    ok(
        &git(old.path(), &["push", &env.remote("reused"), "main"]),
        "push old",
    );
    let id = env.repo_id("reused").await;
    assert_eq!(env.delete_repo(&id).await, StatusCode::NO_CONTENT);

    // same name again, new content
    let new = local_repo("fresh.txt", "new content");
    ok(
        &git(new.path(), &["push", &env.remote("reused"), "main"]),
        "push new",
    );

    let clone_dir = tempfile::tempdir().unwrap();
    ok(
        &git(
            clone_dir.path(),
            &["clone", "-q", &env.remote("reused"), "c"],
        ),
        "clone",
    );
    let c = clone_dir.path().join("c");
    assert!(c.join("fresh.txt").exists());
    assert!(
        !c.join("secret.txt").exists(),
        "the deleted repository's content came back in the new repository"
    );
    let log = git(&c, &["log", "--oneline"]);
    assert_eq!(
        String::from_utf8_lossy(&log.stdout).lines().count(),
        1,
        "old history survived"
    );
}

#[tokio::test]
async fn deleting_one_repository_leaves_the_others_alone() {
    let env = Env::new().await;
    let a = local_repo("a.txt", "a");
    let b = local_repo("b.txt", "b");
    ok(
        &git(a.path(), &["push", &env.remote("keep"), "main"]),
        "push keep",
    );
    ok(
        &git(b.path(), &["push", &env.remote("drop"), "main"]),
        "push drop",
    );
    let keep_id = env.repo_id("keep").await;
    let drop_id = env.repo_id("drop").await;
    env.upload_lfs("keep", b"kept object").await;
    env.upload_lfs("drop", b"dropped object").await;

    assert_eq!(env.delete_repo(&drop_id).await, StatusCode::NO_CONTENT);

    assert!(env.git_dir("keep").exists());
    assert!(env.lfs_dir(&keep_id).exists());
    let clone_dir = tempfile::tempdir().unwrap();
    ok(
        &git(clone_dir.path(), &["clone", "-q", &env.remote("keep"), "c"]),
        "clone survivor",
    );
    assert!(clone_dir.path().join("c/a.txt").exists());
}

// ---------------------------------------------------------------------------------------------
// rename

impl Env {
    async fn patch(&self, token: &str, id: &str, body: Value) -> reqwest::Response {
        self.client
            .patch(format!("{}/api/v1/repos/{id}", self.server.base_url))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn repo_json(&self, id: &str) -> Value {
        let v: Value = self
            .client
            .get(format!("{}/api/v1/repos/{id}", self.server.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["data"].clone()
    }

    /// Creates another account and returns (token, principal id).
    async fn add_user(&self, name: &str) -> (String, String) {
        let base = &self.server.base_url;
        let created: Value = self
            .client
            .post(format!("{base}/api/v1/admin/users"))
            .bearer_auth(&self.server.admin_token)
            .json(&json!({"username": name, "email": format!("{name}@example.org"), "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let login: Value = self
            .client
            .post(format!("{base}/api/v1/auth/login"))
            .json(&json!({"login": name, "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        (
            login["data"]["token"].as_str().unwrap().to_string(),
            created["data"]["principal_id"]
                .as_str()
                .unwrap()
                .to_string(),
        )
    }

    async fn grant(&self, principal_id: &str, repo_id: &str, allow: &[&str]) {
        let st = self
            .client
            .post(format!(
                "{}/api/v1/admin/principals/{principal_id}/repo-grants",
                self.server.base_url
            ))
            .bearer_auth(&self.server.admin_token)
            .json(&json!({"repo_id": repo_id, "allow": allow}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, StatusCode::OK);
    }
}

#[tokio::test]
async fn renaming_a_repository_moves_its_files_and_it_keeps_working() {
    let env = Env::new().await;
    let src = local_repo("hello.txt", "hello");
    ok(
        &git(src.path(), &["push", &env.remote("before"), "main"]),
        "push",
    );
    let id = env.repo_id("before").await;
    env.upload_lfs("before", b"an lfs object").await;

    let r = env.patch(&env.token, &id, json!({"name": "after"})).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(env.repo_json(&id).await["name"], "after");

    assert!(
        !env.git_dir("before").exists(),
        "the old directory must be gone"
    );
    assert!(
        env.git_dir("after").exists(),
        "the directory must follow the new name"
    );

    // git works under the new name, with the same content...
    let dir = tempfile::tempdir().unwrap();
    ok(
        &git(dir.path(), &["clone", "-q", &env.remote("after"), "c"]),
        "clone new name",
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("c/hello.txt")).unwrap(),
        "hello"
    );
    // ... pushes land in the same repository...
    std::fs::write(src.path().join("more.txt"), "more").unwrap();
    ok(&git(src.path(), &["add", "."]), "add");
    ok(&git(src.path(), &["commit", "-q", "-m", "more"]), "commit");
    ok(
        &git(src.path(), &["push", &env.remote("after"), "main"]),
        "push to new name",
    );
    // ... the old name is gone ...
    let old = git(dir.path(), &["ls-remote", &env.remote("before")]);
    assert!(!old.status.success(), "the old name must no longer resolve");
    // ... the content API (addressed by id) still reads it ...
    let commits = env
        .client
        .get(format!("{}/api/v1/repos/{id}/commits", env.server.base_url))
        .bearer_auth(&env.token)
        .send()
        .await
        .unwrap();
    assert_eq!(commits.status(), StatusCode::OK);
    // ... and the LFS object (keyed by repository id) is still downloadable under the new name
    let oid = hex::encode(Sha256::digest(b"an lfs object"));
    let lfs = env
        .client
        .get(format!(
            "{}/git/alice/after/info/lfs/objects/{oid}",
            env.server.base_url
        ))
        .basic_auth("x-token", Some(&env.token))
        .send()
        .await
        .unwrap();
    assert_eq!(lfs.status(), StatusCode::OK);
}

#[tokio::test]
async fn invalid_or_clashing_new_names_are_refused_and_change_nothing() {
    let env = Env::new().await;
    let src = local_repo("f.txt", "f");
    ok(
        &git(src.path(), &["push", &env.remote("keep"), "main"]),
        "push",
    );
    ok(
        &git(src.path(), &["push", &env.remote("other"), "main"]),
        "push other",
    );
    let id = env.repo_id("keep").await;

    for bad in [
        "../../x",
        "..",
        "Upper",
        "x.git",
        "a/b",
        "",
        "with space",
        "trailing.",
    ] {
        let r = env.patch(&env.token, &id, json!({"name": bad})).await;
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "{bad:?} must be rejected"
        );
    }
    assert_eq!(env.repo_json(&id).await["name"], "keep");
    assert!(env.git_dir("keep").exists());

    // an existing repository's name
    let r = env.patch(&env.token, &id, json!({"name": "other"})).await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    // leftover files from somewhere else occupy the target: also refused, nothing overwritten
    let squatter = env.git_dir("squatted");
    std::fs::create_dir_all(&squatter).unwrap();
    std::fs::write(squatter.join("MARK"), "x").unwrap();
    let r = env
        .patch(&env.token, &id, json!({"name": "squatted"}))
        .await;
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert!(squatter.join("MARK").exists());
    assert!(env.git_dir("keep").exists());
    assert_eq!(env.repo_json(&id).await["name"], "keep");

    // renaming to the current name is a harmless no-op
    let r = env.patch(&env.token, &id, json!({"name": "keep"})).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(env.git_dir("keep").exists());
}

#[tokio::test]
async fn a_repository_that_was_never_pushed_to_can_be_renamed_and_deleted() {
    let env = Env::new().await;
    let r = env
        .client
        .post(format!("{}/api/v1/repos", env.server.base_url))
        .bearer_auth(&env.token)
        .json(&json!({"name": "empty"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let id = env.repo_id("empty").await;
    assert!(
        !env.git_dir("empty").exists(),
        "no directory before the first push"
    );

    assert_eq!(
        env.patch(&env.token, &id, json!({"name": "renamed-empty"}))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(env.delete_repo(&id).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn only_admins_may_rename_or_change_visibility_but_writers_may_edit_the_description() {
    let env = Env::new().await;
    let src = local_repo("f.txt", "f");
    ok(
        &git(src.path(), &["push", &env.remote("proj"), "main"]),
        "push",
    );
    let id = env.repo_id("proj").await;
    let (bob, bob_principal) = env.add_user("bob").await;

    env.grant(&bob_principal, &id, &["repo:write"]).await;

    let r = env
        .patch(&bob, &id, json!({"description": "edited by a writer"}))
        .await;
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "writers may edit the description"
    );

    let r = env.patch(&bob, &id, json!({"public": true})).await;
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "a writer must not publish a private repository"
    );
    let r = env.patch(&bob, &id, json!({"name": "hijacked"})).await;
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "a writer must not rename the repository"
    );
    let current = env.repo_json(&id).await;
    assert_eq!(current["name"], "proj");
    assert_eq!(current["public"], false);
    assert!(env.git_dir("proj").exists());

    env.grant(&bob_principal, &id, &["repo:admin"]).await;
    let r = env
        .patch(&bob, &id, json!({"name": "proj2", "public": true}))
        .await;
    assert_eq!(r.status(), StatusCode::OK, "admins may do both");
    assert_eq!(env.repo_json(&id).await["public"], true);
    assert!(env.git_dir("proj2").exists());
}
