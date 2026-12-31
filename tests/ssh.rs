//! Git over SSH, driven by the real OpenSSH client and git.
mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::TestServer;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery";

struct Env {
    server: TestServer,
    client: Client,
    keys: tempfile::TempDir,
    port: u16,
}

struct User {
    token: String,
    key: PathBuf,
    principal_id: String,
    user_id: String,
}

impl Env {
    async fn new() -> Self {
        Self::with_env(&[]).await
    }

    async fn with_env(env: &[(&str, &str)]) -> Self {
        let server = TestServer::start_with_options(env, true).await;
        let port = server.ssh_port.expect("ssh port");
        Self {
            server,
            client: Client::new(),
            keys: tempfile::tempdir().unwrap(),
            port,
        }
    }

    fn base(&self) -> &str {
        &self.server.base_url
    }

    fn keygen(&self, name: &str) -> PathBuf {
        let path = self.keys.path().join(name);
        let st = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(st.success());
        path
    }

    /// Creates an account with a login token and one registered SSH key.
    async fn user(&self, name: &str) -> User {
        let r: Value = self
            .client
            .post(format!("{}/api/v1/admin/users", self.base()))
            .bearer_auth(&self.server.admin_token)
            .json(&json!({"username": name, "email": format!("{name}@example.org"), "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let principal_id = r["data"]["principal_id"].as_str().unwrap().to_string();
        let user_id = r["data"]["id"].as_str().unwrap().to_string();

        let r: Value = self
            .client
            .post(format!("{}/api/v1/auth/login", self.base()))
            .json(&json!({"login": name, "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let token = r["data"]["token"].as_str().unwrap().to_string();

        let key = self.keygen(&format!("{name}_key"));
        let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let st = self
            .client
            .post(format!("{}/api/v1/user/keys", self.base()))
            .bearer_auth(&token)
            .json(&json!({"key": public}))
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(st, StatusCode::CREATED);
        User {
            token,
            key,
            principal_id,
            user_id,
        }
    }

    fn ssh_command(&self, key: &Path) -> String {
        format!(
            "ssh -i {} -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o BatchMode=yes -o LogLevel=ERROR -p {}",
            key.display(),
            self.port
        )
    }

    fn url(&self, ns: &str, repo: &str) -> String {
        format!("ssh://git@127.0.0.1:{}/{ns}/{repo}.git", self.port)
    }

    fn git(&self, key: &Path, dir: &Path, args: &[&str]) -> Output {
        Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_SSH_COMMAND", self.ssh_command(key))
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .output()
            .unwrap()
    }

    /// Like [`git`](Self::git) but with the ssh client at debug level. Which reason an OpenSSH
    /// version prints for a closed connection at `LogLevel=ERROR` differs between versions (a
    /// recent client prints it, the 9.x one on CI does not), the debug log has it everywhere.
    fn git_debug(&self, key: &Path, dir: &Path, args: &[&str]) -> Output {
        Command::new("git")
            .current_dir(dir)
            .args(args)
            .env(
                "GIT_SSH_COMMAND",
                self.ssh_command(key)
                    .replace("LogLevel=ERROR", "LogLevel=DEBUG1"),
            )
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .unwrap()
    }

    fn ssh(&self, key: &Path, user: &str, remote_command: &[&str]) -> Output {
        Command::new("sh")
            .arg("-c")
            .arg(format!(
                "{} {user}@127.0.0.1 {}",
                self.ssh_command(key),
                remote_command.join(" ")
            ))
            .output()
            .unwrap()
    }

    async fn admin(&self, method: reqwest::Method, path: &str, body: Value) -> StatusCode {
        self.client
            .request(method, format!("{}{path}", self.base()))
            .bearer_auth(&self.server.admin_token)
            .json(&body)
            .send()
            .await
            .unwrap()
            .status()
    }
}

fn ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn local_repo(dir: &Path, size: usize) {
    let run = |args: &[&str]| {
        let o = Command::new("git")
            .current_dir(dir)
            .args(args)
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
    run(&["init", "-q", "-b", "main"]);
    let mut x: u64 = 0x9E3779B97F4A7C15;
    let data: Vec<u8> = (0..size)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect();
    std::fs::write(dir.join("blob.bin"), data).unwrap();
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "c"]);
}

#[tokio::test]
async fn push_to_create_clone_and_large_push_over_ssh() {
    let env = Env::new().await;
    let alice = env.user("alice").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 12 * 1024 * 1024); // far above any HTTP-style body limit

    // the repository does not exist yet: the first push creates it
    ok(
        &env.git(
            &alice.key,
            &src,
            &["push", &env.url("alice", "proj"), "main"],
        ),
        "push over ssh",
    );

    let dst = work.path().join("dst");
    ok(
        &env.git(
            &alice.key,
            work.path(),
            &["clone", "-q", &env.url("alice", "proj"), "dst"],
        ),
        "clone over ssh",
    );
    assert_eq!(
        std::fs::read(src.join("blob.bin")).unwrap(),
        std::fs::read(dst.join("blob.bin")).unwrap(),
        "cloned content differs from what was pushed"
    );

    // it is the same repository the HTTP side serves
    let host = env.base().trim_start_matches("http://");
    let http_url = format!("http://x-token:{}@{host}/git/alice/proj", alice.token);
    let out = Command::new("git")
        .current_dir(work.path())
        .args(["clone", "-q", &http_url, "viahttp"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap();
    ok(&out, "clone the same repo over http");
    assert!(work.path().join("viahttp/blob.bin").exists());

    // bookkeeping after a push: last_push_at is set and the repo shows up in the API
    let repos: Value = env
        .client
        .get(format!("{}/api/v1/repos", env.base()))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let repo = &repos["data"][0];
    assert_eq!(repo["name"], "proj");
    assert!(repo["last_push_at"].is_string(), "{repo}");
    assert!(repo["size_bytes"].as_i64().unwrap() > 1_000_000);
}

#[tokio::test]
async fn protocol_v2_works_over_ssh() {
    let env = Env::new().await;
    let alice = env.user("alice").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 1000);
    ok(
        &env.git(&alice.key, &src, &["push", &env.url("alice", "v2"), "main"]),
        "push",
    );

    let out = Command::new("git")
        .current_dir(work.path())
        .args([
            "-c",
            "protocol.version=2",
            "clone",
            "-q",
            &env.url("alice", "v2"),
            "c",
        ])
        .env("GIT_SSH_COMMAND", env.ssh_command(&alice.key))
        .env("GIT_TRACE_PACKET", "1")
        .output()
        .unwrap();
    ok(&out, "v2 clone");
    assert!(
        stderr(&out).contains("version 2"),
        "clone did not negotiate protocol v2"
    );
}

#[tokio::test]
async fn unknown_keys_and_wrong_login_names_are_rejected() {
    let env = Env::new().await;
    let alice = env.user("alice").await;
    let stranger = env.keygen("stranger"); // never registered
    let work = tempfile::tempdir().unwrap();

    let out = env.git(
        &stranger,
        work.path(),
        &["ls-remote", &env.url("alice", "x")],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Permission denied"),
        "{}",
        stderr(&out)
    );

    // right key, wrong login name
    let out = env.ssh(&alice.key, "root", &["git-upload-pack", "'alice/x'"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Permission denied"));
}

#[tokio::test]
async fn access_control_matches_http() {
    let env = Env::new().await;
    let alice = env.user("alice").await;
    let bob = env.user("bob").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 1000);

    // alice creates a private and a public repo
    ok(
        &env.git(
            &alice.key,
            &src,
            &["push", &env.url("alice", "secret"), "main"],
        ),
        "push secret",
    );
    ok(
        &env.git(
            &alice.key,
            &src,
            &["push", &env.url("alice", "open"), "main"],
        ),
        "push open",
    );
    let repos: Value = env
        .client
        .get(format!("{}/api/v1/repos", env.base()))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id_of = |name: &str| {
        repos["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (secret_id, open_id) = (id_of("secret"), id_of("open"));
    let st = env
        .client
        .patch(format!("{}/api/v1/repos/{open_id}", env.base()))
        .bearer_auth(&alice.token)
        .json(&json!({"public": true}))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::OK);

    // bob: a private repo he cannot read looks exactly like a missing one
    let hidden = env.git(
        &bob.key,
        work.path(),
        &["ls-remote", &env.url("alice", "secret")],
    );
    let missing = env.git(
        &bob.key,
        work.path(),
        &["ls-remote", &env.url("alice", "nope")],
    );
    assert!(!hidden.status.success() && !missing.status.success());
    assert!(
        stderr(&hidden).contains("Repository not found"),
        "{}",
        stderr(&hidden)
    );
    assert!(
        stderr(&missing).contains("Repository not found"),
        "{}",
        stderr(&missing)
    );

    // ... but he can read the public one, and still cannot push to it
    ok(
        &env.git(
            &bob.key,
            work.path(),
            &["ls-remote", &env.url("alice", "open")],
        ),
        "bob reads public repo",
    );
    let push = env.git(
        &bob.key,
        &src,
        &["push", &env.url("alice", "open"), "main:bob"],
    );
    assert!(!push.status.success());
    assert!(
        stderr(&push).contains("Permission denied"),
        "{}",
        stderr(&push)
    );

    // and he cannot create repos in alice's namespace
    let push = env.git(
        &bob.key,
        &src,
        &["push", &env.url("alice", "brandnew"), "main"],
    );
    assert!(!push.status.success());

    // read grant: bob can clone the private repo, still cannot push
    let grant_path = format!("/api/v1/admin/principals/{}/repo-grants", bob.principal_id);
    let grant = |allow: Value| {
        env.admin(
            reqwest::Method::POST,
            &grant_path,
            json!({"repo_id": secret_id, "allow": allow}),
        )
    };
    assert_eq!(grant(json!(["repo:read"])).await, StatusCode::OK);
    ok(
        &env.git(
            &bob.key,
            work.path(),
            &["clone", "-q", &env.url("alice", "secret"), "bobs"],
        ),
        "clone with grant",
    );
    assert!(
        !env.git(
            &bob.key,
            &src,
            &["push", &env.url("alice", "secret"), "main:bob"]
        )
        .status
        .success()
    );

    // write grant: now he can push
    assert_eq!(grant(json!(["repo:write"])).await, StatusCode::OK);
    ok(
        &env.git(
            &bob.key,
            &src,
            &["push", &env.url("alice", "secret"), "main:bob"],
        ),
        "push with write grant",
    );

    // allow write + deny read: nothing works (same rule as HTTP)
    let path = format!("/api/v1/admin/principals/{}/repo-grants", bob.principal_id);
    let st = env
        .admin(
            reqwest::Method::POST,
            &path,
            json!({"repo_id": secret_id, "allow": ["repo:write"], "deny": ["repo:read"]}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !env.git(
            &bob.key,
            &src,
            &["push", &env.url("alice", "secret"), "main:bob2"]
        )
        .status
        .success()
    );
    assert!(
        !env.git(
            &bob.key,
            work.path(),
            &["ls-remote", &env.url("alice", "secret")]
        )
        .status
        .success()
    );
}

#[tokio::test]
async fn deleting_a_key_or_disabling_the_account_revokes_ssh_access() {
    let env = Env::new().await;
    let alice = env.user("alice").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 1000);
    ok(
        &env.git(&alice.key, &src, &["push", &env.url("alice", "r"), "main"]),
        "push",
    );

    // a second key, registered then deleted
    let second = env.keygen("second");
    let public = std::fs::read_to_string(second.with_extension("pub")).unwrap();
    let added: Value = env
        .client
        .post(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&alice.token)
        .json(&json!({"key": public}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_id = added["data"]["id"].as_str().unwrap().to_string();
    ok(
        &env.git(&second, work.path(), &["ls-remote", &env.url("alice", "r")]),
        "second key works",
    );
    let st = env
        .client
        .delete(format!("{}/api/v1/user/keys/{key_id}", env.base()))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(
        !env.git(&second, work.path(), &["ls-remote", &env.url("alice", "r")])
            .status
            .success()
    );
    ok(
        &env.git(
            &alice.key,
            work.path(),
            &["ls-remote", &env.url("alice", "r")],
        ),
        "first key unaffected",
    );

    // disabling the account stops SSH too, even though its keys are still registered
    let st = env
        .admin(
            reqwest::Method::PATCH,
            &format!("/api/v1/admin/users/{}", alice.user_id),
            json!({"is_active": false}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !env.git(
            &alice.key,
            work.path(),
            &["ls-remote", &env.url("alice", "r")]
        )
        .status
        .success()
    );
    let st = env
        .admin(
            reqwest::Method::PATCH,
            &format!("/api/v1/admin/users/{}", alice.user_id),
            json!({"is_active": true}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    ok(
        &env.git(
            &alice.key,
            work.path(),
            &["ls-remote", &env.url("alice", "r")],
        ),
        "re-enabled",
    );
}

#[tokio::test]
async fn only_git_commands_and_never_a_shell() {
    let env = Env::new().await;
    let alice = env.user("alice").await;

    // an arbitrary command is refused and nothing runs
    let marker = env.keys.path().join("pwned");
    let out = env.ssh(
        &alice.key,
        "git",
        &[&format!("\"touch {}\"", marker.display())],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Only git-upload-pack and git-receive-pack"),
        "{}",
        stderr(&out)
    );
    assert!(!marker.exists(), "the command must not have been executed");

    // shell metacharacters inside an otherwise valid git command are refused too
    let out = env.ssh(
        &alice.key,
        "git",
        &[&format!(
            "\"git-upload-pack 'alice/x.git'; touch {}\"",
            marker.display()
        )],
    );
    assert!(!out.status.success());
    assert!(!marker.exists());

    // no interactive shell: a greeting, then the session ends
    let out = env.ssh(&alice.key, "git", &[]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).into_owned() + &stderr(&out);
    assert!(text.contains("does not provide shell access"), "{text}");
}

#[tokio::test]
async fn namespace_limits_apply_over_ssh_too() {
    let env = Env::new().await;
    let alice = env.user("alice").await;

    // shared namespace "team": at most one repository, 300 KiB of storage
    let ns: Value = env
        .client
        .post(format!("{}/api/v1/admin/namespaces", env.base()))
        .bearer_auth(&env.server.admin_token)
        .json(&json!({"name": "team", "repo_limit": 1, "storage_limit_bytes": 300 * 1024}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st = env
        .admin(
            reqwest::Method::POST,
            &format!(
                "/api/v1/admin/principals/{}/namespace-grants",
                alice.principal_id
            ),
            json!({"namespace_id": ns["data"]["id"], "allow": ["namespace:write", "repo:admin"]}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 400 * 1024);

    // first push creates the only allowed repo (and fills the storage allowance)
    ok(
        &env.git(&alice.key, &src, &["push", &env.url("team", "one"), "main"]),
        "first push",
    );

    // a second repo is refused: the repository limit is reported first-hand to the client
    let second = env.git(&alice.key, &src, &["push", &env.url("team", "two"), "main"]);
    assert!(!second.status.success());
    let msg = stderr(&second);
    assert!(
        msg.contains("Storage limit") || msg.contains("Repository limit"),
        "{msg}"
    );

    // and the existing repo no longer accepts pushes either, while reads still work
    assert!(
        !env.git(
            &alice.key,
            &src,
            &["push", &env.url("team", "one"), "main:more"]
        )
        .status
        .success()
    );
    ok(
        &env.git(
            &alice.key,
            work.path(),
            &["ls-remote", &env.url("team", "one")],
        ),
        "reading is not blocked",
    );

    // a namespace with ONLY a repository limit, so that message is what the client must see
    let solo: Value = env
        .client
        .post(format!("{}/api/v1/admin/namespaces", env.base()))
        .bearer_auth(&env.server.admin_token)
        .json(&json!({"name": "solo", "repo_limit": 1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let st = env
        .admin(
            reqwest::Method::POST,
            &format!(
                "/api/v1/admin/principals/{}/namespace-grants",
                alice.principal_id
            ),
            json!({"namespace_id": solo["data"]["id"], "allow": ["namespace:write", "repo:admin"]}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    ok(
        &env.git(&alice.key, &src, &["push", &env.url("solo", "a"), "main"]),
        "first repo in solo",
    );
    let refused = env.git(&alice.key, &src, &["push", &env.url("solo", "b"), "main"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("Repository limit reached"),
        "{}",
        stderr(&refused)
    );
}

// ---------------------------------------------------------------------------------------------
// deploy keys

impl Env {
    async fn repo_id(&self, token: &str, name: &str) -> String {
        let repos: Value = self
            .client
            .get(format!("{}/api/v1/repos", self.base()))
            .bearer_auth(token)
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
            .unwrap_or_else(|| panic!("repo {name} not found in {repos}"))["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn add_deploy_key(
        &self,
        token: &str,
        repo_id: &str,
        key: &Path,
        read_only: Option<bool>,
    ) -> (StatusCode, Value) {
        let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let mut body = json!({ "key": public, "title": "ci" });
        if let Some(ro) = read_only {
            body["read_only"] = json!(ro);
        }
        let r = self
            .client
            .post(format!("{}/api/v1/repos/{repo_id}/keys", self.base()))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }
}

struct Seeded {
    env: Env,
    alice: User,
    work: tempfile::TempDir,
    src: PathBuf,
    r1: String,
    r2: String,
}

/// alice with two private repositories, r1 and r2.
async fn seeded() -> Seeded {
    seeded_with_env(&[]).await
}

async fn seeded_with_env(vars: &[(&str, &str)]) -> Seeded {
    let env = Env::with_env(vars).await;
    let alice = env.user("alice").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 1000);
    for name in ["r1", "r2"] {
        ok(
            &env.git(&alice.key, &src, &["push", &env.url("alice", name), "main"]),
            "seed push",
        );
    }
    let r1 = env.repo_id(&alice.token, "r1").await;
    let r2 = env.repo_id(&alice.token, "r2").await;
    Seeded {
        env,
        alice,
        work,
        src,
        r1,
        r2,
    }
}

#[tokio::test]
async fn deploy_keys_are_confined_to_their_repository_and_honour_read_only() {
    let s = seeded().await;
    let env = &s.env;
    let ro = env.keygen("deploy_ro");
    let rw = env.keygen("deploy_rw");

    // default is read-only; the response says so
    let (st, body) = env.add_deploy_key(&s.alice.token, &s.r1, &ro, None).await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["read_only"], true);
    assert_eq!(body["data"]["scope_repo_id"], s.r1.as_str());
    let (st, body) = env
        .add_deploy_key(&s.alice.token, &s.r1, &rw, Some(false))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["data"]["read_only"], false);

    let w = s.work.path();

    // read-only key: may read its repo, may not write it
    ok(
        &env.git(&ro, w, &["ls-remote", &env.url("alice", "r1")]),
        "ro ls-remote r1",
    );
    ok(
        &env.git(&ro, w, &["clone", "-q", &env.url("alice", "r1"), "c-ro"]),
        "ro clone r1",
    );
    let push = env.git(
        &ro,
        &s.src,
        &["push", &env.url("alice", "r1"), "main:ro-push"],
    );
    assert!(!push.status.success());
    assert!(
        stderr(&push).contains("Permission denied"),
        "{}",
        stderr(&push)
    );

    // ... and the other repository does not exist as far as it can tell
    let other = env.git(&ro, w, &["ls-remote", &env.url("alice", "r2")]);
    assert!(!other.status.success());
    assert!(
        stderr(&other).contains("Repository not found"),
        "{}",
        stderr(&other)
    );

    // read/write key: may push to its repo, still nothing else
    ok(
        &env.git(
            &rw,
            &s.src,
            &["push", &env.url("alice", "r1"), "main:rw-push"],
        ),
        "rw push r1",
    );
    let push2 = env.git(
        &rw,
        &s.src,
        &["push", &env.url("alice", "r2"), "main:rw-push"],
    );
    assert!(!push2.status.success());
    assert!(
        stderr(&push2).contains("Repository not found"),
        "{}",
        stderr(&push2)
    );

    // a deploy key can never create repositories (not even in its owner's namespace)
    for key in [&ro, &rw] {
        let created = env.git(
            key,
            &s.src,
            &["push", &env.url("alice", "brandnew"), "main"],
        );
        assert!(!created.status.success(), "deploy key created a repository");
    }
    let repos: Value = env
        .client
        .get(format!("{}/api/v1/repos", env.base()))
        .bearer_auth(&s.alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !repos["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"] == "brandnew")
    );

    // the owner's ordinary key is unaffected
    ok(
        &env.git(&s.alice.key, w, &["ls-remote", &env.url("alice", "r2")]),
        "account key",
    );

    // listings show the scope
    let list: Value = env
        .client
        .get(format!("{}/api/v1/repos/{}/keys", env.base(), s.r1))
        .bearer_auth(&s.alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    let mine: Value = env
        .client
        .get(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&s.alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let all = mine["data"].as_array().unwrap();
    assert_eq!(all.len(), 3, "account key + 2 deploy keys");
    assert_eq!(
        all.iter().filter(|k| k["read_only"].is_boolean()).count(),
        2
    );
}

#[tokio::test]
async fn a_deploy_key_cannot_read_another_public_repository_either() {
    // same rule as scoped API tokens: the scope is a hard fence, public or not
    let s = seeded().await;
    let env = &s.env;
    let st = env
        .client
        .patch(format!("{}/api/v1/repos/{}", env.base(), s.r2))
        .bearer_auth(&s.alice.token)
        .json(&json!({"public": true}))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::OK);

    let ro = env.keygen("deploy_ro");
    assert_eq!(
        env.add_deploy_key(&s.alice.token, &s.r1, &ro, Some(true))
            .await
            .0,
        StatusCode::CREATED
    );
    let out = env.git(&ro, s.work.path(), &["ls-remote", &env.url("alice", "r2")]);
    assert!(
        !out.status.success(),
        "a scoped key read an out-of-scope public repo"
    );
}

#[tokio::test]
async fn who_may_manage_deploy_keys() {
    let s = seeded().await;
    let env = &s.env;
    let bob = env.user("bob").await;
    let key = env.keygen("deploy_k");

    // bob cannot even see alice's private repo: 404, not 403
    let (st, _) = env.add_deploy_key(&bob.token, &s.r1, &key, None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // with only read access he may look but not manage: 403
    let grants = format!("/api/v1/admin/principals/{}/repo-grants", bob.principal_id);
    let st = env
        .admin(
            reqwest::Method::POST,
            &grants,
            json!({"repo_id": s.r1, "allow": ["repo:read"]}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = env.add_deploy_key(&bob.token, &s.r1, &key, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let listing = env
        .client
        .get(format!("{}/api/v1/repos/{}/keys", env.base(), s.r1))
        .bearer_auth(&bob.token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        listing.status(),
        StatusCode::FORBIDDEN,
        "listing needs admin too"
    );

    // unknown repository
    let (st, _) = env
        .add_deploy_key(&bob.token, "no-such-repo", &key, None)
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // admin on the repo: allowed, and the key works
    let st = env
        .admin(
            reqwest::Method::POST,
            &grants,
            json!({"repo_id": s.r1, "allow": ["repo:admin"]}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = env
        .add_deploy_key(&bob.token, &s.r1, &key, Some(true))
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    ok(
        &env.git(&key, s.work.path(), &["ls-remote", &env.url("alice", "r1")]),
        "key made by a repo admin works",
    );

    // the key is owned by bob, so it can never outlive bob's own access: take his grant away
    let st = env
        .client
        .delete(format!(
            "{}/api/v1/admin/principals/{}/repo-grants/{}",
            env.base(),
            bob.principal_id,
            s.r1
        ))
        .bearer_auth(&env.server.admin_token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::NO_CONTENT);
    let out = env.git(&key, s.work.path(), &["ls-remote", &env.url("alice", "r1")]);
    assert!(
        !out.status.success(),
        "a deploy key kept working after its owner lost access"
    );
    assert!(
        stderr(&out).contains("Repository not found"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn deploy_keys_can_be_revoked_and_die_with_their_repository_or_owner_state() {
    let s = seeded().await;
    let env = &s.env;
    let w = s.work.path();

    // revocation by delete
    let k1 = env.keygen("k1");
    let (_, body) = env.add_deploy_key(&s.alice.token, &s.r1, &k1, None).await;
    let k1_id = body["data"]["id"].as_str().unwrap().to_string();
    ok(
        &env.git(&k1, w, &["ls-remote", &env.url("alice", "r1")]),
        "k1 works",
    );

    // a key id from another repo does not match this repo
    let wrong = env
        .client
        .delete(format!("{}/api/v1/repos/{}/keys/{k1_id}", env.base(), s.r2))
        .bearer_auth(&s.alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::NOT_FOUND);

    let del = env
        .client
        .delete(format!("{}/api/v1/repos/{}/keys/{k1_id}", env.base(), s.r1))
        .bearer_auth(&s.alice.token)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    let out = env.git(&k1, w, &["ls-remote", &env.url("alice", "r1")]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Permission denied"),
        "{}",
        stderr(&out)
    );

    // the same key cannot be registered twice, nor also as an account key
    let k2 = env.keygen("k2");
    assert_eq!(
        env.add_deploy_key(&s.alice.token, &s.r1, &k2, None).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        env.add_deploy_key(&s.alice.token, &s.r2, &k2, None).await.0,
        StatusCode::CONFLICT
    );
    let public = std::fs::read_to_string(k2.with_extension("pub")).unwrap();
    let dup = env
        .client
        .post(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&s.alice.token)
        .json(&json!({"key": public}))
        .send()
        .await
        .unwrap();
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // disabling the owner stops the key
    let user_id = s.alice.user_id.clone();
    let st = env
        .admin(
            reqwest::Method::PATCH,
            &format!("/api/v1/admin/users/{user_id}"),
            json!({"is_active": false}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !env.git(&k2, w, &["ls-remote", &env.url("alice", "r1")])
            .status
            .success()
    );
    let st = env
        .admin(
            reqwest::Method::PATCH,
            &format!("/api/v1/admin/users/{user_id}"),
            json!({"is_active": true}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    ok(
        &env.git(&k2, w, &["ls-remote", &env.url("alice", "r1")]),
        "works again after re-enable",
    );

    // deleting the repository deletes its deploy keys
    let token = env.login_token_for("alice").await;
    let st = env
        .client
        .delete(format!("{}/api/v1/repos/{}", env.base(), s.r1))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::NO_CONTENT);
    let out = env.git(&k2, w, &["ls-remote", &env.url("alice", "r1")]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("Permission denied"),
        "{}",
        stderr(&out)
    );
    let mine: Value = env
        .client
        .get(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        mine["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|k| k["scope_repo_id"].is_null()),
        "deploy keys of a deleted repo must be gone: {mine}"
    );
}

impl Env {
    /// A fresh login token (the one from `user()` is revoked by disabling the account).
    async fn login_token_for(&self, name: &str) -> String {
        let r: Value = self
            .client
            .post(format!("{}/api/v1/auth/login", self.base()))
            .json(&json!({"login": name, "password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["data"]["token"].as_str().unwrap().to_string()
    }
}

// ---------------------------------------------------------------------------------------------
// key expiry

fn in_secs(secs: i64) -> String {
    (Timestamp::now() + girust::time::seconds(secs)).to_string()
}

#[tokio::test]
async fn an_expired_key_stops_working_and_extending_it_revives_it() {
    let s = seeded().await;
    let env = &s.env;
    let w = s.work.path();

    // an account key that expires a few seconds from now
    let short = env.keygen("short_lived");
    let public = std::fs::read_to_string(short.with_extension("pub")).unwrap();
    let added: Value = env
        .client
        .post(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&s.alice.token)
        .json(&json!({"key": public, "expires_at": in_secs(4)}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_id = added["data"]["id"].as_str().unwrap().to_string();

    // a deploy key with the same short lifetime
    let ci = env.keygen("ci_short");
    let ci_public = std::fs::read_to_string(ci.with_extension("pub")).unwrap();
    let st = env
        .client
        .post(format!("{}/api/v1/repos/{}/keys", env.base(), s.r1))
        .bearer_auth(&s.alice.token)
        .json(&json!({"key": ci_public, "expires_at": in_secs(4)}))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(st, StatusCode::CREATED);

    // both work while valid
    ok(
        &env.git(&short, w, &["ls-remote", &env.url("alice", "r1")]),
        "account key before expiry",
    );
    ok(
        &env.git(&ci, w, &["ls-remote", &env.url("alice", "r1")]),
        "deploy key before expiry",
    );

    tokio::time::sleep(std::time::Duration::from_secs(5)).await;

    // both are now refused at authentication
    for (key, what) in [(&short, "account key"), (&ci, "deploy key")] {
        let out = env.git(key, w, &["ls-remote", &env.url("alice", "r1")]);
        assert!(!out.status.success(), "expired {what} still worked");
        assert!(
            stderr(&out).contains("Permission denied"),
            "{what}: {}",
            stderr(&out)
        );
    }

    // the API says so, and the key is still listed (so the owner can extend or delete it)
    let list: Value = env
        .client
        .get(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&s.alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entry = list["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["id"] == key_id.as_str())
        .unwrap();
    assert_eq!(entry["expired"], true, "{entry}");

    // extending the expiry brings the key back
    let r = env
        .client
        .patch(format!("{}/api/v1/user/keys/{key_id}", env.base()))
        .bearer_auth(&s.alice.token)
        .json(&json!({"expires_at": (Timestamp::now() + girust::time::days(1)).to_string()}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    ok(
        &env.git(&short, w, &["ls-remote", &env.url("alice", "r1")]),
        "key revived by extending the expiry",
    );

    // the deploy key stays expired until its own expiry is changed
    assert!(
        !env.git(&ci, w, &["ls-remote", &env.url("alice", "r1")])
            .status
            .success()
    );
}

// ---------------------------------------------------------------------------------------------
// per-address limits

use jiff::Timestamp;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Connects and waits for the server's SSH banner. `None` means the server closed the connection
/// (or sent nothing) instead of greeting us.
async fn banner(port: u16) -> Option<(TcpStream, String)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if read == 0 {
        return None;
    }
    Some((stream, String::from_utf8_lossy(&buf[..read]).into_owned()))
}

#[tokio::test]
async fn new_connections_per_address_are_rate_limited_before_any_handshake() {
    let s = seeded_with_env(&[("GIRUST_SSH_CONNECTIONS_PER_MINUTE", "6")]).await;
    let env = &s.env;

    // (the readiness probe and the two seeding pushes already used some of the allowance)
    let mut greeted = 0;
    let mut refused = 0;
    for _ in 0..15 {
        match banner(env.port).await {
            Some((_stream, text)) => {
                assert!(text.starts_with("SSH-"), "{text:?}");
                greeted += 1;
            }
            None => refused += 1,
        }
    }
    assert!(
        greeted <= 6,
        "more connections were accepted than the limit allows: {greeted}"
    );
    assert!(
        refused >= 9,
        "the limit did not kick in: {greeted} greeted, {refused} refused"
    );

    // a real client from the same address is turned away too, at the connection level (it is
    // not an authentication or "repository not found" failure)
    let out = env.git_debug(
        &s.alice.key,
        s.work.path(),
        &["ls-remote", &env.url("alice", "r1")],
    );
    assert!(!out.status.success());
    let err = stderr(&out);
    assert!(
        err.contains("Connection closed")
            || err.contains("Connection reset")
            || err.contains("kex_exchange_identification"),
        "expected a connection-level failure, got: {err}"
    );
    // it never got as far as offering a key or asking for a repository
    assert!(
        !err.contains("Permission denied")
            && !err.contains("not found")
            && !err.contains("Authenticated to")
            && !err.contains("Offering public key"),
        "{err}"
    );
}

#[tokio::test]
async fn simultaneous_connections_per_address_are_capped_and_slots_come_back() {
    let env = Env::with_env(&[
        ("GIRUST_SSH_MAX_CONNECTIONS_PER_CLIENT", "3"),
        ("GIRUST_SSH_CONNECTIONS_PER_MINUTE", "1000"),
    ])
    .await;

    let mut held = Vec::new();
    for i in 0..3 {
        let (stream, _) = banner(env.port)
            .await
            .unwrap_or_else(|| panic!("connection {i} refused"));
        held.push(stream);
    }
    assert!(
        banner(env.port).await.is_none(),
        "the 4th simultaneous connection must be refused"
    );

    // closing one frees its slot
    drop(held.pop());
    let mut reopened = false;
    for _ in 0..40 {
        if banner(env.port).await.is_some() {
            reopened = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(reopened, "the slot was never released");
}

#[tokio::test]
async fn an_address_that_keeps_failing_authentication_is_cut_off() {
    let s = seeded_with_env(&[("GIRUST_SSH_AUTH_FAILURES_PER_WINDOW", "3")]).await;
    let env = &s.env;
    let stranger = env.keygen("stranger"); // never registered
    let w = s.work.path();
    let r1 = env.url("alice", "r1");

    // the registered key works while the address has no failures...
    ok(
        &env.git(&s.alice.key, w, &["ls-remote", &r1]),
        "before any failure",
    );
    // ...until the address has collected more than its allowance of rejected attempts
    for _ in 0..4 {
        let out = env.git(&stranger, w, &["ls-remote", &r1]);
        assert!(!out.status.success());
        assert!(
            stderr(&out).contains("Permission denied"),
            "{}",
            stderr(&out)
        );
    }
    let out = env.git(&s.alice.key, w, &["ls-remote", &r1]);
    assert!(
        !out.status.success(),
        "the address was not blocked after repeated failures"
    );
    assert!(
        stderr(&out).contains("Permission denied"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test]
async fn connections_that_never_authenticate_are_closed_but_authenticated_ones_are_not() {
    let s = seeded_with_env(&[("GIRUST_SSH_AUTH_TIMEOUT_SECS", "2")]).await;
    let env = &s.env;

    // Two kinds of stalled, unauthenticated connection must both be closed shortly after the timeout:
    // one that never even sends its version banner, and one that sends it and then goes quiet.
    async fn closes_after(mut stream: TcpStream) -> std::time::Duration {
        let started = std::time::Instant::now();
        let mut buf = [0u8; 4096];
        let closed = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue, // the server's own key exchange init, disconnect message, ...
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the stalled connection was never closed");
        started.elapsed()
    }
    let expected = std::time::Duration::from_millis(1500)..std::time::Duration::from_secs(8);

    let (silent, _) = banner(env.port).await.expect("greeted");
    let waited = closes_after(silent).await;
    assert!(
        expected.contains(&waited),
        "silent client: closed after {waited:?}, expected about 2 s"
    );

    let (mut chatty, _) = banner(env.port).await.expect("greeted");
    tokio::io::AsyncWriteExt::write_all(&mut chatty, b"SSH-2.0-stalled-client\r\n")
        .await
        .unwrap();
    let waited = closes_after(chatty).await;
    assert!(
        expected.contains(&waited),
        "banner-only client: closed after {waited:?}, expected about 2 s"
    );

    // an authenticated connection that stays busy longer than the timeout is left alone: hold a
    // git session open for ~4 s (git-upload-pack waits for the client's request on stdin)
    let started = std::time::Instant::now();
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(format!(
            "(sleep 4) | {} git@127.0.0.1 \"git-upload-pack 'alice/r1.git'\"",
            env.ssh_command(&s.alice.key)
        ))
        .output()
        .unwrap();
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(3500),
        "the authenticated session was cut off after {:?}: {}",
        started.elapsed(),
        stderr(&out)
    );
    assert!(!stderr(&out).contains("timed out"), "{}", stderr(&out));
}

// ---------------------------------------------------------------------------------------------
// two-factor authentication gates what grants SSH access

fn totp_code(secret: &str, step_offset: i64) -> String {
    use data_encoding::BASE32_NOPAD;
    let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    let step = girust::auth::totp::step_at(Timestamp::now().as_second()) + step_offset;
    format!("{:06}", girust::auth::totp::hotp(&key, step as u64, 6))
}

impl Env {
    /// Turns two-factor on with `token` (a login session); returns the response body.
    async fn enable_two_factor(&self, token: &str, keep: bool) -> Value {
        let setup: Value = self
            .client
            .post(format!("{}/api/v1/user/2fa/setup", self.base()))
            .bearer_auth(token)
            .json(&json!({"password": PASSWORD}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let secret = setup["data"]["secret"].as_str().unwrap();
        let r = self
            .client
            .post(format!("{}/api/v1/user/2fa/enable", self.base()))
            .bearer_auth(token)
            .json(&json!({"code": totp_code(secret, -1), "keep_existing_credentials": keep}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json().await.unwrap()
    }
}

#[tokio::test]
async fn two_factor_revokes_ssh_keys_by_default_but_a_session_can_register_them_again() {
    let s = seeded().await;
    let env = &s.env;
    let url = env.url("alice", "r1");
    let ls = |key: &Path| env.git(key, s.work.path(), &["ls-remote", &url]);
    assert!(ls(&s.alice.key).status.success(), "the key works before");

    let en = env.enable_two_factor(&s.alice.token, false).await;
    assert_eq!(en["data"]["revoked"]["ssh_keys"], 1, "{en}");
    let out = ls(&s.alice.key);
    assert!(
        !out.status.success(),
        "a key registered before two-factor must stop working"
    );
    assert!(
        stderr(&out).contains("Permission denied"),
        "{}",
        stderr(&out)
    );

    // the signed-in session (it passed the second factor) can register a key again
    let public = std::fs::read_to_string(s.alice.key.with_extension("pub")).unwrap();
    let r = env
        .client
        .post(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(&s.alice.token)
        .json(&json!({"key": public}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert!(ls(&s.alice.key).status.success(), "and it works again");

    // a plain API token cannot grant SSH access to a key of its own
    let evil = env.keygen("evil");
    let pat: Value = env
        .client
        .post(format!(
            "{}/api/v1/admin/principals/{}/tokens",
            env.base(),
            s.alice.principal_id
        ))
        .bearer_auth(&env.server.admin_token)
        .json(&json!({"description": "ci"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pat = pat["data"]["token"].as_str().unwrap();
    let r = env
        .client
        .post(format!("{}/api/v1/user/keys", env.base()))
        .bearer_auth(pat)
        .json(&json!({"key": std::fs::read_to_string(evil.with_extension("pub")).unwrap()}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert!(
        !ls(&evil).status.success(),
        "the unregistered key gets nowhere"
    );
}

#[tokio::test]
async fn keys_can_be_kept_when_two_factor_is_switched_on() {
    let s = seeded().await;
    let env = &s.env;
    let url = env.url("alice", "r1");
    let en = env.enable_two_factor(&s.alice.token, true).await;
    assert_eq!(en["data"]["revoked"]["ssh_keys"], 0, "{en}");
    assert!(
        env.git(&s.alice.key, s.work.path(), &["ls-remote", &url])
            .status
            .success()
    );
}

#[tokio::test]
async fn branch_protection_applies_to_pushes_over_ssh() {
    let env = Env::new().await;
    let alice = env.user("alice").await;
    let bob = env.user("bob").await;
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    std::fs::create_dir(&src).unwrap();
    local_repo(&src, 1000);
    ok(
        &env.git(&alice.key, &src, &["push", &env.url("alice", "p"), "main"]),
        "alice's push",
    );
    let repos: Value = env
        .client
        .get(format!("{}/api/v1/repos", env.base()))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id = repos["data"][0]["id"].as_str().unwrap().to_string();
    let api = |method: reqwest::Method, path: String, body: Value| {
        let (c, tok, base) = (
            env.client.clone(),
            alice.token.clone(),
            env.base().to_string(),
        );
        async move {
            c.request(method, format!("{base}/api/v1{path}"))
                .bearer_auth(tok)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    let st = api(
        reqwest::Method::PUT,
        format!("/repos/{id}/collaborators/bob"),
        json!({"role": "write"}),
    )
    .await;
    assert!(st.is_success(), "{st}");
    let st = api(
        reqwest::Method::PUT,
        format!("/repos/{id}/branch-protection"),
        json!({"pattern": "main", "restrict_pushes": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let dst = work.path().join("bob");
    ok(
        &env.git(
            &bob.key,
            work.path(),
            &["clone", "-q", &env.url("alice", "p"), "bob"],
        ),
        "bob's clone",
    );
    std::fs::write(dst.join("n.txt"), "n").unwrap();
    env.git(&bob.key, &dst, &["add", "."]);
    env.git(&bob.key, &dst, &["commit", "-q", "-m", "n"]);
    let out = env.git(&bob.key, &dst, &["push", "origin", "main"]);
    assert!(
        !out.status.success(),
        "a restricted branch refuses a push over ssh"
    );
    assert!(stderr(&out).contains("protected"), "{}", stderr(&out));
    ok(
        &env.git(&bob.key, &dst, &["push", "origin", "main:topic"]),
        "another branch is free",
    );
    // the owner is an administrator, so the rule does not bind her
    ok(
        &env.git(
            &alice.key,
            &src,
            &["push", &env.url("alice", "p"), "main:main"],
        ),
        "the administrator pushes to main",
    );
}
