//! `girust admin backup`, `restore` and `check`, against real servers and real repositories.
mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use common::TestServer;
use data_encoding::BASE32_NOPAD;
use girust::auth::totp::{hotp, step_at};
use jiff::Timestamp;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_girust");
const PASSWORD: &str = "correct horse battery";

fn girust(args: &[&str]) -> std::process::Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn code(secret: &str, offset: i64) -> String {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    format!(
        "{:06}",
        hotp(
            &key,
            (step_at(Timestamp::now().as_second()) + offset) as u64,
            6
        )
    )
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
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
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

struct Running {
    child: Child,
    base: String,
    admin_token: String,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the real binary on an existing data directory.
async fn serve(dir: &Path) -> Running {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let child = Command::new(BIN)
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--data-dir",
        ])
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let base = format!("http://127.0.0.1:{port}");
    // owned from here on, so the process is stopped even if starting it fails
    let mut running = Running {
        child,
        base: base.clone(),
        admin_token: String::new(),
    };
    for _ in 0..100 {
        if reqwest::get(format!("{base}/health")).await.is_ok() {
            running.admin_token = std::fs::read_to_string(dir.join(".admin_token"))
                .unwrap()
                .trim()
                .to_string();
            return running;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the restored server did not start");
}

async fn post(
    c: &Client,
    base: &str,
    tok: Option<&str>,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let mut r = c.post(format!("{base}{path}")).json(&body);
    if let Some(t) = tok {
        r = r.bearer_auth(t);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect()
}

/// A tar.gz with exactly the given (name, data) members, names written without any checking.
fn raw_archive(path: &Path, members: &[(&str, &[u8])]) {
    let gz = flate2::write::GzEncoder::new(
        std::fs::File::create(path).unwrap(),
        flate2::Compression::fast(),
    );
    let mut b = tar::Builder::new(gz);
    for (name, data) in members {
        let mut h = tar::Header::new_gnu();
        h.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, *data).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap().flush().unwrap();
}

#[tokio::test]
async fn a_backup_of_a_running_server_restores_into_a_working_one() {
    let s = TestServer::start().await;
    let c = Client::new();
    let (st, b) = post(
        &c,
        &s.base_url,
        Some(&s.admin_token),
        "/api/v1/admin/users",
        json!({"username": "alice", "email": "a@example.org", "password": PASSWORD}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let login = |otp: Option<String>| {
        let mut body = json!({"login": "alice", "password": PASSWORD});
        if let Some(o) = otp {
            body["otp"] = json!(o);
        }
        body
    };
    let tok = post(&c, &s.base_url, None, "/api/v1/auth/login", login(None))
        .await
        .1["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    // two-factor on: its secret is sealed with secret.key, so the restored server needs that key
    let setup = post(
        &c,
        &s.base_url,
        Some(&tok),
        "/api/v1/user/2fa/setup",
        json!({"password": PASSWORD}),
    )
    .await
    .1;
    let secret = setup["data"]["secret"].as_str().unwrap().to_string();
    let (st, en) = post(
        &c,
        &s.base_url,
        Some(&tok),
        "/api/v1/user/2fa/enable",
        json!({"code": code(&secret, -1), "keep_existing_credentials": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{en}");
    let (st, _) = post(
        &c,
        &s.base_url,
        Some(&tok),
        "/api/v1/repos",
        json!({"name": "r", "public": true}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // a repository with some history and a big file
    let work = tempfile::tempdir().unwrap();
    git(work.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(work.path().join("big.bin"), random_bytes(3 * 1024 * 1024)).unwrap();
    for i in 0..3 {
        std::fs::write(work.path().join("a.txt"), format!("version {i}\n")).unwrap();
        git(work.path(), &["add", "."]);
        git(work.path(), &["commit", "-q", "-m", &format!("commit {i}")]);
    }
    let host = s.base_url.trim_start_matches("http://").to_string();
    let url = format!("http://x-token:{tok}@{host}/git/alice/r");
    git(work.path(), &["push", "-q", &url, "main"]);

    // LFS objects are included, unfinished uploads are not
    let lfs_obj = s.data_dir().join("lfs/some-repo/objects/ab/cd/abcdef");
    std::fs::create_dir_all(lfs_obj.parent().unwrap()).unwrap();
    std::fs::write(&lfs_obj, b"lfs object").unwrap();
    std::fs::create_dir_all(s.data_dir().join("lfs/some-repo/tmp")).unwrap();
    std::fs::write(
        s.data_dir().join("lfs/some-repo/tmp/partial"),
        b"half an upload",
    )
    .unwrap();

    // pushes keep landing while the backup runs
    let pusher = {
        let (dir, url) = (work.path().to_path_buf(), url.clone());
        std::thread::spawn(move || {
            for i in 0..12 {
                std::fs::write(dir.join("a.txt"), format!("live {i}\n")).unwrap();
                git(&dir, &["add", "."]);
                git(&dir, &["commit", "-q", "-m", &format!("live {i}")]);
                git(&dir, &["push", "-q", &url, "main"]);
            }
        })
    };
    let out_dir = tempfile::tempdir().unwrap();
    let archive = out_dir.path().join("backup.tar.gz");
    let o = girust(&[
        "admin",
        "backup",
        "--data-dir",
        s.data_dir().to_str().unwrap(),
        "--out",
        archive.to_str().unwrap(),
    ]);
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    pusher.join().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&archive).unwrap().permissions().mode() & 0o777,
            0o600,
            "the backup is private"
        );
    }
    // a backup never overwrites, and no temporary files are left behind
    assert!(
        !girust(&[
            "admin",
            "backup",
            "--data-dir",
            s.data_dir().to_str().unwrap(),
            "--out",
            archive.to_str().unwrap()
        ])
        .status
        .success()
    );
    let left: Vec<_> = std::fs::read_dir(out_dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(left, ["backup.tar.gz"], "no temporary files: {left:?}");

    // restore into a new directory and start a server on it
    let parent = tempfile::tempdir().unwrap();
    let restored = parent.path().join("restored");
    let o = girust(&[
        "admin",
        "restore",
        "--in",
        archive.to_str().unwrap(),
        "--data-dir",
        restored.to_str().unwrap(),
    ]);
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        restored.join("lfs/some-repo/objects/ab/cd/abcdef").exists(),
        "LFS objects came along"
    );
    assert!(
        !restored.join("lfs/some-repo/tmp").exists(),
        "an unfinished upload did not"
    );
    let check = girust(&[
        "admin",
        "check",
        "--git",
        "--data-dir",
        restored.to_str().unwrap(),
    ]);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );

    let r = serve(&restored).await;
    // the same password and the same two-factor secret work: the database and the sealing key match
    assert_eq!(
        post(&c, &r.base, None, "/api/v1/auth/login", login(None))
            .await
            .1["code"],
        "two_factor_required"
    );
    let (st, b) = post(
        &c,
        &r.base,
        None,
        "/api/v1/auth/login",
        login(Some(code(&secret, 0))),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let new_tok = b["data"]["token"].as_str().unwrap().to_string();
    // the repository is there with its history, and is sound
    let clone_dir = tempfile::tempdir().unwrap();
    let rhost = r.base.trim_start_matches("http://").to_string();
    git(
        clone_dir.path(),
        &[
            "clone",
            "-q",
            &format!("http://x-token:{new_tok}@{rhost}/git/alice/r"),
            "copy",
        ],
    );
    let copy = clone_dir.path().join("copy");
    let log = git(&copy, &["log", "--format=%s"]);
    assert!(
        log.contains("commit 0") && log.contains("commit 2"),
        "{log}"
    );
    assert_eq!(
        std::fs::read(copy.join("big.bin")).unwrap(),
        std::fs::read(work.path().join("big.bin")).unwrap()
    );
    git(&copy, &["fsck", "--full"]);
    assert!(!r.admin_token.is_empty());

    // restore never overwrites an existing data directory, nor fills a non-empty one
    let again = girust(&[
        "admin",
        "restore",
        "--in",
        archive.to_str().unwrap(),
        "--data-dir",
        restored.to_str().unwrap(),
    ]);
    assert!(
        !again.status.success()
            && String::from_utf8_lossy(&again.stderr).contains("already holds a girust database")
    );
    let busy = parent.path().join("busy");
    std::fs::create_dir(&busy).unwrap();
    std::fs::write(busy.join("something"), "x").unwrap();
    assert!(
        !girust(&[
            "admin",
            "restore",
            "--in",
            archive.to_str().unwrap(),
            "--data-dir",
            busy.to_str().unwrap()
        ])
        .status
        .success()
    );
    assert_eq!(
        std::fs::read_dir(&busy).unwrap().count(),
        1,
        "nothing was written into it"
    );
}

#[test]
fn a_damaged_or_hostile_archive_is_refused_and_leaves_nothing_behind() {
    let s = tempfile::tempdir().unwrap();
    let data = s.path().join("data");
    assert!(
        girust(&[
            "admin",
            "init",
            "--non-interactive",
            "--data-dir",
            data.to_str().unwrap()
        ])
        .status
        .success()
    );
    let archive = s.path().join("good.tar.gz");
    assert!(
        girust(&[
            "admin",
            "backup",
            "--data-dir",
            data.to_str().unwrap(),
            "--out",
            archive.to_str().unwrap()
        ])
        .status
        .success()
    );

    let attempt = |name: &str, path: &Path| {
        let dest = s.path().join(name);
        let o = girust(&[
            "admin",
            "restore",
            "--in",
            path.to_str().unwrap(),
            "--data-dir",
            dest.to_str().unwrap(),
        ]);
        assert!(!o.status.success(), "{name}: should be refused");
        assert!(!dest.exists(), "{name}: nothing was created");
        let stray: Vec<_> = std::fs::read_dir(s.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".girust-restore"))
            .collect();
        assert!(
            stray.is_empty(),
            "{name}: no staging directory left: {stray:?}"
        );
        String::from_utf8_lossy(&o.stderr).to_string()
    };

    // flipped bytes inside the archive
    let mut bytes = std::fs::read(&archive).unwrap();
    let mid = bytes.len() / 2;
    for b in &mut bytes[mid..mid + 16] {
        *b ^= 0xff;
    }
    let damaged = s.path().join("damaged.tar.gz");
    std::fs::write(&damaged, &bytes).unwrap();
    attempt("damaged", &damaged);
    // cut short
    let short = s.path().join("short.tar.gz");
    std::fs::write(&short, &std::fs::read(&archive).unwrap()[..200]).unwrap();
    attempt("short", &short);
    // not a backup at all
    let junk = s.path().join("junk.tar.gz");
    std::fs::write(&junk, "hello").unwrap();
    attempt("junk", &junk);

    // path traversal and absolute paths: refused, and nothing appears outside
    let outside = s.path().join("evil.txt");
    for (name, member) in [
        ("dotdot", "girust-backup/../evil.txt"),
        ("absolute", "/tmp/girust-evil-absolute"),
        ("elsewhere", "somewhere-else/x"),
        ("unknown", "girust-backup/unknown"),
    ] {
        let p = s.path().join(format!("{name}.tar.gz"));
        raw_archive(&p, &[(member, b"owned")]);
        let err = attempt(name, &p);
        assert!(err.contains("not allowed"), "{name}: {err}");
        assert!(!outside.exists() && !Path::new("/tmp/girust-evil-absolute").exists());
    }
    // a database that does not match its manifest's checksum
    let manifest = |sha: &str| {
        json!({"format": 1, "created_at": "x", "girust_version": "0", "schema_version": 1, "db_sha256": sha, "repositories": 0, "lfs_files": 0, "includes_lfs": true}).to_string()
    };
    let p = s.path().join("badsum.tar.gz");
    raw_archive(
        &p,
        &[
            ("girust-backup/manifest.json", manifest("00").as_bytes()),
            ("girust-backup/girust.db", b"not a database"),
        ],
    );
    assert!(attempt("badsum", &p).contains("checksum"));
    // a backup from a newer girust
    let db = std::fs::read(data.join("girust.db")).unwrap();
    let sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&db))
    };
    let newer = json!({"format": 1, "created_at": "x", "girust_version": "9", "schema_version": 9999, "db_sha256": sha, "repositories": 0, "lfs_files": 0, "includes_lfs": true}).to_string();
    let p = s.path().join("newer.tar.gz");
    raw_archive(
        &p,
        &[
            ("girust-backup/manifest.json", newer.as_bytes()),
            ("girust-backup/girust.db", &db),
        ],
    );
    assert!(attempt("newer", &p).contains("newer girust"));
    // and the good one still restores
    let ok = s.path().join("ok");
    assert!(
        girust(&[
            "admin",
            "restore",
            "--in",
            archive.to_str().unwrap(),
            "--data-dir",
            ok.to_str().unwrap()
        ])
        .status
        .success()
    );
    // a directory that is not a data directory cannot be backed up
    let empty = tempfile::tempdir().unwrap();
    assert!(
        !girust(&[
            "admin",
            "backup",
            "--data-dir",
            empty.path().to_str().unwrap(),
            "--out",
            s.path().join("x.tar.gz").to_str().unwrap()
        ])
        .status
        .success()
    );
}

#[test]
fn check_reports_what_is_wrong_and_exits_with_an_error_only_for_real_problems() {
    let s = tempfile::tempdir().unwrap();
    let data: PathBuf = s.path().join("data");
    assert!(
        girust(&[
            "admin",
            "init",
            "--non-interactive",
            "--data-dir",
            data.to_str().unwrap()
        ])
        .status
        .success()
    );
    let d = data.to_str().unwrap();
    let healthy = girust(&["admin", "check", "--data-dir", d]);
    assert!(
        healthy.status.success(),
        "{}",
        String::from_utf8_lossy(&healthy.stdout)
    );
    assert!(String::from_utf8_lossy(&healthy.stdout).contains("No errors."));

    // warnings do not fail the check: a leftover repository directory, an open key file
    std::fs::create_dir_all(data.join("repos/ghost-ns/ghost.git/objects")).unwrap();
    std::fs::write(
        data.join("repos/ghost-ns/ghost.git/HEAD"),
        "ref: refs/heads/main\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = data.join("secret.key");
        if key.exists() {
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        std::fs::set_permissions(
            data.join(".admin_token"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
    }
    let warned = girust(&["admin", "check", "--data-dir", d]);
    let out = String::from_utf8_lossy(&warned.stdout);
    assert!(warned.status.success(), "{out}");
    assert!(out.contains("no database record"), "{out}");
    #[cfg(unix)]
    assert!(
        out.contains(".admin_token is readable by other users"),
        "{out}"
    );

    // a damaged database is an error
    let mut db = std::fs::read(data.join("girust.db")).unwrap();
    for b in &mut db[8192..12288] {
        *b = 0xff;
    }
    std::fs::write(data.join("girust.db"), &db).unwrap();
    let broken = girust(&["admin", "check", "--data-dir", d]);
    assert!(
        !broken.status.success(),
        "{}",
        String::from_utf8_lossy(&broken.stdout)
    );
    // and so is a directory that is not a data directory
    let empty = tempfile::tempdir().unwrap();
    assert!(
        !girust(&[
            "admin",
            "check",
            "--data-dir",
            empty.path().to_str().unwrap()
        ])
        .status
        .success()
    );
}
