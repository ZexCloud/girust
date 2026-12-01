//! Rotating the key that seals stored secrets, with a real server stopped and started again.
mod common;

use std::path::Path;
use std::process::{Command, Output};

use common::TestServer;
use common::mail_env::{Env, PASSWORD};
use data_encoding::BASE32_NOPAD;
use girust::auth::secretbox::SecretBox;
use girust::auth::totp::{hotp, step_at};
use jiff::Timestamp;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};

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

fn girust(args: &[&str], data_dir: &Path, env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust"));
    c.args(["admin"]).args(args).arg("--data-dir").arg(data_dir);
    c.env_remove("GIRUST_SECRET_KEY")
        .env_remove("GIRUST_SECRET_KEY_PREVIOUS");
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().unwrap()
}
fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn db(e: &Env) -> rusqlite::Connection {
    rusqlite::Connection::open(e.server.data_dir().join("girust.db")).unwrap()
}
fn stored(e: &Env) -> (String, String) {
    db(e)
        .query_row("SELECT user_id, secret FROM totp_credentials", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap()
}
fn key_text(e: &Env, name: &str) -> String {
    std::fs::read_to_string(e.server.data_dir().join(name))
        .unwrap()
        .trim()
        .to_string()
}
fn box_of(hex_key: &str) -> SecretBox {
    SecretBox::from_key(&<[u8; 32]>::try_from(hex::decode(hex_key).unwrap().as_slice()).unwrap())
}

/// Alice with two-factor on. Returns her TOTP secret.
async fn enrol(e: &Env) -> String {
    let session = e.user("alice").await;
    let (_, setup) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    let secret = setup["data"]["secret"].as_str().unwrap().to_string();
    let (st, b) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/enable",
            json!({"code": code(&secret, -1)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    secret
}

async fn login_ok(e: &Env, otp: &str) -> bool {
    let (st, b) = e
        .post(
            None,
            "/api/v1/auth/login",
            json!({"login": "alice", "password": PASSWORD, "otp": otp}),
        )
        .await;
    st == StatusCode::OK && b["data"]["token"].is_string()
}

#[tokio::test]
async fn a_full_rotation_keeps_logins_working_and_ends_with_the_old_key_gone() {
    let mut e = Env::with_mail().await;
    let secret = enrol(&e).await;
    let (uid, before) = stored(&e);
    let old_key = key_text(&e, "secret.key");
    let ctx = format!("totp:{uid}");
    assert!(box_of(&old_key).open(&before, &ctx).is_ok());

    e.server.stop();
    let dir = e.server.data_dir().to_path_buf();
    let o = girust(&["rotate-secret-key"], &dir, &[]);
    assert!(o.status.success(), "{}{}", out(&o), err(&o));
    assert!(out(&o).contains("1 sealed again"), "{}", out(&o));

    // a new key is current, the old one is kept as the previous key, and the row moved over
    let new_key = key_text(&e, "secret.key");
    assert_ne!(new_key, old_key);
    assert_eq!(key_text(&e, "secret.key.previous"), old_key);
    let (_, after) = stored(&e);
    assert!(after.starts_with("v1:") && after != before);
    assert!(
        box_of(&new_key).open(&after, &ctx).is_ok(),
        "now sealed with the new key"
    );
    assert!(
        box_of(&old_key).open(&after, &ctx).is_err(),
        "the old key no longer opens it"
    );

    // the server comes back and a login with a code works
    e.server.start_again().await;
    assert!(login_ok(&e, &code(&secret, 0)).await);

    // finishing: the previous key goes, and a restart still works
    e.server.stop();
    let o = girust(&["reseal-secrets"], &dir, &[]);
    assert!(o.status.success(), "{}{}", out(&o), err(&o));
    assert!(
        out(&o).contains("Removed secret.key.previous"),
        "{}",
        out(&o)
    );
    assert!(!dir.join("secret.key.previous").exists());
    e.server.start_again().await;
    assert!(
        login_ok(&e, &code(&secret, 1)).await,
        "works with the current key alone"
    );
}

#[tokio::test]
async fn a_secret_still_under_the_previous_key_is_opened_and_sealed_again_when_used() {
    let mut e = Env::with_mail().await;
    let secret = enrol(&e).await;
    let (uid, before) = stored(&e);
    let ctx = format!("totp:{uid}");
    let old_key = key_text(&e, "secret.key");

    // the key files are rotated but the database is not touched (a rotation that was interrupted)
    e.server.stop();
    girust::auth::secretbox::rotate_key_files(e.server.data_dir()).unwrap();
    assert_eq!(stored(&e).1, before);
    // a second rotation before this one is finished is refused, by the command too
    let o = girust(&["rotate-secret-key"], e.server.data_dir(), &[]);
    assert!(
        !o.status.success() && err(&o).contains("not finished"),
        "{}",
        err(&o)
    );

    // the server reads the secret through the previous key, and seals it again on the spot
    e.server.start_again().await;
    assert!(login_ok(&e, &code(&secret, 0)).await);
    let (_, after) = stored(&e);
    let new_key = key_text(&e, "secret.key");
    assert!(
        box_of(&new_key).open(&after, &ctx).is_ok(),
        "re-sealed with the current key"
    );
    assert!(box_of(&old_key).open(&after, &ctx).is_err());
}

#[tokio::test]
async fn an_unreadable_secret_is_reported_and_the_previous_key_is_kept() {
    let mut e = Env::with_mail().await;
    enrol(&e).await;
    let (uid, _) = stored(&e);
    db(&e).execute("UPDATE totp_credentials SET secret = 'v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'", []).unwrap();

    e.server.stop();
    let o = girust(&["rotate-secret-key"], e.server.data_dir(), &[]);
    assert!(!o.status.success());
    let message = format!("{}{}", out(&o), err(&o));
    assert!(
        message.contains(&uid) && message.contains("reset-two-factor"),
        "{message}"
    );
    assert!(
        e.server.data_dir().join("secret.key.previous").exists(),
        "the previous key is not thrown away"
    );
    // and the damaged secret was not touched
    assert_eq!(
        stored(&e).1,
        "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
}

#[tokio::test]
async fn keys_from_the_environment_rotate_by_resealing() {
    let outbox = tempfile::tempdir().unwrap();
    let key_a = "ab".repeat(32);
    let key_b = "cd".repeat(32);
    let server = TestServer::start_custom(
        &[("GIRUST_SECRET_KEY", &key_a)],
        &[
            "--mail-outbox-dir",
            outbox.path().join("o").to_str().unwrap(),
        ],
    )
    .await;
    let mut e = Env {
        server,
        c: Client::new(),
        outbox,
    };
    let secret = enrol(&e).await;
    let (uid, _) = stored(&e);
    let ctx = format!("totp:{uid}");
    e.server.stop();
    let dir = e.server.data_dir().to_path_buf();

    // the command cannot change an environment variable, and says what to do instead
    let o = girust(
        &["rotate-secret-key"],
        &dir,
        &[("GIRUST_SECRET_KEY", &key_a)],
    );
    assert!(
        !o.status.success() && err(&o).contains("GIRUST_SECRET_KEY_PREVIOUS"),
        "{}",
        err(&o)
    );

    // new key current, old one previous: reseal brings everything over
    let o = girust(
        &["reseal-secrets"],
        &dir,
        &[
            ("GIRUST_SECRET_KEY", &key_b),
            ("GIRUST_SECRET_KEY_PREVIOUS", &key_a),
        ],
    );
    assert!(o.status.success(), "{}{}", out(&o), err(&o));
    assert!(
        out(&o).contains("1 sealed again") && out(&o).contains("unset GIRUST_SECRET_KEY_PREVIOUS"),
        "{}",
        out(&o)
    );
    let (_, after) = stored(&e);
    assert!(
        box_of(&key_b).open(&after, &ctx).is_ok() && box_of(&key_a).open(&after, &ctx).is_err()
    );

    // the server runs on the new key alone
    e.server.set_env("GIRUST_SECRET_KEY", &key_b);
    e.server.start_again().await;
    assert!(login_ok(&e, &code(&secret, 0)).await);
    let _: Value = json!(null);
}
