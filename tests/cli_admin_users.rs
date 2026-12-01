//! `girust admin user ...` against a running server sharing the same data directory.
mod common;

use std::process::{Command, Output};

use common::mail_env::{Env, PASSWORD};
use data_encoding::BASE32_NOPAD;
use girust::auth::totp::{hotp, step_at};
use reqwest::StatusCode;
use serde_json::{Value, json};

fn cli(e: &Env, args: &[&str]) -> Output {
    Command::new(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust"))
        .args(["admin", "user"])
        .args(args)
        .arg("--data-dir")
        .arg(e.server.temp_dir.path())
        .output()
        .unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

async fn admin_status(e: &Env, token: &str) -> StatusCode {
    e.c.get(e.url("/api/v1/admin/users"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn promote_and_demote_take_effect_immediately_and_are_audited() {
    let e = Env::with_mail().await;
    let alice = e.user("alice").await;
    assert_eq!(admin_status(&e, &alice).await, StatusCode::FORBIDDEN);

    let o = cli(&e, &["promote", "Alice"]); // the name is case-insensitive
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("now an administrator"), "{}", out(&o));
    assert_eq!(
        admin_status(&e, &alice).await,
        StatusCode::OK,
        "the existing token is an admin now"
    );
    assert!(out(&cli(&e, &["promote", "alice"])).contains("already"));

    let o = cli(&e, &["demote", "alice"]);
    assert!(o.status.success());
    assert_eq!(admin_status(&e, &alice).await, StatusCode::FORBIDDEN);

    // an unknown name is an error, not a silent success
    let o = cli(&e, &["promote", "nobody"]);
    assert!(!o.status.success());
    assert!(err(&o).contains("nobody"), "{}", err(&o));

    // what the operator did shows up in the audit log, next to what administrators did
    let audit: Value =
        e.c.get(e.url("/api/v1/admin/audit?actor=cli"))
            .bearer_auth(&e.server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let rows: Vec<(String, String)> = audit["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["method"].as_str().unwrap().to_string(),
                a["path"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("CLI".into(), "demote alice".into()),
            ("CLI".into(), "promote alice".into())
        ],
        "newest first; the no-op and the failure are not logged"
    );
}

#[tokio::test]
async fn list_shows_the_state_of_each_account() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    e.user("bob").await;
    assert!(cli(&e, &["promote", "bob"]).status.success());
    let text = out(&cli(&e, &["list"]));
    let line = |name: &str| {
        text.lines()
            .find(|l| l.starts_with(name))
            .unwrap_or_default()
            .to_string()
    };
    assert!(
        line("alice").contains("alice@example.org") && !line("alice").contains('['),
        "{text}"
    );
    assert!(line("bob").contains("[admin]"), "{text}");
    let json: Value = serde_json::from_str(&out(&cli(&e, &["list", "--json"]))).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);
    assert!(
        json[0].get("password_hash").is_none(),
        "no hashes in the output"
    );
}

#[tokio::test]
async fn unlock_clears_a_lockout() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    for _ in 0..10 {
        e.login("alice", "wrong wrong wrong").await;
    }
    assert!(e.login("alice", PASSWORD).await.is_empty(), "locked");
    assert!(out(&cli(&e, &["list"])).contains("locked"));
    assert!(cli(&e, &["unlock", "alice"]).status.success());
    assert!(!e.login("alice", PASSWORD).await.is_empty(), "unlocked");
}

#[tokio::test]
async fn reset_two_factor_lets_a_user_who_lost_their_device_back_in() {
    let e = Env::with_mail().await;
    let session = e.user("alice").await;
    let (_, setup) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    let key = BASE32_NOPAD
        .decode(setup["data"]["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let code = format!(
        "{:06}",
        hotp(
            &key,
            (step_at(chrono::Utc::now().timestamp()) - 1) as u64,
            6
        )
    );
    let (st, _) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/enable",
            json!({"code": code}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = e
        .post(
            None,
            "/api/v1/auth/login",
            json!({"login": "alice", "password": PASSWORD}),
        )
        .await;
    assert_eq!(
        (st, &body["code"]),
        (StatusCode::UNAUTHORIZED, &json!("two_factor_required"))
    );
    assert!(out(&cli(&e, &["list"])).contains("2fa"));

    let o = cli(&e, &["reset-two-factor", "alice"]);
    assert!(
        o.status.success() && out(&o).contains("switched off"),
        "{}{}",
        out(&o),
        err(&o)
    );
    assert!(
        !e.login("alice", PASSWORD).await.is_empty(),
        "no code needed any more"
    );
    assert!(out(&cli(&e, &["reset-two-factor", "alice"])).contains("no two-factor"));
}
