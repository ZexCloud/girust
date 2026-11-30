//! Password reset by emailed token, end to end.
mod common;

use common::TestServer;
use common::mail_env::{Env, PASSWORD, token_in};
use reqwest::{Client, StatusCode};
use serde_json::json;

const NEW_PASSWORD: &str = "a brand new passphrase";

async fn request(e: &Env, email: &str) -> StatusCode {
    e.post(
        None,
        "/api/v1/auth/password-reset/request",
        json!({"email": email}),
    )
    .await
    .0
}

#[tokio::test]
async fn without_a_mail_setup_reset_says_so() {
    let server = TestServer::start().await;
    let e = Env {
        server,
        c: Client::new(),
        outbox: tempfile::tempdir().unwrap(),
    };
    assert_eq!(
        request(&e, "x@example.org").await,
        StatusCode::NOT_IMPLEMENTED
    );
}

#[tokio::test]
async fn forgotten_password_roundtrip() {
    let e = Env::with_mail().await;
    let old_session = e.user("alice").await;
    assert_eq!(request(&e, "alice@example.org").await, StatusCode::ACCEPTED);
    let mails = e.wait_for_mails(1).await;
    assert_eq!(mails[0].0, "alice@example.org");
    let token = token_in(&mails[0].1);

    // a too-weak password is refused and does NOT burn the token
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": token, "new_password": "short"}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // a wrong token is refused
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": "nope", "new_password": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, body) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": token, "new_password": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // old password is dead, new one works, existing sessions were ended
    assert!(e.login("alice", PASSWORD).await.is_empty());
    assert!(!e.login("alice", NEW_PASSWORD).await.is_empty());
    let r =
        e.c.get(e.url("/api/v1/user"))
            .bearer_auth(&old_session)
            .send()
            .await
            .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::UNAUTHORIZED,
        "old login sessions must be revoked"
    );

    // single use
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": token, "new_password": "another passphrase"}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(e.login("alice", "another passphrase").await.is_empty());

    // the owner is told, and the mailbox counts as verified
    let mails = e.wait_for_mails(2).await;
    assert!(
        mails[1].1.contains("Your password was changed"),
        "{}",
        mails[1].1
    );
    let tok = e.login("alice", NEW_PASSWORD).await;
    assert_eq!(e.me(&tok).await["email_verified"], true);
}

#[tokio::test]
async fn asking_does_not_reveal_which_addresses_have_accounts() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    let known = e
        .post(
            None,
            "/api/v1/auth/password-reset/request",
            json!({"email": "alice@example.org"}),
        )
        .await;
    let unknown = e
        .post(
            None,
            "/api/v1/auth/password-reset/request",
            json!({"email": "nobody@example.org"}),
        )
        .await;
    let garbage = e
        .post(
            None,
            "/api/v1/auth/password-reset/request",
            json!({"email": "not an address"}),
        )
        .await;
    assert_eq!(known, unknown, "identical status and body");
    assert_eq!(known, garbage);
    // only the real account gets mail
    e.wait_for_mails(1).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mails = e.mails();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].0, "alice@example.org");
}

#[tokio::test]
async fn a_reset_ends_a_lockout_and_a_stale_address_cannot_be_used() {
    let e = Env::with_mail().await;
    e.user("alice").await;

    // lock the account with repeated bad passwords (default: 10 failures)
    for _ in 0..10 {
        e.login("alice", "wrong wrong wrong").await;
    }
    assert!(e.login("alice", PASSWORD).await.is_empty(), "locked");
    request(&e, "alice@example.org").await;
    let first = token_in(&e.wait_for_mails(1).await[0].1);
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": first, "new_password": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !e.login("alice", NEW_PASSWORD).await.is_empty(),
        "lockout cleared by the reset"
    );

    // a token for an address that was since changed is refused
    request(&e, "alice@example.org").await;
    let stale = token_in(&e.wait_for_mails(3).await[2].1);
    let tok = e.login("alice", NEW_PASSWORD).await;
    let r =
        e.c.patch(e.url("/api/v1/user"))
            .bearer_auth(&tok)
            .json(&json!({"email": "moved@example.org"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": stale, "new_password": "yet another passphrase"}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn disabled_accounts_get_no_reset_mail_and_a_mail_flood_is_capped() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    e.user("bob").await;
    // disable bob
    let users: serde_json::Value =
        e.c.get(e.url("/api/v1/admin/users"))
            .bearer_auth(&e.server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let bob_id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "bob")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    e.c.patch(e.url(&format!("/api/v1/admin/users/{bob_id}")))
        .bearer_auth(&e.server.admin_token)
        .json(&json!({"is_active": false}))
        .send()
        .await
        .unwrap();
    request(&e, "bob@example.org").await;

    // 8 requests for alice (spaced by the loop itself): only 5 mails per hour go out
    for _ in 0..8 {
        assert_eq!(
            request(&e, "alice@example.org").await,
            StatusCode::ACCEPTED,
            "the caller always sees 202"
        );
    }
    e.wait_for_mails(5).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mails = e.mails();
    assert_eq!(
        mails
            .iter()
            .filter(|(to, _)| to == "alice@example.org")
            .count(),
        5,
        "capped per account"
    );
    assert_eq!(
        mails
            .iter()
            .filter(|(to, _)| to == "bob@example.org")
            .count(),
        0,
        "disabled: nothing"
    );
}
