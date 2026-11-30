//! Email verification, end to end against a real server writing mail to an outbox directory.
mod common;

use common::TestServer;
use common::mail_env::{Env, token_in};
use reqwest::{Client, StatusCode};
use serde_json::json;

#[tokio::test]
async fn without_a_mail_setup_the_request_says_so_instead_of_pretending() {
    let server = TestServer::start().await;
    let e = Env {
        server,
        c: Client::new(),
        outbox: tempfile::tempdir().unwrap(),
    };
    let tok = e.user("alice").await;
    let (st, body) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED, "{body}");
}

#[tokio::test]
async fn the_whole_verification_flow() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;
    assert_eq!(e.me(&tok).await["email_verified"], false);

    // asking requires a login
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mails = e.mails();
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].0, "alice@example.org");
    let token = token_in(&mails[0].1);
    assert!(token.len() >= 40, "256 bits of randomness, got {token:?}");

    // wrong token: refused, and the right one still works afterwards
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/verify-email",
            json!({"token": "nonsense"}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(e.me(&tok).await["email_verified"], false);

    // the token works without being logged in (the link is opened from the mailbox)
    let (st, body) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": token}))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(e.me(&tok).await["email_verified"], true);

    // single use
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": token}))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // already verified: no second mail
    let (st, body) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(
        (st, &body["data"]["already_verified"]),
        (StatusCode::OK, &json!(true))
    );
    assert_eq!(e.mails().len(), 1);
}

#[tokio::test]
async fn a_token_is_bound_to_the_address_it_was_sent_to() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;
    e.post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    let old = token_in(&e.mails()[0].1);

    // the address changes before the mail is acted on
    let r =
        e.c.patch(e.url("/api/v1/user"))
            .bearer_auth(&tok)
            .json(&json!({"email": "new@example.org"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": old}))
        .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "a token for the old address must not verify the new one"
    );
    assert_eq!(e.me(&tok).await["email_verified"], false);

    // verifying the new address works, and changing it again undoes it
    e.post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    let mails = e.mails();
    assert_eq!(mails[1].0, "new@example.org");
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/verify-email",
            json!({"token": token_in(&mails[1].1)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(e.me(&tok).await["email_verified"], true);
    e.c.patch(e.url("/api/v1/user"))
        .bearer_auth(&tok)
        .json(&json!({"email": "third@example.org"}))
        .send()
        .await
        .unwrap();
    assert_eq!(e.me(&tok).await["email_verified"], false);
}

#[tokio::test]
async fn newer_requests_supersede_older_ones_and_flooding_is_capped() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;
    for _ in 0..2 {
        let (st, _) = e
            .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
            .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }
    let mails = e.mails();
    let (first, second) = (token_in(&mails[0].1), token_in(&mails[1].1));
    assert_ne!(first, second);
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": first}))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "superseded");
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": second}))
        .await;
    assert_eq!(st, StatusCode::OK);

    // a second user hammers the endpoint: 5 mails per hour, then 429
    let tok2 = e.user("bob").await;
    let mut codes = vec![];
    for _ in 0..7 {
        codes.push(
            e.post(Some(&tok2), "/api/v1/auth/verify-email/request", json!({}))
                .await
                .0,
        );
    }
    assert_eq!(
        codes.iter().filter(|c| **c == StatusCode::ACCEPTED).count(),
        5,
        "{codes:?}"
    );
    assert!(
        codes[5..]
            .iter()
            .all(|c| *c == StatusCode::TOO_MANY_REQUESTS),
        "{codes:?}"
    );
    assert_eq!(
        e.mails()
            .iter()
            .filter(|(to, _)| to == "bob@example.org")
            .count(),
        5
    );
}
