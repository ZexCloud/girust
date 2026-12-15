//! Confirming email addresses: off by default, optional (a link is mailed, the account works),
//! or required (a new account cannot sign in until it is confirmed; administrators are exempt).
mod common;

use common::mail_env::{Env, PASSWORD, token_in};
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn env(mode: &str) -> Env {
    Env::with_mail_args(
        &[
            "--signup",
            "open",
            "--email-verification",
            mode,
            "--public-base-url",
            "http://localhost:{PORT}",
        ],
        &[("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "1000")],
    )
    .await
}

async fn post(e: &Env, path: &str, body: Value) -> (StatusCode, Value, reqwest::header::HeaderMap) {
    let r = e.c.post(e.url(path)).json(&body).send().await.unwrap();
    let h = r.headers().clone();
    (r.status(), r.json().await.unwrap_or(Value::Null), h)
}

async fn register(e: &Env, name: &str) -> (StatusCode, Value) {
    let (st, b, _) = post(
        e,
        "/api/v1/auth/register",
        json!({"username": name, "email": format!("{name}@example.org"), "password": PASSWORD}),
    )
    .await;
    (st, b)
}

async fn login(e: &Env, who: &str, pw: &str) -> (StatusCode, Value) {
    let (st, b, _) = post(
        e,
        "/api/v1/auth/login",
        json!({"login": who, "password": pw}),
    )
    .await;
    (st, b)
}

async fn admin(e: &Env, method: reqwest::Method, path: &str, body: Value) -> (StatusCode, Value) {
    let r =
        e.c.request(method, e.url(path))
            .bearer_auth(&e.server.admin_token)
            .json(&body)
            .send()
            .await
            .unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

async fn verified(e: &Env, tok: &str) -> bool {
    e.me(tok).await["email_verified"].as_bool().unwrap()
}

#[tokio::test]
async fn off_sends_nothing_and_asks_nothing() {
    let e = Env::with_mail_args(
        &["--signup", "open"],
        &[("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "1000")],
    )
    .await;
    let (st, b) = register(&e, "alice").await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["verification_required"], false);
    assert_eq!(login(&e, "alice", PASSWORD).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        e.mails().is_empty(),
        "no mail unless asked for: {:?}",
        e.mails()
    );
    let b: Value =
        e.c.get(e.url("/api/v1/instance"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert_eq!(
        (
            b["data"]["email_verification"].clone(),
            b["data"]["mail"].clone()
        ),
        (json!("off"), json!(true))
    );
}

#[tokio::test]
async fn optional_mails_a_link_the_account_works_meanwhile_and_a_new_address_needs_confirming_again()
 {
    let e = env("optional").await;
    let (st, b) = register(&e, "alice").await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["verification_required"], false);
    let mails = e.wait_for_mails(1).await;
    assert_eq!(mails[0].0, "alice@example.org");
    let port = e.server.base_url.rsplit(':').next().unwrap();
    let token1 = token_in(&mails[0].1);
    assert!(
        mails[0].1.contains(&format!(
            "http://localhost:{port}/verify-email?token={token1}"
        )),
        "a link to the web app: {}",
        mails[0].1
    );

    // the account works unconfirmed
    let (st, l) = login(&e, "alice", PASSWORD).await;
    assert_eq!(st, StatusCode::OK);
    let tok = l["data"]["token"].as_str().unwrap().to_string();
    assert!(!verified(&e, &tok).await);

    // changing the address makes it unconfirmed again and mails the NEW address
    let r =
        e.c.patch(e.url("/api/v1/user"))
            .bearer_auth(&tok)
            .json(&json!({"email": "alice@new.example.org"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let mails = e.wait_for_mails(2).await;
    assert_eq!(mails[1].0, "alice@new.example.org");
    let token2 = token_in(&mails[1].1);
    // the link for the OLD address no longer works, the new one does, once
    assert_eq!(
        post(&e, "/api/v1/auth/verify-email", json!({"token": token1}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert!(!verified(&e, &tok).await);
    assert_eq!(
        post(
            &e,
            "/api/v1/auth/verify-email",
            json!({"token": token2.clone()})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(verified(&e, &tok).await);
    assert_eq!(
        post(&e, "/api/v1/auth/verify-email", json!({"token": token2}))
            .await
            .0,
        StatusCode::BAD_REQUEST,
        "single use"
    );
    // a different address, again unconfirmed
    let r =
        e.c.patch(e.url("/api/v1/user"))
            .bearer_auth(&tok)
            .json(&json!({"email": "alice@third.example.org"}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!verified(&e, &tok).await);
}

#[tokio::test]
async fn required_keeps_an_unconfirmed_new_account_from_signing_in_without_saying_more_than_the_password_proves()
 {
    let e = env("required").await;
    let (st, b) = register(&e, "bob").await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["verification_required"], true);
    let mails = e.wait_for_mails(1).await;

    // the right password gets a clear, coded refusal; a wrong password or unknown name the usual 401
    let (st, b) = login(&e, "bob", PASSWORD).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["code"], "email_not_verified");
    assert_eq!(
        login(&e, "bob", "not the password").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login(&e, "nobody", PASSWORD).await.0,
        StatusCode::UNAUTHORIZED
    );

    // the web form makes no session either
    let (st, b, h) = post(
        &e,
        "/api/v1/web/register",
        json!({"username": "cora", "email": "cora@example.org", "password": PASSWORD}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(
        (
            b["data"]["verification_required"].clone(),
            b["data"]["email"].clone()
        ),
        (json!(true), json!("cora@example.org"))
    );
    assert!(
        h.get_all("set-cookie").iter().next().is_none(),
        "no cookies before the address is confirmed"
    );

    // asking for another mail needs the password, and tells a stranger nothing
    assert_eq!(
        post(
            &e,
            "/api/v1/auth/verify-email/resend",
            json!({"login": "bob", "password": "wrong password"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &e,
            "/api/v1/auth/verify-email/resend",
            json!({"login": "nobody", "password": PASSWORD})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        e.mails().len(),
        2,
        "nothing was sent for the refused ones (bob's and cora's first mails)"
    );
    assert_eq!(
        post(
            &e,
            "/api/v1/auth/verify-email/resend",
            json!({"login": "bob@example.org", "password": PASSWORD})
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    let mails = e.wait_for_mails(3).await;

    // following the link lets bob in, and the used-up link cannot be used again
    let token = token_in(
        &mails
            .iter()
            .rev()
            .find(|m| m.0 == "bob@example.org")
            .unwrap()
            .1,
    );
    assert_eq!(
        post(
            &e,
            "/api/v1/auth/verify-email",
            json!({"token": token.clone()})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&e, "/api/v1/auth/verify-email", json!({"token": token}))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(login(&e, "bob", PASSWORD).await.0, StatusCode::OK);
    let (st, b, _) = post(
        &e,
        "/api/v1/auth/verify-email/resend",
        json!({"login": "bob", "password": PASSWORD}),
    )
    .await;
    assert_eq!(
        (st, b["data"]["already_verified"].clone()),
        (StatusCode::OK, json!(true))
    );
    // cora is still locked out
    assert_eq!(login(&e, "cora", PASSWORD).await.0, StatusCode::FORBIDDEN);
    let _ = mails;
}

#[tokio::test]
async fn required_never_locks_administrators_out_and_an_admin_can_vouch_for_an_address() {
    let e = env("required").await;
    // made by an administrator: unconfirmed by default, or vouched for in the same call
    let make = |name: &'static str, extra: Value| {
        let mut body =
            json!({"username": name, "email": format!("{name}@example.org"), "password": PASSWORD});
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let (st, b) = admin(
        &e,
        reqwest::Method::POST,
        "/api/v1/admin/users",
        make("boss", json!({"is_admin": true})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(b["data"]["email_verified"], false);
    assert_eq!(
        login(&e, "boss", PASSWORD).await.0,
        StatusCode::OK,
        "an unconfirmed administrator can still sign in"
    );

    let (_, b) = admin(
        &e,
        reqwest::Method::POST,
        "/api/v1/admin/users",
        make("vouched", json!({"email_verified": true})),
    )
    .await;
    assert_eq!(b["data"]["email_verified"], true);
    assert_eq!(login(&e, "vouched", PASSWORD).await.0, StatusCode::OK);

    let (_, b) = admin(
        &e,
        reqwest::Method::POST,
        "/api/v1/admin/users",
        make("plain", json!({})),
    )
    .await;
    let id = b["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(login(&e, "plain", PASSWORD).await.0, StatusCode::FORBIDDEN);
    let (st, b) = admin(
        &e,
        reqwest::Method::PATCH,
        &format!("/api/v1/admin/users/{id}"),
        json!({"email_verified": true}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["email_verified"], true);
    assert_eq!(login(&e, "plain", PASSWORD).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_number_of_mails_per_account_and_hour_is_capped() {
    let e = env("required").await;
    assert_eq!(register(&e, "dave").await.0, StatusCode::CREATED);
    e.wait_for_mails(1).await;
    let mut refused = None;
    for i in 0..8 {
        let (st, _, h) = post(
            &e,
            "/api/v1/auth/verify-email/resend",
            json!({"login": "dave", "password": PASSWORD}),
        )
        .await;
        if st == StatusCode::TOO_MANY_REQUESTS {
            assert!(h.get("retry-after").is_some());
            refused = Some(i);
            break;
        }
        assert_eq!(st, StatusCode::ACCEPTED);
    }
    assert!(
        refused.is_some_and(|i| i <= 5),
        "mail flooding is stopped: {refused:?}"
    );
}

#[tokio::test]
async fn a_password_reset_mail_links_to_the_page_for_it() {
    let e = env("optional").await;
    assert_eq!(register(&e, "erin").await.0, StatusCode::CREATED);
    e.wait_for_mails(1).await;
    let (st, _, _) = post(
        &e,
        "/api/v1/auth/password-reset/request",
        json!({"email": "erin@example.org"}),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let mails = e.wait_for_mails(2).await;
    let token = token_in(&mails[1].1);
    let port = e.server.base_url.rsplit(':').next().unwrap();
    assert!(
        mails[1].1.contains(&format!(
            "http://localhost:{port}/reset-password?token={token}"
        )),
        "{}",
        mails[1].1
    );
    let (st, b, _) = post(
        &e,
        "/api/v1/auth/password-reset",
        json!({"token": token, "new_password": "a brand new passphrase"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(
        login(&e, "erin", "a brand new passphrase").await.0,
        StatusCode::OK
    );
}

#[test]
fn the_server_will_not_start_in_a_verification_mode_it_cannot_send_mail_for() {
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_girust");
    let init = std::process::Command::new(bin)
        .args(["admin", "init", "--non-interactive", "--data-dir"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    for mode in ["optional", "required"] {
        let out = std::process::Command::new(bin)
            .args([
                "serve",
                "--port",
                "0",
                "--email-verification",
                mode,
                "--data-dir",
            ])
            .arg(dir.path())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{mode} without mail must be refused");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("needs a way to send email"), "{err}");
    }
    let out = std::process::Command::new(bin)
        .args([
            "serve",
            "--port",
            "0",
            "--email-verification",
            "sometimes",
            "--data-dir",
        ])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--email-verification"));
}

#[tokio::test]
async fn noindex_tells_crawlers_to_stay_away_and_is_off_by_default() {
    let on = Env::with_mail_args(&["--noindex"], &[]).await;
    let r = on.c.get(on.url("/robots.txt")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.text().await.unwrap(), "User-agent: *\nDisallow: /\n");
    for path in ["/", "/health", "/api/v1/instance"] {
        let r = on.c.get(on.url(path)).send().await.unwrap();
        assert_eq!(
            r.headers().get("x-robots-tag").map(|v| v.to_str().unwrap()),
            Some("noindex, nofollow"),
            "{path}"
        );
    }
    let off = Env::with_mail_args(&[], &[]).await;
    let r = off.c.get(off.url("/")).send().await.unwrap();
    assert!(r.headers().get("x-robots-tag").is_none());
    let body = off
        .c
        .get(off.url("/robots.txt"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        body.contains("Disallow: /api/") && !body.contains("Disallow: /\n"),
        "{body}"
    );
}
