//! Two-factor authentication (TOTP + recovery codes), end to end.
mod common;

use common::TestServer;
use common::mail_env::{Env, PASSWORD, token_in};
use data_encoding::BASE32_NOPAD;
use girust::auth::totp::{hotp, step_at};
use reqwest::StatusCode;
use serde_json::{Value, json};

/// The app code for `step_offset` steps from now (the server accepts -1..=+1).
fn code(secret: &str, step_offset: i64) -> String {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    let step = step_at(chrono::Utc::now().timestamp()) + step_offset;
    format!("{:06}", hotp(&key, step as u64, 6))
}

impl Env {
    async fn login_otp(&self, name: &str, pw: &str, otp: Option<&str>) -> (StatusCode, Value) {
        let mut body = json!({"login": name, "password": pw});
        if let Some(o) = otp {
            body["otp"] = json!(o);
        }
        self.post(None, "/api/v1/auth/login", body).await
    }
    /// Enrols alice and returns (secret, recovery codes, a session token for her).
    /// The enabling code is from the previous step, leaving the current and next steps for logins.
    async fn enrol(&self, name: &str) -> (String, Vec<String>, String) {
        let tok = self.user(name).await;
        let (st, setup) = self
            .post(
                Some(&tok),
                "/api/v1/user/2fa/setup",
                json!({"password": PASSWORD}),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{setup}");
        let secret = setup["data"]["secret"].as_str().unwrap().to_string();
        let (st, en) = self
            .post(
                Some(&tok),
                "/api/v1/user/2fa/enable",
                json!({"code": code(&secret, -1)}),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{en}");
        let codes = en["data"]["recovery_codes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap().to_string())
            .collect();
        (secret, codes, tok)
    }
}

#[tokio::test]
async fn enrolment_requires_the_password_and_a_working_app() {
    let e = Env::with_mail().await;
    let tok = e.user("alice").await;

    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/setup",
            json!({"password": "wrong wrong wrong"}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = e
        .post(
            None,
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // enabling with nothing pending
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/enable",
            json!({"code": "123456"}),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    let (st, setup) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let secret = setup["data"]["secret"].as_str().unwrap();
    assert!(
        setup["data"]["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/girust:alice?secret=")
    );
    let status =
        e.c.get(e.url("/api/v1/user/2fa"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
    assert_eq!(
        (&status["data"]["enabled"], &status["data"]["setup_pending"]),
        (&json!(false), &json!(true))
    );

    // pending enrolment changes nothing about logging in
    assert_eq!(e.login_otp("alice", PASSWORD, None).await.0, StatusCode::OK);
    // a wrong code does not enable it
    let wrong = if code(secret, 0) == "000000" {
        "111111"
    } else {
        "000000"
    };
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/enable",
            json!({"code": wrong}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(e.login_otp("alice", PASSWORD, None).await.0, StatusCode::OK);

    let (st, en) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/enable",
            json!({"code": code(secret, -1)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{en}");
    assert_eq!(en["data"]["recovery_codes"].as_array().unwrap().len(), 10);
    let status =
        e.c.get(e.url("/api/v1/user/2fa"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
    assert_eq!(
        (
            &status["data"]["enabled"],
            &status["data"]["recovery_codes_remaining"]
        ),
        (&json!(true), &json!(10))
    );

    // already on: no new setup without disabling first
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn password_login_needs_a_fresh_code_once_two_factor_is_on() {
    let e = Env::with_mail().await;
    let (secret, _codes, old_session) = e.enrol("alice").await;

    // right password, no code: told a code is needed, and gets no token
    let (st, body) = e.login_otp("alice", PASSWORD, None).await;
    assert_eq!(
        (st, &body["code"]),
        (StatusCode::UNAUTHORIZED, &json!("two_factor_required")),
        "{body}"
    );
    assert!(body["data"].is_null());
    // wrong password: no hint that a second factor exists
    let (st, body) = e
        .login_otp("alice", "wrong wrong wrong", Some(&code(&secret, 0)))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(body["code"].is_null(), "{body}");
    // wrong code
    let (st, body) = e.login_otp("alice", PASSWORD, Some("000000")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(body["code"].is_null());

    // right code works; the same code cannot be used again (replay), the next step's can
    let now_code = code(&secret, 0);
    let (st, body) = e.login_otp("alice", PASSWORD, Some(&now_code)).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body["data"]["token"].as_str().is_some());
    let (st, _) = e.login_otp("alice", PASSWORD, Some(&now_code)).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "a used code must not work twice"
    );
    let (st, _) = e
        .login_otp("alice", PASSWORD, Some(&code(&secret, -1)))
        .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "an older step is refused once a newer one was used"
    );
    let (st, _) = e
        .login_otp("alice", PASSWORD, Some(&code(&secret, 1)))
        .await;
    assert_eq!(st, StatusCode::OK);

    // scope of the feature: a session or API token from before is a separate credential
    let r =
        e.c.get(e.url("/api/v1/user"))
            .bearer_auth(&old_session)
            .send()
            .await
            .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "existing tokens are not gated (documented)"
    );
}

#[tokio::test]
async fn wrong_codes_count_towards_the_account_lockout() {
    // the per-address budget is raised so that the account lockout is what is being tested
    let outbox = tempfile::tempdir().unwrap();
    let server = TestServer::start_custom(
        &[
            ("GIRUST_LOGIN_FAILURES_PER_WINDOW", "1000"),
            ("GIRUST_LOGIN_ATTEMPTS_PER_MINUTE", "1000"),
        ],
        &[
            "--mail-outbox-dir",
            outbox.path().join("o").to_str().unwrap(),
        ],
    )
    .await;
    let e = Env {
        server,
        c: reqwest::Client::new(),
        outbox,
    };
    let (secret, _, _) = e.enrol("alice").await;
    for _ in 0..10 {
        e.login_otp("alice", PASSWORD, Some("000000")).await;
    }
    // locked: even the right password and a right code are refused
    let (st, body) = e
        .login_otp("alice", PASSWORD, Some(&code(&secret, 0)))
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert!(body["data"]["token"].is_null());
}

#[tokio::test]
async fn recovery_codes_work_once_in_any_formatting_and_can_be_regenerated() {
    let e = Env::with_mail().await;
    let (secret, codes, tok) = e.enrol("alice").await;

    let (st, _) = e.login_otp("alice", PASSWORD, Some(&codes[0])).await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = e.login_otp("alice", PASSWORD, Some(&codes[0])).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "spent");
    // typed without dashes and in capitals
    let sloppy = codes[1].replace('-', "").to_uppercase();
    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&sloppy)).await.0,
        StatusCode::OK
    );
    let status =
        e.c.get(e.url("/api/v1/user/2fa"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
    assert_eq!(status["data"]["recovery_codes_remaining"], 8);

    // regenerating needs the password and a code, and kills the old set
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/recovery-codes",
            json!({"password": PASSWORD, "code": "000000"}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/recovery-codes",
            json!({"password": "wrong wrong wrong", "code": code(&secret, 0)}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, fresh) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/recovery-codes",
            json!({"password": PASSWORD, "code": code(&secret, 0)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{fresh}");
    let fresh: Vec<String> = fresh["data"]["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().into())
        .collect();
    assert_eq!(fresh.len(), 10);
    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&codes[2])).await.0,
        StatusCode::UNAUTHORIZED,
        "old set is dead"
    );
    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&fresh[0])).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn disabling_needs_password_and_code_and_a_reset_does_not_bypass_it() {
    let e = Env::with_mail().await;
    let (secret, codes, tok) = e.enrol("alice").await;

    // a password reset must not be a way round the second factor
    e.post(
        None,
        "/api/v1/auth/password-reset/request",
        json!({"email": "alice@example.org"}),
    )
    .await;
    let token = token_in(&e.wait_for_mails(1).await[0].1);
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": token, "new_password": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = e.login_otp("alice", "a brand new passphrase", None).await;
    assert_eq!(
        (st, &body["code"]),
        (StatusCode::UNAUTHORIZED, &json!("two_factor_required")),
        "still required after a reset"
    );
    let _ = tok;
    let tok = e
        .login_otp("alice", "a brand new passphrase", Some(&codes[0]))
        .await
        .1["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();

    // disabling: wrong password, wrong code, then the right ones
    let pw = "a brand new passphrase";
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/disable",
            json!({"password": "nope nope nope", "code": code(&secret, 0)}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/disable",
            json!({"password": pw, "code": "000000"}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/disable",
            json!({"password": pw, "code": codes[1]}),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    assert_eq!(
        e.login_otp("alice", pw, None).await.0,
        StatusCode::OK,
        "no code needed any more"
    );
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/disable",
            json!({"password": pw, "code": "123456"}),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "nothing to disable");
    // and it can be set up again from scratch
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/setup",
            json!({"password": pw}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn an_admin_can_reset_a_users_two_factor_and_it_is_audited() {
    let e = Env::with_mail().await;
    let (_secret, _codes, _tok) = e.enrol("alice").await;
    assert_eq!(
        e.login_otp("alice", PASSWORD, None).await.0,
        StatusCode::UNAUTHORIZED
    );

    let users: Value =
        e.c.get(e.url("/api/v1/admin/users"))
            .bearer_auth(&e.server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let id = users["data"][0]["id"].as_str().unwrap().to_string();
    let r =
        e.c.patch(e.url(&format!("/api/v1/admin/users/{id}")))
            .bearer_auth(&e.server.admin_token)
            .json(&json!({"reset_two_factor": true}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(e.login_otp("alice", PASSWORD, None).await.0, StatusCode::OK);

    // a user cannot switch it off for themselves through the profile endpoint: re-enrol, try, and
    // check that a code is still demanded
    let tok = e.login_otp("alice", PASSWORD, None).await.1["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, setup) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    let secret = setup["data"]["secret"].as_str().unwrap().to_string();
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/2fa/enable",
            json!({"code": code(&secret, -1)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let r =
        e.c.patch(e.url("/api/v1/user"))
            .bearer_auth(&tok)
            .json(&json!({"reset_two_factor": true}))
            .send()
            .await
            .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::OK,
        "unknown profile fields are ignored"
    );
    let (st, body) = e.login_otp("alice", PASSWORD, None).await;
    assert_eq!(
        (st, &body["code"]),
        (StatusCode::UNAUTHORIZED, &json!("two_factor_required")),
        "still on"
    );
    let audit: Value =
        e.c.get(e.url("/api/v1/admin/audit?actor=bootstrap-token"))
            .bearer_auth(&e.server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    assert!(
        audit["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["method"] == "PATCH" && a["path"].as_str().unwrap().ends_with(&id)),
        "{audit}"
    );
}
