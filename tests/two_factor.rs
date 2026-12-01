//! Two-factor authentication (TOTP + recovery codes), end to end.
mod common;

use common::TestServer;
use common::mail_env::{Env, PASSWORD, token_in};
use data_encoding::BASE32_NOPAD;
use girust::auth::totp::{hotp, step_at};
use jiff::Timestamp;
use reqwest::StatusCode;
use serde_json::{Value, json};

/// The app code for `step_offset` steps from now (the server accepts -1..=+1).
fn code(secret: &str, step_offset: i64) -> String {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    let step = step_at(Timestamp::now().as_second()) + step_offset;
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

// ---------------------------------------------------------------------------------------------
// the stored secret is encrypted

fn db(e: &Env) -> rusqlite::Connection {
    rusqlite::Connection::open(e.server.temp_dir.path().join("girust.db")).unwrap()
}

fn stored_secret(e: &Env, username: &str) -> String {
    db(e)
        .query_row(
            "SELECT t.secret FROM totp_credentials t
             JOIN user_accounts u ON u.id = t.user_id WHERE u.username = ?1",
            [username],
            |r| r.get(0),
        )
        .unwrap()
}

fn set_stored_secret(e: &Env, username: &str, value: &str) {
    db(e)
        .execute(
            "UPDATE totp_credentials SET secret = ?2
             WHERE user_id = (SELECT id FROM user_accounts WHERE username = ?1)",
            [username, value],
        )
        .unwrap();
}

#[tokio::test]
async fn the_secret_is_stored_sealed_and_only_the_server_key_opens_it() {
    let e = Env::with_mail().await;
    let (secret, _, _) = e.enrol("alice").await;

    let stored = stored_secret(&e, "alice");
    assert!(stored.starts_with("v1:"), "{stored}");
    assert!(
        !stored.contains(&secret),
        "the base32 secret must not appear in the database"
    );
    // a key file was created, owner-only
    let key = e.server.temp_dir.path().join("secret.key");
    assert!(key.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // and logins still work through the sealed form
    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&code(&secret, 0)))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_secret_stored_in_the_clear_is_accepted_once_and_sealed() {
    let e = Env::with_mail().await;
    let (secret, _, _) = e.enrol("alice").await;
    set_stored_secret(&e, "alice", &secret); // as written before sealing existed
    assert_eq!(stored_secret(&e, "alice"), secret);

    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&code(&secret, 0)))
            .await
            .0,
        StatusCode::OK
    );
    let now = stored_secret(&e, "alice");
    assert!(
        now.starts_with("v1:") && !now.contains(&secret),
        "upgraded in place: {now}"
    );
    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&code(&secret, 1)))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_unreadable_secret_fails_closed_and_a_sealed_secret_cannot_be_moved_to_another_user() {
    let e = Env::with_mail().await;
    let (a_secret, _, _) = e.enrol("alice").await;
    let (b_secret, _, _) = e.enrol("bob").await;

    // alice's sealed secret copied into bob's row: bob must not be able to open it (the user id is
    // part of what is authenticated), so even alice's valid code does not get bob in
    set_stored_secret(&e, "bob", &stored_secret(&e, "alice"));
    let (st, body) = e
        .login_otp("bob", PASSWORD, Some(&code(&a_secret, 0)))
        .await;
    assert_ne!(st, StatusCode::OK, "{body}");
    assert!(body["data"]["token"].is_null());
    let (st, body) = e
        .login_otp("bob", PASSWORD, Some(&code(&b_secret, 0)))
        .await;
    assert_ne!(st, StatusCode::OK, "{body}");

    // a damaged value: refused, no token
    set_stored_secret(
        &e,
        "alice",
        "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    );
    let (st, body) = e
        .login_otp("alice", PASSWORD, Some(&code(&a_secret, 0)))
        .await;
    assert_ne!(st, StatusCode::OK, "{body}");
    assert!(body["data"]["token"].is_null());

    // an administrator can recover the account
    let users: Value =
        e.c.get(e.url("/api/v1/admin/users"))
            .bearer_auth(&e.server.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let id = users["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["username"] == "alice")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    e.c.patch(e.url(&format!("/api/v1/admin/users/{id}")))
        .bearer_auth(&e.server.admin_token)
        .json(&json!({"reset_two_factor": true}))
        .send()
        .await
        .unwrap();
    assert_eq!(e.login_otp("alice", PASSWORD, None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn the_key_can_come_from_the_environment_instead_of_a_file() {
    let outbox = tempfile::tempdir().unwrap();
    let server = TestServer::start_custom(
        &[("GIRUST_SECRET_KEY", &"ab".repeat(32))],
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
    assert!(stored_secret(&e, "alice").starts_with("v1:"));
    assert!(
        !e.server.temp_dir.path().join("secret.key").exists(),
        "no key file when the env key is used"
    );
    assert_eq!(
        e.login_otp("alice", PASSWORD, Some(&code(&secret, 0)))
            .await
            .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_malformed_environment_key_stops_the_server_from_starting() {
    // start-up must refuse rather than fall back to some other key
    let dir = tempfile::tempdir().unwrap();
    let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust");
    let _ = TestServer::start().await; // makes sure the binary is built
    assert!(
        std::process::Command::new(&bin)
            .args(["admin", "init", "--data-dir"])
            .arg(dir.path())
            .arg("--non-interactive")
            .output()
            .unwrap()
            .status
            .success()
    );
    let out = std::process::Command::new(&bin)
        .args(["serve", "--port", "0", "--data-dir"])
        .arg(dir.path())
        .env("GIRUST_SECRET_KEY", "not-hex")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("GIRUST_SECRET_KEY"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ---------------------------------------------------------------------------------------------
// API tokens and SSH keys

const KEY_PUB: &str = include_str!("fixtures/ssh/ed.pub");
const KEY2_PUB: &str = include_str!("fixtures/ssh/ec.pub");

impl Env {
    async fn principal_id(&self, tok: &str) -> String {
        self.me(tok).await["principal_id"]
            .as_str()
            .unwrap()
            .to_string()
    }
    /// A plain API token (not a login session), minted by the admin for the user.
    async fn api_token(&self, principal_id: &str) -> String {
        let (st, body) = self
            .post_as(
                &self.server.admin_token,
                &format!("/api/v1/admin/principals/{principal_id}/tokens"),
                json!({"description": "ci"}),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{body}");
        body["data"]["token"].as_str().unwrap().to_string()
    }
    async fn post_as(&self, tok: &str, path: &str, body: Value) -> (StatusCode, Value) {
        self.post(Some(tok), path, body).await
    }
    async fn send(
        &self,
        m: reqwest::Method,
        tok: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut r = self.c.request(m, self.url(path)).bearer_auth(tok);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let r = r.send().await.unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }
    /// Turns two-factor on with a session token. Returns (secret, response body).
    async fn turn_on(&self, tok: &str, keep: Option<bool>) -> (String, Value) {
        let (st, setup) = self
            .post(
                Some(tok),
                "/api/v1/user/2fa/setup",
                json!({"password": PASSWORD}),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{setup}");
        let secret = setup["data"]["secret"].as_str().unwrap().to_string();
        let mut body = json!({"code": code(&secret, -1)});
        if let Some(k) = keep {
            body["keep_existing_credentials"] = json!(k);
        }
        let (st, en) = self.post(Some(tok), "/api/v1/user/2fa/enable", body).await;
        assert_eq!(st, StatusCode::OK, "{en}");
        (secret, en)
    }
}

fn session_required(st: StatusCode, body: &Value) -> bool {
    st == StatusCode::FORBIDDEN && body["code"] == "session_required"
}

#[tokio::test]
async fn while_two_factor_is_on_an_api_token_cannot_register_keys_or_change_the_email_or_password()
{
    let e = Env::with_mail().await;
    let (_secret, _, session) = e.enrol("alice").await;
    let pat = e.api_token(&e.principal_id(&session).await).await;

    // a repository to hang a deploy key on (made with the session)
    let (st, repo) = e
        .send(
            reqwest::Method::POST,
            &session,
            "/api/v1/repos",
            Some(json!({"name": "r"})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let repo_id = repo["data"]["id"].as_str().unwrap().to_string();

    // the API token is refused for everything that grants access...
    let (st, b) = e
        .send(
            reqwest::Method::POST,
            &pat,
            "/api/v1/user/keys",
            Some(json!({"key": KEY_PUB})),
        )
        .await;
    assert!(session_required(st, &b), "{st} {b}");
    let (st, b) = e
        .send(
            reqwest::Method::POST,
            &pat,
            &format!("/api/v1/repos/{repo_id}/keys"),
            Some(json!({"key": KEY_PUB})),
        )
        .await;
    assert!(session_required(st, &b), "{st} {b}");
    let (st, b) = e
        .send(
            reqwest::Method::PATCH,
            &pat,
            "/api/v1/user",
            Some(json!({"email": "evil@example.org"})),
        )
        .await;
    assert!(session_required(st, &b), "{st} {b}");
    let (st, b) = e
        .send(
            reqwest::Method::PUT,
            &pat,
            "/api/v1/user/password",
            Some(json!({"current_password": PASSWORD, "new_password": "something else entirely"})),
        )
        .await;
    assert!(session_required(st, &b), "{st} {b}");
    assert_eq!(
        e.me(&session).await["email"],
        "alice@example.org",
        "the email did not change"
    );

    // ...but is otherwise an ordinary token: reading, other changes and normal work are untouched
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user/keys", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        e.send(
            reqwest::Method::PATCH,
            &pat,
            "/api/v1/user",
            Some(json!({"display_name": "Alice"}))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        e.send(
            reqwest::Method::POST,
            &pat,
            "/api/v1/repos",
            Some(json!({"name": "from-token"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // the signed-in session (which passed the second factor) may do all of it
    let (st, key) = e
        .send(
            reqwest::Method::POST,
            &session,
            "/api/v1/user/keys",
            Some(json!({"key": KEY_PUB})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{key}");
    let key_id = key["data"]["id"].as_str().unwrap();
    let (st, _) = e
        .send(
            reqwest::Method::POST,
            &session,
            &format!("/api/v1/repos/{repo_id}/keys"),
            Some(json!({"key": KEY2_PUB})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    // and the token cannot remove a key either (that would let it swap one for another)
    let (st, b) = e
        .send(
            reqwest::Method::DELETE,
            &pat,
            &format!("/api/v1/user/keys/{key_id}"),
            None,
        )
        .await;
    assert!(session_required(st, &b), "{st} {b}");
    assert_eq!(
        e.send(
            reqwest::Method::PATCH,
            &session,
            "/api/v1/user",
            Some(json!({"email": "alice2@example.org"}))
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn without_two_factor_nothing_changes_for_api_tokens() {
    let e = Env::with_mail().await;
    let session = e.user("bob").await;
    let pat = e.api_token(&e.principal_id(&session).await).await;
    let (st, b) = e
        .send(
            reqwest::Method::POST,
            &pat,
            "/api/v1/user/keys",
            Some(json!({"key": KEY_PUB})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    assert_eq!(
        e.send(
            reqwest::Method::PATCH,
            &pat,
            "/api/v1/user",
            Some(json!({"email": "bob2@example.org"}))
        )
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn switching_two_factor_on_revokes_what_was_issued_without_it() {
    let e = Env::with_mail().await;
    let s1 = e.user("alice").await;
    let s2 = e.login("alice", PASSWORD).await; // another device
    let pat = e.api_token(&e.principal_id(&s1).await).await;
    let (st, _) = e
        .send(
            reqwest::Method::POST,
            &s1,
            "/api/v1/user/keys",
            Some(json!({"key": KEY_PUB})),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK
    );

    let (_, en) = e.turn_on(&s1, None).await; // default: revoke
    assert_eq!(
        en["data"]["revoked"],
        json!({"sessions": 1, "api_tokens": 1, "ssh_keys": 1}),
        "{en}"
    );
    assert_eq!(en["data"]["kept_existing_credentials"], false);

    assert_eq!(
        e.send(reqwest::Method::GET, &s2, "/api/v1/user", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "other session ended"
    );
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED,
        "old API token revoked"
    );
    let (st, keys) = e
        .send(reqwest::Method::GET, &s1, "/api/v1/user/keys", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(keys["data"].as_array().unwrap().is_empty(), "{keys}");
    assert_eq!(
        e.send(reqwest::Method::GET, &s1, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK,
        "the session that turned it on stays"
    );
}

#[tokio::test]
async fn the_user_can_choose_to_keep_tokens_and_keys_but_other_sessions_always_end() {
    let e = Env::with_mail().await;
    let s1 = e.user("alice").await;
    let s2 = e.login("alice", PASSWORD).await;
    let pat = e.api_token(&e.principal_id(&s1).await).await;
    e.send(
        reqwest::Method::POST,
        &s1,
        "/api/v1/user/keys",
        Some(json!({"key": KEY_PUB})),
    )
    .await;

    let (_, en) = e.turn_on(&s1, Some(true)).await;
    assert_eq!(
        en["data"]["revoked"],
        json!({"sessions": 1, "api_tokens": 0, "ssh_keys": 0}),
        "{en}"
    );
    assert_eq!(en["data"]["kept_existing_credentials"], true);
    assert_eq!(
        e.send(reqwest::Method::GET, &s2, "/api/v1/user", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK,
        "kept on request"
    );
    let (_, keys) = e
        .send(reqwest::Method::GET, &s1, "/api/v1/user/keys", None)
        .await;
    assert_eq!(keys["data"].as_array().unwrap().len(), 1);
    // kept tokens are still barred from managing credentials
    let (st, b) = e
        .send(
            reqwest::Method::POST,
            &pat,
            "/api/v1/user/keys",
            Some(json!({"key": KEY2_PUB})),
        )
        .await;
    assert!(session_required(st, &b));
}

// ---------------------------------------------------------------------------------------------
// HTTP-level two-factor: API tokens must be unlocked with a code

impl Env {
    async fn set_policy(&self, session: &str, on: bool, code: &str) -> (StatusCode, Value) {
        self.send(
            reqwest::Method::PUT,
            session,
            "/api/v1/user/2fa/token-policy",
            Some(json!({"password": PASSWORD, "code": code, "require_otp_for_tokens": on})),
        )
        .await
    }

    async fn unlock(&self, token: &str, code: &str) -> (StatusCode, Value) {
        self.post(
            Some(token),
            "/api/v1/auth/token/unlock",
            json!({"code": code}),
        )
        .await
    }
}

fn git_ls_remote(e: &Env, token: &str, repo: &str) -> std::process::Output {
    let host = e.server.base_url.trim_start_matches("http://");
    std::process::Command::new("git")
        .args([
            "ls-remote",
            &format!("http://x-token:{token}@{host}/git/alice/{repo}"),
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .unwrap()
}

/// Pushes one commit to alice/r with the given token (a repository has no files before that).
fn seed_push(e: &Env, token: &str) {
    let dir = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let o = std::process::Command::new("git")
            .current_dir(dir.path())
            .args(args)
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
    };
    run(&["init", "-q", "-b", "main"]);
    std::fs::write(dir.path().join("README.md"), "hello\n").unwrap();
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "init"]);
    let host = e.server.base_url.trim_start_matches("http://");
    run(&[
        "push",
        "-q",
        &format!("http://x-token:{token}@{host}/git/alice/r"),
        "main",
    ]);
}

fn locked(st: StatusCode, b: &Value) -> bool {
    st == StatusCode::FORBIDDEN && b["code"] == "token_locked"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protected_token_is_refused_everywhere_over_http_until_it_is_unlocked() {
    let e = Env::with_mail().await;
    let (secret, recovery, session) = e.enrol("alice").await;
    // "r" is private, so git has to present the token (git only sends credentials after a 401,
    // so a public repository would be read anonymously and prove nothing); "pub" is public, to
    // show that a locked token is refused by the content API even there
    e.send(
        reqwest::Method::POST,
        &session,
        "/api/v1/repos",
        Some(json!({"name": "r", "public": false})),
    )
    .await;
    let (_, repo) = e
        .send(
            reqwest::Method::POST,
            &session,
            "/api/v1/repos",
            Some(json!({"name": "pub", "public": true})),
        )
        .await;
    let repo_id = repo["data"]["id"].as_str().unwrap().to_string();
    seed_push(&e, &session);
    let pat = e.api_token(&e.principal_id(&session).await).await;
    let other = e.api_token(&e.principal_id(&session).await).await;

    // before the policy is on, the token works as before
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK
    );
    assert!(git_ls_remote(&e, &pat, "r").status.success());

    // switching it on needs a session, the password and a code
    let (st, b) = e.set_policy(&pat, true, &code(&secret, 0)).await;
    assert!(
        session_required(st, &b),
        "a token cannot change the policy: {st} {b}"
    );
    assert_eq!(
        e.set_policy(&session, true, "000000").await.0,
        StatusCode::FORBIDDEN,
        "wrong code"
    );
    let (st, b) = e.send(reqwest::Method::PUT, &session, "/api/v1/user/2fa/token-policy", Some(json!({"password": "nope nope nope", "code": code(&secret, 0), "require_otp_for_tokens": true}))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    let (st, b) = e.set_policy(&session, true, &code(&secret, 0)).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["data"]["unlock_window_minutes"], 720);

    // now the token is locked on REST, git over HTTP (a real client), LFS and the content API,
    // even for a public repository
    let (st, b) = e
        .send(reqwest::Method::GET, &pat, "/api/v1/user", None)
        .await;
    assert!(locked(st, &b), "{st} {b}");
    assert!(
        b["error"]
            .as_str()
            .unwrap()
            .contains("/api/v1/auth/token/unlock")
    );
    let (st, b) = e
        .send(reqwest::Method::GET, &pat, "/api/v1/repos", None)
        .await;
    assert!(locked(st, &b));
    let (st, b) = e
        .send(
            reqwest::Method::GET,
            &pat,
            &format!("/api/v1/repos/{repo_id}/readme"),
            None,
        )
        .await;
    assert!(locked(st, &b), "content API: {st} {b}");
    let out = git_ls_remote(&e, &pat, "r");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("403"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let host = e.server.base_url.trim_start_matches("http://");
    let lfs =
        e.c.post(format!(
            "http://{host}/git/alice/r.git/info/lfs/objects/batch"
        ))
        .basic_auth("x-token", Some(&pat))
        .header("Content-Type", "application/vnd.git-lfs+json")
        .body(r#"{"operation":"download","objects":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(lfs.status(), StatusCode::FORBIDDEN, "LFS");

    // the session that passed the second factor is not affected, nor is anonymous access
    assert_eq!(
        e.send(reqwest::Method::GET, &session, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK
    );
    assert_ne!(
        e.c.get(e.url(&format!("/api/v1/repos/{repo_id}/readme")))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN,
        "anonymous access to a public repository is unaffected"
    );

    // unlocking: wrong code first (the token stays locked), then a recovery code
    let (st, _) = e.unlock(&pat, "000000").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(locked_status(&e, &pat).await);
    let (st, b) = e.unlock(&pat, &recovery[0]).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert!(b["data"]["unlocked_until"].is_string());
    assert_eq!(
        e.send(reqwest::Method::GET, &pat, "/api/v1/user", None)
            .await
            .0,
        StatusCode::OK
    );
    assert!(
        git_ls_remote(&e, &pat, "r").status.success(),
        "git works once unlocked"
    );
    // unlocking is per token
    assert!(
        locked_status(&e, &other).await,
        "another token stays locked"
    );
    // a spent recovery code cannot unlock a second token
    assert_eq!(
        e.unlock(&other, &recovery[0]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(e.unlock(&other, &code(&secret, 1)).await.0, StatusCode::OK);

    // no unlocking of things that do not need it
    assert_eq!(
        e.unlock(&session, &recovery[1]).await.0,
        StatusCode::CONFLICT,
        "a session needs no unlock"
    );
    assert_eq!(
        e.post(
            Some(&e.server.admin_token),
            "/api/v1/auth/token/unlock",
            json!({"code": "123456"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED,
        "the bootstrap admin token has no second factor and is refused here"
    );
    assert_eq!(
        e.post(None, "/api/v1/auth/token/unlock", json!({"code": "123456"}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

async fn locked_status(e: &Env, tok: &str) -> bool {
    let (st, b) = e
        .send(reqwest::Method::GET, tok, "/api/v1/user", None)
        .await;
    locked(st, &b)
}

#[tokio::test]
async fn the_unlock_expires_and_switching_the_policy_off_lifts_the_gate() {
    let e = Env::with_mail().await;
    let (secret, recovery, session) = e.enrol("alice").await;
    let pat = e.api_token(&e.principal_id(&session).await).await;
    assert_eq!(
        e.set_policy(&session, true, &code(&secret, 0)).await.0,
        StatusCode::OK
    );
    assert_eq!(e.unlock(&pat, &recovery[0]).await.0, StatusCode::OK);
    assert!(!locked_status(&e, &pat).await);

    // the window passes (the stored time is moved into the past)
    db(&e)
        .execute(
            "UPDATE token_unlocks SET verified_until = '2000-01-01T00:00:00Z'",
            [],
        )
        .unwrap();
    assert!(
        locked_status(&e, &pat).await,
        "an expired unlock no longer counts"
    );
    assert_eq!(
        e.unlock(&pat, &recovery[1]).await.0,
        StatusCode::OK,
        "and it can be done again"
    );
    assert!(!locked_status(&e, &pat).await);

    // policy off: no unlock needed any more, and unlocking says it is not on
    assert_eq!(
        e.set_policy(&session, false, &recovery[2]).await.0,
        StatusCode::OK
    );
    db(&e).execute("DELETE FROM token_unlocks", []).unwrap();
    assert!(!locked_status(&e, &pat).await);
    assert_eq!(e.unlock(&pat, &recovery[3]).await.0, StatusCode::CONFLICT);
}

#[tokio::test]
async fn disabling_two_factor_or_never_having_it_means_no_gate() {
    let e = Env::with_mail().await;
    // a user without two-factor is never gated, whatever else is going on
    let bob = e.user("bob").await;
    let bob_pat = e.api_token(&e.principal_id(&bob).await).await;
    assert!(!locked_status(&e, &bob_pat).await);
    assert_eq!(
        e.set_policy(&bob, true, "123456").await.0,
        StatusCode::CONFLICT,
        "no two-factor to protect tokens with"
    );

    // the policy goes away with two-factor itself
    let (secret, recovery, session) = e.enrol("alice").await;
    let pat = e.api_token(&e.principal_id(&session).await).await;
    assert_eq!(
        e.set_policy(&session, true, &code(&secret, 0)).await.0,
        StatusCode::OK
    );
    assert!(locked_status(&e, &pat).await);
    let (st, _) = e
        .send(
            reqwest::Method::POST,
            &session,
            "/api/v1/user/2fa/disable",
            Some(json!({"password": PASSWORD, "code": recovery[0]})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert!(!locked_status(&e, &pat).await);
    // an administrator can also lift it by resetting two-factor
}

#[tokio::test]
async fn wrong_unlock_codes_count_towards_the_account_lockout() {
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
    let (secret, recovery, session) = e.enrol("alice").await;
    let pat = e.api_token(&e.principal_id(&session).await).await;
    assert_eq!(
        e.set_policy(&session, true, &code(&secret, 0)).await.0,
        StatusCode::OK
    );
    for _ in 0..10 {
        e.unlock(&pat, "000000").await;
    }
    // locked out: the right code is refused too, and the token stays locked
    let (st, b) = e.unlock(&pat, &recovery[0]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{b}");
    assert!(locked_status(&e, &pat).await);
}
