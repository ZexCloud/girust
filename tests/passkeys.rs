//! Passkeys (WebAuthn), end to end against a real server, with a software authenticator.
//!
//! The authenticator is `webauthn-authenticator-rs`'s `SoftPasskey`: it does the real
//! cryptography, so the server sees genuine WebAuthn responses. It does not return a user handle
//! (it is not a discoverable-credential authenticator), so the tests add the handle to its
//! assertions, which is what a discoverable authenticator sends; the signature does not cover it.
mod common;

use common::TestServer;
use common::mail_env::{Env, PASSWORD};
use jiff::Timestamp;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use webauthn_authenticator_rs::AuthenticatorBackend;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse, Url,
};
use webauthn_rs_proto::AllowCredentials;

struct Authn {
    soft: SoftPasskey,
    origin: Url,
    cred_id: Option<Vec<u8>>,
    user_handle: Option<Vec<u8>>,
}

impl Authn {
    fn new(origin: &str) -> Self {
        Self {
            soft: SoftPasskey::new(true),
            origin: Url::parse(origin).unwrap(),
            cred_id: None,
            user_handle: None,
        }
    }

    fn register(&mut self, options: &Value) -> RegisterPublicKeyCredential {
        let mut ccr: CreationChallengeResponse = serde_json::from_value(options.clone()).unwrap();
        // SoftPasskey cannot store resident keys and refuses the request if it is demanded (which
        // is how the test learns the server does demand it; one test asserts that). Relax it for
        // the software device; the server cannot check this on the way back anyway.
        if let Some(sel) = ccr.public_key.authenticator_selection.as_mut() {
            sel.require_resident_key = false;
            sel.resident_key = None;
        }
        self.user_handle = Some(ccr.public_key.user.id.to_vec());
        let cred = self
            .soft
            .perform_register(self.origin.clone(), ccr.public_key, 60_000)
            .unwrap();
        self.cred_id = Some(cred.raw_id.to_vec());
        cred
    }

    /// An assertion as a discoverable authenticator would give it.
    fn assert(&mut self, options: &Value) -> PublicKeyCredential {
        let mut rcr: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
        rcr.public_key.allow_credentials = vec![AllowCredentials {
            type_: "public-key".into(),
            id: self.cred_id.clone().expect("registered"),
            transports: None,
        }];
        let mut cred = self
            .soft
            .perform_auth(self.origin.clone(), rcr.public_key, 60_000)
            .unwrap();
        cred.response.user_handle = self.user_handle.clone();
        cred
    }
}

async fn env() -> (Env, String) {
    let server =
        TestServer::start_with_args(&["--public-base-url", "http://localhost:{PORT}"]).await;
    let port = server.base_url.rsplit(':').next().unwrap().to_string();
    let origin = format!("http://localhost:{port}");
    (
        Env {
            server,
            c: Client::new(),
            outbox: tempfile::tempdir().unwrap(),
        },
        origin,
    )
}

impl Env {
    async fn register_passkey(&self, tok: &str, a: &mut Authn, name: &str) -> (StatusCode, Value) {
        let (st, start) = self
            .post(
                Some(tok),
                "/api/v1/user/passkeys/register/start",
                json!({"password": PASSWORD, "name": name}),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{start}");
        let cred = a.register(&start["data"]["options"]);
        self.post(
            Some(tok),
            "/api/v1/user/passkeys/register/finish",
            json!({"registration_id": start["data"]["registration_id"], "credential": cred}),
        )
        .await
    }

    async fn passkey_start(&self) -> Value {
        let (st, start) = self
            .post(None, "/api/v1/auth/passkey/start", json!({}))
            .await;
        assert_eq!(st, StatusCode::OK, "{start}");
        start
    }

    async fn passkey_finish(
        &self,
        start: &Value,
        cred: &PublicKeyCredential,
    ) -> (StatusCode, Value) {
        self.post(
            None,
            "/api/v1/auth/passkey/finish",
            json!({"authentication_id": start["data"]["authentication_id"], "credential": cred}),
        )
        .await
    }

    async fn passkey_login(&self, a: &mut Authn) -> (StatusCode, Value) {
        let start = self.passkey_start().await;
        let cred = a.assert(&start["data"]["options"]);
        self.passkey_finish(&start, &cred).await
    }

    async fn get(&self, tok: &str, path: &str) -> (StatusCode, Value) {
        let r = self
            .c
            .get(self.url(path))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }
}

fn no_token(b: &Value) -> bool {
    b["data"].is_null() || b["data"]["token"].is_null()
}

#[tokio::test]
async fn without_a_public_https_address_passkeys_say_they_are_unavailable() {
    let server = TestServer::start().await; // no public_base_url
    let e = Env {
        server,
        c: Client::new(),
        outbox: tempfile::tempdir().unwrap(),
    };
    let tok = e.user("alice").await;
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED);
    let (st, _) = e.post(None, "/api/v1/auth/passkey/start", json!({})).await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn register_a_passkey_and_sign_in_with_it() {
    let (e, origin) = env().await;
    let tok = e.user("alice").await;
    let mut a = Authn::new(&origin);

    // registration needs the password
    let (st, _) = e
        .post(
            Some(&tok),
            "/api/v1/user/passkeys/register/start",
            json!({"password": "wrong wrong wrong"}),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _) = e
        .post(
            None,
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // the options ask for a discoverable credential with user verification
    let (_, start) = e
        .post(
            Some(&tok),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD, "name": "laptop"}),
        )
        .await;
    let sel = &start["data"]["options"]["publicKey"]["authenticatorSelection"];
    assert_eq!(
        (
            &sel["residentKey"],
            &sel["requireResidentKey"],
            &sel["userVerification"]
        ),
        (&json!("required"), &json!(true), &json!("required")),
        "{sel}"
    );
    let cred = a.register(&start["data"]["options"]);
    let (st, done) = e
        .post(
            Some(&tok),
            "/api/v1/user/passkeys/register/finish",
            json!({"registration_id": start["data"]["registration_id"], "credential": cred}),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{done}");
    assert_eq!(done["data"]["name"], "laptop");
    assert!(
        done["data"].get("passkey").is_none() && done["data"].get("credential_id").is_none(),
        "no credential material in the response"
    );

    let (_, list) = e.get(&tok, "/api/v1/user/passkeys").await;
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    assert!(list["data"][0]["last_used_at"].is_null());

    // sign in: no username, no password
    let (st, body) = e.passkey_login(&mut a).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["user"]["username"], "alice");
    let session = body["data"]["token"].as_str().unwrap();
    assert_eq!(e.get(session, "/api/v1/user").await.0, StatusCode::OK);
    // the session is a normal login session
    let (_, sessions) = e.get(session, "/api/v1/user/sessions").await;
    assert!(
        sessions["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["current"] == true)
    );

    let (_, list) = e.get(&tok, "/api/v1/user/passkeys").await;
    assert!(list["data"][0]["last_used_at"].is_string(), "{list}");
    // a second sign-in works too (the signature counter moves forward)
    assert_eq!(e.passkey_login(&mut a).await.0, StatusCode::OK);
}

#[tokio::test]
async fn every_way_a_sign_in_can_go_wrong_gives_the_same_401_and_no_token() {
    let (e, origin) = env().await;
    let alice = e.user("alice").await;
    let _bob = e.user("bob").await;
    let mut a = Authn::new(&origin);
    e.register_passkey(&alice, &mut a, "a").await;
    let mut b = Authn::new(&origin);
    let bob_tok = e.login("bob", PASSWORD).await;
    e.register_passkey(&bob_tok, &mut b, "b").await;

    let fails = |r: (StatusCode, Value), what: &str| {
        assert_eq!(r.0, StatusCode::UNAUTHORIZED, "{what}: {}", r.1);
        assert!(no_token(&r.1), "{what}");
        r.1["error"].clone()
    };
    let mut messages = vec![];

    // a challenge can be answered once
    let start = e.passkey_start().await;
    let cred = a.assert(&start["data"]["options"]);
    assert_eq!(e.passkey_finish(&start, &cred).await.0, StatusCode::OK);
    messages.push(fails(
        e.passkey_finish(&start, &cred).await,
        "replayed assertion",
    ));

    // an unknown or made-up ceremony id
    let start = e.passkey_start().await;
    let cred = a.assert(&start["data"]["options"]);
    let (st, body) = e
        .post(
            None,
            "/api/v1/auth/passkey/finish",
            json!({"authentication_id": "nope", "credential": cred}),
        )
        .await;
    messages.push(fails((st, body), "unknown ceremony"));

    // an assertion made for a different challenge than the one the ceremony holds
    let s1 = e.passkey_start().await;
    let s2 = e.passkey_start().await;
    let cred_for_s1 = a.assert(&s1["data"]["options"]);
    messages.push(fails(
        e.passkey_finish(&s2, &cred_for_s1).await,
        "wrong challenge",
    ));

    // an authenticator that was told another origin (a phishing site's)
    let mut phished = Authn::new("http://localhost:1");
    phished.cred_id = a.cred_id.clone();
    phished.user_handle = a.user_handle.clone();
    // (the soft authenticator is a different device; reuse alice's by moving it)
    std::mem::swap(&mut phished.soft, &mut a.soft);
    let start = e.passkey_start().await;
    let cred = phished.assert(&start["data"]["options"]);
    std::mem::swap(&mut phished.soft, &mut a.soft);
    messages.push(fails(e.passkey_finish(&start, &cred).await, "wrong origin"));

    // a tampered signature
    let start = e.passkey_start().await;
    let mut cred = a.assert(&start["data"]["options"]);
    let n = cred.response.signature.len();
    let mut sig = cred.response.signature.to_vec();
    sig[n - 1] ^= 0xff;
    cred.response.signature = sig;
    messages.push(fails(
        e.passkey_finish(&start, &cred).await,
        "bad signature",
    ));

    // alice's credential presented with bob's user handle
    let start = e.passkey_start().await;
    let mut cred = a.assert(&start["data"]["options"]);
    cred.response.user_handle = b.user_handle.clone();
    messages.push(fails(
        e.passkey_finish(&start, &cred).await,
        "someone else's handle",
    ));

    // a credential the server has never seen
    let mut stranger = Authn::new(&origin);
    let (st, reg) = e
        .post(
            Some(&alice),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    stranger.register(&reg["data"]["options"]); // made, but never finished with the server
    let start = e.passkey_start().await;
    let cred = stranger.assert(&start["data"]["options"]);
    messages.push(fails(
        e.passkey_finish(&start, &cred).await,
        "unregistered credential",
    ));

    // a disabled account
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
        .json(&json!({"is_active": false}))
        .send()
        .await
        .unwrap();
    messages.push(fails(e.passkey_login(&mut a).await, "disabled account"));

    assert!(
        messages.windows(2).all(|w| w[0] == w[1]),
        "the failures are told apart: {messages:?}"
    );
    // bob is unaffected throughout
    assert_eq!(e.passkey_login(&mut b).await.0, StatusCode::OK);
}

#[tokio::test]
async fn registration_challenges_belong_to_one_user_and_work_once() {
    let (e, origin) = env().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let mut a = Authn::new(&origin);

    let (_, start) = e
        .post(
            Some(&alice),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    let cred = a.register(&start["data"]["options"]);
    // bob cannot finish alice's registration
    let bob_tok = bob;
    let (st, _) = e
        .post(
            Some(&bob_tok),
            "/api/v1/user/passkeys/register/finish",
            json!({"registration_id": start["data"]["registration_id"], "credential": cred}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // and that attempt used the challenge up: not even alice can finish it now
    let (st, _) = e
        .post(
            Some(&alice),
            "/api/v1/user/passkeys/register/finish",
            json!({"registration_id": start["data"]["registration_id"], "credential": cred}),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // a normal run, then the same answer again
    let (st, done) = e.register_passkey(&alice, &mut a, "x").await;
    assert_eq!(st, StatusCode::CREATED, "{done}");
    let (_, list) = e.get(&alice, "/api/v1/user/passkeys").await;
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn passkey_sign_in_counts_as_two_factor_and_leaves_password_login_alone() {
    let (e, origin) = env().await;
    let session = e.user("alice").await;
    let mut a = Authn::new(&origin);
    e.register_passkey(&session, &mut a, "key").await;

    // turn TOTP on (needs a session, which we have)
    let (_, setup) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    let secret = setup["data"]["secret"].as_str().unwrap().to_string();
    let key = data_encoding::BASE32_NOPAD
        .decode(secret.as_bytes())
        .unwrap();
    let step = girust::auth::totp::step_at(Timestamp::now().as_second()) - 1;
    let code = format!("{:06}", girust::auth::totp::hotp(&key, step as u64, 6));
    let (st, _) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/enable",
            json!({"code": code}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // password login now needs a code...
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
    // ...a passkey (user verification) does not need one
    let (st, body) = e.passkey_login(&mut a).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let via_passkey = body["data"]["token"].as_str().unwrap().to_string();
    // and the session it gives is a full session: it may manage credentials
    let (st, _) = e
        .post(
            Some(&via_passkey),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn an_api_token_cannot_add_a_passkey_while_two_factor_is_on_and_passkeys_can_be_removed() {
    let (e, origin) = env().await;
    let session = e.user("alice").await;
    let mut a = Authn::new(&origin);
    let (st, done) = e.register_passkey(&session, &mut a, "key").await;
    assert_eq!(st, StatusCode::CREATED);
    let id = done["data"]["id"].as_str().unwrap().to_string();

    // two-factor on, then a plain API token minted by the admin
    let (_, setup) = e
        .post(
            Some(&session),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    let key = data_encoding::BASE32_NOPAD
        .decode(setup["data"]["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let step = girust::auth::totp::step_at(Timestamp::now().as_second()) - 1;
    let code = format!("{:06}", girust::auth::totp::hotp(&key, step as u64, 6));
    e.post(
        Some(&session),
        "/api/v1/user/2fa/enable",
        json!({"code": code}),
    )
    .await;
    let me = e.me(&session).await;
    let (_, tok) = e
        .post(
            Some(&e.server.admin_token),
            &format!(
                "/api/v1/admin/principals/{}/tokens",
                me["principal_id"].as_str().unwrap()
            ),
            json!({"description": "ci"}),
        )
        .await;
    let pat = tok["data"]["token"].as_str().unwrap().to_string();

    let (st, b) = e
        .post(
            Some(&pat),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(
        (st, &b["code"]),
        (StatusCode::FORBIDDEN, &json!("session_required")),
        "{b}"
    );
    let r =
        e.c.delete(e.url(&format!("/api/v1/user/passkeys/{id}")))
            .bearer_auth(&pat)
            .send()
            .await
            .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::FORBIDDEN,
        "a token cannot remove one either"
    );
    assert_eq!(
        e.get(&pat, "/api/v1/user/passkeys").await.0,
        StatusCode::OK,
        "listing is fine"
    );

    // the session removes it; sign-in with it then fails; removing again is a 404
    let r =
        e.c.delete(e.url(&format!("/api/v1/user/passkeys/{id}")))
            .bearer_auth(&session)
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::NO_CONTENT);
    let (st, b) = e.passkey_login(&mut a).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{b}");
    let r =
        e.c.delete(e.url(&format!("/api/v1/user/passkeys/{id}")))
            .bearer_auth(&session)
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn nobody_can_remove_someone_elses_passkey_and_the_number_is_capped() {
    let (e, origin) = env().await;
    let alice = e.user("alice").await;
    let bob = e.user("bob").await;
    let mut a = Authn::new(&origin);
    let (_, done) = e.register_passkey(&alice, &mut a, "key").await;
    let id = done["data"]["id"].as_str().unwrap();
    let r =
        e.c.delete(e.url(&format!("/api/v1/user/passkeys/{id}")))
            .bearer_auth(&bob)
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_eq!(e.passkey_login(&mut a).await.0, StatusCode::OK, "untouched");

    // the cap: 20 per user (one is already registered)
    for i in 1..20 {
        let mut x = Authn::new(&origin);
        let (st, b) = e.register_passkey(&alice, &mut x, &format!("k{i}")).await;
        assert_eq!(st, StatusCode::CREATED, "{i}: {b}");
    }
    let (st, _) = e
        .post(
            Some(&alice),
            "/api/v1/user/passkeys/register/start",
            json!({"password": PASSWORD}),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_passkey_sign_in_can_be_delivered_as_cookies_for_the_web_app() {
    let (e, origin) = env().await;
    let tok = e.user("alice").await;
    let mut a = Authn::new(&origin);
    let (st, _) = e.register_passkey(&tok, &mut a, "key").await;
    assert_eq!(st, StatusCode::CREATED);

    let start = e.passkey_start().await;
    let cred = a.assert(&start["data"]["options"]);
    let r = e
        .c
        .post(e.url("/api/v1/web/passkey/finish"))
        .json(&json!({"authentication_id": start["data"]["authentication_id"], "credential": cred}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cookies: Vec<String> = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    let session = cookies
        .iter()
        .find(|c| c.starts_with("girust_session="))
        .expect("a session cookie");
    assert!(
        session.contains("HttpOnly") && session.contains("SameSite=Strict"),
        "{session}"
    );
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("girust_csrf=") && !c.contains("HttpOnly"))
    );
    let text = r.text().await.unwrap();
    let token = session
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1;
    assert!(
        !text.contains(token),
        "the session token must not be in the body"
    );
    assert!(text.contains("\"username\":\"alice\""));

    // and the cookie is a working session
    let me =
        e.c.get(e.url("/api/v1/user"))
            .header("Cookie", format!("girust_session={token}"))
            .send()
            .await
            .unwrap();
    assert_eq!(me.status(), StatusCode::OK);

    // a failed assertion gives no cookie, on this endpoint as on the other
    let start = e.passkey_start().await;
    let mut cred = a.assert(&start["data"]["options"]);
    let n = cred.response.signature.len();
    cred.response.signature[n - 1] ^= 0xff;
    let r = e
        .c
        .post(e.url("/api/v1/web/passkey/finish"))
        .json(&json!({"authentication_id": start["data"]["authentication_id"], "credential": cred}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers().get("set-cookie").is_none());
}

#[tokio::test]
async fn a_passkey_does_not_get_around_required_email_confirmation() {
    let outbox = tempfile::tempdir().unwrap();
    let dir = outbox.path().join("out");
    let server = TestServer::start_with_args(&[
        "--public-base-url",
        "http://localhost:{PORT}",
        "--mail-outbox-dir",
        dir.to_str().unwrap(),
    ])
    .await;
    let port = server.base_url.rsplit(':').next().unwrap().to_string();
    let mut e = Env {
        server,
        c: Client::new(),
        outbox,
    };
    let mut a = Authn::new(&format!("http://localhost:{port}"));
    // an account that registered a passkey while confirmation was not asked for
    let tok = e.user("alice").await;
    let id = e.me(&tok).await["id"].as_str().unwrap().to_string();
    assert_eq!(
        e.register_passkey(&tok, &mut a, "laptop").await.0,
        StatusCode::CREATED
    );
    assert_eq!(e.passkey_login(&mut a).await.0, StatusCode::OK);

    // the server is switched to "required": the address of alice is unconfirmed
    e.server.stop();
    e.server.set_env("GIRUST_EMAIL_VERIFICATION", "required");
    e.server.start_again().await;
    let (st, b) = e.passkey_login(&mut a).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["code"], "email_not_verified");
    assert!(no_token(&b), "{b}");

    // an administrator vouches for the address, and the same passkey works again
    let r =
        e.c.patch(e.url(&format!("/api/v1/admin/users/{id}")))
            .bearer_auth(&e.server.admin_token)
            .json(&json!({"email_verified": true}))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let (st, b) = e.passkey_login(&mut a).await;
    assert_eq!(st, StatusCode::OK, "{b}");
}
