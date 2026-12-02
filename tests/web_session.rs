//! Cookie sessions for the web app: what the cookies are, what they are accepted for, and the
//! CSRF proof required of changes made by cookie.
mod common;

use common::TestServer;
use common::mail_env::{Env, PASSWORD};
use data_encoding::BASE32_NOPAD;
use girust::auth::totp::{hotp, step_at};
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::{Value, json};

struct Session {
    token: String,
    csrf: String,
}

fn set_cookies(r: &Response) -> Vec<String> {
    r.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect()
}

fn cookie_named<'a>(cookies: &'a [String], name: &str) -> Option<&'a String> {
    cookies.iter().find(|c| c.starts_with(&format!("{name}=")))
}

fn value_of(cookie: &str) -> String {
    cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string()
}

async fn web_login_raw(e: &Env, login: &str, pw: &str, otp: Option<&str>) -> Response {
    let mut body = json!({"login": login, "password": pw});
    if let Some(o) = otp {
        body["otp"] = json!(o);
    }
    e.c.post(e.url("/api/v1/web/login"))
        .json(&body)
        .send()
        .await
        .unwrap()
}

async fn web_login(e: &Env, login: &str) -> Session {
    let r = web_login_raw(e, login, PASSWORD, None).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookies = set_cookies(&r);
    Session {
        token: value_of(cookie_named(&cookies, "girust_session").expect("session cookie")),
        csrf: value_of(cookie_named(&cookies, "girust_csrf").expect("csrf cookie")),
    }
}

/// A request the way a browser would make it: cookies, and optionally the CSRF header and extras.
async fn req(
    e: &Env,
    method: Method,
    path: &str,
    s: Option<&Session>,
    csrf_header: Option<&str>,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> Response {
    let mut r = e.c.request(method, e.url(path));
    if let Some(s) = s {
        r = r.header(
            "Cookie",
            format!("girust_session={}; girust_csrf={}", s.token, s.csrf),
        );
    }
    if let Some(h) = csrf_header {
        r = r.header("X-CSRF-Token", h);
    }
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    r.send().await.unwrap()
}

async fn json_of(r: Response) -> (StatusCode, Value) {
    let st = r.status();
    (st, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_web_login_sets_an_unreadable_session_cookie_and_returns_no_token() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    let r = web_login_raw(&e, "alice", PASSWORD, None).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let cookies = set_cookies(&r);
    assert_eq!(cookies.len(), 2, "{cookies:?}");

    let session = cookie_named(&cookies, "girust_session").unwrap();
    for attr in ["HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(session.contains(attr), "{attr} missing from {session}");
    }
    assert!(!session.contains("Secure"), "plain http site: no Secure");
    let max_age: i64 = session
        .split("Max-Age=")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (29 * 86400..=30 * 86400).contains(&max_age),
        "about the session lifetime: {max_age}"
    );

    let csrf = cookie_named(&cookies, "girust_csrf").unwrap();
    assert!(!csrf.contains("HttpOnly"), "the app has to read it: {csrf}");
    assert!(csrf.contains("SameSite=Strict"));

    let text = r.text().await.unwrap();
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["data"]["user"]["username"], "alice");
    assert_eq!(body["data"]["csrf_token"], value_of(csrf));
    assert!(body["data"]["expires_at"].is_string());
    assert!(
        !text.contains(&value_of(session)),
        "the session token must not be in the body"
    );
    assert!(body["data"].get("token").is_none());
}

#[tokio::test]
async fn the_cookie_authenticates_reads_on_the_api_and_the_content_api() {
    let e = Env::with_mail().await;
    let bearer = e.user("alice").await;
    let s = web_login(&e, "alice").await;

    let (st, me) =
        json_of(req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None).await).await;
    assert_eq!(
        (st, me["data"]["username"].as_str()),
        (StatusCode::OK, Some("alice"))
    );
    // an unauthenticated request is still refused
    assert_eq!(
        req(&e, Method::GET, "/api/v1/user", None, None, &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // a private repository, read through the content API by cookie
    let (_, repo) = json_of(
        req(
            &e,
            Method::POST,
            "/api/v1/repos",
            None,
            None,
            &[("Authorization", &format!("Bearer {bearer}"))],
            Some(json!({"name": "r", "public": false})),
        )
        .await,
    )
    .await;
    let id = repo["data"]["id"].as_str().unwrap().to_string();
    let path = format!("/api/v1/repos/{id}/refs");
    assert_eq!(
        req(&e, Method::GET, &path, None, None, &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "private without a session"
    );
    let r = req(&e, Method::GET, &path, Some(&s), None, &[], None).await;
    assert_ne!(
        r.status(),
        StatusCode::UNAUTHORIZED,
        "the cookie is a session for the content API too"
    );
    assert_ne!(r.status(), StatusCode::FORBIDDEN);
    // and nothing here may be cached
    let me = req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None).await;
    assert_eq!(me.headers().get("cache-control").unwrap(), "no-store");
}

#[tokio::test]
async fn changes_made_by_cookie_need_the_csrf_proof_from_this_origin() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    let s = web_login(&e, "alice").await;
    let patch = |csrf: Option<String>, extra: Vec<(&'static str, String)>| {
        let (e, s) = (&e, &s);
        async move {
            let extra: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
            req(
                e,
                Method::PATCH,
                "/api/v1/user",
                Some(s),
                csrf.as_deref(),
                &extra,
                Some(json!({"display_name": "Alice"})),
            )
            .await
        }
    };
    let denied = |r: Response| async move {
        let (st, b) = json_of(r).await;
        assert_eq!(
            (st, b["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("csrf_failed")),
            "{b}"
        );
    };

    // no header, a wrong header, an empty one
    denied(patch(None, vec![]).await).await;
    denied(patch(Some("0".repeat(s.csrf.len())), vec![]).await).await;
    denied(patch(Some(String::new()), vec![]).await).await;
    // the right header, but the browser says the request comes from another site
    denied(
        patch(
            Some(s.csrf.clone()),
            vec![("Sec-Fetch-Site", "cross-site".into())],
        )
        .await,
    )
    .await;
    denied(
        patch(
            Some(s.csrf.clone()),
            vec![("Sec-Fetch-Site", "same-site".into())],
        )
        .await,
    )
    .await;
    // the right header from another origin
    denied(
        patch(
            Some(s.csrf.clone()),
            vec![("Origin", "https://evil.example".into())],
        )
        .await,
    )
    .await;
    denied(patch(Some(s.csrf.clone()), vec![("Origin", "null".into())]).await).await;
    // nothing was changed by any of that
    let (_, me) =
        json_of(req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None).await).await;
    assert_eq!(me["data"]["display_name"], "");

    // the right header: accepted, also with browser metadata that says same-origin
    assert_eq!(
        patch(Some(s.csrf.clone()), vec![]).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        patch(
            Some(s.csrf.clone()),
            vec![("Sec-Fetch-Site", "same-origin".into())]
        )
        .await
        .status(),
        StatusCode::OK
    );
    let host = e.server.base_url.trim_start_matches("http://").to_string();
    assert_eq!(
        patch(
            Some(s.csrf.clone()),
            vec![("Origin", format!("http://{host}"))]
        )
        .await
        .status(),
        StatusCode::OK
    );
    let (_, me) =
        json_of(req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None).await).await;
    assert_eq!(me["data"]["display_name"], "Alice");
}

#[tokio::test]
async fn bearer_tokens_are_unaffected_and_win_over_a_cookie() {
    let e = Env::with_mail().await;
    let bearer = e.user("alice").await;
    let auth = format!("Bearer {bearer}");
    // a bearer request needs no CSRF header (a browser never attaches Authorization by itself)
    let r = req(
        &e,
        Method::PATCH,
        "/api/v1/user",
        None,
        None,
        &[("Authorization", &auth)],
        Some(json!({"display_name": "B"})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    // with a junk cookie next to it, the header is what counts
    let junk = Session {
        token: "girust_junk".into(),
        csrf: "x".repeat(40),
    };
    let r = req(
        &e,
        Method::PATCH,
        "/api/v1/user",
        Some(&junk),
        None,
        &[("Authorization", &auth)],
        Some(json!({"display_name": "C"})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    // and a junk cookie on its own is just an invalid session
    let r = req(
        &e,
        Method::GET,
        "/api/v1/user",
        Some(&junk),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_cookie_is_never_accepted_for_git_lfs_or_as_the_bootstrap_admin() {
    let e = Env::with_mail().await;
    let bearer = e.user("alice").await;
    // a private repository with a commit, made with the bearer token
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
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    };
    run(&["init", "-q", "-b", "main"]);
    std::fs::write(dir.path().join("f"), "x").unwrap();
    run(&["add", "."]);
    run(&["commit", "-q", "-m", "c"]);
    let host = e.server.base_url.trim_start_matches("http://");
    run(&[
        "push",
        "-q",
        &format!("http://x-token:{bearer}@{host}/git/alice/r"),
        "main",
    ]);
    e.c.patch(e.url("/api/v1/repos/x")).send().await.ok();
    let (_, list) = json_of(
        req(
            &e,
            Method::GET,
            "/api/v1/repos",
            None,
            None,
            &[("Authorization", &format!("Bearer {bearer}"))],
            None,
        )
        .await,
    )
    .await;
    let id = list["data"][0]["id"].as_str().unwrap().to_string();
    e.c.patch(e.url(&format!("/api/v1/repos/{id}")))
        .bearer_auth(&bearer)
        .json(&json!({"public": false}))
        .send()
        .await
        .unwrap();

    let s = web_login(&e, "alice").await;
    // the cookie works on the REST API...
    assert_eq!(
        req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None)
            .await
            .status(),
        StatusCode::OK
    );
    // ...and on neither git nor LFS: those see an anonymous request for a private repository
    let refs = req(
        &e,
        Method::GET,
        "/git/alice/r/info/refs?service=git-upload-pack",
        Some(&s),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(
        refs.status(),
        StatusCode::UNAUTHORIZED,
        "git must not accept the session cookie"
    );
    let lfs =
        e.c.post(e.url("/git/alice/r.git/info/lfs/objects/batch"))
            .header("Cookie", format!("girust_session={}", s.token))
            .header("Content-Type", "application/vnd.git-lfs+json")
            .body(r#"{"operation":"download","objects":[]}"#)
            .send()
            .await
            .unwrap();
    assert_eq!(lfs.status(), StatusCode::UNAUTHORIZED, "nor LFS");

    // the bootstrap admin token is not a cookie session
    let admin = Session {
        token: e.server.admin_token.clone(),
        csrf: "x".repeat(40),
    };
    assert_eq!(
        req(
            &e,
            Method::GET,
            "/api/v1/admin/users",
            Some(&admin),
            None,
            &[],
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        req(
            &e,
            Method::GET,
            "/api/v1/user",
            Some(&admin),
            None,
            &[],
            None
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn logging_out_deletes_the_session_and_clears_both_cookies() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    let s = web_login(&e, "alice").await;
    // a logout is a change, so it needs the proof too
    assert_eq!(
        req(
            &e,
            Method::POST,
            "/api/v1/web/logout",
            Some(&s),
            None,
            &[],
            None
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None)
            .await
            .status(),
        StatusCode::OK,
        "still signed in"
    );

    let r = req(
        &e,
        Method::POST,
        "/api/v1/web/logout",
        Some(&s),
        Some(&s.csrf),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookies = set_cookies(&r);
    assert!(
        cookies.len() == 2
            && cookies
                .iter()
                .all(|c| c.contains("Max-Age=0") && c.contains("Path=/")),
        "{cookies:?}"
    );
    assert!(value_of(&cookies[0]).is_empty());

    // the token is revoked on the server, not merely forgotten by the browser
    assert_eq!(
        req(&e, Method::GET, "/api/v1/user", Some(&s), None, &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let as_bearer =
        e.c.get(e.url("/api/v1/user"))
            .bearer_auth(&s.token)
            .send()
            .await
            .unwrap();
    assert_eq!(as_bearer.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn two_factor_and_failures_behave_exactly_as_for_token_logins() {
    let e = Env::with_mail().await;
    let bearer = e.user("alice").await;
    let (_, setup) = e
        .post(
            Some(&bearer),
            "/api/v1/user/2fa/setup",
            json!({"password": PASSWORD}),
        )
        .await;
    let secret = setup["data"]["secret"].as_str().unwrap().to_string();
    let key = BASE32_NOPAD.decode(secret.as_bytes()).unwrap();
    let code = |o: i64| {
        format!(
            "{:06}",
            hotp(
                &key,
                (step_at(jiff::Timestamp::now().as_second()) + o) as u64,
                6
            )
        )
    };
    let (st, _) = e
        .post(
            Some(&bearer),
            "/api/v1/user/2fa/enable",
            json!({"code": code(-1)}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // a code is asked for, and no cookie is given out
    let r = web_login_raw(&e, "alice", PASSWORD, None).await;
    assert!(set_cookies(&r).is_empty());
    let (st, b) = json_of(r).await;
    assert_eq!(
        (st, b["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("two_factor_required"))
    );
    // a wrong password or a wrong code: refused, no cookies
    for (pw, otp) in [
        ("wrong wrong wrong", Some(code(0))),
        (PASSWORD, Some("000000".to_string())),
    ] {
        let r = web_login_raw(&e, "alice", pw, otp.as_deref()).await;
        assert!(set_cookies(&r).is_empty(), "no session for a failed login");
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    // the right code: signed in
    let r = web_login_raw(&e, "alice", PASSWORD, Some(&code(0))).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(set_cookies(&r).len(), 2);
}

#[tokio::test]
async fn a_lost_csrf_cookie_can_be_replaced_while_the_session_lives() {
    let e = Env::with_mail().await;
    e.user("alice").await;
    let s = web_login(&e, "alice").await;
    // without a session there is nothing to refresh
    assert_eq!(
        req(&e, Method::GET, "/api/v1/web/csrf", None, None, &[], None)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let r = req(
        &e,
        Method::GET,
        "/api/v1/web/csrf",
        Some(&s),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookies = set_cookies(&r);
    let fresh = value_of(cookie_named(&cookies, "girust_csrf").expect("a new csrf cookie"));
    let (_, b) = json_of(r).await;
    assert_eq!(b["data"]["csrf_token"], fresh);
    assert_ne!(fresh, s.csrf);

    let renewed = Session {
        token: s.token.clone(),
        csrf: fresh.clone(),
    };
    let r = req(
        &e,
        Method::PATCH,
        "/api/v1/user",
        Some(&renewed),
        Some(&fresh),
        &[],
        Some(json!({"display_name": "N"})),
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_https_site_gets_secure_host_prefixed_cookies() {
    let outbox = tempfile::tempdir().unwrap();
    let server = TestServer::start_custom(
        &[],
        &[
            "--public-base-url",
            "https://git.example.org",
            "--mail-outbox-dir",
            outbox.path().join("o").to_str().unwrap(),
        ],
    )
    .await;
    let e = Env {
        server,
        c: Client::new(),
        outbox,
    };
    e.user("alice").await;
    let r = web_login_raw(&e, "alice", PASSWORD, None).await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookies = set_cookies(&r);
    let session =
        cookie_named(&cookies, "__Host-girust_session").expect("a __Host- session cookie");
    for attr in ["Secure", "HttpOnly", "Path=/", "SameSite=Strict"] {
        assert!(session.contains(attr), "{attr}: {session}");
    }
    assert!(!session.contains("Domain"), "{session}");
    let csrf = cookie_named(&cookies, "__Host-girust_csrf").expect("a __Host- csrf cookie");
    assert!(csrf.contains("Secure") && !csrf.contains("HttpOnly"));
    // and that cookie authenticates
    let tok = value_of(session);
    let r =
        e.c.get(e.url("/api/v1/user"))
            .header("Cookie", format!("__Host-girust_session={tok}"))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // the unprefixed name is not a session on such a site
    let r =
        e.c.get(e.url("/api/v1/user"))
            .header("Cookie", format!("girust_session={tok}"))
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_session_endpoint_always_answers_200_and_clears_a_dead_cookie() {
    let e = Env::with_mail().await;
    let bearer = e.user("alice").await;

    // nobody signed in: 200 and no user, not an error (a page load must not look like a failure)
    let r = req(
        &e,
        Method::GET,
        "/api/v1/web/session",
        None,
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(set_cookies(&r).is_empty());
    let (_, b) = json_of(r).await;
    assert!(b["data"]["user"].is_null(), "{b}");

    // a live session: the user, nothing secret, never cached
    let s = web_login(&e, "alice").await;
    let r = req(
        &e,
        Method::GET,
        "/api/v1/web/session",
        Some(&s),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let text = r.text().await.unwrap();
    let b: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(b["data"]["user"]["username"], "alice");
    assert!(
        !text.contains("password") && !text.contains(&s.token),
        "{text}"
    );

    // a bearer token works too
    let r =
        e.c.get(e.url("/api/v1/web/session"))
            .bearer_auth(&bearer)
            .send()
            .await
            .unwrap();
    assert_eq!(json_of(r).await.1["data"]["user"]["username"], "alice");

    // a dead cookie: still 200 and no user, and the browser is told to drop it
    let junk = Session {
        token: "girust_junk".into(),
        csrf: "x".repeat(40),
    };
    let r = req(
        &e,
        Method::GET,
        "/api/v1/web/session",
        Some(&junk),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let cookies = set_cookies(&r);
    assert!(
        cookies.len() == 2 && cookies.iter().all(|c| c.contains("Max-Age=0")),
        "{cookies:?}"
    );
    assert!(json_of(r).await.1["data"]["user"].is_null());

    // and one whose session was revoked by logging out
    let r = req(
        &e,
        Method::POST,
        "/api/v1/web/logout",
        Some(&s),
        Some(&s.csrf),
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    let r = req(
        &e,
        Method::GET,
        "/api/v1/web/session",
        Some(&s),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(set_cookies(&r).len(), 2);
    assert!(json_of(r).await.1["data"]["user"].is_null());
}
