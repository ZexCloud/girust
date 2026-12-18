//! Who is told about what happens in issues and pull requests: the author, assignees, people who
//! are @mentioned, earlier commenters and the owner; never the person who did it and never
//! anyone who cannot read the repository. Email is opt-in, to a verified address only.
mod common;

use common::mail_env::{Env, token_in};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

async fn call(
    e: &Env,
    method: Method,
    tok: Option<&str>,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = e.c.request(method, e.url(&format!("/api/v1{path}")));
    if let Some(t) = tok {
        r = r.bearer_auth(t);
    }
    if let Some(b) = body {
        r = r.json(&b);
    }
    let r = r.send().await.unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

async fn inbox(e: &Env, tok: &str) -> Value {
    let (st, b) = call(e, Method::GET, Some(tok), "/notifications", None).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    b["data"].clone()
}

#[tokio::test]
async fn the_right_people_are_told_and_nobody_else() {
    let e = Env::with_mail().await;
    let (alice, bob, carol, dave) = (
        e.user("alice").await,
        e.user("bob").await,
        e.user("carol").await,
        e.user("dave").await,
    );
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    let issues = format!("/repos/{repo}/issues");

    // sign-in required
    let (st, _) = call(&e, Method::GET, None, "/notifications", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // bob opens an issue: the owner hears (reason owner), bob does not
    let (st, b) = call(
        &e,
        Method::POST,
        Some(&bob),
        &issues,
        Some(json!({"title": "Crash", "body": "It crashes. cc @dave"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let one = format!("{issues}/1");
    let a = inbox(&e, &alice).await;
    assert_eq!(a["unread"], 1);
    assert_eq!(a["items"][0]["reason"], "owner");
    assert_eq!(a["items"][0]["actor"], "bob");
    assert_eq!(a["items"][0]["summary"], "opened this issue");
    assert_eq!(a["items"][0]["title"], "Crash");
    assert_eq!(a["items"][0]["owner"], "alice");
    assert_eq!(inbox(&e, &bob).await["unread"], 0, "not your own doing");
    // a mention in the description
    let d = inbox(&e, &dave).await;
    assert_eq!(d["items"][0]["reason"], "mention");
    assert_eq!(inbox(&e, &carol).await["unread"], 0);

    // opening the thread is reading it
    let (_, b) = call(&e, Method::GET, Some(&alice), &one, None).await;
    assert_eq!(b["data"]["number"], 1);
    assert_eq!(inbox(&e, &alice).await["unread"], 0);
    assert_eq!(inbox(&e, &alice).await["items"][0]["read"], true);

    // alice comments and mentions carol (not in code): bob (author), carol (mention), dave (mentioned before? no: nobody commented) ...
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("{one}/comments"),
        Some(json!({"body": "Thanks @carol, and not `@dave`"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let b_in = inbox(&e, &bob).await;
    assert_eq!(
        (
            b_in["unread"].clone(),
            b_in["items"][0]["reason"].clone(),
            b_in["items"][0]["summary"].clone()
        ),
        (json!(1), json!("author"), json!("commented"))
    );
    assert_eq!(inbox(&e, &carol).await["items"][0]["reason"], "mention");
    assert_eq!(inbox(&e, &alice).await["unread"], 0, "not her own comment");
    // dave was told about the issue once and stays at one unread, not told again by a comment that did not mention him
    assert_eq!(inbox(&e, &dave).await["unread"], 1);

    // carol replies: now alice (a participant) and bob hear; carol's mention is read by her visit
    call(&e, Method::GET, Some(&carol), &one, None).await;
    assert_eq!(inbox(&e, &carol).await["unread"], 0);
    call(
        &e,
        Method::POST,
        Some(&carol),
        &format!("{one}/comments"),
        Some(json!({"body": "On it"})),
    )
    .await;
    let a = inbox(&e, &alice).await;
    assert_eq!(
        (a["unread"].clone(), a["items"][0]["reason"].clone()),
        (json!(1), json!("participating"))
    );
    assert_eq!(
        a["items"].as_array().unwrap().len(),
        1,
        "one line per thread"
    );

    // assigning tells only the newly assigned
    let (st, b) = call(
        &e,
        Method::PUT,
        Some(&alice),
        &format!("{one}/assignees"),
        Some(json!({"users": ["carol"]})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let c = inbox(&e, &carol).await;
    assert_eq!(
        (c["unread"].clone(), c["items"][0]["reason"].clone()),
        (json!(1), json!("assigned"))
    );
    let before = inbox(&e, &bob).await["items"][0]["updated_at"].clone();
    call(
        &e,
        Method::PUT,
        Some(&alice),
        &format!("{one}/assignees"),
        Some(json!({"users": ["carol"]})),
    )
    .await;
    assert_eq!(
        inbox(&e, &bob).await["items"][0]["updated_at"],
        before,
        "assigning the same person again tells nobody"
    );

    // closing tells the author and the assignees
    call(
        &e,
        Method::PATCH,
        Some(&alice),
        &one,
        Some(json!({"state": "closed"})),
    )
    .await;
    assert_eq!(inbox(&e, &bob).await["items"][0]["summary"], "closed this");

    // mark one and mark all
    let b_items = inbox(&e, &bob).await;
    let id = b_items["items"][0]["id"].as_str().unwrap();
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/notifications/{id}/read"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(inbox(&e, &bob).await["unread"], 0);
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&alice),
        &format!("/notifications/{id}/read"),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "someone else's notification is not yours to touch"
    );
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&dave),
        "/notifications/read-all",
        None,
    )
    .await;
    assert_eq!(b["data"]["marked"], 1);
    let (_, b) = call(&e, Method::GET, Some(&dave), "/notifications/count", None).await;
    assert_eq!(b["data"]["unread"], 0);
    let (_, b) = call(
        &e,
        Method::GET,
        Some(&dave),
        "/notifications?unread=true",
        None,
    )
    .await;
    assert_eq!(b["data"]["items"], json!([]));
}

#[tokio::test]
async fn people_who_cannot_read_the_repository_hear_nothing() {
    let e = Env::with_mail().await;
    let (alice, bob, carol) = (
        e.user("alice").await,
        e.user("bob").await,
        e.user("carol").await,
    );
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "secret", "public": false})),
    )
    .await;
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    call(
        &e,
        Method::PUT,
        Some(&alice),
        &format!("/repos/{repo}/collaborators/bob"),
        Some(json!({"role": "write"})),
    )
    .await;
    let (st, _) = call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/repos/{repo}/issues"),
        Some(json!({"title": "Private", "body": "ping @carol"})),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(
        inbox(&e, &carol).await["unread"],
        0,
        "a mention does not open a private repository"
    );
    assert_eq!(inbox(&e, &alice).await["unread"], 1);
    // she is not offered as an assignee either
    let (st, _) = call(
        &e,
        Method::PUT,
        Some(&alice),
        &format!("/repos/{repo}/issues/1/assignees"),
        Some(json!({"users": ["carol"]})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // access that is withdrawn later hides what was already queued
    call(
        &e,
        Method::PUT,
        Some(&alice),
        &format!("/repos/{repo}/collaborators/carol"),
        Some(json!({"role": "read"})),
    )
    .await;
    call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("/repos/{repo}/issues/1/comments"),
        Some(json!({"body": "again @carol"})),
    )
    .await;
    assert_eq!(inbox(&e, &carol).await["unread"], 1);
    call(
        &e,
        Method::DELETE,
        Some(&alice),
        &format!("/repos/{repo}/collaborators/carol"),
        None,
    )
    .await;
    assert_eq!(inbox(&e, &carol).await["items"], json!([]));
}

#[tokio::test]
async fn email_is_opt_in_verified_only_and_carries_no_foreign_text() {
    let e = Env::with_mail_args(&["--public-base-url", "http://notes.example"], &[]).await;
    let (alice, bob) = (e.user("alice").await, e.user("bob").await);
    let (_, b) = call(
        &e,
        Method::POST,
        Some(&alice),
        "/repos",
        Some(json!({"name": "proj", "public": true})),
    )
    .await;
    let repo = b["data"]["id"].as_str().unwrap().to_string();
    let issues = format!("/repos/{repo}/issues");

    // off by default; cannot be on-and-delivered before the address is verified
    let (_, b) = call(
        &e,
        Method::GET,
        Some(&alice),
        "/notifications/settings",
        None,
    )
    .await;
    assert_eq!(
        (
            b["data"]["email"].clone(),
            b["data"]["email_available"].clone()
        ),
        (json!(false), json!(false))
    );
    let (st, _) = call(
        &e,
        Method::PUT,
        Some(&alice),
        "/notifications/settings",
        Some(json!({"email": true})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    call(
        &e,
        Method::POST,
        Some(&bob),
        &issues,
        Some(json!({"title": "First", "body": "secret text <b>x</b>"})),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(e.mails().is_empty(), "an unverified address gets nothing");

    // verify alice's address
    let (st, _) = e
        .post(Some(&alice), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let token = token_in(&e.wait_for_mails(1).await[0].1);
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": token}))
        .await;
    assert_eq!(st, StatusCode::OK);
    let (_, b) = call(
        &e,
        Method::GET,
        Some(&alice),
        "/notifications/settings",
        None,
    )
    .await;
    assert_eq!(b["data"]["email_available"], true);

    // a new thread: one mail, a link, the title, none of the description
    call(
        &e,
        Method::POST,
        Some(&bob),
        &issues,
        Some(json!({"title": "Second one", "body": "private words <script>"})),
    )
    .await;
    let mails = e.wait_for_mails(2).await;
    let (to, text) = &mails[1];
    assert_eq!(to, "alice@example.org");
    assert!(
        text.contains("http://notes.example/alice/proj/issues/2"),
        "{text}"
    );
    assert!(
        text.contains("Second one") && text.contains("bob opened this issue"),
        "{text}"
    );
    assert!(
        !text.contains("private words") && !text.contains("<script>"),
        "{text}"
    );

    // another comment on a thread that is still unread: no second mail
    call(
        &e,
        Method::POST,
        Some(&bob),
        &format!("{issues}/2/comments"),
        Some(json!({"body": "more"})),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(e.mails().len(), 2);

    // off again: nothing more even for a fresh thread
    call(
        &e,
        Method::PUT,
        Some(&alice),
        "/notifications/settings",
        Some(json!({"email": false})),
    )
    .await;
    call(
        &e,
        Method::POST,
        Some(&bob),
        &issues,
        Some(json!({"title": "Third"})),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(e.mails().len(), 2);
}
