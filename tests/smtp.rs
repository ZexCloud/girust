//! SMTP delivery against a fake server that speaks the real protocol.
mod common;

use std::path::Path;
use std::process::Command;

use common::TestServer;
use common::fake_smtp::{FakeSmtp, Mode};
use common::mail_env::{Env, PASSWORD, token_in};
use girust::config::SmtpConfig;
use girust::mail::smtp::SmtpMailer;
use girust::mail::{Mail, Mailer};
use reqwest::{Client, StatusCode};
use serde_json::json;

fn cfg(port: u16, extra: &str) -> SmtpConfig {
    toml::from_str(&format!(
        "host = \"localhost\"\nport = {port}\nfrom = \"girust <noreply@example.org>\"\n{extra}"
    ))
    .unwrap()
}

fn mail(to: &str) -> Mail {
    Mail {
        to: to.into(),
        subject: "Hello there".into(),
        body: "line one\n.dot line\nlast line".into(),
    }
}

fn write_ca(dir: &Path, s: &FakeSmtp) -> String {
    let p = dir.join("ca.pem");
    std::fs::write(&p, &s.cert_pem).unwrap();
    p.display().to_string()
}

#[tokio::test]
async fn plain_delivery_carries_sender_recipient_subject_and_body() {
    let s = FakeSmtp::start(Mode::Plain, None).await;
    let m = SmtpMailer::new(&cfg(s.port, "tls = \"none\"")).unwrap();
    m.send(mail("alice@example.org")).await.unwrap();
    let got = s.wait_for(1).await;
    assert_eq!(got[0].from, "noreply@example.org");
    assert_eq!(got[0].to, vec!["alice@example.org"]);
    assert!(
        got[0].data.contains("Subject: Hello there"),
        "{}",
        got[0].data
    );
    assert!(got[0].data.contains("From: girust <noreply@example.org>"));
    assert!(
        got[0].data.contains("line one")
            && got[0].data.contains(".dot line")
            && got[0].data.contains("last line")
    );
    assert!(!got[0].over_tls);
}

#[tokio::test]
async fn credentials_are_used_and_wrong_ones_deliver_nothing() {
    let s = FakeSmtp::start(Mode::Plain, Some(("mailer", "s3cret"))).await;
    // loopback host, so credentials without TLS are allowed
    let ok = SmtpMailer::new(&cfg(
        s.port,
        "tls = \"none\"\nusername = \"mailer\"\npassword = \"s3cret\"",
    ))
    .unwrap();
    ok.send(mail("a@example.org")).await.unwrap();
    assert_eq!(s.wait_for(1).await[0].auth_user.as_deref(), Some("mailer"));

    let bad = SmtpMailer::new(&cfg(
        s.port,
        "tls = \"none\"\nusername = \"mailer\"\npassword = \"wrong\"",
    ))
    .unwrap();
    let err = bad
        .send(mail("b@example.org"))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("SMTP"), "{err}");
    assert!(
        !err.contains("wrong"),
        "the password must not appear in errors: {err}"
    );
    assert_eq!(s.messages().len(), 1);
}

#[tokio::test]
async fn starttls_with_a_trusted_certificate_delivers_over_tls() {
    let d = tempfile::tempdir().unwrap();
    let s = FakeSmtp::start(Mode::StartTls, Some(("mailer", "pw"))).await;
    let ca = write_ca(d.path(), &s);
    let m = SmtpMailer::new(&cfg(
        s.port,
        &format!("username = \"mailer\"\npassword = \"pw\"\nca_file = \"{ca}\""),
    ))
    .unwrap();
    m.send(mail("a@example.org")).await.unwrap();
    let got = s.wait_for(1).await;
    assert!(got[0].over_tls && got[0].auth_user.as_deref() == Some("mailer"));
    // nothing but the greeting dance happened before encryption
    let clear = s.clear_commands();
    assert!(
        !clear
            .iter()
            .any(|c| matches!(c.as_str(), "AUTH" | "MAIL" | "RCPT" | "DATA")),
        "{clear:?}"
    );
}

#[tokio::test]
async fn an_untrusted_certificate_is_refused_and_nothing_is_sent_in_the_clear() {
    let s = FakeSmtp::start(Mode::StartTls, Some(("mailer", "pw"))).await;
    // no ca_file: the server's self-signed certificate is not trusted
    let m = SmtpMailer::new(&cfg(s.port, "username = \"mailer\"\npassword = \"pw\"")).unwrap();
    assert!(m.send(mail("a@example.org")).await.is_err());
    assert!(s.messages().is_empty());
    let clear = s.clear_commands();
    assert!(
        !clear
            .iter()
            .any(|c| matches!(c.as_str(), "AUTH" | "MAIL" | "RCPT" | "DATA")),
        "credentials or mail went out unencrypted: {clear:?}"
    );
}

#[tokio::test]
async fn a_server_that_does_not_offer_starttls_never_gets_the_password() {
    let s = FakeSmtp::start(Mode::NoStartTlsOffered, Some(("mailer", "pw"))).await;
    let m = SmtpMailer::new(&cfg(s.port, "username = \"mailer\"\npassword = \"pw\"")).unwrap();
    assert!(
        m.send(mail("a@example.org")).await.is_err(),
        "must not fall back to the clear"
    );
    assert!(s.messages().is_empty());
    let clear = s.clear_commands();
    assert!(
        !clear.iter().any(|c| c == "AUTH"),
        "the client offered credentials in the clear: {clear:?}"
    );
}

#[tokio::test]
async fn implicit_tls_works_with_the_ca_and_fails_without_it() {
    let d = tempfile::tempdir().unwrap();
    let s = FakeSmtp::start(Mode::ImplicitTls, Some(("mailer", "pw"))).await;
    let ca = write_ca(d.path(), &s);
    let ok = SmtpMailer::new(&cfg(
        s.port,
        &format!("tls = \"tls\"\nusername = \"mailer\"\npassword = \"pw\"\nca_file = \"{ca}\""),
    ))
    .unwrap();
    ok.send(mail("a@example.org")).await.unwrap();
    assert!(s.wait_for(1).await[0].over_tls);
    let untrusted = SmtpMailer::new(&cfg(
        s.port,
        "tls = \"tls\"\nusername = \"mailer\"\npassword = \"pw\"",
    ))
    .unwrap();
    assert!(untrusted.send(mail("b@example.org")).await.is_err());
    assert_eq!(s.messages().len(), 1);
}

#[tokio::test]
async fn bad_addresses_and_unusable_settings_are_refused_early() {
    let s = FakeSmtp::start(Mode::Plain, None).await;
    let m = SmtpMailer::new(&cfg(s.port, "tls = \"none\"")).unwrap();
    for bad in [
        "not an address",
        "a@example.org\r\nBcc: x@y.org",
        "a@example.org, b@example.org",
        "",
    ] {
        assert!(m.send(mail(bad)).await.is_err(), "{bad:?}");
    }
    assert!(s.messages().is_empty());
    // a CA file that does not exist, or is not a certificate
    assert!(SmtpMailer::new(&cfg(s.port, "ca_file = \"/nonexistent/ca.pem\"")).is_err());
    let d = tempfile::tempdir().unwrap();
    let junk = d.path().join("junk.pem");
    std::fs::write(&junk, "not a certificate").unwrap();
    assert!(SmtpMailer::new(&cfg(s.port, &format!("ca_file = \"{}\"", junk.display()))).is_err());
    // nobody listening: a clean error, not a hang
    let dead = SmtpMailer::new(&cfg(1, "tls = \"none\"\ntimeout_secs = 5")).unwrap();
    assert!(dead.send(mail("a@example.org")).await.is_err());
}

// ---------------------------------------------------------------------------------------------
// through the command line and the server

fn write_config(dir: &Path, smtp_toml: &str) -> String {
    let p = dir.join("server.toml");
    std::fs::write(&p, format!("[smtp]\n{smtp_toml}\n")).unwrap();
    p.display().to_string()
}

fn girust_bin() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/girust")
}

// multi-threaded: the blocking child process must not stall the fake server it talks to
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_test_mail_command_delivers_and_reports_failures() {
    let _ = TestServer::start().await; // builds the binary
    let d = tempfile::tempdir().unwrap();
    let s = FakeSmtp::start(Mode::Plain, Some(("mailer", "pw"))).await;
    let conf = write_config(
        d.path(),
        &format!(
            "host = \"localhost\"\nport = {}\ntls = \"none\"\nfrom = \"noreply@example.org\"\nusername = \"mailer\"",
            s.port
        ),
    );
    // password only in the environment, as recommended
    let out = Command::new(girust_bin())
        .args([
            "admin",
            "test-mail",
            "--to",
            "ops@example.org",
            "--config",
            &conf,
        ])
        .env("GIRUST_SMTP_PASSWORD", "pw")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got = s.wait_for(1).await;
    assert_eq!(
        (got[0].to[0].as_str(), got[0].auth_user.as_deref()),
        ("ops@example.org", Some("mailer"))
    );

    // no password anywhere: refused at start, naming the setting
    let out = Command::new(girust_bin())
        .args([
            "admin",
            "test-mail",
            "--to",
            "ops@example.org",
            "--config",
            &conf,
        ])
        .env_remove("GIRUST_SMTP_PASSWORD")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("smtp.username"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // wrong password: the command fails and the password is not echoed
    let out = Command::new(girust_bin())
        .args([
            "admin",
            "test-mail",
            "--to",
            "ops@example.org",
            "--config",
            &conf,
        ])
        .env("GIRUST_SMTP_PASSWORD", "nope-nope")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("nope-nope"));
    assert_eq!(s.messages().len(), 1);
}

#[tokio::test]
async fn conflicting_or_unsafe_mail_settings_stop_start_up() {
    let _ = TestServer::start().await;
    let d = tempfile::tempdir().unwrap();
    let run = |conf: &str| {
        let c = write_config(d.path(), conf);
        let out = Command::new(girust_bin())
            .args([
                "admin",
                "test-mail",
                "--to",
                "a@example.org",
                "--config",
                &c,
            ])
            .output()
            .unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (ok, err) = run(
        "host = \"mail.example.org\"\ntls = \"none\"\nusername = \"u\"\npassword = \"p\"\nfrom = \"a@example.org\"",
    );
    assert!(!ok && err.contains("in the clear"), "{err}");
    let (ok, err) = run("host = \"mail.example.org\"\nfrom = \"definitely not valid\"");
    assert!(!ok && err.contains("smtp.from"), "{err}");
    // both ways of sending at once
    let p = d.path().join("both.toml");
    std::fs::write(
        &p,
        "mail_outbox_dir = \"/tmp/x\"\n[smtp]\nhost = \"localhost\"\nfrom = \"a@example.org\"\n",
    )
    .unwrap();
    let out = Command::new(girust_bin())
        .args(["admin", "test-mail", "--to", "a@example.org", "--config"])
        .arg(&p)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not both"));
}

async fn smtp_env(s: &FakeSmtp, d: &Path) -> Env {
    let ca = write_ca(d, s);
    let conf = write_config(
        d,
        &format!(
            "host = \"localhost\"\nport = {}\nfrom = \"girust <noreply@example.org>\"\nusername = \"mailer\"\npassword = \"pw\"\nca_file = \"{ca}\"",
            s.port
        ),
    );
    let server = TestServer::start_custom(&[], &["--config", &conf]).await;
    Env {
        server,
        c: Client::new(),
        outbox: tempfile::tempdir().unwrap(),
    }
}

#[tokio::test]
async fn verification_and_reset_mail_really_travel_over_smtp() {
    let d = tempfile::tempdir().unwrap();
    let s = FakeSmtp::start(Mode::StartTls, Some(("mailer", "pw"))).await;
    let e = smtp_env(&s, d.path()).await;
    let tok = e.user("alice").await;

    let (st, _) = e
        .post(Some(&tok), "/api/v1/auth/verify-email/request", json!({}))
        .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let got = s.wait_for(1).await;
    assert!(got[0].over_tls);
    assert_eq!(got[0].to, vec!["alice@example.org"]);
    let token = token_in(&got[0].data);
    let (st, _) = e
        .post(None, "/api/v1/auth/verify-email", json!({"token": token}))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(e.me(&tok).await["email_verified"], true);

    // and a password reset, in the background path
    e.post(
        None,
        "/api/v1/auth/password-reset/request",
        json!({"email": "alice@example.org"}),
    )
    .await;
    let got = s.wait_for(2).await;
    let token = token_in(&got[1].data);
    let (st, _) = e
        .post(
            None,
            "/api/v1/auth/password-reset",
            json!({"token": token, "new_password": "a brand new passphrase"}),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!e.login("alice", "a brand new passphrase").await.is_empty());
    assert!(e.login("alice", PASSWORD).await.is_empty());
}

#[tokio::test]
async fn when_the_mail_server_is_down_the_request_says_so_and_nothing_secret_leaks() {
    let d = tempfile::tempdir().unwrap();
    let s = FakeSmtp::start(Mode::StartTls, Some(("mailer", "pw"))).await;
    let ca = write_ca(d.path(), &s);
    let conf = write_config(
        d.path(),
        &format!(
            "host = \"localhost\"\nport = 1\ntimeout_secs = 5\nfrom = \"noreply@example.org\"\nusername = \"mailer\"\npassword = \"pw-must-not-leak\"\nca_file = \"{ca}\""
        ),
    );
    let server = TestServer::start_custom(&[], &["--config", &conf]).await;
    let e = Env {
        server,
        c: Client::new(),
        outbox: tempfile::tempdir().unwrap(),
    };
    let tok = e.user("alice").await;
    let r =
        e.c.post(e.url("/api/v1/auth/verify-email/request"))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    let body = r.text().await.unwrap();
    assert!(
        !body.contains("pw-must-not-leak") && !body.contains("localhost"),
        "{body}"
    );
}
