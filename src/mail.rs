//! Outgoing email.
//!
//! The server only needs to hand a message to *something* that delivers it, so delivery is a
//! trait ([`Mailer`]). Two implementations ship:
//!
//! * [`FileMailer`] writes every message to a file in a directory (owner-readable only). That is
//!   enough to develop and test the flows, and an operator can point a local delivery agent or a
//!   small script at the directory.
//! * [`smtp::SmtpMailer`] delivers through an SMTP server (`[smtp]` in the configuration), with
//!   enforced TLS by default. It has only been tested against a fake server, not against a real
//!   provider: run `girust admin test-mail` once to see it work with yours.
//! * No mailer at all: features that need email answer `501 Email delivery is not configured`
//!   instead of silently dropping messages.
//!
//! Message bodies carry one-time tokens, so nothing here ever logs a body.

use std::path::PathBuf;

pub mod smtp;

use async_trait::async_trait;
use jiff::Timestamp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    pub to: String,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, thiserror::Error)]
#[error("mail delivery failed: {0}")]
pub struct MailError(pub String);

#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, mail: Mail) -> Result<(), MailError>;
}

/// Writes each message to `<dir>/<unix-millis>-<sequence>-<random>.eml`. A file appears under
/// that name only once it is complete.
pub struct FileMailer {
    dir: PathBuf,
}

impl FileMailer {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

/// Header values must not contain line breaks, or a crafted subject/address could inject headers.
fn header_safe(value: &str) -> Result<&str, MailError> {
    if value.contains(['\r', '\n']) {
        Err(MailError("line break in a header value".into()))
    } else {
        Ok(value)
    }
}

#[async_trait]
impl Mailer for FileMailer {
    async fn send(&self, mail: Mail) -> Result<(), MailError> {
        let text = format!(
            "To: {}\nSubject: {}\nDate: {}\n\n{}\n",
            header_safe(&mail.to)?,
            header_safe(&mail.subject)?,
            jiff::fmt::rfc2822::to_string(&Timestamp::now().to_zoned(jiff::tz::TimeZone::UTC))
                .unwrap_or_default(),
            mail.body
        );
        // time, then a sequence number, so files sort in the order the mails were sent even
        // within one millisecond; the random part only guards against two processes colliding
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            "{}-{:08}-{}.eml",
            Timestamp::now().as_millisecond(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
            uuid::Uuid::new_v4().simple()
        );
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            std::fs::create_dir_all(&dir)?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            // written under a hidden name and renamed when complete, so whoever watches the
            // directory (a delivery agent, a test) never sees a half-written message
            let tmp = dir.join(format!(".{name}.part"));
            let mut f = opts.open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, dir.join(name))
        })
        .await
        .map_err(|e| MailError(e.to_string()))?
        .map_err(|e| MailError(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn file_mailer_writes_a_private_file_and_refuses_header_injection() {
        let d = tempfile::tempdir().unwrap();
        let m = FileMailer::new(d.path().join("out"));
        m.send(Mail {
            to: "a@example.org".into(),
            subject: "Hi".into(),
            body: "token abc".into(),
        })
        .await
        .unwrap();
        let files: Vec<_> = std::fs::read_dir(d.path().join("out"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "no leftover partial files: {files:?}");
        assert!(files[0].extension().is_some_and(|e| e == "eml"));
        let text = std::fs::read_to_string(&files[0]).unwrap();
        assert!(text.contains("To: a@example.org") && text.contains("token abc"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        for bad in [
            Mail {
                to: "a@example.org\nBcc: x@y".into(),
                subject: "s".into(),
                body: "b".into(),
            },
            Mail {
                to: "a@example.org".into(),
                subject: "s\r\nBcc: x@y".into(),
                body: "b".into(),
            },
        ] {
            assert!(m.send(bad).await.is_err());
        }
        assert_eq!(std::fs::read_dir(d.path().join("out")).unwrap().count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watcher_never_sees_a_half_written_message() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("out");
        let m = std::sync::Arc::new(FileMailer::new(&dir));
        let body = "x".repeat(96 * 1024 * 1024);
        let sender = {
            let m = m.clone();
            tokio::spawn(async move {
                m.send(Mail {
                    to: "a@example.org".into(),
                    subject: "big".into(),
                    body,
                })
                .await
                .unwrap();
            })
        };
        let mut seen = 0;
        while !sender.is_finished() || seen == 0 {
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    if e.path().extension().is_some_and(|x| x == "eml") {
                        // length first: cheap enough to poll constantly
                        let len = std::fs::metadata(e.path()).unwrap().len();
                        assert!(
                            len >= 96 * 1024 * 1024,
                            "saw a partial message ({len} bytes)"
                        );
                        seen += 1;
                    }
                }
            }
            std::thread::yield_now();
        }
        sender.await.unwrap();
        assert!(seen > 0);
    }
}
