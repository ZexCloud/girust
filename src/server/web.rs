//! Serving the web app (a single-page app built into static files) and the security headers.
//!
//! The app is embedded in the binary (`web/dist/`, built by `npm run build`) or, when
//! `--web-dir` is given, read from a directory. Requests that are not for the API, git or health
//! are answered with a file if there is one, and otherwise with `index.html`, so the app's own
//! router can handle the address (a missing *file* such as `/assets/gone.js` is a real 404).
//!
//! A binary built without the app still works: it answers with a short page saying so.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use rust_embed::RustEmbed;

use super::AppState;

#[derive(RustEmbed)]
#[folder = "web/dist/"]
struct Embedded;

/// Where the app's files come from.
#[derive(Debug, Clone)]
pub enum WebAssets {
    /// Compiled into the binary.
    Embedded,
    /// Read from a directory (never outside it).
    Dir(PathBuf),
}

pub struct Asset {
    pub bytes: Cow<'static, [u8]>,
    /// A strong validator for conditional requests.
    pub etag: String,
}

impl WebAssets {
    /// A file by its path below the app root (no leading slash), or `None`. Anything that is not a
    /// plain relative path of normal components, and anything that resolves outside the root
    /// (for example through a symlink), is `None`.
    pub fn get(&self, path: &str) -> Option<Asset> {
        let clean = clean_path(path)?;
        match self {
            Self::Embedded => {
                let f = Embedded::get(&clean)?;
                Some(Asset {
                    etag: format!("\"{}\"", hex::encode(f.metadata.sha256_hash())),
                    bytes: f.data,
                })
            }
            Self::Dir(root) => {
                let root = root.canonicalize().ok()?;
                // canonicalising resolves symlinks, so a link pointing out of the root is caught
                let file = root.join(&clean).canonicalize().ok()?;
                if !file.starts_with(&root) || !file.is_file() {
                    return None;
                }
                let bytes = std::fs::read(&file).ok()?;
                use sha2::{Digest, Sha256};
                Some(Asset {
                    etag: format!("\"{}\"", hex::encode(Sha256::digest(&bytes))),
                    bytes: Cow::Owned(bytes),
                })
            }
        }
    }
}

/// `a/b.js` for `/a/b.js`; `None` for anything that is not a plain path of ordinary names:
/// a `.` or `..` segment, a backslash, a colon (Windows drive prefixes and alternate data
/// streams), a NUL, or nothing at all. Empty segments (`a//b`) are collapsed.
///
/// Checked by hand, segment by segment, instead of through `std::path`, whose normalisation
/// differs between platforms.
fn clean_path(path: &str) -> Option<String> {
    if path.contains(['\\', '\0']) {
        return None;
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" => {}
            "." | ".." => return None,
            s if s.contains(':') => return None,
            s => parts.push(s),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// What the app's own pages may load: only this origin, no inline script, no frames.
pub const APP_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
/// Everything that is not the app (JSON, raw files, git): nothing may be loaded or framed.
pub const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'";

const PLACEHOLDER: &str = "girust: the web interface is not built into this binary.\n\nBuild it with `cd web && npm ci && npm run build` and rebuild girust, or point --web-dir at a built copy. The API at /api/v1 works either way.\n";

/// The fallback for every request no route matched.
pub async fn fallback(State(state): State<Arc<AppState>>, req: Request) -> Response {
    let path = req.uri().path().to_string();
    // addresses that belong to the server never fall through to the app
    if path == "/api"
        || path.starts_with("/api/")
        || path == "/git"
        || path.starts_with("/git/")
        || path == "/health"
    {
        return not_found_json();
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if path == "/robots.txt" {
        // what crawlers are told is the operator's choice (`noindex`)
        let body = if state.noindex {
            "User-agent: *\nDisallow: /\n"
        } else {
            "User-agent: *\nDisallow: /api/\nDisallow: /git/\n"
        };
        return (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            body,
        )
            .into_response();
    }
    serve(
        &state.web,
        &path,
        req.headers(),
        *req.method() == Method::HEAD,
    )
}

fn not_found_json() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"data":null,"error":"Not found"}"#,
    )
        .into_response()
}

/// Answers a GET or HEAD for the app: the file, else (for an address that is not a file) the
/// app's `index.html`, else the "not built" page.
pub fn serve(web: &WebAssets, path: &str, req_headers: &HeaderMap, head_only: bool) -> Response {
    let last = path.rsplit('/').next().unwrap_or("");
    let looks_like_file = last.contains('.');

    let (asset, name) = match clean_path(path).and_then(|p| web.get(&p).map(|a| (a, p))) {
        Some((a, p)) => (a, p),
        // a missing file is a 404; a missing address is the app's to route
        None if looks_like_file => return StatusCode::NOT_FOUND.into_response(),
        None => match web.get("index.html") {
            Some(a) => (a, "index.html".to_string()),
            None => {
                return (
                    StatusCode::NOT_IMPLEMENTED,
                    [
                        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        (header::CONTENT_SECURITY_POLICY, API_CSP),
                        (header::CACHE_CONTROL, "no-store"),
                    ],
                    PLACEHOLDER,
                )
                    .into_response();
            }
        },
    };

    let is_index = name == "index.html";
    let mut h = HeaderMap::new();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(&name)),
    );
    if let Ok(v) = HeaderValue::from_str(&asset.etag) {
        h.insert(header::ETAG, v);
    }
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if name.starts_with("assets/") {
            // build output with a hash in the name: never changes
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    if is_index || name.ends_with(".html") {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(APP_CSP),
        );
    }

    if req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == asset.etag))
    {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    let body = if head_only {
        Body::empty()
    } else {
        Body::from(asset.bytes.into_owned())
    };
    (StatusCode::OK, h, body).into_response()
}

/// Headers every response gets. Existing ones are kept (the app sets its own CSP, raw files set a
/// sandbox), so this only fills in what is missing.
pub async fn security_headers(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path_is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let defaults: [(HeaderName, &'static str); 5] = [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            "same-origin",
        ),
        (header::CONTENT_SECURITY_POLICY, API_CSP),
    ];
    for (name, value) in defaults {
        h.entry(name).or_insert(HeaderValue::from_static(value));
    }
    // what the API says about people and repositories is not for any cache to keep
    if path_is_api && !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    // the operator asked search engines to stay away
    if state.noindex {
        h.entry(HeaderName::from_static("x-robots-tag"))
            .or_insert(HeaderValue::from_static("noindex, nofollow"));
    }
    // only worth saying when the public address is https (this server itself speaks plain http)
    if state
        .public_base_url
        .as_deref()
        .is_some_and(|u| u.starts_with("https://"))
    {
        h.entry(header::STRICT_TRANSPORT_SECURITY)
            .or_insert(HeaderValue::from_static("max-age=31536000"));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_relative_paths_are_accepted() {
        for ok in [
            "index.html",
            "/index.html",
            "assets/app-1.js",
            "///a/b/c.css",
        ] {
            assert!(clean_path(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "/",
            "..",
            "../x",
            "a/../b",
            "a/./b",
            "./a",
            "a\\b",
            "..\\x",
            "a\0b",
            "/a/../../etc/passwd",
            "C:/x",
            "a:b",
            "file.txt::$DATA",
            "/a/.",
            "a/..",
        ] {
            assert!(clean_path(bad).is_none(), "{bad:?}");
        }
        assert_eq!(clean_path("/a//b.js").unwrap(), "a/b.js");
    }

    #[test]
    fn types_are_right_and_unknown_is_a_download() {
        assert_eq!(
            content_type("assets/a.js"),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert_eq!(content_type("x.woff2"), "font/woff2");
        assert_eq!(content_type("x.unknown"), "application/octet-stream");
        assert_eq!(content_type("noext"), "application/octet-stream");
    }

    #[test]
    fn the_app_policy_allows_no_inline_script_and_no_framing() {
        for csp in [APP_CSP, API_CSP] {
            assert!(csp.contains("frame-ancestors 'none'"));
            assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
            assert!(csp.starts_with("default-src 'none'"));
        }
        assert!(APP_CSP.contains("script-src 'self'") && APP_CSP.contains("connect-src 'self'"));
    }
}
