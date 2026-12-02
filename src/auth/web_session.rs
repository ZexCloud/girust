//! Cookie sessions for the web app, and the CSRF checks that go with them.
//!
//! After a web login the browser holds the session token in an `HttpOnly` cookie, so no script
//! (the app's own or an injected one) can read it, plus a readable CSRF cookie. A request that is
//! authenticated *by cookie* and changes something must prove it was made by the app:
//!
//! 1. the browser must not say it is cross-site (`Sec-Fetch-Site`);
//! 2. an `Origin`, if sent, must be this server's own;
//! 3. the `X-CSRF-Token` header must equal the CSRF cookie (a page on another site cannot read
//!    that cookie, so it cannot send the header).
//!
//! On top of that both cookies are `SameSite=Strict`. Requests authenticated with an
//! `Authorization` header (API clients, git) never need any of this, since a browser does not
//! attach those on its own. The cookie is accepted on the REST API only, never for git or LFS.

use axum::http::{HeaderMap, Method, header};

use crate::server::AppState;

pub const CSRF_HEADER: &str = "x-csrf-token";

/// True when the server's public address is https: cookies are then `Secure` and `__Host-`
/// prefixed (which also stops a sibling subdomain from planting one).
pub fn is_secure(state: &AppState) -> bool {
    state
        .public_base_url
        .as_deref()
        .is_some_and(|u| u.starts_with("https://"))
}

pub fn session_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-girust_session"
    } else {
        "girust_session"
    }
}

pub fn csrf_cookie_name(secure: bool) -> &'static str {
    if secure {
        "__Host-girust_csrf"
    } else {
        "girust_csrf"
    }
}

/// The value of one cookie from the `Cookie` header(s).
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

fn cookie(name: &str, value: &str, max_age: i64, http_only: bool, secure: bool) -> String {
    let mut c = format!("{name}={value}; Max-Age={max_age}; Path=/; SameSite=Strict");
    if http_only {
        c.push_str("; HttpOnly");
    }
    if secure {
        c.push_str("; Secure");
    }
    c
}

/// `Set-Cookie` value for the session: unreadable by script.
pub fn session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    cookie(
        session_cookie_name(secure),
        token,
        max_age_secs,
        true,
        secure,
    )
}

/// `Set-Cookie` value for the CSRF token: readable by the app, which echoes it in a header.
pub fn csrf_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    cookie(csrf_cookie_name(secure), token, max_age_secs, false, secure)
}

/// `Set-Cookie` values that remove both cookies.
pub fn clear_cookies(secure: bool) -> [String; 2] {
    [
        cookie(session_cookie_name(secure), "", 0, true, secure),
        cookie(csrf_cookie_name(secure), "", 0, false, secure),
    ]
}

/// Methods that do not change anything, so a cookie alone is enough.
pub fn is_safe_method(m: &Method) -> bool {
    matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

#[derive(Debug, PartialEq, Eq)]
pub enum CsrfError {
    /// The browser says the request comes from another site.
    CrossSite,
    /// The `Origin` is not this server.
    BadOrigin,
    /// The header is missing, does not match the cookie, or is too short to be one of ours.
    BadToken,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn authority(origin: &str) -> Option<&str> {
    origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
        .filter(|a| !a.is_empty() && !a.contains(['/', '@', '?', '#']))
}

/// The proof required of a state-changing request that is authenticated by cookie.
pub fn check_csrf(headers: &HeaderMap, state: &AppState) -> Result<(), CsrfError> {
    let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());

    // (a browser that sends this, says honestly where the request comes from)
    if let Some(site) = get("sec-fetch-site")
        && !matches!(site, "same-origin" | "none")
    {
        return Err(CsrfError::CrossSite);
    }

    if let Some(origin) = get("origin") {
        let host = get("host").map(str::to_ascii_lowercase);
        let public = state
            .public_base_url
            .as_deref()
            .and_then(|u| authority(u.trim_end_matches('/')))
            .map(str::to_ascii_lowercase);
        let origin_authority = authority(origin).map(str::to_ascii_lowercase);
        let ok = origin_authority
            .as_ref()
            .is_some_and(|o| Some(o) == host.as_ref() || Some(o) == public.as_ref());
        if !ok {
            return Err(CsrfError::BadOrigin);
        }
    }

    let secure = is_secure(state);
    let from_cookie = cookie_value(headers, csrf_cookie_name(secure));
    let from_header = get(CSRF_HEADER);
    match (from_cookie, from_header) {
        (Some(c), Some(h)) if c.len() >= 32 && constant_time_eq(c.as_bytes(), h.as_bytes()) => {
            Ok(())
        }
        _ => Err(CsrfError::BadToken),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn state(public: Option<&str>) -> (tempfile::TempDir, AppState) {
        let d = tempfile::tempdir().unwrap();
        let store = crate::store::SqliteStore::new(d.path().join("t.db")).unwrap();
        let st = AppState::new(
            std::sync::Arc::new(store),
            d.path().to_path_buf(),
            public.map(str::to_string),
        );
        (d, st)
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    const T: &str = "0123456789abcdef0123456789abcdef0123";

    #[test]
    fn cookies_are_read_by_name_from_any_cookie_header() {
        let h = headers(&[
            ("cookie", "a=1; girust_session=tok; b=2"),
            ("cookie", "c=3"),
        ]);
        assert_eq!(cookie_value(&h, "girust_session").as_deref(), Some("tok"));
        assert_eq!(cookie_value(&h, "c").as_deref(), Some("3"));
        assert_eq!(cookie_value(&h, "missing"), None);
        // a name that merely ends the same is not the cookie
        assert_eq!(
            cookie_value(
                &headers(&[("cookie", "xgirust_session=no")]),
                "girust_session"
            ),
            None
        );
        assert_eq!(
            cookie_value(&headers(&[("cookie", "girust_session=")]), "girust_session"),
            None
        );
    }

    #[test]
    fn the_cookies_have_the_right_attributes() {
        let s = session_cookie("tok", 3600, false);
        assert_eq!(
            s,
            "girust_session=tok; Max-Age=3600; Path=/; SameSite=Strict; HttpOnly"
        );
        let c = csrf_cookie("csrf", 3600, false);
        assert!(
            !c.contains("HttpOnly") && c.contains("SameSite=Strict"),
            "the app must be able to read it: {c}"
        );
        let s = session_cookie("tok", 3600, true);
        assert!(
            s.starts_with("__Host-girust_session=")
                && s.contains("Secure")
                && s.contains("HttpOnly")
                && s.contains("Path=/"),
            "{s}"
        );
        assert!(
            !s.contains("Domain"),
            "a __Host- cookie must not name a domain"
        );
        let gone = clear_cookies(true);
        assert!(
            gone.iter()
                .all(|c| c.contains("Max-Age=0") && c.contains("Secure"))
        );
    }

    #[test]
    fn a_state_changing_cookie_request_needs_the_matching_token() {
        let (_d, st) = state(None);
        let ok = headers(&[
            ("cookie", &format!("girust_csrf={T}")),
            ("x-csrf-token", T),
            ("host", "x:1"),
        ]);
        assert_eq!(check_csrf(&ok, &st), Ok(()));
        for (what, h) in [
            (
                "no header",
                headers(&[("cookie", &format!("girust_csrf={T}"))]),
            ),
            ("no cookie", headers(&[("x-csrf-token", T)])),
            (
                "different token",
                headers(&[
                    ("cookie", &format!("girust_csrf={T}")),
                    ("x-csrf-token", "0123456789abcdef0123456789abcdef0124"),
                ]),
            ),
            (
                "short token",
                headers(&[("cookie", "girust_csrf=abc"), ("x-csrf-token", "abc")]),
            ),
            (
                "empty",
                headers(&[("cookie", "girust_csrf="), ("x-csrf-token", "")]),
            ),
        ] {
            assert_eq!(check_csrf(&h, &st), Err(CsrfError::BadToken), "{what}");
        }
    }

    #[test]
    fn origin_and_fetch_metadata_must_say_same_site() {
        let (_d, st) = state(Some("https://git.example.org"));
        let base = |extra: &[(&str, &str)]| {
            let mut v = vec![
                ("cookie", format!("__Host-girust_csrf={T}")),
                ("x-csrf-token", T.to_string()),
                ("host", "git.example.org".to_string()),
            ];
            v.extend(extra.iter().map(|(k, x)| (*k, x.to_string())));
            let mut h = HeaderMap::new();
            for (k, x) in v {
                h.append(
                    axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(&x).unwrap(),
                );
            }
            h
        };
        assert_eq!(check_csrf(&base(&[]), &st), Ok(()));
        assert_eq!(
            check_csrf(&base(&[("origin", "https://git.example.org")]), &st),
            Ok(())
        );
        assert_eq!(
            check_csrf(&base(&[("origin", "https://GIT.example.org")]), &st),
            Ok(()),
            "case does not matter"
        );
        assert_eq!(
            check_csrf(&base(&[("sec-fetch-site", "same-origin")]), &st),
            Ok(())
        );
        assert_eq!(
            check_csrf(&base(&[("sec-fetch-site", "none")]), &st),
            Ok(())
        );
        for bad in [
            "https://evil.example",
            "https://git.example.org.evil.example",
            "http://git.example.org@evil.example",
            "null",
            "",
            "git.example.org",
            "https://",
        ] {
            assert_eq!(
                check_csrf(&base(&[("origin", bad)]), &st),
                Err(CsrfError::BadOrigin),
                "{bad:?}"
            );
        }
        for site in ["cross-site", "same-site", "weird"] {
            assert_eq!(
                check_csrf(&base(&[("sec-fetch-site", site)]), &st),
                Err(CsrfError::CrossSite),
                "{site}"
            );
        }
    }

    #[test]
    fn safe_methods_need_nothing() {
        assert!(
            is_safe_method(&Method::GET)
                && is_safe_method(&Method::HEAD)
                && is_safe_method(&Method::OPTIONS)
        );
        for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(!is_safe_method(&m), "{m}");
        }
    }
}
