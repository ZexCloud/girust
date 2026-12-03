//! Markdown to safe HTML, for READMEs and Markdown files shown in the web app.
//!
//! Two independent layers, so a mistake in one does not become script in a page:
//! 1. `pulldown-cmark` parses the Markdown; every piece of **raw HTML** in it becomes plain
//!    text (escaped), so author HTML never reaches the output at all. Links and images are
//!    rewritten here: relative ones point into the repository, **remote images are not loaded**
//!    (they become links, so a README cannot track whoever views it).
//! 2. `ammonia` then filters the generated HTML with an allowlist (no scripts, no event
//!    handlers, only http/https/mailto links, `rel="noopener noreferrer nofollow"`).
//!
//! Input is capped, and nesting depth is bounded by the parser; see the tests.

use std::collections::HashSet;

use pulldown_cmark::{CowStr, Event, Options, Parser, Tag, TagEnd};

/// Longest input that is rendered; the caller falls back to plain text above this.
pub const MAX_RENDER_BYTES: usize = 512 * 1024;

/// Where relative links and images of the document being rendered should point.
pub struct Links<'a> {
    /// The app address of the repository, e.g. `/alice/demo` (no trailing slash).
    pub page_base: &'a str,
    /// The API address of the repository's files, e.g. `/api/v1/repos/ID/blob`.
    pub raw_base: &'a str,
    /// The ref being shown (a branch, tag or commit).
    pub reference: &'a str,
    /// Directory of the document inside the repository (`""` for the root).
    pub dir: &'a str,
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn enc_path(p: &str) -> String {
    p.split('/').map(enc).collect::<Vec<_>>().join("/")
}

/// `href` resolved against `dir`, as a repository path with no `..` left, or None if it climbs
/// out of the repository.
fn resolve(dir: &str, href: &str) -> Option<String> {
    let mut parts: Vec<&str> = if href.starts_with('/') {
        Vec::new()
    } else {
        dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for seg in href.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

#[derive(PartialEq)]
enum Kind {
    Anchor,
    External,
    Relative,
    Refused,
}

fn classify(url: &str) -> Kind {
    let u = url.trim();
    if u.is_empty() {
        return Kind::Refused;
    }
    if u.starts_with('#') {
        return Kind::Anchor;
    }
    if u.starts_with("//") || u.contains('\\') || u.chars().any(|c| c.is_control()) {
        return Kind::Refused;
    }
    let lower = u.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("mailto:")
    {
        return Kind::External;
    }
    // any other scheme (javascript:, data:, vbscript:, file:, ...) is refused; a colon before
    // the first slash, query or fragment makes it one
    let end = u.find(['/', '?', '#']).unwrap_or(u.len());
    if u[..end].contains(':') {
        return Kind::Refused;
    }
    Kind::Relative
}

fn rewrite_link(url: &str, l: &Links) -> Option<String> {
    match classify(url) {
        Kind::Anchor | Kind::External => Some(url.trim().to_string()),
        Kind::Refused => None,
        Kind::Relative => {
            let (path, frag) = match url.split_once('#') {
                Some((p, f)) => (p, Some(f)),
                None => (url, None),
            };
            let path = path.split('?').next().unwrap_or("");
            let target = resolve(l.dir, path)?;
            let mut out = format!("{}?ref={}", l.page_base, enc(l.reference));
            if !target.is_empty() {
                out.push_str("&path=");
                out.push_str(&enc(&target));
            }
            if let Some(f) = frag {
                out.push('#');
                out.push_str(&enc(f));
            }
            Some(out)
        }
    }
}

fn rewrite_image(url: &str, l: &Links) -> Option<String> {
    match classify(url) {
        Kind::Relative => {
            let path = url.split(['?', '#']).next().unwrap_or("");
            let target = resolve(l.dir, path)?;
            if target.is_empty() {
                return None;
            }
            Some(format!(
                "{}/{}/{}?raw=true",
                l.raw_base,
                enc(l.reference),
                enc_path(&target)
            ))
        }
        _ => None,
    }
}

/// Renders `markdown` to HTML that is safe to put in a page.
pub fn render(markdown: &str, links: &Links) -> String {
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    opts.insert(Options::ENABLE_TASKLISTS);

    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Keep,
        /// a link that is not allowed: only its text is kept
        DropLink,
        /// an image that is not loaded: shown as a link to it (remote) or as text
        ImageAsLink,
        ImageAsText,
    }
    let mut events: Vec<Event> = Vec::new();
    let mut stack: Vec<Mode> = Vec::new();
    for ev in Parser::new_ext(markdown, opts) {
        match ev {
            // author HTML is text, never markup
            Event::Html(h) | Event::InlineHtml(h) => events.push(Event::Text(h)),
            Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }) => match rewrite_link(&dest_url, links) {
                Some(dest) => {
                    stack.push(Mode::Keep);
                    events.push(Event::Start(Tag::Link {
                        link_type,
                        dest_url: CowStr::from(dest),
                        title,
                        id,
                    }));
                }
                None => stack.push(Mode::DropLink),
            },
            Event::Start(Tag::Image {
                link_type,
                dest_url,
                title,
                id,
            }) => {
                if let Some(src) = rewrite_image(&dest_url, links) {
                    stack.push(Mode::Keep);
                    events.push(Event::Start(Tag::Image {
                        link_type,
                        dest_url: CowStr::from(src),
                        title,
                        id,
                    }));
                } else if classify(&dest_url) == Kind::External {
                    stack.push(Mode::ImageAsLink);
                    events.push(Event::Start(Tag::Link {
                        link_type,
                        dest_url: CowStr::from(dest_url.trim().to_string()),
                        title,
                        id,
                    }));
                } else {
                    stack.push(Mode::ImageAsText);
                }
            }
            Event::End(TagEnd::Link) => match stack.pop().unwrap_or(Mode::Keep) {
                Mode::DropLink => {}
                _ => events.push(Event::End(TagEnd::Link)),
            },
            Event::End(TagEnd::Image) => match stack.pop().unwrap_or(Mode::Keep) {
                Mode::ImageAsLink => events.push(Event::End(TagEnd::Link)),
                Mode::ImageAsText => {}
                _ => events.push(Event::End(TagEnd::Image)),
            },
            other => events.push(other),
        }
    }
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, events.into_iter());
    sanitize(&html)
}

fn sanitize(html: &str) -> String {
    let mut b = ammonia::Builder::default();
    b.add_tags(["input"])
        .add_tag_attributes("input", ["type", "checked", "disabled"])
        .add_tag_attributes("img", ["alt", "title", "src"])
        .link_rel(Some("noopener noreferrer nofollow"))
        .url_schemes(HashSet::from(["http", "https", "mailto"]))
        .url_relative(ammonia::UrlRelative::PassThrough)
        .attribute_filter(|element, attribute, value| {
            if element == "input" {
                // only inert, disabled checkboxes (task lists)
                return match attribute {
                    "type" => (value == "checkbox").then_some(value.into()),
                    _ => Some(value.into()),
                };
            }
            Some(value.into())
        });
    b.clean(html).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links() -> Links<'static> {
        Links {
            page_base: "/al/demo",
            raw_base: "/api/v1/repos/R/blob",
            reference: "main",
            dir: "docs",
        }
    }
    fn r(md: &str) -> String {
        render(md, &links())
    }

    #[test]
    fn ordinary_markdown_renders() {
        let h = r(
            "# Title\n\nsome *emphasis* and `code`\n\n- a\n- b\n\n| x | y |\n|---|---|\n| 1 | 2 |\n\n~~gone~~\n",
        );
        assert!(h.contains("<h1>Title</h1>"));
        assert!(h.contains("<em>emphasis</em>") && h.contains("<code>code</code>"));
        assert!(h.contains("<li>a</li>") && h.contains("<table>") && h.contains("<del>gone</del>"));
    }

    #[test]
    fn raw_html_is_text_not_markup() {
        for evil in [
            "<script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "text <b onmouseover=alert(1)>x</b>",
            "<iframe src=\"https://evil\"></iframe>",
            "<a href=\"javascript:alert(1)\">x</a>",
            "<style>*{display:none}</style>",
            "<svg onload=alert(1)>",
        ] {
            let h = r(evil);
            assert!(!h.contains("<script"), "{evil}: {h}");
            assert!(!h.contains("<img"), "{evil}: {h}");
            assert!(
                !h.contains("<iframe") && !h.contains("<style") && !h.contains("<svg"),
                "{evil}: {h}"
            );
            assert!(!h.contains("onerror=") || h.contains("&lt;"), "{evil}: {h}");
            assert!(!h.contains("<a "), "{evil}: {h}");
            // what was written is shown, escaped
            assert!(h.contains("&lt;"), "{evil}: {h}");
        }
    }

    #[test]
    fn dangerous_link_schemes_are_dropped() {
        for url in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "  javascript:alert(1)",
            "java\nscript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD4=",
            "vbscript:x",
            "file:///etc/passwd",
            "//evil.example/x",
            "\\\\evil\\x",
        ] {
            let h = r(&format!("[click]({url})"));
            let lower = h.to_ascii_lowercase();
            assert!(
                !lower.contains("javascript:")
                    && !lower.contains("data:")
                    && !lower.contains("vbscript:")
                    && !lower.contains("file:"),
                "{url}: {h}"
            );
            assert!(
                !lower.contains("href=\"//") && !lower.contains("evil.example"),
                "{url}: {h}"
            );
            assert!(h.contains("click"), "{url}: the text stays: {h}");
        }
        // the same through an autolink and a reference-style link
        let h = r("<javascript:alert(1)>\n\n[x][a]\n\n[a]: javascript:alert(2)\n");
        assert!(!h.to_ascii_lowercase().contains("href=\"javascript"), "{h}");
    }

    #[test]
    fn external_links_are_marked_and_safe() {
        let h = r("[site](https://example.org/a?b=1&c=2) and [mail](mailto:a@b.org)");
        assert!(
            h.contains("href=\"https://example.org/a?b=1&amp;c=2\""),
            "{h}"
        );
        assert!(h.contains("rel=\"noopener noreferrer nofollow\""), "{h}");
        assert!(h.contains("mailto:a@b.org"));
    }

    #[test]
    fn relative_links_point_into_the_repository() {
        let h =
            r("[a](other.md) [b](../README.md#intro) [c](/top.md) [d](<sub/x y.md>) [e](#local)");
        assert!(
            h.contains("href=\"/al/demo?ref=main&amp;path=docs%2Fother.md\""),
            "{h}"
        );
        assert!(
            h.contains("href=\"/al/demo?ref=main&amp;path=README.md#intro\""),
            "{h}"
        );
        assert!(
            h.contains("href=\"/al/demo?ref=main&amp;path=top.md\""),
            "{h}"
        );
        assert!(h.contains("path=docs%2Fsub%2Fx%20y.md"), "{h}");
        assert!(h.contains("href=\"#local\""), "{h}");
    }

    #[test]
    fn links_cannot_climb_out_of_the_repository() {
        let h = r("[x](../../../etc/passwd)");
        assert!(!h.contains("etc"), "{h}");
        assert!(!h.contains("<a "), "no empty link is left behind: {h}");
        assert!(h.contains("x"), "{h}");
    }

    #[test]
    fn a_ref_with_odd_characters_is_escaped() {
        let l = Links {
            reference: "feat/\"x\"&y",
            ..links()
        };
        let h = render("[a](b.md)\n\n![i](p.png)", &l);
        assert!(h.contains("ref=feat%2F%22x%22%26y"), "{h}");
        assert!(!h.contains("\"x\""), "{h}");
    }

    #[test]
    fn remote_images_are_never_loaded() {
        for url in [
            "https://tracker.example/p.gif",
            "http://x/y.png",
            "data:image/svg+xml,<svg onload=alert(1)>",
            "javascript:alert(1)",
            "//t.example/p.png",
        ] {
            let h = r(&format!("![alt text]({url})"));
            assert!(!h.contains("<img"), "{url}: {h}");
            assert!(!h.contains("src="), "{url}: {h}");
            assert!(h.contains("alt text"), "{url}: {h}");
        }
        let h = r("![logo](https://example.org/l.png)");
        assert!(
            h.contains("<a href=\"https://example.org/l.png\""),
            "remote image is a link: {h}"
        );
    }

    #[test]
    fn relative_images_use_the_sandboxed_raw_url() {
        let h = r("![d](<img/a b.png>) ![up](../top.png) ![esc](../../../x.png)");
        assert!(
            h.contains("src=\"/api/v1/repos/R/blob/main/docs/img/a%20b.png?raw=true\""),
            "{h}"
        );
        assert!(
            h.contains("src=\"/api/v1/repos/R/blob/main/top.png?raw=true\""),
            "{h}"
        );
        assert_eq!(
            h.matches("<img").count(),
            2,
            "the one that climbs out is dropped: {h}"
        );
    }

    #[test]
    fn task_lists_are_inert_checkboxes() {
        let h = r("- [x] done\n- [ ] todo\n");
        assert!(h.contains("type=\"checkbox\""), "{h}");
        assert!(h.contains("disabled"), "{h}");
        // a hand-written input is text, and cannot become anything else
        let h = r("<input type=\"text\" onfocus=\"alert(1)\" autofocus>");
        assert!(!h.contains("<input"), "{h}");
    }

    #[test]
    fn code_blocks_keep_their_text_escaped() {
        let h = r("```html\n<script>alert(1)</script>\n```\n");
        assert!(h.contains("&lt;script&gt;"), "{h}");
        assert!(!h.contains("<script"), "{h}");
    }

    #[test]
    fn deep_nesting_does_not_blow_the_stack() {
        let quote = format!("{}x", "> ".repeat(2000));
        let list: String = (0..500)
            .map(|i| format!("{}- a\n", "  ".repeat(i)))
            .collect();
        let emph = format!("{}x{}", "*".repeat(5000), "*".repeat(5000));
        let brackets = "[".repeat(20000) + &"]".repeat(20000);
        let h = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                [
                    r(&quote).len(),
                    r(&list).len(),
                    r(&emph).len(),
                    r(&brackets).len(),
                ]
            })
            .unwrap()
            .join()
            .expect("no stack overflow with a 2 MiB stack");
        assert!(h.iter().all(|n| *n > 0));
    }
}
