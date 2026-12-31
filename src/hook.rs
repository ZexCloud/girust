//! The `pre-receive` hook that enforces branch protection on pushes.
//!
//! git runs `girust hook pre-receive` once per push with the proposed ref updates on stdin, one
//! `old new refname` line each. The rules that apply to this pusher are in `GIRUST_PROTECT`
//! (see `server::protection::PushPolicy`). Exit status 0 lets the push through; anything else
//! rejects all of it, and what we print to stderr is shown to the pusher.

use std::io::{BufRead, Write};
use std::process::{Command, Stdio};

use crate::server::protection::glob_match;

struct Rule {
    no_push: bool,
    no_force: bool,
    no_delete: bool,
    pattern: String,
}

fn parse_rules(text: &str) -> Vec<Rule> {
    text.lines()
        .filter_map(|l| {
            let (flags, pattern) = l.split_once('\t')?;
            Some(Rule {
                no_push: flags.contains('p'),
                no_force: flags.contains('f'),
                no_delete: flags.contains('d'),
                pattern: pattern.to_string(),
            })
        })
        .collect()
}

fn is_zero(sha: &str) -> bool {
    !sha.is_empty() && sha.chars().all(|c| c == '0')
}

/// The reasons a push is refused (empty: allowed). `fast_forward(old, new)` says whether `new`
/// descends from `old`; None if that could not be found out.
pub fn check(
    rules_text: &str,
    updates: &str,
    fast_forward: &dyn Fn(&str, &str) -> Option<bool>,
) -> Vec<String> {
    let rules = parse_rules(rules_text);
    let mut refused = Vec::new();
    for line in updates.lines() {
        let mut parts = line.split_whitespace();
        let (Some(old), Some(new), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let Some(branch) = name.strip_prefix("refs/heads/") else {
            continue; // tags and other refs are not branches
        };
        let hit: Vec<&Rule> = rules
            .iter()
            .filter(|r| glob_match(&r.pattern, branch))
            .collect();
        if hit.is_empty() {
            continue;
        }
        let (creating, deleting) = (is_zero(old), is_zero(new));
        if hit.iter().any(|r| r.no_push) {
            refused.push(format!(
                "the branch {branch} is protected: changes must come through a pull request"
            ));
        } else if deleting {
            if hit.iter().any(|r| r.no_delete) {
                refused.push(format!(
                    "the branch {branch} is protected and cannot be deleted"
                ));
            }
        } else if !creating && hit.iter().any(|r| r.no_force) {
            match fast_forward(old, new) {
                Some(true) => {}
                Some(false) => refused.push(format!(
                    "the branch {branch} is protected: force pushes are not allowed"
                )),
                None => refused.push(format!(
                    "the branch {branch} is protected and the push could not be checked for a force push"
                )),
            }
        }
    }
    refused
}

fn git_fast_forward(old: &str, new: &str) -> Option<bool> {
    let status = Command::new("git")
        .args(["merge-base", "--is-ancestor", old, new])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    match status.code() {
        Some(0) => Some(true),
        Some(1) => Some(false),
        _ => None,
    }
}

/// Entry point of `girust hook pre-receive`. Returns the process exit code.
pub fn pre_receive() -> i32 {
    let rules = std::env::var("GIRUST_PROTECT").unwrap_or_default();
    if rules.is_empty() {
        return 0;
    }
    let mut input = String::new();
    for line in std::io::stdin().lock().lines() {
        match line {
            Ok(l) => {
                input.push_str(&l);
                input.push('\n');
            }
            Err(_) => break,
        }
    }
    let refused = check(&rules, &input, &git_fast_forward);
    if refused.is_empty() {
        return 0;
    }
    let mut err = std::io::stderr();
    for r in refused {
        let _ = writeln!(err, "girust: {r}");
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";
    const ZERO: &str = "0000000000000000000000000000000000000000";

    fn ff(_: &str, _: &str) -> Option<bool> {
        Some(true)
    }

    #[test]
    fn restricted_branch_refuses_everything() {
        let rules = "p\tmain";
        let upd = format!("{A} {B} refs/heads/main\n");
        assert_eq!(check(rules, &upd, &ff).len(), 1);
        let new = format!("{ZERO} {B} refs/heads/main\n");
        assert_eq!(check(rules, &new, &ff).len(), 1);
        let other = format!("{A} {B} refs/heads/dev\n");
        assert!(check(rules, &other, &ff).is_empty());
    }

    #[test]
    fn force_and_delete_are_told_apart() {
        let rules = "fd\tmain";
        let upd = format!("{A} {B} refs/heads/main\n");
        assert!(check(rules, &upd, &ff).is_empty());
        assert_eq!(check(rules, &upd, &|_, _| Some(false)).len(), 1);
        assert_eq!(check(rules, &upd, &|_, _| None).len(), 1);
        let del = format!("{A} {ZERO} refs/heads/main\n");
        assert_eq!(check(rules, &del, &ff).len(), 1);
        // making the branch is fine
        let mk = format!("{ZERO} {B} refs/heads/main\n");
        assert!(check(rules, &mk, &|_, _| Some(false)).is_empty());
    }

    #[test]
    fn deleting_alone_can_be_allowed_and_tags_are_ignored() {
        let del = format!("{A} {ZERO} refs/heads/main\n");
        assert!(check("f\tmain", &del, &ff).is_empty());
        let tag = format!("{A} {B} refs/tags/main\n");
        assert!(check("pfd\tmain", &tag, &ff).is_empty());
    }

    #[test]
    fn one_bad_ref_is_enough_and_all_are_reported() {
        let rules = "p\tmain\np\trelease/*";
        let upd = format!(
            "{A} {B} refs/heads/main\n{A} {B} refs/heads/ok\n{A} {B} refs/heads/release/1\n"
        );
        assert_eq!(check(rules, &upd, &ff).len(), 2);
    }
}
