//! Strict parsing of the command an SSH client asks to execute.
//!
//! Git clients send `git-upload-pack '<path>'` or `git-receive-pack '<path>'`. Anything else is
//! refused. The path is turned into a (namespace, repository) pair and never used as a
//! filesystem path: the repository is looked up in the database.

use crate::server::git::process::GitService;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCommand {
    pub service: GitService,
    pub namespace: String,
    pub repo: String,
}

const MAX_NAME_LEN: usize = 100;

pub fn parse_exec_command(command: &str) -> Result<ExecCommand, String> {
    let command = command.trim();
    if command.len() > 1024 {
        return Err("Command too long.".into());
    }
    let (program, rest) = command.split_once(' ').ok_or_else(|| unsupported())?;
    let service = match program {
        "git-upload-pack" => GitService::UploadPack,
        "git-receive-pack" => GitService::ReceivePack,
        _ => return Err(unsupported()),
    };

    let raw = unquote(rest.trim())?;
    let (namespace, repo) = split_repo_path(&raw)?;
    Ok(ExecCommand {
        service,
        namespace,
        repo,
    })
}

fn unsupported() -> String {
    "Only git-upload-pack and git-receive-pack are supported.".to_string()
}

/// Accepts one argument, either bare or wrapped in single quotes. Characters that would need
/// shell escaping are refused outright: valid repository paths never contain them.
fn unquote(arg: &str) -> Result<String, String> {
    let inner = match arg.strip_prefix('\'') {
        Some(rest) => rest
            .strip_suffix('\'')
            .ok_or_else(|| "Malformed repository path.".to_string())?,
        None => arg,
    };
    if inner.is_empty()
        || inner.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | '\\' | '`' | '$')
        })
    {
        return Err("Malformed repository path.".into());
    }
    Ok(inner.to_string())
}

/// `alice/repo`, `/alice/repo.git`, `alice/repo.git/` -> ("alice", "repo"). Names are lowercased,
/// like the HTTP routes, and must be plain `[a-z0-9._-]` segments.
fn split_repo_path(path: &str) -> Result<(String, String), String> {
    let trimmed = path.trim_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let mut parts = trimmed.split('/');
    let (Some(ns), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err("Repository path must look like <namespace>/<repository>.".into());
    };
    let ns = ns.to_lowercase();
    let repo = repo.to_lowercase();
    for name in [&ns, &repo] {
        if name.is_empty()
            || name.len() > MAX_NAME_LEN
            || name == "."
            || name == ".."
            || !name.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')
            })
        {
            return Err("Malformed repository path.".into());
        }
    }
    Ok((ns, repo))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(cmd: &str) -> (GitService, String, String) {
        let c = parse_exec_command(cmd).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        (c.service, c.namespace, c.repo)
    }

    #[test]
    fn accepts_what_git_sends() {
        for cmd in [
            "git-upload-pack 'alice/proj.git'",
            "git-upload-pack '/alice/proj.git'",
            "git-upload-pack '/alice/proj'",
            "git-upload-pack alice/proj",
            "git-upload-pack '/alice/proj.git/'",
            "git-upload-pack '/ALICE/Proj.git'",
        ] {
            assert_eq!(
                ok(cmd),
                (GitService::UploadPack, "alice".into(), "proj".into()),
                "{cmd}"
            );
        }
        assert_eq!(
            ok("git-receive-pack '/alice/my.repo_1-x.git'"),
            (
                GitService::ReceivePack,
                "alice".into(),
                "my.repo_1-x".into()
            )
        );
    }

    #[test]
    fn refuses_other_programs() {
        for cmd in [
            "ls",
            "sh -c id",
            "git-upload-archive 'alice/proj.git'",
            "git upload-pack 'alice/proj.git'",
            "scp -t /tmp",
            "git-upload-pack",
            "",
        ] {
            assert!(parse_exec_command(cmd).is_err(), "{cmd:?} must be refused");
        }
    }

    #[test]
    fn paths_are_names_not_filesystem_paths() {
        // "/etc/passwd" is just namespace "etc", repository "passwd": it can only ever match a
        // database row, never a file, so there is nothing to refuse here.
        assert_eq!(
            ok("git-upload-pack '/etc/passwd'"),
            (GitService::UploadPack, "etc".into(), "passwd".into())
        );
    }

    #[test]
    fn refuses_shell_tricks_and_path_games() {
        for cmd in [
            "git-upload-pack 'alice/proj.git'; id",
            "git-upload-pack 'alice/proj.git' extra",
            "git-upload-pack alice/proj && id",
            "git-upload-pack '$(id)/x'",
            "git-upload-pack '`id`/x'",
            "git-upload-pack 'alice/proj\\'",
            "git-upload-pack \"alice/proj\"",
            "git-upload-pack 'alice/../etc'",
            "git-upload-pack '../alice/proj'",
            "git-upload-pack 'alice/./proj'",
            "git-upload-pack 'alice'",
            "git-upload-pack 'alice/proj/extra'",
            "git-upload-pack ''",
            "git-upload-pack 'a lice/proj'",
            "git-upload-pack 'alice/pr\u{0}oj'",
            "git-upload-pack 'alice/ünï'",
            "git-upload-pack 'alice/.'",
            "git-upload-pack 'alice/..'",
            "git-upload-pack 'alice/pro'j'",
        ] {
            assert!(parse_exec_command(cmd).is_err(), "{cmd:?} must be refused");
        }
        assert!(parse_exec_command(&format!("git-upload-pack '{}'", "a/".repeat(2000))).is_err());
        assert!(
            parse_exec_command(&format!("git-upload-pack 'alice/{}'", "r".repeat(101))).is_err()
        );
    }
}
