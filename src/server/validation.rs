use crate::server::response::ApiError;

const MAX_NAMESPACE_NAME_LEN: usize = 64;
const MAX_REPO_NAME_LEN: usize = 100;
const MAX_TAG_NAME_LEN: usize = 64;

/// Names that would collide with current or planned top-level routes, or that would be
/// confusing as an account name. Namespace names double as usernames, so these are refused.
const RESERVED_NAMESPACE_NAMES: &[&str] = &[
    "about",
    "admin",
    "administrator",
    "api",
    "assets",
    "avatars",
    "dashboard",
    "docs",
    "explore",
    "forgot-password",
    "favicon",
    "folders",
    "git",
    "health",
    "help",
    "import",
    "issues",
    "lfs",
    "login",
    "logout",
    "me",
    "metrics",
    "namespaces",
    "new",
    "notifications",
    "null",
    "org",
    "organizations",
    "orgs",
    "pulls",
    "raw",
    "register",
    "reset-password",
    "repo",
    "repos",
    "robots",
    "root",
    "search",
    "security",
    "self",
    "settings",
    "setup",
    "signin",
    "signout",
    "signup",
    "ssh",
    "static",
    "status",
    "system",
    "tags",
    "user",
    "users",
    "verify-email",
    "undefined",
    "webhooks",
];

fn is_valid_name_char(c: char, allow_period: bool) -> bool {
    c.is_ascii_lowercase()
        || c.is_ascii_digit()
        || c == '-'
        || c == '_'
        || (allow_period && c == '.')
}

fn validate_name(
    name: &str,
    entity: &str,
    max_len: usize,
    allow_period: bool,
    forbid_edge_special: bool,
) -> Result<(), String> {
    if name.is_empty() {
        return Err(format!("{entity} name cannot be empty"));
    }
    if name.len() > max_len {
        return Err(format!("{entity} name cannot exceed {max_len} characters"));
    }
    if name.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(format!("{entity} name must be lowercase"));
    }
    if !name.chars().all(|c| is_valid_name_char(c, allow_period)) {
        let mut allowed = "lowercase letters, digits, hyphens, and underscores".to_string();
        if allow_period {
            allowed.push_str(", and periods");
        }
        return Err(format!("{entity} name can only contain {allowed}"));
    }
    if forbid_edge_special {
        if name.starts_with(['-', '_']) {
            return Err(format!(
                "{entity} name cannot start with a hyphen or underscore"
            ));
        }
        if name.ends_with(['-', '_']) {
            return Err(format!(
                "{entity} name cannot end with a hyphen or underscore"
            ));
        }
    }
    Ok(())
}

pub fn validate_namespace_name(name: &str) -> Result<(), String> {
    validate_name(name, "Namespace", MAX_NAMESPACE_NAME_LEN, false, true)?;
    if RESERVED_NAMESPACE_NAMES.contains(&name) {
        return Err(format!("Namespace name '{name}' is reserved"));
    }
    Ok(())
}

pub fn validate_repo_name(name: &str) -> Result<(), ApiError> {
    validate_repo_name_str(name).map_err(ApiError::bad_request)
}

fn validate_repo_name_str(name: &str) -> Result<(), String> {
    validate_name(name, "Repository", MAX_REPO_NAME_LEN, true, false)?;
    if name == "." || name == ".." {
        return Err("Repository name cannot be '.' or '..'".to_string());
    }
    if name.ends_with('.') {
        return Err("Repository name cannot end with a period".to_string());
    }
    if name.ends_with(".git") {
        return Err("Repository name cannot end with '.git'".to_string());
    }
    Ok(())
}

pub fn validate_tag_name(name: &str) -> Result<(), ApiError> {
    // Tags are free-form labels (not part of any URL path), so they may keep upper case.
    let lowered = name.to_ascii_lowercase();
    validate_name(&lowered, "Tag", MAX_TAG_NAME_LEN, false, true).map_err(ApiError::bad_request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_rules() {
        for ok in ["alice", "a", "my-org", "my_org2", "a1"] {
            assert!(validate_namespace_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "Alice", "-a", "_a", "a-", "a_", "a.b", "a b", "a/b", "ünï", "..", "a\u{0}",
        ] {
            assert!(
                validate_namespace_name(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(validate_namespace_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn reserved_namespaces_are_rejected() {
        for r in ["admin", "api", "login", "settings", "git", "new", "explore"] {
            assert!(validate_namespace_name(r).is_err(), "{r}");
        }
        // reserved words are fine as part of a longer name
        assert!(validate_namespace_name("admin-team").is_ok());
        assert!(validate_namespace_name("apiary").is_ok());
    }

    #[test]
    fn repo_rules() {
        for ok in ["repo", "my.repo", ".github", "a_b-c.d", "x"] {
            assert!(validate_repo_name_str(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", ".", "..", "Repo", "repo.git", "repo.", "a b", "a/b", "../x",
        ] {
            assert!(
                validate_repo_name_str(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(validate_repo_name_str(&"a".repeat(101)).is_err());
    }

    #[test]
    fn tags_may_have_upper_case() {
        assert!(validate_tag_name("Backend").is_ok());
        assert!(validate_tag_name("-bad").is_err());
    }
}
