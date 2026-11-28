use crate::server::response::{ApiError, StoreResultExt};
use crate::store::Store;
use crate::types::{Permission, Principal, Repo};

/// Returns true if principal has the required permission for a namespace.
/// Primary namespace owners have full access.
pub fn check_namespace_permission(
    store: &dyn Store,
    principal: &Principal,
    namespace_id: &str,
    required: Permission,
) -> Result<bool, ApiError> {
    if principal.primary_namespace_id == namespace_id {
        return Ok(true);
    }

    let grant = store
        .get_namespace_grant(&principal.id, namespace_id)
        .api_err("Failed to check namespace grant")?;

    Ok(grant
        .map(|g| {
            g.allow_bits
                .expand_implied()
                .difference(g.deny_bits.expand_denied())
                .has(required)
        })
        .unwrap_or(false))
}

/// Returns true if principal has the required permission for a repo.
/// Checks both namespace-level and repo-level grants.
pub fn check_repo_permission(
    store: &dyn Store,
    principal: &Principal,
    repo: &Repo,
    required: Permission,
) -> Result<bool, ApiError> {
    if principal.primary_namespace_id == repo.namespace_id {
        return Ok(true);
    }

    let ns_grant = store
        .get_namespace_grant(&principal.id, &repo.namespace_id)
        .api_err("Failed to check namespace grant")?;

    let repo_grant = store
        .get_repo_grant(&principal.id, &repo.id)
        .api_err("Failed to check repo grant")?;

    let mut allow = Permission::default();
    let mut deny = Permission::default();

    if let Some(grant) = ns_grant {
        allow = allow.union(grant.allow_bits.expand_implied());
        deny = deny.union(grant.deny_bits);
    }

    if let Some(grant) = repo_grant {
        allow = allow.union(grant.allow_bits.expand_implied());
        deny = deny.union(grant.deny_bits);
    }

    // Deny is downward-closed: denying read also denies write and admin.
    Ok(allow.difference(deny.expand_denied()).has(required))
}

/// Resolves namespace from optional name or uses principal's primary namespace.
pub fn resolve_namespace_id(
    store: &dyn Store,
    principal: &Principal,
    namespace_name: Option<&str>,
) -> Result<String, ApiError> {
    match namespace_name {
        Some(name) => {
            let ns = store
                .get_namespace_by_name(name)
                .api_err("Failed to lookup namespace")?
                .ok_or_else(|| ApiError::not_found("Namespace not found"))?;
            Ok(ns.id)
        }
        None => Ok(principal.primary_namespace_id.clone()),
    }
}

/// Check if principal has the required namespace permission, returning forbidden error if not.
pub fn require_namespace_permission(
    store: &dyn Store,
    principal: &Principal,
    namespace_id: &str,
    required: Permission,
) -> Result<(), ApiError> {
    if !check_namespace_permission(store, principal, namespace_id, required)? {
        return Err(ApiError::forbidden("Insufficient namespace permissions"));
    }
    Ok(())
}

/// Check if principal has the required repo permission, returning forbidden error if not.
pub fn require_repo_permission(
    store: &dyn Store,
    principal: &Principal,
    repo: &Repo,
    required: Permission,
) -> Result<(), ApiError> {
    if !check_repo_permission(store, principal, repo, required)? {
        return Err(ApiError::forbidden("Insufficient repository permissions"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::store::{SqliteStore, Store};
    use crate::types::{Namespace, NamespaceGrant, RepoGrant};

    struct Fixture {
        _dir: tempfile::TempDir,
        store: SqliteStore,
        owner_ns: Namespace,
        guest: Principal,
        repo: Repo,
        org: Namespace,
        org_repo: Repo,
    }

    fn ns(name: &str) -> Namespace {
        Namespace {
            id: format!("ns-{name}"),
            name: name.to_string(),
            created_at: Utc::now(),
            repo_limit: None,
            storage_limit_bytes: None,
            external_id: None,
        }
    }

    fn repo_in(ns: &Namespace, name: &str, public: bool) -> Repo {
        Repo {
            id: format!("repo-{}-{name}", ns.name),
            namespace_id: ns.id.clone(),
            name: name.to_string(),
            description: None,
            public,
            size_bytes: 0,
            folder_id: None,
            last_push_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::new(dir.path().join("t.db")).unwrap();
        store.initialize().unwrap();

        let owner_ns = ns("owner");
        let guest_ns = ns("guest");
        let org = ns("org");
        for n in [&owner_ns, &guest_ns, &org] {
            store.create_namespace(n).unwrap();
        }
        let guest = Principal {
            id: "p-guest".into(),
            primary_namespace_id: guest_ns.id.clone(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        store.create_principal(&guest).unwrap();
        let repo = repo_in(&owner_ns, "r", false);
        let org_repo = repo_in(&org, "r", false);
        store.create_repo(&repo).unwrap();
        store.create_repo(&org_repo).unwrap();
        Fixture { _dir: dir, store, owner_ns, guest, repo, org, org_repo }
    }

    fn repo_grant(f: &Fixture, allow: Permission, deny: Permission) {
        f.store
            .upsert_repo_grant(&RepoGrant {
                principal_id: f.guest.id.clone(),
                repo_id: f.repo.id.clone(),
                allow_bits: allow,
                deny_bits: deny,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .unwrap();
    }

    fn ns_grant(f: &Fixture, allow: Permission, deny: Permission) {
        f.store
            .upsert_namespace_grant(&NamespaceGrant {
                principal_id: f.guest.id.clone(),
                namespace_id: f.org.id.clone(),
                allow_bits: allow,
                deny_bits: deny,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .unwrap();
    }

    fn can(f: &Fixture, repo: &Repo, p: Permission) -> bool {
        check_repo_permission(&f.store, &f.guest, repo, p).ok().unwrap()
    }

    #[test]
    fn no_grant_means_no_access() {
        let f = fixture();
        assert!(!can(&f, &f.repo, Permission::REPO_READ));
        assert!(f.owner_ns.id != f.guest.primary_namespace_id);
    }

    #[test]
    fn write_implies_read_and_admin_implies_write() {
        let f = fixture();
        repo_grant(&f, Permission::REPO_WRITE, Permission::default());
        assert!(can(&f, &f.repo, Permission::REPO_READ));
        assert!(can(&f, &f.repo, Permission::REPO_WRITE));
        assert!(!can(&f, &f.repo, Permission::REPO_ADMIN));
    }

    #[test]
    fn deny_read_also_denies_write_even_if_write_allowed() {
        // regression: allow write + deny read used to leave write granted
        let f = fixture();
        repo_grant(&f, Permission::REPO_WRITE, Permission::REPO_READ);
        assert!(!can(&f, &f.repo, Permission::REPO_READ));
        assert!(!can(&f, &f.repo, Permission::REPO_WRITE));
        assert!(!can(&f, &f.repo, Permission::REPO_ADMIN));
    }

    #[test]
    fn deny_write_keeps_read() {
        let f = fixture();
        repo_grant(&f, Permission::REPO_ADMIN, Permission::REPO_WRITE);
        assert!(can(&f, &f.repo, Permission::REPO_READ));
        assert!(!can(&f, &f.repo, Permission::REPO_WRITE));
        assert!(!can(&f, &f.repo, Permission::REPO_ADMIN));
    }

    #[test]
    fn namespace_deny_beats_repo_allow() {
        let f = fixture();
        ns_grant(&f, Permission::default(), Permission::REPO_READ);
        f.store
            .upsert_repo_grant(&RepoGrant {
                principal_id: f.guest.id.clone(),
                repo_id: f.org_repo.id.clone(),
                allow_bits: Permission::REPO_ADMIN,
                deny_bits: Permission::default(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .unwrap();
        assert!(!can(&f, &f.org_repo, Permission::REPO_READ));
        assert!(!can(&f, &f.org_repo, Permission::REPO_WRITE));
    }

    #[test]
    fn namespace_grant_covers_repos_and_namespace_deny_cascades() {
        let f = fixture();
        ns_grant(&f, Permission::REPO_WRITE.union(Permission::NAMESPACE_WRITE), Permission::NAMESPACE_READ);
        assert!(can(&f, &f.org_repo, Permission::REPO_WRITE));
        // namespace:read denied => namespace:write denied too
        assert!(!check_namespace_permission(&f.store, &f.guest, &f.org.id, Permission::NAMESPACE_WRITE).ok().unwrap());
        assert!(!check_namespace_permission(&f.store, &f.guest, &f.org.id, Permission::NAMESPACE_READ).ok().unwrap());
    }

    #[test]
    fn primary_namespace_owner_bypasses_grants() {
        let f = fixture();
        let own_repo = repo_in(&ns("guest"), "mine", false);
        let mut own_repo = own_repo;
        own_repo.namespace_id = f.guest.primary_namespace_id.clone();
        assert!(can(&f, &own_repo, Permission::REPO_ADMIN));
    }
}
