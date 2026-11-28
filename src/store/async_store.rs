//! Async storage interface used by the server.
//!
//! GENERATED from [`BlockingStore`] by a one-off script; keep the two in sync by hand when
//! adding methods. Any `BlockingStore` (currently SQLite) is usable as an async `Store` through
//! the blanket impl below, which runs each call via [`blocking`] so that database work does not
//! stall the async runtime. A natively async backend implements `Store` directly instead.

use async_trait::async_trait;

use super::BlockingStore;
use crate::error::Result;
use crate::types::*;

/// Runs a blocking closure without stalling the async runtime.
///
/// On a multi-threaded tokio runtime this uses `block_in_place`, which hands the worker's
/// other tasks to another thread; elsewhere (current-thread runtimes, plain threads) it simply
/// runs inline.
pub fn blocking<T>(f: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

#[async_trait]
pub trait Store: Send + Sync {
    async fn initialize(&self) -> Result<()>;
    async fn initialize_with_extensions(&self, extensions: &[&str]) -> Result<()>;
    async fn create_namespace(&self, ns: &Namespace) -> Result<()>;
    async fn get_namespace(&self, id: &str) -> Result<Option<Namespace>>;
    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>>;
    async fn list_namespaces(&self, cursor: &str, limit: i32) -> Result<Vec<Namespace>>;
    async fn update_namespace(&self, ns: &Namespace) -> Result<()>;
    async fn delete_namespace(&self, id: &str) -> Result<bool>;
    async fn create_principal(&self, principal: &Principal) -> Result<()>;
    async fn get_principal(&self, id: &str) -> Result<Option<Principal>>;
    async fn get_principal_by_primary_namespace_id(
        &self,
        namespace_id: &str,
    ) -> Result<Option<Principal>>;
    async fn list_principals(&self, cursor: &str, limit: i32) -> Result<Vec<Principal>>;
    async fn update_principal(&self, principal: &Principal) -> Result<()>;
    async fn delete_principal(&self, id: &str) -> Result<bool>;
    async fn create_token(&self, token: &Token) -> Result<()>;
    async fn get_token_by_id(&self, id: &str) -> Result<Option<Token>>;
    async fn get_token_by_lookup(&self, lookup: &str) -> Result<Option<Token>>;
    async fn list_tokens(&self, cursor: &str, limit: i32) -> Result<Vec<Token>>;
    async fn list_principal_tokens(&self, principal_id: &str) -> Result<Vec<Token>>;
    async fn delete_token(&self, id: &str) -> Result<bool>;
    async fn update_token_last_used(&self, id: &str) -> Result<()>;
    async fn create_repo(&self, repo: &Repo) -> Result<()>;
    async fn get_repo(&self, namespace_id: &str, name: &str) -> Result<Option<Repo>>;
    async fn get_repo_by_id(&self, id: &str) -> Result<Option<Repo>>;
    async fn list_repos(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Repo>>;
    async fn update_repo(&self, repo: &Repo) -> Result<()>;
    async fn delete_repo(&self, id: &str) -> Result<bool>;
    async fn update_repo_last_push(&self, id: &str) -> Result<()>;
    async fn update_repo_size(&self, id: &str, size_bytes: i64) -> Result<()>;
    async fn create_tag(&self, tag: &Tag) -> Result<()>;
    async fn get_tag_by_id(&self, id: &str) -> Result<Option<Tag>>;
    async fn get_tag_by_name(&self, namespace_id: &str, name: &str) -> Result<Option<Tag>>;
    async fn list_tags(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Tag>>;
    async fn update_tag(&self, tag: &Tag) -> Result<()>;
    async fn delete_tag(&self, id: &str) -> Result<bool>;
    async fn count_tag_repos(&self, id: &str) -> Result<i32>;
    async fn add_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<()>;
    async fn remove_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<bool>;
    async fn list_repo_tags(&self, repo_id: &str) -> Result<Vec<Tag>>;
    async fn list_tag_repos(&self, tag_id: &str) -> Result<Vec<Repo>>;
    async fn set_repo_tags(&self, repo_id: &str, tag_ids: &[String]) -> Result<()>;
    async fn get_folder_by_id(&self, id: i64) -> Result<Option<Folder>>;
    async fn get_folder_by_path(&self, namespace_id: &str, path: &str) -> Result<Option<Folder>>;
    async fn ensure_folder_path(&self, namespace_id: &str, path: &str) -> Result<i64>;
    async fn list_all_folders(&self, namespace_id: &str) -> Result<Vec<Folder>>;
    async fn move_folder(&self, id: i64, new_path: &str) -> Result<()>;
    async fn delete_folder(&self, id: i64) -> Result<bool>;
    async fn set_repo_folder(&self, repo_id: &str, folder_id: Option<i64>) -> Result<()>;
    async fn set_repo_folder_by_path(
        &self,
        repo_id: &str,
        namespace_id: &str,
        path: Option<&str>,
    ) -> Result<Option<i64>>;
    async fn list_folder_repos(
        &self,
        namespace_id: &str,
        path: &str,
        recursive: bool,
    ) -> Result<Vec<Repo>>;
    async fn upsert_namespace_grant(&self, grant: &NamespaceGrant) -> Result<()>;
    async fn delete_namespace_grant(&self, principal_id: &str, namespace_id: &str) -> Result<bool>;
    async fn get_namespace_grant(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Option<NamespaceGrant>>;
    async fn list_principal_namespace_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<NamespaceGrant>>;
    async fn list_namespace_grants_for_namespace(
        &self,
        namespace_id: &str,
    ) -> Result<Vec<NamespaceGrant>>;
    async fn count_namespace_principals(&self, namespace_id: &str) -> Result<i32>;
    async fn upsert_repo_grant(&self, grant: &RepoGrant) -> Result<()>;
    async fn delete_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<bool>;
    async fn get_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<Option<RepoGrant>>;
    async fn list_principal_repo_grants(&self, principal_id: &str) -> Result<Vec<RepoGrant>>;
    async fn list_principal_repos_with_grants(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Vec<Repo>>;
    async fn has_repo_grants_in_namespace(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<bool>;
    async fn create_lfs_object(&self, obj: &LfsObject) -> Result<()>;
    async fn get_lfs_object(&self, repo_id: &str, oid: &str) -> Result<Option<LfsObject>>;
    async fn list_lfs_objects(&self, repo_id: &str) -> Result<Vec<LfsObject>>;
    async fn delete_lfs_object(&self, repo_id: &str, oid: &str) -> Result<bool>;
    async fn get_repo_lfs_size(&self, repo_id: &str) -> Result<i64>;
    async fn has_admin_token(&self) -> Result<bool>;
    async fn close(&self) -> Result<()>;
}

#[async_trait]
impl<T: BlockingStore + Send + Sync> Store for T {
    async fn initialize(&self) -> Result<()> {
        blocking(|| BlockingStore::initialize(self))
    }
    async fn initialize_with_extensions(&self, extensions: &[&str]) -> Result<()> {
        blocking(|| BlockingStore::initialize_with_extensions(self, extensions))
    }
    async fn create_namespace(&self, ns: &Namespace) -> Result<()> {
        blocking(|| BlockingStore::create_namespace(self, ns))
    }
    async fn get_namespace(&self, id: &str) -> Result<Option<Namespace>> {
        blocking(|| BlockingStore::get_namespace(self, id))
    }
    async fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>> {
        blocking(|| BlockingStore::get_namespace_by_name(self, name))
    }
    async fn list_namespaces(&self, cursor: &str, limit: i32) -> Result<Vec<Namespace>> {
        blocking(|| BlockingStore::list_namespaces(self, cursor, limit))
    }
    async fn update_namespace(&self, ns: &Namespace) -> Result<()> {
        blocking(|| BlockingStore::update_namespace(self, ns))
    }
    async fn delete_namespace(&self, id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_namespace(self, id))
    }
    async fn create_principal(&self, principal: &Principal) -> Result<()> {
        blocking(|| BlockingStore::create_principal(self, principal))
    }
    async fn get_principal(&self, id: &str) -> Result<Option<Principal>> {
        blocking(|| BlockingStore::get_principal(self, id))
    }
    async fn get_principal_by_primary_namespace_id(
        &self,
        namespace_id: &str,
    ) -> Result<Option<Principal>> {
        blocking(|| BlockingStore::get_principal_by_primary_namespace_id(self, namespace_id))
    }
    async fn list_principals(&self, cursor: &str, limit: i32) -> Result<Vec<Principal>> {
        blocking(|| BlockingStore::list_principals(self, cursor, limit))
    }
    async fn update_principal(&self, principal: &Principal) -> Result<()> {
        blocking(|| BlockingStore::update_principal(self, principal))
    }
    async fn delete_principal(&self, id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_principal(self, id))
    }
    async fn create_token(&self, token: &Token) -> Result<()> {
        blocking(|| BlockingStore::create_token(self, token))
    }
    async fn get_token_by_id(&self, id: &str) -> Result<Option<Token>> {
        blocking(|| BlockingStore::get_token_by_id(self, id))
    }
    async fn get_token_by_lookup(&self, lookup: &str) -> Result<Option<Token>> {
        blocking(|| BlockingStore::get_token_by_lookup(self, lookup))
    }
    async fn list_tokens(&self, cursor: &str, limit: i32) -> Result<Vec<Token>> {
        blocking(|| BlockingStore::list_tokens(self, cursor, limit))
    }
    async fn list_principal_tokens(&self, principal_id: &str) -> Result<Vec<Token>> {
        blocking(|| BlockingStore::list_principal_tokens(self, principal_id))
    }
    async fn delete_token(&self, id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_token(self, id))
    }
    async fn update_token_last_used(&self, id: &str) -> Result<()> {
        blocking(|| BlockingStore::update_token_last_used(self, id))
    }
    async fn create_repo(&self, repo: &Repo) -> Result<()> {
        blocking(|| BlockingStore::create_repo(self, repo))
    }
    async fn get_repo(&self, namespace_id: &str, name: &str) -> Result<Option<Repo>> {
        blocking(|| BlockingStore::get_repo(self, namespace_id, name))
    }
    async fn get_repo_by_id(&self, id: &str) -> Result<Option<Repo>> {
        blocking(|| BlockingStore::get_repo_by_id(self, id))
    }
    async fn list_repos(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Repo>> {
        blocking(|| BlockingStore::list_repos(self, namespace_id, cursor, limit))
    }
    async fn update_repo(&self, repo: &Repo) -> Result<()> {
        blocking(|| BlockingStore::update_repo(self, repo))
    }
    async fn delete_repo(&self, id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_repo(self, id))
    }
    async fn update_repo_last_push(&self, id: &str) -> Result<()> {
        blocking(|| BlockingStore::update_repo_last_push(self, id))
    }
    async fn update_repo_size(&self, id: &str, size_bytes: i64) -> Result<()> {
        blocking(|| BlockingStore::update_repo_size(self, id, size_bytes))
    }
    async fn create_tag(&self, tag: &Tag) -> Result<()> {
        blocking(|| BlockingStore::create_tag(self, tag))
    }
    async fn get_tag_by_id(&self, id: &str) -> Result<Option<Tag>> {
        blocking(|| BlockingStore::get_tag_by_id(self, id))
    }
    async fn get_tag_by_name(&self, namespace_id: &str, name: &str) -> Result<Option<Tag>> {
        blocking(|| BlockingStore::get_tag_by_name(self, namespace_id, name))
    }
    async fn list_tags(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Tag>> {
        blocking(|| BlockingStore::list_tags(self, namespace_id, cursor, limit))
    }
    async fn update_tag(&self, tag: &Tag) -> Result<()> {
        blocking(|| BlockingStore::update_tag(self, tag))
    }
    async fn delete_tag(&self, id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_tag(self, id))
    }
    async fn count_tag_repos(&self, id: &str) -> Result<i32> {
        blocking(|| BlockingStore::count_tag_repos(self, id))
    }
    async fn add_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<()> {
        blocking(|| BlockingStore::add_repo_tag(self, repo_id, tag_id))
    }
    async fn remove_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<bool> {
        blocking(|| BlockingStore::remove_repo_tag(self, repo_id, tag_id))
    }
    async fn list_repo_tags(&self, repo_id: &str) -> Result<Vec<Tag>> {
        blocking(|| BlockingStore::list_repo_tags(self, repo_id))
    }
    async fn list_tag_repos(&self, tag_id: &str) -> Result<Vec<Repo>> {
        blocking(|| BlockingStore::list_tag_repos(self, tag_id))
    }
    async fn set_repo_tags(&self, repo_id: &str, tag_ids: &[String]) -> Result<()> {
        blocking(|| BlockingStore::set_repo_tags(self, repo_id, tag_ids))
    }
    async fn get_folder_by_id(&self, id: i64) -> Result<Option<Folder>> {
        blocking(|| BlockingStore::get_folder_by_id(self, id))
    }
    async fn get_folder_by_path(&self, namespace_id: &str, path: &str) -> Result<Option<Folder>> {
        blocking(|| BlockingStore::get_folder_by_path(self, namespace_id, path))
    }
    async fn ensure_folder_path(&self, namespace_id: &str, path: &str) -> Result<i64> {
        blocking(|| BlockingStore::ensure_folder_path(self, namespace_id, path))
    }
    async fn list_all_folders(&self, namespace_id: &str) -> Result<Vec<Folder>> {
        blocking(|| BlockingStore::list_all_folders(self, namespace_id))
    }
    async fn move_folder(&self, id: i64, new_path: &str) -> Result<()> {
        blocking(|| BlockingStore::move_folder(self, id, new_path))
    }
    async fn delete_folder(&self, id: i64) -> Result<bool> {
        blocking(|| BlockingStore::delete_folder(self, id))
    }
    async fn set_repo_folder(&self, repo_id: &str, folder_id: Option<i64>) -> Result<()> {
        blocking(|| BlockingStore::set_repo_folder(self, repo_id, folder_id))
    }
    async fn set_repo_folder_by_path(
        &self,
        repo_id: &str,
        namespace_id: &str,
        path: Option<&str>,
    ) -> Result<Option<i64>> {
        blocking(|| BlockingStore::set_repo_folder_by_path(self, repo_id, namespace_id, path))
    }
    async fn list_folder_repos(
        &self,
        namespace_id: &str,
        path: &str,
        recursive: bool,
    ) -> Result<Vec<Repo>> {
        blocking(|| BlockingStore::list_folder_repos(self, namespace_id, path, recursive))
    }
    async fn upsert_namespace_grant(&self, grant: &NamespaceGrant) -> Result<()> {
        blocking(|| BlockingStore::upsert_namespace_grant(self, grant))
    }
    async fn delete_namespace_grant(&self, principal_id: &str, namespace_id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_namespace_grant(self, principal_id, namespace_id))
    }
    async fn get_namespace_grant(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Option<NamespaceGrant>> {
        blocking(|| BlockingStore::get_namespace_grant(self, principal_id, namespace_id))
    }
    async fn list_principal_namespace_grants(
        &self,
        principal_id: &str,
    ) -> Result<Vec<NamespaceGrant>> {
        blocking(|| BlockingStore::list_principal_namespace_grants(self, principal_id))
    }
    async fn list_namespace_grants_for_namespace(
        &self,
        namespace_id: &str,
    ) -> Result<Vec<NamespaceGrant>> {
        blocking(|| BlockingStore::list_namespace_grants_for_namespace(self, namespace_id))
    }
    async fn count_namespace_principals(&self, namespace_id: &str) -> Result<i32> {
        blocking(|| BlockingStore::count_namespace_principals(self, namespace_id))
    }
    async fn upsert_repo_grant(&self, grant: &RepoGrant) -> Result<()> {
        blocking(|| BlockingStore::upsert_repo_grant(self, grant))
    }
    async fn delete_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_repo_grant(self, principal_id, repo_id))
    }
    async fn get_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<Option<RepoGrant>> {
        blocking(|| BlockingStore::get_repo_grant(self, principal_id, repo_id))
    }
    async fn list_principal_repo_grants(&self, principal_id: &str) -> Result<Vec<RepoGrant>> {
        blocking(|| BlockingStore::list_principal_repo_grants(self, principal_id))
    }
    async fn list_principal_repos_with_grants(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Vec<Repo>> {
        blocking(|| {
            BlockingStore::list_principal_repos_with_grants(self, principal_id, namespace_id)
        })
    }
    async fn has_repo_grants_in_namespace(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<bool> {
        blocking(|| BlockingStore::has_repo_grants_in_namespace(self, principal_id, namespace_id))
    }
    async fn create_lfs_object(&self, obj: &LfsObject) -> Result<()> {
        blocking(|| BlockingStore::create_lfs_object(self, obj))
    }
    async fn get_lfs_object(&self, repo_id: &str, oid: &str) -> Result<Option<LfsObject>> {
        blocking(|| BlockingStore::get_lfs_object(self, repo_id, oid))
    }
    async fn list_lfs_objects(&self, repo_id: &str) -> Result<Vec<LfsObject>> {
        blocking(|| BlockingStore::list_lfs_objects(self, repo_id))
    }
    async fn delete_lfs_object(&self, repo_id: &str, oid: &str) -> Result<bool> {
        blocking(|| BlockingStore::delete_lfs_object(self, repo_id, oid))
    }
    async fn get_repo_lfs_size(&self, repo_id: &str) -> Result<i64> {
        blocking(|| BlockingStore::get_repo_lfs_size(self, repo_id))
    }
    async fn has_admin_token(&self) -> Result<bool> {
        blocking(|| BlockingStore::has_admin_token(self))
    }
    async fn close(&self) -> Result<()> {
        blocking(|| BlockingStore::close(self))
    }
}
