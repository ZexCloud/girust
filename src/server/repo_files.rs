//! Keeping a repository's files on disk in step with its database record.
//!
//! A repository lives in two places: the bare git directory
//! (`<data>/repos/<namespace id>/<name>.git`) and its LFS objects (`<data>/lfs/<repo id>/`).
//! Deleting or renaming the record must do the same to the files, otherwise the files leak and a
//! later repository with the same name inherits the old one's contents.
//!
//! Every path here is built from a database id or a validated name; as defence in depth each
//! component is checked again so that a bad record can never make these functions touch anything
//! outside the data directory.

use std::io::{self, ErrorKind};
use std::path::Path;

use tokio::fs;

use crate::server::git::process::repo_path;

/// True if `s` is safe to use as one path component.
fn is_safe_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', '\0'])
}

fn unsafe_component(what: &str, value: &str) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        format!("refusing to touch files for an unsafe {what}: {value:?}"),
    )
}

/// Removes a repository's git directory and LFS objects. Missing files are not an error
/// (repositories created through the API have no directory until the first push).
pub async fn remove_repo_files(
    data_dir: &Path,
    namespace_id: &str,
    repo_name: &str,
    repo_id: &str,
) -> io::Result<()> {
    for (what, value) in [
        ("namespace id", namespace_id),
        ("repository name", repo_name),
        ("repository id", repo_id),
    ] {
        if !is_safe_component(value) {
            return Err(unsafe_component(what, value));
        }
    }

    remove_dir_if_present(&repo_path(data_dir, namespace_id, repo_name)).await?;
    remove_dir_if_present(&data_dir.join("lfs").join(repo_id)).await?;

    // tidy up the namespace directory once its last repository is gone (only if empty)
    let ns_dir = data_dir.join("repos").join(namespace_id);
    match fs::remove_dir(&ns_dir).await {
        Ok(()) => {}
        // not empty, or already gone: both fine
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::DirectoryNotEmpty) => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

async fn remove_dir_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// What [`rename_repo_dir`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum RenameOutcome {
    /// The git directory was moved to the new name.
    Moved,
    /// There was no directory to move (the repository has never been pushed to).
    NothingToMove,
}

/// Moves a repository's git directory to a new name within its namespace.
///
/// Fails with `AlreadyExists` if something already occupies the target, so a rename can never
/// merge into or overwrite another repository's directory. LFS objects are keyed by repository
/// id and do not move.
pub async fn rename_repo_dir(
    data_dir: &Path,
    namespace_id: &str,
    old_name: &str,
    new_name: &str,
) -> io::Result<RenameOutcome> {
    for (what, value) in [
        ("namespace id", namespace_id),
        ("old repository name", old_name),
        ("new repository name", new_name),
    ] {
        if !is_safe_component(value) {
            return Err(unsafe_component(what, value));
        }
    }

    let from = repo_path(data_dir, namespace_id, old_name);
    let to = repo_path(data_dir, namespace_id, new_name);

    if !fs::try_exists(&from).await? {
        return Ok(RenameOutcome::NothingToMove);
    }
    if fs::try_exists(&to).await? {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "a directory for the new name already exists",
        ));
    }
    fs::rename(&from, &to).await?;
    Ok(RenameOutcome::Moved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_repo(data: &Path, ns: &str, name: &str) {
        let dir = data.join("repos").join(ns).join(format!("{name}.git"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    fn make_lfs(data: &Path, repo_id: &str) {
        let dir = data.join("lfs").join(repo_id).join("objects");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("obj"), b"x").unwrap();
    }

    #[test]
    fn component_safety() {
        for ok in ["repo", "a.b", ".github", "7f1c-uuid", "x_y-z"] {
            assert!(is_safe_component(ok), "{ok}");
        }
        for bad in ["", ".", "..", "a/b", "../x", "a\\b", "a\0b", "/abs"] {
            assert!(!is_safe_component(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn removes_git_and_lfs_files_and_an_emptied_namespace_dir() {
        let d = TempDir::new().unwrap();
        make_repo(d.path(), "ns1", "one");
        make_lfs(d.path(), "id1");
        remove_repo_files(d.path(), "ns1", "one", "id1")
            .await
            .unwrap();
        assert!(!d.path().join("repos/ns1/one.git").exists());
        assert!(!d.path().join("lfs/id1").exists());
        assert!(
            !d.path().join("repos/ns1").exists(),
            "empty namespace dir is tidied"
        );
    }

    #[tokio::test]
    async fn siblings_and_other_namespaces_are_untouched() {
        let d = TempDir::new().unwrap();
        make_repo(d.path(), "ns1", "one");
        make_repo(d.path(), "ns1", "two");
        make_repo(d.path(), "ns2", "one");
        make_lfs(d.path(), "id1");
        make_lfs(d.path(), "id2");
        remove_repo_files(d.path(), "ns1", "one", "id1")
            .await
            .unwrap();
        assert!(d.path().join("repos/ns1/two.git/HEAD").exists());
        assert!(d.path().join("repos/ns2/one.git/HEAD").exists());
        assert!(d.path().join("lfs/id2").exists());
        assert!(
            d.path().join("repos/ns1").exists(),
            "namespace dir still has a repo"
        );
    }

    #[tokio::test]
    async fn removing_nothing_is_fine_and_repeatable() {
        let d = TempDir::new().unwrap();
        remove_repo_files(d.path(), "ns", "never-pushed", "id")
            .await
            .unwrap();
        remove_repo_files(d.path(), "ns", "never-pushed", "id")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn unsafe_names_never_touch_anything_outside_the_data_dir() {
        let outside = TempDir::new().unwrap();
        let victim = outside.path().join("victim.git");
        std::fs::create_dir_all(&victim).unwrap();
        let d = TempDir::new().unwrap();
        make_repo(d.path(), "ns", "keep");

        for name in ["../../victim", "..", "a/b"] {
            assert!(
                remove_repo_files(d.path(), "ns", name, "id").await.is_err(),
                "{name}"
            );
            assert!(
                rename_repo_dir(d.path(), "ns", "keep", name).await.is_err(),
                "{name}"
            );
            assert!(
                rename_repo_dir(d.path(), "ns", name, "x").await.is_err(),
                "{name}"
            );
        }
        assert!(
            remove_repo_files(d.path(), "../ns", "keep", "id")
                .await
                .is_err()
        );
        assert!(
            remove_repo_files(d.path(), "ns", "keep", "../lfs")
                .await
                .is_err()
        );
        assert!(victim.exists());
        assert!(d.path().join("repos/ns/keep.git/HEAD").exists());
    }

    #[tokio::test]
    async fn rename_moves_the_directory_and_keeps_the_content() {
        let d = TempDir::new().unwrap();
        make_repo(d.path(), "ns", "old");
        let outcome = rename_repo_dir(d.path(), "ns", "old", "new").await.unwrap();
        assert_eq!(outcome, RenameOutcome::Moved);
        assert!(!d.path().join("repos/ns/old.git").exists());
        assert!(d.path().join("repos/ns/new.git/HEAD").exists());
    }

    #[tokio::test]
    async fn rename_without_a_directory_is_a_no_op_and_never_overwrites() {
        let d = TempDir::new().unwrap();
        assert_eq!(
            rename_repo_dir(d.path(), "ns", "old", "new").await.unwrap(),
            RenameOutcome::NothingToMove
        );

        make_repo(d.path(), "ns", "a");
        make_repo(d.path(), "ns", "b");
        std::fs::write(d.path().join("repos/ns/b.git/MARK"), "b").unwrap();
        let err = rename_repo_dir(d.path(), "ns", "a", "b").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert!(
            d.path().join("repos/ns/a.git/HEAD").exists(),
            "source untouched"
        );
        assert!(
            d.path().join("repos/ns/b.git/MARK").exists(),
            "target untouched"
        );
    }
}
