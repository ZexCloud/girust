//! The git side of pull requests: what a branch pair looks like, and merging it.
//!
//! Everything here works on one bare repository and exact branch names (`refs/heads/NAME`),
//! never on anything a client could make resolve to a different object. A merge computes the
//! result in memory, writes the commit, and only then moves the branch with a compare-and-swap
//! on its old value, so a push that lands in between is never overwritten.

use git2::{Commit, MergeOptions, Oid, Repository, Signature};

#[derive(Debug, PartialEq)]
pub enum MergeError {
    /// The head branch has nothing the base branch lacks.
    NothingToMerge,
    /// The branches change the same lines differently.
    Conflict,
    /// The base branch moved while merging; nothing was changed.
    BaseMoved,
    MissingBranch(String),
    Other(String),
}

impl From<git2::Error> for MergeError {
    fn from(e: git2::Error) -> Self {
        Self::Other(e.message().to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// A merge commit with both branches as parents.
    Merge,
    /// One new commit on the base branch holding the whole change.
    Squash,
}

/// The commit a local branch points to.
pub fn branch_tip(repo: &Repository, name: &str) -> Option<Oid> {
    let full = format!("refs/heads/{name}");
    if !git2::Reference::is_valid_name(&full) {
        return None;
    }
    repo.find_reference(&full)
        .ok()?
        .peel_to_commit()
        .ok()
        .map(|c| c.id())
}

/// How two commits relate, for the pull request page.
#[derive(Debug, PartialEq)]
pub struct Standing {
    pub merge_base: Option<Oid>,
    /// Commits on head that base lacks.
    pub ahead: usize,
    /// Commits on base that head lacks.
    pub behind: usize,
    /// `None` when there is nothing to merge or it could not be decided.
    pub mergeable: Option<bool>,
}

pub fn standing(repo: &Repository, base: Oid, head: Oid) -> Result<Standing, git2::Error> {
    let merge_base = repo.merge_base(base, head).ok();
    let (ahead, behind) = repo.graph_ahead_behind(head, base)?;
    let mergeable = if ahead == 0 {
        None
    } else {
        let b = repo.find_commit(base)?;
        let h = repo.find_commit(head)?;
        let idx = repo.merge_commits(&b, &h, Some(&MergeOptions::new()))?;
        Some(!idx.has_conflicts())
    };
    Ok(Standing {
        merge_base,
        ahead,
        behind,
        mergeable,
    })
}

/// Merges `head` into `base` (both branch names) and returns the new commit on `base`.
pub fn merge(
    repo: &Repository,
    base: &str,
    head: &str,
    method: Method,
    who: &Signature<'_>,
    message: &str,
) -> Result<Oid, MergeError> {
    let base_oid = branch_tip(repo, base).ok_or_else(|| MergeError::MissingBranch(base.into()))?;
    let head_oid = branch_tip(repo, head).ok_or_else(|| MergeError::MissingBranch(head.into()))?;
    let (ahead, _) = repo.graph_ahead_behind(head_oid, base_oid)?;
    if ahead == 0 {
        return Err(MergeError::NothingToMerge);
    }
    let base_commit: Commit<'_> = repo.find_commit(base_oid)?;
    let head_commit = repo.find_commit(head_oid)?;
    let mut index = repo.merge_commits(&base_commit, &head_commit, Some(&MergeOptions::new()))?;
    if index.has_conflicts() {
        return Err(MergeError::Conflict);
    }
    let tree = repo.find_tree(index.write_tree_to(repo)?)?;
    let parents: Vec<&Commit<'_>> = match method {
        Method::Merge => vec![&base_commit, &head_commit],
        Method::Squash => vec![&base_commit],
    };
    let new = repo.commit(None, who, who, message, &tree, &parents)?;
    // move the branch only if it is still where we started from
    match repo.reference_matching(
        &format!("refs/heads/{base}"),
        new,
        true,
        base_oid,
        "merge pull request",
    ) {
        Ok(_) => Ok(new),
        Err(e) if e.code() == git2::ErrorCode::Modified || e.code() == git2::ErrorCode::Locked => {
            Err(MergeError::BaseMoved)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig() -> Signature<'static> {
        Signature::now("Mia", "mia@users.noreply.girust").unwrap()
    }

    /// Commits `files` on top of branch `on` (created from `from` when new) and returns the oid.
    fn commit(repo: &Repository, on: &str, from: Option<&str>, files: &[(&str, &str)]) -> Oid {
        let parent = branch_tip(repo, on).or_else(|| from.and_then(|f| branch_tip(repo, f)));
        let parent = parent.map(|o| repo.find_commit(o).unwrap());
        let mut tb = repo
            .treebuilder(parent.as_ref().map(|p| p.tree().unwrap()).as_ref())
            .unwrap();
        for (name, content) in files {
            tb.insert(name, repo.blob(content.as_bytes()).unwrap(), 0o100644)
                .unwrap();
        }
        let tree = repo.find_tree(tb.write().unwrap()).unwrap();
        let parents: Vec<&Commit<'_>> = parent.iter().collect();
        repo.commit(
            Some(&format!("refs/heads/{on}")),
            &sig(),
            &sig(),
            "change",
            &tree,
            &parents,
        )
        .unwrap()
    }

    fn repo() -> (tempfile::TempDir, Repository) {
        let d = tempfile::tempdir().unwrap();
        let r = Repository::init_bare(d.path()).unwrap();
        commit(&r, "main", None, &[("a.txt", "one\n"), ("b.txt", "base\n")]);
        (d, r)
    }

    #[test]
    fn a_clean_merge_has_two_parents_and_moves_the_base() {
        let (_d, r) = repo();
        commit(&r, "feature", Some("main"), &[("c.txt", "new\n")]);
        commit(&r, "main", None, &[("a.txt", "two\n")]);
        let s = standing(
            &r,
            branch_tip(&r, "main").unwrap(),
            branch_tip(&r, "feature").unwrap(),
        )
        .unwrap();
        assert_eq!((s.ahead, s.behind, s.mergeable), (1, 1, Some(true)));
        let new = merge(&r, "main", "feature", Method::Merge, &sig(), "Merge #1").unwrap();
        assert_eq!(branch_tip(&r, "main"), Some(new));
        let c = r.find_commit(new).unwrap();
        assert_eq!(c.parent_count(), 2);
        let t = c.tree().unwrap();
        assert!(t.get_name("c.txt").is_some() && t.get_name("a.txt").is_some());
    }

    #[test]
    fn a_squash_is_one_commit_with_the_whole_change() {
        let (_d, r) = repo();
        commit(&r, "feature", Some("main"), &[("c.txt", "1\n")]);
        commit(&r, "feature", None, &[("d.txt", "2\n")]);
        let new = merge(&r, "main", "feature", Method::Squash, &sig(), "All of it").unwrap();
        let c = r.find_commit(new).unwrap();
        assert_eq!(c.parent_count(), 1);
        let t = c.tree().unwrap();
        assert!(t.get_name("c.txt").is_some() && t.get_name("d.txt").is_some());
        // the feature branch itself is untouched
        assert_ne!(branch_tip(&r, "feature"), Some(new));
    }

    #[test]
    fn conflicts_are_reported_and_change_nothing() {
        let (_d, r) = repo();
        commit(&r, "feature", Some("main"), &[("b.txt", "feature side\n")]);
        let main_before = commit(&r, "main", None, &[("b.txt", "main side\n")]);
        let s = standing(&r, main_before, branch_tip(&r, "feature").unwrap()).unwrap();
        assert_eq!(s.mergeable, Some(false));
        assert_eq!(
            merge(&r, "main", "feature", Method::Merge, &sig(), "m"),
            Err(MergeError::Conflict)
        );
        assert_eq!(branch_tip(&r, "main"), Some(main_before));
    }

    #[test]
    fn nothing_to_merge_and_missing_branches() {
        let (_d, r) = repo();
        let tip = r.find_commit(branch_tip(&r, "main").unwrap()).unwrap();
        r.branch("same", &tip, false).unwrap();
        assert_eq!(
            merge(&r, "main", "same", Method::Merge, &sig(), "m"),
            Err(MergeError::NothingToMerge)
        );
        assert_eq!(
            merge(&r, "main", "nope", Method::Merge, &sig(), "m"),
            Err(MergeError::MissingBranch("nope".into()))
        );
        // names that are not plain branch names never resolve
        assert!(branch_tip(&r, "../../etc").is_none());
        assert!(branch_tip(&r, "main..x").is_none());
    }
}
