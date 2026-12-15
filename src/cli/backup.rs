//! `girust admin backup`, `restore` and `check`: keeping the data safe and knowing that it is.
//!
//! A backup is one `.tar.gz` holding everything in the data directory that matters: a consistent
//! snapshot of the SQLite database (taken with `VACUUM INTO`, which is safe while the server runs),
//! the bare git repositories, LFS objects, the key that seals stored secrets, the SSH host key and
//! the bootstrap admin token, plus a manifest with a checksum of the database.
//!
//! Repositories are copied while the server may be writing to them. Each repository is archived
//! with its refs, `HEAD` and config **before** its `objects/`: objects are only ever added, so
//! every ref in the copy points at objects that are in the copy too (the other order could not
//! promise that). A push that lands during the backup is simply missing from it.
//!
//! The archive contains secrets (the sealing key, the admin token, password hashes). It is written
//! readable by its owner only; keep it somewhere you would keep the data directory itself.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const ROOT: &str = "girust-backup";
const FORMAT: u32 = 1;

#[derive(Serialize, Deserialize, Debug)]
pub struct Manifest {
    pub format: u32,
    pub created_at: String,
    pub girust_version: String,
    /// Highest migration applied to the database in the backup.
    pub schema_version: i64,
    pub db_sha256: String,
    pub repositories: usize,
    pub lfs_files: usize,
    pub includes_lfs: bool,
}

fn sha256_file(p: &Path) -> anyhow::Result<String> {
    let mut f = File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

#[cfg(unix)]
fn private_file(p: &Path) -> anyhow::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)?)
}
#[cfg(not(unix))]
fn private_file(p: &Path) -> anyhow::Result<File> {
    Ok(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)?)
}

/// The highest schema version the database file records.
fn schema_version(conn: &Connection) -> anyhow::Result<i64> {
    Ok(conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |r| r.get(0),
    )?)
}

fn open_read_only(db: &Path) -> anyhow::Result<Connection> {
    Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("cannot open the database {}", db.display()))
}

/// Entries of a directory, with `objects` last (see the module comment), files first, sorted.
fn repo_order(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut items: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    items.sort_by_key(|p| {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        (name == "objects", name)
    });
    Ok(items)
}

/// Adds a directory tree under `dest`. Symlinks and transient `*.lock` files are skipped.
fn add_tree<W: Write>(
    b: &mut tar::Builder<W>,
    src: &Path,
    dest: &str,
    repo_order_top: bool,
    count: &mut usize,
) -> anyhow::Result<()> {
    b.append_dir(dest, src)?;
    let items = if repo_order_top {
        repo_order(src)?
    } else {
        let mut v: Vec<PathBuf> = fs::read_dir(src)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        v.sort();
        v
    };
    for path in items {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let meta = fs::symlink_metadata(&path)?;
        let target = format!("{dest}/{name}");
        if meta.file_type().is_symlink() {
            eprintln!("skipping symbolic link {}", path.display());
        } else if meta.is_dir() {
            if name == "tmp" && dest.contains("/lfs/") {
                continue; // unfinished LFS uploads
            }
            add_tree(b, &path, &target, false, count)?;
        } else if meta.is_file() {
            if name.ends_with(".lock") {
                continue; // a ref update in progress when we looked
            }
            // a file that vanishes between listing and reading (gc, a finished push) is not an error
            match File::open(&path) {
                Ok(mut f) => {
                    b.append_file(&target, &mut f)?;
                    *count += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

pub fn run_backup(data_dir: String, out: String, no_lfs: bool) -> anyhow::Result<()> {
    let data = Path::new(&data_dir);
    let db = data.join("girust.db");
    if !db.exists() {
        bail!(
            "{} does not look like a girust data directory (no girust.db)",
            data.display()
        );
    }
    let out_path = PathBuf::from(&out);
    if out_path.exists() {
        bail!(
            "{} already exists; choose a new name (a backup is never overwritten)",
            out_path.display()
        );
    }
    let out_dir = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(out_dir)?;
    let stamp = format!(
        "{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_millisecond()
    );
    let tmp_db = out_dir.join(format!(".girust-backup-db-{stamp}.tmp"));
    let tmp_out = out_dir.join(format!(".girust-backup-{stamp}.tmp"));

    // 1. a consistent copy of the database, taken while the server may be running
    let conn = open_read_only(&db)?;
    let schema = schema_version(&conn)?;
    let repos: usize = conn
        .query_row("SELECT COUNT(*) FROM repos", [], |r| r.get::<_, i64>(0))
        .map_or(0, |n| n as usize);
    conn.execute("VACUUM INTO ?1", [tmp_db.to_string_lossy().as_ref()])
        .context("cannot snapshot the database")?;
    drop(conn);
    let db_sha = sha256_file(&tmp_db)?;

    // 2. the archive, written to a temporary file and renamed when complete
    let result = (|| -> anyhow::Result<(usize, usize)> {
        let file = private_file(&tmp_out)?;
        let gz = GzEncoder::new(file, Compression::default());
        let mut b = tar::Builder::new(gz);
        b.follow_symlinks(false);
        let mut files = 0usize;
        let mut lfs_files = 0usize;

        // the manifest first, so a reader knows what it is looking at before the bulk
        let manifest = Manifest {
            format: FORMAT,
            created_at: jiff::Timestamp::now().to_string(),
            girust_version: env!("CARGO_PKG_VERSION").to_string(),
            schema_version: schema,
            db_sha256: db_sha.clone(),
            repositories: repos,
            lfs_files: 0, // filled in by the summary, not needed to restore
            includes_lfs: !no_lfs,
        };
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o600);
        h.set_cksum();
        b.append_data(&mut h, format!("{ROOT}/manifest.json"), &bytes[..])?;

        b.append_path_with_name(&tmp_db, format!("{ROOT}/girust.db"))?;
        for name in ["secret.key", "secret.key.previous", ".admin_token"] {
            let p = data.join(name);
            if p.is_file() {
                b.append_path_with_name(&p, format!("{ROOT}/{name}"))?;
                files += 1;
            }
        }
        if data.join("ssh").is_dir() {
            add_tree(
                &mut b,
                &data.join("ssh"),
                &format!("{ROOT}/ssh"),
                false,
                &mut files,
            )?;
        }
        if data.join("repos").is_dir() {
            add_tree_repos(&mut b, &data.join("repos"), &mut files)?;
        }
        if !no_lfs && data.join("lfs").is_dir() {
            add_tree(
                &mut b,
                &data.join("lfs"),
                &format!("{ROOT}/lfs"),
                false,
                &mut lfs_files,
            )?;
        }
        let gz = b.into_inner()?;
        let mut file = gz.finish()?;
        file.flush()?;
        file.sync_all()?;
        Ok((files, lfs_files))
    })();
    let _ = fs::remove_file(&tmp_db);
    let (files, lfs_files) = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&tmp_out);
            return Err(e);
        }
    };
    fs::rename(&tmp_out, &out_path)?;
    let size = fs::metadata(&out_path)?.len();
    println!(
        "Backup written to {}\n  size {} bytes, sha256 {}\n  database at schema version {schema}, {repos} repositories, {files} files, {lfs_files} LFS files{}\n  The archive contains secrets (sealing key, admin token, password hashes): keep it private.",
        out_path.display(),
        size,
        sha256_file(&out_path)?,
        if no_lfs {
            " (LFS objects NOT included)"
        } else {
            ""
        }
    );
    Ok(())
}

/// `repos/<namespace id>/<name>.git/…`, each repository with its refs before its objects.
fn add_tree_repos<W: Write>(
    b: &mut tar::Builder<W>,
    repos: &Path,
    files: &mut usize,
) -> anyhow::Result<()> {
    b.append_dir(format!("{ROOT}/repos"), repos)?;
    let mut namespaces: Vec<PathBuf> = fs::read_dir(repos)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    namespaces.sort();
    for ns in namespaces.into_iter().filter(|p| p.is_dir()) {
        let ns_name = ns.file_name().unwrap().to_string_lossy().to_string();
        b.append_dir(format!("{ROOT}/repos/{ns_name}"), &ns)?;
        let mut repo_dirs: Vec<PathBuf> = fs::read_dir(&ns)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        repo_dirs.sort();
        for r in repo_dirs.into_iter().filter(|p| p.is_dir()) {
            let name = r.file_name().unwrap().to_string_lossy().to_string();
            add_tree(
                b,
                &r,
                &format!("{ROOT}/repos/{ns_name}/{name}"),
                true,
                files,
            )?;
        }
    }
    Ok(())
}

/// Is this member name something a backup may contain, relative to the archive root? Refuses
/// absolute paths, `..`, empty parts and anything outside the known top-level names.
pub fn safe_member(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    let mut parts = p.components();
    match parts.next() {
        Some(Component::Normal(root)) if root == ROOT => {}
        _ => return None,
    }
    let rest: PathBuf = parts.collect();
    if rest.as_os_str().is_empty() {
        return Some(rest); // the root directory itself
    }
    for c in rest.components() {
        if !matches!(c, Component::Normal(_)) {
            return None;
        }
    }
    let top = rest.components().next().and_then(|c| match c {
        Component::Normal(n) => n.to_str().map(str::to_string),
        _ => None,
    })?;
    const KNOWN: [&str; 8] = [
        "manifest.json",
        "girust.db",
        "secret.key",
        "secret.key.previous",
        ".admin_token",
        "ssh",
        "repos",
        "lfs",
    ];
    KNOWN.contains(&top.as_str()).then_some(rest)
}

pub fn run_restore(input: String, data_dir: String) -> anyhow::Result<()> {
    let target = PathBuf::from(&data_dir);
    if target.join("girust.db").exists() {
        bail!(
            "{} already holds a girust database. Restore never overwrites: move that directory aside first (or restore into a new one).",
            target.display()
        );
    }
    if target.exists() && fs::read_dir(&target)?.next().is_some() {
        bail!(
            "{} exists and is not empty; restore into an empty or new directory",
            target.display()
        );
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let staging = parent.join(format!(
        ".girust-restore-{}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_millisecond()
    ));
    fs::create_dir(&staging)?;
    let result = restore_into(&input, &staging);
    match result {
        Ok(m) => {
            if target.exists() {
                fs::remove_dir(&target)?;
            }
            fs::rename(&staging, &target).context("cannot move the restored files into place")?;
            println!(
                "Restored into {}\n  from a backup made {} by girust {} (schema version {}, {} repositories).\n  Start the server on it, then run `girust admin check --data-dir {}`.",
                target.display(),
                m.created_at,
                m.girust_version,
                m.schema_version,
                m.repositories,
                target.display()
            );
            if !m.includes_lfs {
                println!("  Note: this backup was made without LFS objects.");
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

fn restore_into(input: &str, staging: &Path) -> anyhow::Result<Manifest> {
    let file = File::open(input).with_context(|| format!("cannot open {input}"))?;
    let mut ar = tar::Archive::new(GzDecoder::new(file));
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for entry in ar
        .entries()
        .context("this does not look like a girust backup")?
    {
        let mut entry = entry.context("the backup is damaged")?;
        let name = entry.path()?.to_string_lossy().to_string();
        let Some(rel) = safe_member(&name) else {
            bail!(
                "the backup contains an entry that is not allowed ({name:?}); refusing to restore it"
            );
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let kind = entry.header().entry_type();
        let dest = staging.join(&rel);
        if kind.is_dir() {
            fs::create_dir_all(&dest)?;
        } else if kind.is_file() {
            if let Some(dir) = dest.parent() {
                fs::create_dir_all(dir)?;
            }
            let mut out = File::create(&dest)?;
            std::io::copy(&mut entry, &mut out)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = entry.header().mode().unwrap_or(0o644) & 0o755;
                fs::set_permissions(&dest, fs::Permissions::from_mode(mode))?;
            }
            seen.insert(rel.to_string_lossy().to_string());
        } else {
            bail!("the backup contains a special file ({name:?}); refusing to restore it");
        }
    }
    let manifest_path = staging.join("manifest.json");
    if !manifest_path.is_file() || !staging.join("girust.db").is_file() {
        bail!("the backup is incomplete (no manifest or no database)");
    }
    let manifest: Manifest =
        serde_json::from_slice(&fs::read(&manifest_path)?).context("the manifest is unreadable")?;
    if manifest.format != FORMAT {
        bail!(
            "the backup has format {} but this girust understands {FORMAT}",
            manifest.format
        );
    }
    if sha256_file(&staging.join("girust.db"))? != manifest.db_sha256 {
        bail!(
            "the database in the backup does not match its checksum: the archive was damaged or changed"
        );
    }
    let known = crate::store::migrations::MIGRATIONS
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0);
    if manifest.schema_version > known {
        bail!(
            "the backup is from a newer girust (schema version {}, this one knows {known}): restore it with that version or newer",
            manifest.schema_version
        );
    }
    let conn = open_read_only(&staging.join("girust.db"))?;
    let verdict: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if verdict != "ok" {
        bail!("the restored database fails SQLite's integrity check: {verdict}");
    }
    drop(conn);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in [
            "secret.key",
            "secret.key.previous",
            ".admin_token",
            "girust.db",
        ] {
            let p = staging.join(name);
            if p.exists() {
                fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    Ok(manifest)
}

/// Problems found by `check`: (is_error, text).
pub struct Findings(Vec<(bool, String)>);

impl Findings {
    fn ok(&self, text: &str) {
        println!("  ok     {text}");
    }
    fn warn(&mut self, text: String) {
        println!("  WARN   {text}");
        self.0.push((false, text));
    }
    fn error(&mut self, text: String) {
        println!("  ERROR  {text}");
        self.0.push((true, text));
    }
    pub fn errors(&self) -> usize {
        self.0.iter().filter(|f| f.0).count()
    }
}

pub fn check_data_dir(data: &Path, with_git: bool) -> anyhow::Result<Findings> {
    let mut f = Findings(Vec::new());
    let db = data.join("girust.db");
    if !db.exists() {
        bail!(
            "{} does not look like a girust data directory (no girust.db)",
            data.display()
        );
    }
    println!("Checking {}", data.display());
    let conn = open_read_only(&db)?;
    let verdict: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if verdict == "ok" {
        f.ok("database integrity");
    } else {
        f.error(format!("database integrity check failed: {verdict}"));
    }
    let violations: i64 = conn
        .prepare("PRAGMA foreign_key_check")?
        .query_map([], |_| Ok(()))?
        .count() as i64;
    if violations == 0 {
        f.ok("database foreign keys");
    } else {
        f.error(format!("{violations} rows violate foreign keys"));
    }
    let known = crate::store::migrations::MIGRATIONS
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0);
    let have = schema_version(&conn)?;
    match have.cmp(&known) {
        std::cmp::Ordering::Equal => f.ok(&format!("schema version {have}")),
        std::cmp::Ordering::Less => f.warn(format!("schema version {have}, this girust knows {known}: it will be migrated at the next start")),
        std::cmp::Ordering::Greater => f.error(format!("schema version {have} is newer than this girust knows ({known})")),
    }

    // every repository record has its files, and every directory its record
    let mut stmt = conn.prepare("SELECT namespace_id, name FROM repos")?;
    let records: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .filter_map(Result::ok)
        .collect();
    let mut expected: BTreeSet<PathBuf> = BTreeSet::new();
    let mut missing = 0;
    for (ns, name) in &records {
        let dir = data.join("repos").join(ns).join(format!("{name}.git"));
        expected.insert(dir.clone());
        if !(dir.join("HEAD").is_file() && dir.join("objects").is_dir()) {
            // an empty repository that nobody pushed to may legitimately have no directory yet
            let initialised = dir.exists();
            if initialised {
                f.error(format!(
                    "repository {ns}/{name}.git is damaged (no HEAD or objects)"
                ));
            } else {
                missing += 1;
            }
        }
    }
    if missing > 0 {
        f.warn(format!(
            "{missing} repositories have no files on disk (never pushed to, or deleted by hand)"
        ));
    }
    let mut orphans = 0;
    if let Ok(rd) = fs::read_dir(data.join("repos")) {
        for ns in rd.flatten().filter(|e| e.path().is_dir()) {
            for r in fs::read_dir(ns.path()).into_iter().flatten().flatten() {
                if r.path().is_dir() && !expected.contains(&r.path()) {
                    orphans += 1;
                }
            }
        }
    }
    if orphans > 0 {
        f.warn(format!("{orphans} repository directories have no database record (left over from a deleted repository?)"));
    }
    f.ok(&format!("{} repository records", records.len()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for name in ["secret.key", ".admin_token", "girust.db"] {
            if let Ok(m) = fs::metadata(data.join(name))
                && m.permissions().mode() & 0o077 != 0
            {
                f.warn(format!(
                    "{name} is readable by other users (mode {:o}); chmod 600 it",
                    m.permissions().mode() & 0o777
                ));
            }
        }
    }

    if with_git {
        let mut bad = 0;
        let mut checked = 0;
        for dir in &expected {
            if !dir.join("HEAD").is_file() {
                continue;
            }
            checked += 1;
            match std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args([
                    "fsck",
                    "--connectivity-only",
                    "--no-dangling",
                    "--no-progress",
                ])
                .output()
            {
                Ok(o) if o.status.success() => {}
                Ok(o) => {
                    bad += 1;
                    f.error(format!(
                        "git fsck failed for {}: {}",
                        dir.display(),
                        String::from_utf8_lossy(&o.stderr)
                            .lines()
                            .next()
                            .unwrap_or("")
                    ));
                }
                Err(e) => {
                    f.warn(format!("could not run git to check the repositories: {e}"));
                    break;
                }
            }
        }
        if bad == 0 {
            f.ok(&format!("git fsck on {checked} repositories"));
        }
    }
    Ok(f)
}

pub fn run_check(data_dir: String, with_git: bool) -> anyhow::Result<()> {
    let f = check_data_dir(Path::new(&data_dir), with_git)?;
    let errors = f.errors();
    if errors > 0 {
        bail!("{errors} problem(s) found");
    }
    println!("No errors.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_relative_members_are_accepted() {
        for ok in [
            "girust-backup/manifest.json",
            "girust-backup/girust.db",
            "girust-backup/secret.key",
            "girust-backup/repos/ns/a.git/HEAD",
            "girust-backup/lfs/id/objects/ab/cd/x",
            "girust-backup/ssh/ssh_host_ed25519_key",
            "girust-backup",
            "girust-backup/",
        ] {
            assert!(safe_member(ok).is_some(), "{ok}");
        }
        for bad in [
            "/etc/passwd",
            "../evil",
            "girust-backup/../evil",
            "girust-backup/repos/../../evil",
            "girust-backup//etc/passwd",
            "other/girust.db",
            "girust.db",
            "girust-backup/unknown-top-level",
            "girust-backup/./girust.db/../../x",
            "",
        ] {
            assert!(safe_member(bad).is_none(), "{bad:?}");
        }
    }
}
