use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::{self, File};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum LfsStorageError {
    #[error("object not found")]
    NotFound,
    #[error("hash mismatch: expected {expected}, got {actual}")]
    HashMismatch { expected: String, actual: String },
    #[error("size mismatch: expected {expected} bytes, got {actual}")]
    SizeMismatch { expected: i64, actual: i64 },
    #[error("invalid OID format")]
    InvalidOid,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl LfsStorageError {
    fn from_io(e: std::io::Error) -> Self {
        if e.kind() == ErrorKind::NotFound {
            Self::NotFound
        } else {
            Self::Io(e)
        }
    }
}

pub struct LfsStorage {
    base_path: PathBuf,
}

impl LfsStorage {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            base_path: data_dir.join("lfs"),
        }
    }

    fn object_path(&self, repo_id: &str, oid: &str) -> PathBuf {
        let prefix1 = &oid[0..2];
        let prefix2 = &oid[2..4];
        self.base_path
            .join(repo_id)
            .join("objects")
            .join(prefix1)
            .join(prefix2)
            .join(oid)
    }

    fn temp_path(&self, repo_id: &str) -> PathBuf {
        self.base_path
            .join(repo_id)
            .join("tmp")
            .join(Uuid::new_v4().to_string())
    }

    pub async fn exists(&self, repo_id: &str, oid: &str) -> Result<bool, LfsStorageError> {
        validate_oid(oid)?;
        let path = self.object_path(repo_id, oid);
        Ok(path.exists())
    }

    pub async fn size(&self, repo_id: &str, oid: &str) -> Result<i64, LfsStorageError> {
        validate_oid(oid)?;
        let path = self.object_path(repo_id, oid);
        let metadata = fs::metadata(&path)
            .await
            .map_err(LfsStorageError::from_io)?;
        Ok(metadata.len() as i64)
    }

    pub async fn get(
        &self,
        repo_id: &str,
        oid: &str,
    ) -> Result<(BufReader<File>, i64), LfsStorageError> {
        validate_oid(oid)?;
        let path = self.object_path(repo_id, oid);
        let file = File::open(&path).await.map_err(LfsStorageError::from_io)?;

        let metadata = file.metadata().await?;
        let size = metadata.len() as i64;

        Ok((BufReader::new(file), size))
    }

    /// Stores an object that is already in memory (used by tests and small callers).
    pub async fn put(
        &self,
        repo_id: &str,
        oid: &str,
        data: &[u8],
        expected_size: i64,
    ) -> Result<(), LfsStorageError> {
        self.put_stream(repo_id, oid, data, expected_size).await
    }

    /// Streams an object to disk while hashing it, never holding it in memory.
    ///
    /// The upload is written to a temporary file and moved into place only if it is exactly
    /// `expected_size` bytes and its SHA-256 equals `oid`. Reading stops as soon as more than
    /// `expected_size` bytes arrive, so a client cannot make the server store more than it declared.
    /// On any failure the temporary file is removed.
    pub async fn put_stream<R: AsyncRead + Unpin>(
        &self,
        repo_id: &str,
        oid: &str,
        mut reader: R,
        expected_size: i64,
    ) -> Result<(), LfsStorageError> {
        validate_oid(oid)?;
        if expected_size < 0 {
            return Err(LfsStorageError::SizeMismatch {
                expected: expected_size,
                actual: 0,
            });
        }

        let temp_path = self.temp_path(repo_id);
        if let Some(parent) = temp_path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let guard = TempFileGuard::new(temp_path.clone());
        let mut temp_file = File::create(&temp_path).await?;

        let mut hasher = Sha256::new();
        let mut total: i64 = 0;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            total += n as i64;
            if total > expected_size {
                return Err(LfsStorageError::SizeMismatch {
                    expected: expected_size,
                    actual: total,
                });
            }
            hasher.update(&buf[..n]);
            temp_file.write_all(&buf[..n]).await?;
        }

        if total != expected_size {
            return Err(LfsStorageError::SizeMismatch {
                expected: expected_size,
                actual: total,
            });
        }
        let actual_hash = hex::encode(hasher.finalize());
        if actual_hash != oid {
            return Err(LfsStorageError::HashMismatch {
                expected: oid.to_string(),
                actual: actual_hash,
            });
        }

        temp_file.sync_all().await?;
        drop(temp_file);

        let final_path = self.object_path(repo_id, oid);
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).await?;
        }
        fs::rename(&temp_path, &final_path).await?;
        guard.disarm();

        Ok(())
    }

    /// Removes partial uploads older than `max_age` (left behind by a crash or a killed process).
    /// Returns how many files were removed.
    pub async fn purge_stale_tmp(&self, max_age: std::time::Duration) -> usize {
        let mut removed = 0;
        let Ok(mut repos) = fs::read_dir(&self.base_path).await else {
            return 0;
        };
        while let Ok(Some(repo)) = repos.next_entry().await {
            let Ok(mut files) = fs::read_dir(repo.path().join("tmp")).await else {
                continue;
            };
            while let Ok(Some(file)) = files.next_entry().await {
                let old = file
                    .metadata()
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age >= max_age);
                if old && fs::remove_file(file.path()).await.is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    pub async fn delete(&self, repo_id: &str, oid: &str) -> Result<bool, LfsStorageError> {
        validate_oid(oid)?;
        let path = self.object_path(repo_id, oid);

        match fs::remove_file(&path).await {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(LfsStorageError::Io(e)),
        }
    }
}

/// Deletes the temporary upload file unless the upload completed.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn validate_oid(oid: &str) -> Result<(), LfsStorageError> {
    if oid.len() != 64 {
        return Err(LfsStorageError::InvalidOid);
    }

    if !oid
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
    {
        return Err(LfsStorageError::InvalidOid);
    }

    Ok(())
}

#[must_use]
pub fn is_valid_oid(oid: &str) -> bool {
    validate_oid(oid).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;

    fn test_oid() -> String {
        "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3".to_string()
    }

    fn test_data() -> Vec<u8> {
        b"123".to_vec()
    }

    #[tokio::test]
    async fn test_put_and_get() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(temp_dir.path());

        let oid = test_oid();
        let data = test_data();
        let repo_id = "test-repo";

        storage
            .put(repo_id, &oid, &data, data.len() as i64)
            .await
            .unwrap();

        assert!(storage.exists(repo_id, &oid).await.unwrap());
        assert_eq!(
            storage.size(repo_id, &oid).await.unwrap(),
            data.len() as i64
        );

        let (mut reader, size) = storage.get(repo_id, &oid).await.unwrap();
        assert_eq!(size, data.len() as i64);

        let mut content = Vec::new();
        reader.read_to_end(&mut content).await.unwrap();
        assert_eq!(content, data);
    }

    #[tokio::test]
    async fn test_hash_mismatch() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(temp_dir.path());

        let wrong_oid = "0000000000000000000000000000000000000000000000000000000000000000";
        let data = test_data();
        let repo_id = "test-repo";

        let result = storage
            .put(repo_id, wrong_oid, &data, data.len() as i64)
            .await;
        assert!(matches!(result, Err(LfsStorageError::HashMismatch { .. })));
    }

    #[tokio::test]
    async fn test_invalid_oid() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(temp_dir.path());

        assert!(matches!(
            storage.exists("repo", "invalid").await,
            Err(LfsStorageError::InvalidOid)
        ));

        assert!(matches!(
            storage
                .exists(
                    "repo",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                )
                .await,
            Err(LfsStorageError::InvalidOid)
        ));
    }

    #[tokio::test]
    async fn test_not_found() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(temp_dir.path());

        let oid = test_oid();
        assert!(!storage.exists("repo", &oid).await.unwrap());
        assert!(matches!(
            storage.get("repo", &oid).await,
            Err(LfsStorageError::NotFound)
        ));
    }

    #[tokio::test]
    async fn test_delete() {
        let temp_dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(temp_dir.path());

        let oid = test_oid();
        let data = test_data();
        let repo_id = "test-repo";

        storage
            .put(repo_id, &oid, &data, data.len() as i64)
            .await
            .unwrap();
        assert!(storage.delete(repo_id, &oid).await.unwrap());
        assert!(!storage.exists(repo_id, &oid).await.unwrap());
        assert!(!storage.delete(repo_id, &oid).await.unwrap());
    }

    #[test]
    fn test_is_valid_oid() {
        assert!(is_valid_oid(
            "a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3"
        ));
        assert!(!is_valid_oid("short"));
        assert!(!is_valid_oid(
            "A665A45920422F9D417E4867EFDC4FB8A04A1F3FFF1FA07E998E86F7F7A27AE3"
        ));
        assert!(!is_valid_oid(
            "g665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3"
        ));
    }

    // ---- streaming upload ----

    fn tmp_files(dir: &TempDir, repo_id: &str) -> usize {
        std::fs::read_dir(dir.path().join("lfs").join(repo_id).join("tmp"))
            .map(|d| d.count())
            .unwrap_or(0)
    }

    fn oid_of(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    #[tokio::test]
    async fn put_stream_stores_a_large_object_and_it_reads_back_identically() {
        let dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(dir.path());
        let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
        let oid = oid_of(&data);

        storage
            .put_stream("r", &oid, data.as_slice(), data.len() as i64)
            .await
            .unwrap();
        assert_eq!(storage.size("r", &oid).await.unwrap(), data.len() as i64);
        let (mut reader, _) = storage.get("r", &oid).await.unwrap();
        let mut back = Vec::new();
        reader.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, data);
        assert_eq!(
            tmp_files(&dir, "r"),
            0,
            "no temp file may remain after success"
        );
    }

    #[tokio::test]
    async fn a_wrong_hash_stores_nothing_and_leaves_no_temp_file() {
        let dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(dir.path());
        let data = b"hello world".to_vec();
        let wrong_oid = oid_of(b"something else");

        let err = storage
            .put_stream("r", &wrong_oid, data.as_slice(), data.len() as i64)
            .await
            .unwrap_err();
        assert!(matches!(err, LfsStorageError::HashMismatch { .. }), "{err}");
        assert!(!storage.exists("r", &wrong_oid).await.unwrap());
        assert_eq!(tmp_files(&dir, "r"), 0);
    }

    #[tokio::test]
    async fn too_many_or_too_few_bytes_are_a_size_mismatch() {
        let dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(dir.path());
        let data = b"0123456789".to_vec();
        let oid = oid_of(&data);

        // body shorter than declared
        let err = storage
            .put_stream("r", &oid, data.as_slice(), 11)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                LfsStorageError::SizeMismatch {
                    expected: 11,
                    actual: 10
                }
            ),
            "{err}"
        );
        // body longer than declared
        let err = storage
            .put_stream("r", &oid, data.as_slice(), 9)
            .await
            .unwrap_err();
        assert!(
            matches!(err, LfsStorageError::SizeMismatch { expected: 9, .. }),
            "{err}"
        );
        // negative declared size
        assert!(
            storage
                .put_stream("r", &oid, data.as_slice(), -1)
                .await
                .is_err()
        );

        assert!(!storage.exists("r", &oid).await.unwrap());
        assert_eq!(tmp_files(&dir, "r"), 0);
    }

    #[tokio::test]
    async fn an_endless_stream_is_cut_off_at_the_declared_size() {
        // a client that keeps sending must not be able to fill the disk or hang the server
        let dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(dir.path());
        let oid = oid_of(b"irrelevant");
        let endless = tokio::io::repeat(b'x');

        let started = std::time::Instant::now();
        let err = storage
            .put_stream("r", &oid, endless, 1000)
            .await
            .unwrap_err();
        assert!(matches!(err, LfsStorageError::SizeMismatch { .. }), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(tmp_files(&dir, "r"), 0);
    }

    #[tokio::test]
    async fn stale_partial_uploads_are_purged_but_fresh_ones_are_kept() {
        let dir = TempDir::new().unwrap();
        let storage = LfsStorage::new(dir.path());
        let tmp = dir.path().join("lfs").join("r").join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let old = tmp.join("old");
        let fresh = tmp.join("fresh");
        std::fs::write(&old, b"partial").unwrap();
        std::fs::write(&fresh, b"partial").unwrap();
        let two_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(two_days_ago)
            .unwrap();

        let removed = storage
            .purge_stale_tmp(std::time::Duration::from_secs(86_400))
            .await;
        assert_eq!(removed, 1);
        assert!(!old.exists());
        assert!(fresh.exists());
        // nothing to do when there is no lfs directory at all
        let empty = TempDir::new().unwrap();
        assert_eq!(
            LfsStorage::new(empty.path())
                .purge_stale_tmp(std::time::Duration::ZERO)
                .await,
            0
        );
    }
}
