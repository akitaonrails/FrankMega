//! Sharded on-disk file storage (`<root>/<key[0..2]>/<key[2..4]>/<key>`) using `tempfile::NamedTempFile`
//! for atomic crash- and cancellation-safe writes and `tokio_util::io::ReaderStream` for streaming reads.

use std::path::{Component, Path, PathBuf};

use tokio::io::{AsyncRead, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::error::{AppError, AppResult};

const STREAM_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct WrittenBlob {
    pub path: PathBuf,
    pub byte_size: u64,
}

#[derive(Debug, Clone)]
pub struct StorageDisk {
    root: PathBuf,
}

impl StorageDisk {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path_for(&self, key: &str) -> AppResult<PathBuf> {
        resolve_blob_path(&self.root, key)
    }

    pub async fn write_bytes(&self, key: &str, data: &[u8]) -> AppResult<WrittenBlob> {
        write_bytes(&self.root, key, data).await
    }

    pub async fn write_stream<R>(&self, key: &str, reader: R) -> AppResult<WrittenBlob>
    where
        R: AsyncRead + Unpin,
    {
        write_stream(&self.root, key, reader).await
    }

    pub async fn open_stream(&self, key: &str) -> AppResult<(ReaderStream<tokio::fs::File>, u64)> {
        open_read_stream(&self.root, key).await
    }

    pub async fn unlink(&self, key: &str) -> AppResult<bool> {
        unlink_blob(&self.root, key).await
    }
}

/// Validates a storage `key` and resolves `<root>/<key[0..2]>/<key[2..4]>/<key>` safely.
pub fn resolve_blob_path(root: &Path, key: &str) -> AppResult<PathBuf> {
    validate_blob_key(key)?;
    let candidate = root.join(&key[0..2]).join(&key[2..4]).join(key);

    if !candidate.starts_with(root)
        || candidate
            .components()
            .skip(root.components().count())
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(AppError::Validation(
            "invalid storage key path traversal attempt".to_owned(),
        ));
    }
    Ok(candidate)
}

pub fn validate_blob_key(key: &str) -> AppResult<()> {
    if !(4..=128).contains(&key.len()) {
        return Err(AppError::Validation(
            "storage key must be between 4 and 128 characters".to_owned(),
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AppError::Validation(
            "storage key contains forbidden characters".to_owned(),
        ));
    }
    Ok(())
}

pub async fn write_bytes(root: &Path, key: &str, data: &[u8]) -> AppResult<WrittenBlob> {
    write_stream(root, key, data).await
}

/// Streams an `AsyncRead` into `<root>/<key[0..2]>/<key[2..4]>/<key>` atomically via
/// `tempfile::NamedTempFile` (auto-deleting the temp file on error or task cancellation).
pub async fn write_stream<R>(root: &Path, key: &str, mut reader: R) -> AppResult<WrittenBlob>
where
    R: AsyncRead + Unpin,
{
    let dest = resolve_blob_path(root, key)?;
    let parent = dest
        .parent()
        .ok_or_else(|| AppError::Io(std::io::Error::other("missing blob parent directory")))?;
    tokio::fs::create_dir_all(parent).await?;

    let parent_owned = parent.to_path_buf();
    let named_tmp =
        tokio::task::spawn_blocking(move || tempfile::NamedTempFile::new_in(parent_owned))
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))??;

    let (std_file, tmp_path) = named_tmp.into_parts();
    let mut async_file = tokio::fs::File::from_std(std_file);
    let byte_size = tokio::io::copy(&mut reader, &mut async_file).await?;
    async_file.flush().await?;
    async_file.sync_data().await?;
    drop(async_file);

    let dest_clone = dest.clone();
    tokio::task::spawn_blocking(move || tmp_path.persist(&dest_clone).map_err(|e| e.error))
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))??;

    Ok(WrittenBlob {
        path: dest,
        byte_size,
    })
}

pub async fn open_read_stream(
    root: &Path,
    key: &str,
) -> AppResult<(ReaderStream<tokio::fs::File>, u64)> {
    let path = resolve_blob_path(root, key)?;
    let file = tokio::fs::File::open(&path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            AppError::NotFound(format!("blob file missing on disk for key {key}"))
        } else {
            AppError::Io(e)
        }
    })?;
    let len = file.metadata().await?.len();
    Ok((ReaderStream::with_capacity(file, STREAM_BUF_SIZE), len))
}

pub async fn unlink_blob(root: &Path, key: &str) -> AppResult<bool> {
    let path = resolve_blob_path(root, key)?;
    match tokio::fs::remove_file(&path).await {
        Ok(()) => {
            if let Some(dir2) = path.parent() {
                let _ = tokio::fs::remove_dir(dir2).await;
                if let Some(dir1) = dir2.parent() {
                    let _ = tokio::fs::remove_dir(dir1).await;
                }
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(AppError::Io(e)),
    }
}

#[cfg(test)]
mod tests {
    use futures_util::TryStreamExt;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn resolves_sharded_path_and_blocks_traversal() {
        let root = Path::new("/rails/storage/uploads");
        let p = resolve_blob_path(root, "wp9bmsrne69jtxd78w88cfacmnmi").unwrap();
        assert_eq!(
            p,
            PathBuf::from("/rails/storage/uploads/wp/9b/wp9bmsrne69jtxd78w88cfacmnmi")
        );
        assert!(resolve_blob_path(root, "").is_err());
        assert!(resolve_blob_path(root, "abc").is_err());
        assert!(resolve_blob_path(root, "../etc/passwd").is_err());
        assert!(resolve_blob_path(root, "ab/cd/efgh").is_err());
    }

    #[tokio::test]
    async fn writes_streams_reads_and_unlinks_atomically() {
        let dir = TempDir::new().unwrap();
        let key = "wp9bmsrne69jtxd78w88cfacmnmi";
        let written = write_bytes(dir.path(), key, b"Hello World").await.unwrap();
        assert_eq!(written.byte_size, 11);
        assert!(written.path.exists());

        let (stream, len) = open_read_stream(dir.path(), key).await.unwrap();
        assert_eq!(len, 11);
        let chunks: Vec<_> = stream.try_collect().await.unwrap();
        let data: Vec<u8> = chunks.into_iter().flatten().collect();
        assert_eq!(data, b"Hello World");

        assert!(unlink_blob(dir.path(), key).await.unwrap());
        assert!(!unlink_blob(dir.path(), key).await.unwrap());
    }
}
