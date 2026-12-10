use std::path::{Component, Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest, Md5};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::{
    crypto::tokens::random_hex_8,
    error::{AppError, AppResult},
};

const STREAM_BUF_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct WrittenBlob {
    pub path: PathBuf,
    pub byte_size: u64,
    /// Standard Base64 of raw 16-byte MD5 digest (`OpenSSL::Digest::MD5.file(path).base64digest`).
    pub checksum_md5_b64: String,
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

/// Validates an Active Storage blob `key` and resolves `<root>/<key[0..2]>/<key[2..4]>/<key>`,
/// matching Rails `ActiveStorage::Service::DiskService#path_for(key)` while preventing path traversal.
pub fn resolve_blob_path(root: &Path, key: &str) -> AppResult<PathBuf> {
    validate_blob_key(key)?;
    let shard_1 = &key[0..2];
    let shard_2 = &key[2..4];
    let candidate = root.join(shard_1).join(shard_2).join(key);

    if !candidate.starts_with(root)
        || candidate
            .components()
            .skip(root.components().count())
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(AppError::Validation(
            "invalid Active Storage key path traversal attempt".to_owned(),
        ));
    }

    Ok(candidate)
}

pub fn validate_blob_key(key: &str) -> AppResult<()> {
    if key.len() < 4 || key.len() > 128 {
        return Err(AppError::Validation(
            "Active Storage blob key must be between 4 and 128 characters".to_owned(),
        ));
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AppError::Validation(
            "Active Storage blob key contains forbidden characters".to_owned(),
        ));
    }
    Ok(())
}

/// Writes an in-memory byte slice to `<root>/<key[0..2]>/<key[2..4]>/<key>` atomically via a temp sibling
/// and returns its byte size and standard Base64 MD5 checksum.
pub async fn write_bytes(root: &Path, key: &str, data: &[u8]) -> AppResult<WrittenBlob> {
    write_stream(root, key, data).await
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Streams an `AsyncRead` into `<root>/<key[0..2]>/<key[2..4]>/<key>` using a fixed 64 KiB buffer,
/// computing the MD5 Base64 checksum on the fly with O(1) memory and atomic rename into place.
/// An RAII `TempFileGuard` guarantees `.tmp-*` cleanup on both I/O errors and mid-stream task cancellation.
pub async fn write_stream<R>(root: &Path, key: &str, mut reader: R) -> AppResult<WrittenBlob>
where
    R: AsyncRead + Unpin,
{
    let dest = resolve_blob_path(root, key)?;
    let parent = dest
        .parent()
        .ok_or_else(|| AppError::Io(std::io::Error::other("missing blob parent directory")))?;
    tokio::fs::create_dir_all(parent).await?;

    let tmp_path = parent.join(format!(".tmp-{key}-{}", random_hex_8()));
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
    let mut file = tokio::fs::File::create(&tmp_path).await?;

    let mut hasher = Md5::new();
    let mut byte_size: u64 = 0;
    let mut buf = vec![0_u8; STREAM_BUF_SIZE];

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await?;
        byte_size = byte_size.saturating_add(n as u64);
    }
    file.flush().await?;
    file.sync_data().await?;
    drop(file);

    tokio::fs::rename(&tmp_path, &dest).await?;
    tmp_guard.disarm();

    let digest = hasher.finalize();
    let checksum_md5_b64 = STANDARD.encode(digest);

    Ok(WrittenBlob {
        path: dest,
        byte_size,
        checksum_md5_b64,
    })
}

/// Computes `(byte_size, md5_base64_checksum)` over an existing file using a 64 KiB streaming buffer.
pub async fn compute_file_md5_base64(path: &Path) -> AppResult<(u64, String)> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Md5::new();
    let mut byte_size: u64 = 0;
    let mut buf = vec![0_u8; STREAM_BUF_SIZE];

    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        byte_size = byte_size.saturating_add(n as u64);
    }

    Ok((byte_size, STANDARD.encode(hasher.finalize())))
}

/// Opens a sharded Active Storage blob for streaming HTTP delivery (`ReaderStream` + byte length).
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

/// Unlinks `<root>/<key[0..2]>/<key[2..4]>/<key>` (ignoring `ENOENT`, returning `Ok(false)` if already absent).
pub async fn unlink_blob(root: &Path, key: &str) -> AppResult<bool> {
    let path = resolve_blob_path(root, key)?;
    match tokio::fs::remove_file(&path).await {
        Ok(()) => {
            // Best-effort cleanup of empty shard subdirectories (`<k[2..4]>` and `<k[0..2]>`)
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
    fn resolves_exact_active_storage_sharded_path_and_blocks_traversal() {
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
        assert!(resolve_blob_path(root, "ab..cdef").is_err());
        assert!(resolve_blob_path(root, "abcd\0efgh").is_err());
    }

    #[tokio::test]
    async fn writes_streams_computes_md5_base64_and_unlinks() {
        let dir = TempDir::new().unwrap();
        let disk = StorageDisk::new(dir.path());
        let key = "wp9bmsrne69jtxd78w88cfacmnmi";

        // MD5("hello world") = 5eb63bbbe01eeed093cb22bb8f5acdc3 -> Base64 "XrY7u+Ae7tCTyyK7j1rNww=="
        let written = disk.write_bytes(key, b"hello world").await.unwrap();
        assert_eq!(written.byte_size, 11);
        assert_eq!(written.checksum_md5_b64, "XrY7u+Ae7tCTyyK7j1rNww==");
        assert!(written.path.ends_with("wp/9b/wp9bmsrne69jtxd78w88cfacmnmi"));

        let (size2, md5_2) = compute_file_md5_base64(&written.path).await.unwrap();
        assert_eq!(size2, 11);
        assert_eq!(md5_2, "XrY7u+Ae7tCTyyK7j1rNww==");

        let (stream, len) = disk.open_stream(key).await.unwrap();
        assert_eq!(len, 11);
        let chunks: Vec<_> = stream.try_collect().await.unwrap();
        let collected: Vec<u8> = chunks.into_iter().flat_map(|b| b.to_vec()).collect();
        assert_eq!(collected, b"hello world");

        assert!(disk.unlink(key).await.unwrap());
        assert!(!disk.unlink(key).await.unwrap()); // idempotent on ENOENT
    }

    struct FailingAfterFirstChunkReader {
        emitted_first: bool,
    }

    impl AsyncRead for FailingAfterFirstChunkReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.emitted_first {
                self.emitted_first = true;
                buf.put_slice(b"partial-chunk-before-failure");
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "simulated client disconnect",
                )))
            }
        }
    }

    struct HangingAfterFirstChunkReader {
        emitted_first: bool,
    }

    impl AsyncRead for HangingAfterFirstChunkReader {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.emitted_first {
                self.emitted_first = true;
                buf.put_slice(b"partial-chunk-before-cancellation");
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Pending
            }
        }
    }

    fn count_tmp_files_in_dir(dir: &Path) -> usize {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        entries
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .count()
    }

    #[tokio::test]
    async fn temp_file_guard_cleans_up_on_mid_read_error_and_future_cancellation() {
        let dir = TempDir::new().unwrap();
        let disk = StorageDisk::new(dir.path());
        let key = "wp9bmsrne69jtxd78w88cfacmnmi";
        let shard_dir = dir.path().join("wp").join("9b");

        // 1. Mid-read I/O error leaves zero `.tmp-*` files
        let err = disk
            .write_stream(
                key,
                FailingAfterFirstChunkReader {
                    emitted_first: false,
                },
            )
            .await;
        assert!(err.is_err());
        assert_eq!(count_tmp_files_in_dir(&shard_dir), 0);
        assert!(!disk.path_for(key).unwrap().exists());

        // 2. Mid-stream future cancellation (timeout drop) also leaves zero `.tmp-*` files
        let timed_out = tokio::time::timeout(
            std::time::Duration::from_millis(30),
            disk.write_stream(
                key,
                HangingAfterFirstChunkReader {
                    emitted_first: false,
                },
            ),
        )
        .await;
        assert!(
            timed_out.is_err(),
            "expected hanging stream to time out and drop"
        );
        assert_eq!(count_tmp_files_in_dir(&shard_dir), 0);
        assert!(!disk.path_for(key).unwrap().exists());
    }
}
