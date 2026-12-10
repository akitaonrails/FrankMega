//! Bounded-memory helpers for streaming request bodies (multipart fields, merged chunks) to disk.

use std::{io, path::Path};

use bytes::Bytes;
use futures_util::{Stream, TryStreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::io::StreamReader;

use crate::{
    crypto::tokens::base36_key_28,
    error::AppResult,
    services::storage_disk::{StorageDisk, WrittenBlob},
};

/// Max bytes kept from a plain text multipart field (`authenticity_token`, `shared_file[...]`).
pub const TEXT_FIELD_CAP: usize = 64 * 1024;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Result of streaming a byte stream into Active Storage under a fresh blob key.
#[derive(Debug)]
pub enum StreamedBlob {
    Stored {
        key: String,
        blob: WrittenBlob,
    },
    /// The stream exceeded `max_bytes`; nothing was kept on disk. `byte_size` counts every byte read.
    TooLarge {
        byte_size: u64,
    },
}

/// Streams `stream` into `<storage>/<key[0..2]>/<key[2..4]>/<key>` with a fresh 28-char base36 key,
/// computing the MD5 checksum on the fly. Never holds more than one 64 KiB buffer in memory.
/// When the stream is longer than `max_bytes`, the partial blob is removed and the remainder drained.
pub async fn stream_into_blob<S, E>(
    disk: &StorageDisk,
    stream: S,
    max_bytes: u64,
) -> AppResult<StreamedBlob>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: Into<BoxError>,
{
    let mut reader = StreamReader::new(stream.map_err(io::Error::other));
    let key = base36_key_28();
    let blob = disk
        .write_stream(&key, (&mut reader).take(max_bytes.saturating_add(1)))
        .await?;
    if blob.byte_size > max_bytes {
        let _ = disk.unlink(&key).await;
        let drained = tokio::io::copy(&mut reader, &mut tokio::io::sink()).await?;
        return Ok(StreamedBlob::TooLarge {
            byte_size: blob.byte_size.saturating_add(drained),
        });
    }
    Ok(StreamedBlob::Stored { key, blob })
}

/// Streams `stream` into a new file at `dest`, keeping at most `max_bytes + 1` bytes.
/// Returns the number of bytes written; callers treat `> max_bytes` as oversize.
pub async fn stream_into_file<S, E>(dest: &Path, stream: S, max_bytes: u64) -> AppResult<u64>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: Into<BoxError>,
{
    let reader = StreamReader::new(stream.map_err(io::Error::other));
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut file = tokio::fs::File::create(dest).await?;
    let copied = tokio::io::copy(&mut limited, &mut file).await;
    match copied {
        Ok(n) => {
            file.flush().await?;
            Ok(n)
        }
        Err(e) => {
            drop(file);
            let _ = tokio::fs::remove_file(dest).await;
            Err(e.into())
        }
    }
}

/// Reads a small text form field, keeping at most `cap` bytes and discarding the rest.
pub async fn read_capped_text<S, E>(mut stream: S, cap: usize) -> AppResult<String>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: Into<BoxError>,
{
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.try_next().await.map_err(io::Error::other)? {
        let room = cap.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Discards the rest of a stream.
pub async fn drain<S, E>(mut stream: S) -> AppResult<()>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: Into<BoxError>,
{
    while stream.try_next().await.map_err(io::Error::other)?.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(parts: &[&'static [u8]]) -> impl Stream<Item = Result<Bytes, io::Error>> + Unpin {
        futures_util::stream::iter(
            parts
                .iter()
                .map(|p| Ok(Bytes::from_static(p)))
                .collect::<Vec<_>>(),
        )
    }

    #[tokio::test]
    async fn stores_blob_within_limit_and_rejects_oversize_without_leaving_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let disk = StorageDisk::new(dir.path());

        let ok = stream_into_blob(&disk, chunks(&[b"hello ", b"world"]), 11)
            .await
            .unwrap();
        let StreamedBlob::Stored { key, blob } = ok else {
            panic!("expected stored blob");
        };
        assert_eq!(blob.byte_size, 11);
        assert_eq!(
            std::fs::read(disk.path_for(&key).unwrap()).unwrap(),
            b"hello world"
        );

        let big = stream_into_blob(&disk, chunks(&[b"hello ", b"world", b"!!"]), 10)
            .await
            .unwrap();
        assert!(matches!(big, StreamedBlob::TooLarge { byte_size: 13 }));
        let files: Vec<_> = walk(dir.path());
        assert_eq!(files.len(), 1, "only the first blob remains: {files:?}");
    }

    #[tokio::test]
    async fn capped_text_and_file_helpers() {
        let text = read_capped_text(chunks(&[b"abc", b"def"]), 4)
            .await
            .unwrap();
        assert_eq!(text, "abcd");
        drain(chunks(&[b"x"])).await.unwrap();

        let dir = tempfile::TempDir::new().unwrap();
        let dest = dir.path().join("part");
        let n = stream_into_file(&dest, chunks(&[b"12345", b"678"]), 5)
            .await
            .unwrap();
        assert_eq!(n, 6);
    }

    fn walk(root: &Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
        out
    }
}
