//! Port of `app/services/chunked_upload_store.rb`: resumable 3-step chunked uploads stored under
//! `<tmp_chunk_dir>/<upload_id>/{metadata.json, chunks/N.part}`.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::{
    config::AppConfig,
    crypto::tokens::{random_hex_8, urlsafe_base64},
    db::{DbPool, users},
    error::AppError,
};

/// Uploads not completed within this window are pruned (`ChunkedUploadStore::EXPIRY`).
pub const EXPIRY: Duration = Duration::from_hours(6);
/// At most this many in-flight chunked uploads per user.
pub const MAX_PENDING_PER_USER: usize = 5;

static START_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static COMPLETING: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// User-facing chunked upload failures (`uploads.chunked.errors.*`), rendered as 422 JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkError {
    EmptyFile,
    TooLarge,
    QuotaExceeded,
    InvalidSize,
    InvalidUpload,
    NotFound,
    InvalidChunk,
    MissingChunk,
    ChunkSizeMismatch,
    TooManyPending,
    PendingQuotaExceeded,
    Incomplete { missing: usize },
    SizeMismatch,
}

#[derive(Debug)]
pub enum StoreError {
    Chunk(ChunkError),
    App(AppError),
}

impl From<ChunkError> for StoreError {
    fn from(e: ChunkError) -> Self {
        Self::Chunk(e)
    }
}

impl From<AppError> for StoreError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::App(AppError::Io(e))
    }
}

/// `metadata.json`, key-compatible with the Rails store (`max_downloads`/`ttl_hours` are raw params).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChunkedMetadata {
    pub user_id: i64,
    pub filename: String,
    pub byte_size: u64,
    pub content_type: String,
    pub max_downloads: JsonValue,
    pub ttl_hours: JsonValue,
    pub total_chunks: u64,
    pub chunk_size: u64,
    pub created_at: String,
}

impl ChunkedMetadata {
    fn raw_param(value: &JsonValue) -> Option<String> {
        match value {
            JsonValue::String(s) => Some(s.clone()),
            JsonValue::Number(n) => Some(n.to_string()),
            _ => None,
        }
    }

    pub fn max_downloads_raw(&self) -> Option<String> {
        Self::raw_param(&self.max_downloads)
    }

    pub fn ttl_hours_raw(&self) -> Option<String> {
        Self::raw_param(&self.ttl_hours)
    }
}

/// Parameters for `ChunkedUploadStore::create`.
#[derive(Debug, Clone, Copy)]
pub struct StartParams<'a> {
    pub filename: &'a str,
    pub byte_size: Option<&'a str>,
    pub content_type: &'a str,
    pub max_downloads: Option<&'a str>,
    pub ttl_hours: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct ChunkedUploadStore {
    root: PathBuf,
}

/// A loaded in-flight upload owned by the current user.
#[derive(Debug, Clone)]
pub struct ChunkedUpload {
    pub id: String,
    pub dir: PathBuf,
    pub metadata: ChunkedMetadata,
}

/// RAII marker preventing two concurrent `complete` calls for the same upload id.
pub struct CompletionGuard {
    id: String,
}

impl Drop for CompletionGuard {
    fn drop(&mut self) {
        let mut set = COMPLETING.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(set) = set.as_mut() {
            set.remove(&self.id);
        }
    }
}

fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Ruby `Integer(str)` for the decimal forms browsers send (optional sign, `_` separators).
fn parse_ruby_integer(raw: Option<&str>) -> Option<i64> {
    let trimmed = raw?.trim();
    let cleaned: String = trimmed.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() || trimmed.starts_with('_') || trimmed.ends_with('_') {
        return None;
    }
    cleaned.parse::<i64>().ok()
}

impl ChunkedUploadStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    async fn pending_for_user(&self, user_id: i64) -> Vec<ChunkedMetadata> {
        let mut out = Vec::new();
        let Ok(mut entries) = tokio::fs::read_dir(&self.root).await else {
            return out;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path().join("metadata.json");
            if let Ok(raw) = tokio::fs::read(&path).await
                && let Ok(meta) = serde_json::from_slice::<ChunkedMetadata>(&raw)
                && meta.user_id == user_id
            {
                out.push(meta);
            }
        }
        out
    }

    /// `ChunkedUploadStore.create!`: validates size, quota, pending limits and writes `metadata.json`.
    pub async fn create(
        &self,
        db: &DbPool,
        config: &AppConfig,
        user_id: i64,
        params: StartParams<'_>,
    ) -> Result<ChunkedUpload, StoreError> {
        let byte_size = parse_ruby_integer(params.byte_size).ok_or(ChunkError::InvalidSize)?;
        if byte_size <= 0 {
            return Err(ChunkError::EmptyFile.into());
        }
        let byte_size = u64::try_from(byte_size).map_err(|_| ChunkError::InvalidSize)?;
        if byte_size > config.max_upload_size_bytes {
            return Err(ChunkError::TooLarge.into());
        }

        let _guard = START_LOCK.lock().await;
        let user = users::find_by_id(db.pool(), user_id)
            .await?
            .ok_or(ChunkError::NotFound)?;
        let used_bytes = users::storage_used(db.pool(), user_id).await?;
        if !user.can_upload(
            used_bytes,
            byte_size,
            config.user_disk_quota_bytes,
            config.disk_quota_grace_bytes,
        ) {
            return Err(ChunkError::QuotaExceeded.into());
        }

        let pending = self.pending_for_user(user_id).await;
        if pending.len() >= MAX_PENDING_PER_USER {
            return Err(ChunkError::TooManyPending.into());
        }
        let pending_bytes: i128 = pending.iter().map(|m| i128::from(m.byte_size)).sum();
        let remaining = i128::from(user.effective_disk_quota(config.user_disk_quota_bytes))
            - i128::from(used_bytes)
            + i128::from(config.disk_quota_grace_bytes);
        if pending_bytes + i128::from(byte_size) > remaining {
            return Err(ChunkError::PendingQuotaExceeded.into());
        }

        let chunk_size = config.upload_chunk_size_bytes.max(1);
        let metadata = ChunkedMetadata {
            user_id,
            filename: params.filename.to_owned(),
            byte_size,
            content_type: params.content_type.to_owned(),
            max_downloads: params
                .max_downloads
                .map_or(JsonValue::Null, |s| JsonValue::String(s.to_owned())),
            ttl_hours: params
                .ttl_hours
                .map_or(JsonValue::Null, |s| JsonValue::String(s.to_owned())),
            total_chunks: byte_size.div_ceil(chunk_size),
            chunk_size,
            created_at: Timestamp::now().strftime("%Y-%m-%dT%H:%M:%SZ").to_string(),
        };

        let id = urlsafe_base64(24);
        let dir = self.root.join(&id);
        tokio::fs::create_dir_all(dir.join("chunks")).await?;
        let json = serde_json::to_vec(&metadata)
            .map_err(|e| AppError::Io(std::io::Error::other(e.to_string())))?;
        tokio::fs::write(dir.join("metadata.json"), json).await?;

        Ok(ChunkedUpload { id, dir, metadata })
    }

    /// `ChunkedUploadStore.find!`: loads an upload, hiding other users' uploads as `not_found`.
    pub async fn find(&self, id: &str, user_id: i64) -> Result<ChunkedUpload, ChunkError> {
        if !is_valid_id(id) {
            return Err(ChunkError::InvalidUpload);
        }
        let dir = self.root.join(id);
        let raw = tokio::fs::read(dir.join("metadata.json"))
            .await
            .map_err(|_| ChunkError::NotFound)?;
        let metadata: ChunkedMetadata =
            serde_json::from_slice(&raw).map_err(|_| ChunkError::NotFound)?;
        if metadata.user_id != user_id {
            return Err(ChunkError::NotFound);
        }
        Ok(ChunkedUpload {
            id: id.to_owned(),
            dir,
            metadata,
        })
    }

    /// `ChunkedUploadStore.prune_expired!`: removes upload dirs older than `EXPIRY`
    /// (or with unreadable metadata). Returns the number of removed directories.
    pub async fn prune_expired(&self, now: SystemTime) -> usize {
        let Ok(mut entries) = tokio::fs::read_dir(&self.root).await else {
            return 0;
        };
        let cutoff_secs = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
            .saturating_sub(EXPIRY.as_secs());
        let mut removed = 0;
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if !entry.file_type().await.is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let created_secs = match tokio::fs::read(path.join("metadata.json")).await {
                Ok(raw) => serde_json::from_slice::<ChunkedMetadata>(&raw)
                    .ok()
                    .and_then(|m| m.created_at.parse::<Timestamp>().ok())
                    .map(|ts| u64::try_from(ts.as_second()).unwrap_or(0)),
                Err(_) => tokio::fs::metadata(&path)
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
            };
            let expired = created_secs.is_none_or(|secs| secs < cutoff_secs);
            if expired && tokio::fs::remove_dir_all(&path).await.is_ok() {
                removed += 1;
            }
        }
        removed
    }
}

impl ChunkedUpload {
    pub fn total_chunks(&self) -> u64 {
        self.metadata.total_chunks
    }

    pub fn chunk_path(&self, index: u64) -> PathBuf {
        self.dir.join("chunks").join(format!("{index}.part"))
    }

    /// Scratch path for a chunk that is still being received.
    pub fn incoming_chunk_path(&self) -> PathBuf {
        self.dir
            .join("chunks")
            .join(format!(".incoming-{}", random_hex_8()))
    }

    /// Expected byte length of chunk `index` (the last chunk carries the remainder).
    pub fn expected_chunk_size(&self, index: u64) -> u64 {
        let total = self.metadata.total_chunks;
        if index + 1 == total {
            self.metadata
                .byte_size
                .saturating_sub(self.metadata.chunk_size * (total - 1))
        } else {
            self.metadata.chunk_size
        }
    }

    /// Validates `index` against `0..total_chunks` (`Integer(index)` + range check).
    pub fn parse_index(&self, raw: Option<&str>) -> Result<u64, ChunkError> {
        let idx = parse_ruby_integer(raw).ok_or(ChunkError::InvalidChunk)?;
        let idx = u64::try_from(idx).map_err(|_| ChunkError::InvalidChunk)?;
        if idx >= self.metadata.total_chunks {
            return Err(ChunkError::InvalidChunk);
        }
        Ok(idx)
    }

    /// Returns ordered chunk paths, or `Incomplete` with the number of missing chunks.
    pub async fn complete_chunk_paths(&self) -> Result<Vec<PathBuf>, StoreError> {
        let mut paths = Vec::new();
        let mut missing = 0;
        let mut total_size: u64 = 0;
        for index in 0..self.metadata.total_chunks {
            let path = self.chunk_path(index);
            match tokio::fs::metadata(&path).await {
                Ok(meta) => total_size = total_size.saturating_add(meta.len()),
                Err(_) => missing += 1,
            }
            paths.push(path);
        }
        if missing > 0 {
            return Err(ChunkError::Incomplete { missing }.into());
        }
        if total_size != self.metadata.byte_size {
            return Err(ChunkError::SizeMismatch.into());
        }
        Ok(paths)
    }

    /// Marks this upload as completing; `None` when another request is already completing it.
    pub fn begin_completion(&self) -> Option<CompletionGuard> {
        let mut set = COMPLETING.lock().unwrap_or_else(PoisonError::into_inner);
        let set = set.get_or_insert_with(HashSet::new);
        if !set.insert(self.id.clone()) {
            return None;
        }
        Some(CompletionGuard {
            id: self.id.clone(),
        })
    }

    pub async fn cleanup(&self) {
        let _ = tokio::fs::remove_dir_all(&self.dir).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruby_integer_parsing_and_id_pattern() {
        assert_eq!(parse_ruby_integer(Some(" 42 ")), Some(42));
        assert_eq!(parse_ruby_integer(Some("1_000")), Some(1000));
        assert_eq!(parse_ruby_integer(Some("_1")), None);
        assert_eq!(parse_ruby_integer(Some("abc")), None);
        assert_eq!(parse_ruby_integer(None), None);
        assert!(is_valid_id("abc_DEF-123"));
        assert!(!is_valid_id("../etc"));
        assert!(!is_valid_id(""));
    }

    #[tokio::test]
    async fn prune_removes_stale_and_corrupt_dirs_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = ChunkedUploadStore::new(dir.path());
        let mk = |name: &str, created: &str| {
            let d = dir.path().join(name);
            std::fs::create_dir_all(&d).unwrap();
            let meta = serde_json::json!({
                "user_id": 1, "filename": "a", "byte_size": 1, "content_type": "",
                "max_downloads": "5", "ttl_hours": "24", "total_chunks": 1,
                "chunk_size": 1, "created_at": created,
            });
            std::fs::write(d.join("metadata.json"), meta.to_string()).unwrap();
        };
        let now = Timestamp::now();
        mk("fresh", &now.strftime("%Y-%m-%dT%H:%M:%SZ").to_string());
        let old = now - jiff::SignedDuration::from_hours(7);
        mk("stale", &old.strftime("%Y-%m-%dT%H:%M:%SZ").to_string());
        std::fs::create_dir_all(dir.path().join("corrupt")).unwrap();
        std::fs::write(dir.path().join("corrupt/metadata.json"), b"{not json").unwrap();

        assert_eq!(store.prune_expired(SystemTime::now()).await, 2);
        assert!(dir.path().join("fresh").exists());
        assert!(!dir.path().join("stale").exists());
        assert!(!dir.path().join("corrupt").exists());
    }
}
