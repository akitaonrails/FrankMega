use std::path::Path;

use sqlx::{FromRow, SqlitePool};

use crate::{
    crypto::tokens::urlsafe_base64_24,
    db::{
        DbPool,
        active_storage::{self, NewBlobParams},
        timestamp::SqliteTimestamp,
    },
    error::{AppError, AppResult},
    services::storage_disk,
};

pub const PREVIEWABLE_IMAGE_TYPES: &[&str] = &[
    "image/jpeg",
    "image/png",
    "image/gif",
    "image/webp",
    "image/svg+xml",
];
pub const PREVIEWABLE_VIDEO_TYPES: &[&str] = &["video/mp4", "video/webm"];
pub const PREVIEWABLE_AUDIO_TYPES: &[&str] = &["audio/mpeg", "audio/ogg"];

#[derive(Debug, Clone, FromRow)]
pub struct SharedFileRow {
    pub id: i64,
    pub user_id: i64,
    pub download_hash: String,
    pub original_filename: String,
    pub content_type: String,
    pub file_size: i64,
    pub max_downloads: i64,
    pub download_count: i64,
    pub ttl_hours: i64,
    pub expires_at: SqliteTimestamp,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

#[derive(Debug, Clone, FromRow)]
pub struct SharedFileWithOwner {
    pub id: i64,
    pub user_id: i64,
    pub owner_email: String,
    pub owner_banned: bool,
    pub download_hash: String,
    pub original_filename: String,
    pub content_type: String,
    pub file_size: i64,
    pub max_downloads: i64,
    pub download_count: i64,
    pub ttl_hours: i64,
    pub expires_at: SqliteTimestamp,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

impl SharedFileWithOwner {
    /// The `shared_files` columns without the owner join.
    pub fn to_row(&self) -> SharedFileRow {
        SharedFileRow {
            id: self.id,
            user_id: self.user_id,
            download_hash: self.download_hash.clone(),
            original_filename: self.original_filename.clone(),
            content_type: self.content_type.clone(),
            file_size: self.file_size,
            max_downloads: self.max_downloads,
            download_count: self.download_count,
            ttl_hours: self.ttl_hours,
            expires_at: self.expires_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl SharedFileRow {
    pub fn is_active(&self, now: SqliteTimestamp) -> bool {
        self.expires_at > now && self.download_count < self.max_downloads
    }

    pub fn is_expired(&self, now: SqliteTimestamp) -> bool {
        self.expires_at <= now
    }

    pub fn is_exhausted(&self) -> bool {
        self.download_count >= self.max_downloads
    }

    pub fn downloads_remaining(&self) -> i64 {
        (self.max_downloads - self.download_count).max(0)
    }

    pub fn is_image(&self) -> bool {
        PREVIEWABLE_IMAGE_TYPES.contains(&self.content_type.as_str())
    }

    pub fn is_video(&self) -> bool {
        PREVIEWABLE_VIDEO_TYPES.contains(&self.content_type.as_str())
    }

    pub fn is_audio(&self) -> bool {
        PREVIEWABLE_AUDIO_TYPES.contains(&self.content_type.as_str())
    }

    pub fn is_previewable(&self) -> bool {
        self.is_image() || self.is_video() || self.is_audio()
    }

    pub fn download_url_path(&self) -> String {
        format!("/d/{}", self.download_hash)
    }
}

/// Raw numeric form input as Rails sees it before validation (`numericality` + `presence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumericInput {
    Value(i64),
    Blank,
    NotANumber,
}

impl NumericInput {
    /// Parses a form value like `Kernel#Float` + `ActiveRecord` integer cast: blanks are `Blank`,
    /// integers and finite decimals (truncated) are `Value`, anything else is `NotANumber`.
    pub fn parse(raw: Option<&str>) -> Self {
        let Some(trimmed) = raw.map(str::trim) else {
            return Self::Blank;
        };
        if trimmed.is_empty() {
            return Self::Blank;
        }
        if let Ok(v) = trimmed.parse::<i64>() {
            return Self::Value(v);
        }
        match trimmed.parse::<f64>() {
            #[allow(clippy::cast_possible_truncation)]
            Ok(f) if f.is_finite() && f.abs() < 9.0e15 => Self::Value(f.trunc() as i64),
            _ => Self::NotANumber,
        }
    }

    pub fn value(self) -> Option<i64> {
        match self {
            Self::Value(v) => Some(v),
            _ => None,
        }
    }
}

/// A single `SharedFile` validation failure, in Rails `errors.full_messages` declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SharedFileViolation {
    MaxDownloadsBlank,
    MaxDownloadsNotANumber,
    MaxDownloadsRange,
    TtlHoursBlank,
    TtlHoursNotANumber,
    TtlHoursRange,
    OriginalFilenameBlank,
    OriginalFilenameTooLong,
    ContentTypeBlank,
    FileSizeBlank,
    FileSizeNotANumber,
    FileSizePositive,
    FileSizeTooLarge { max: u64 },
    ContentTypeNotAllowed { content_type: String },
    FileMustBeAttached,
    QuotaExceeded { quota: u64 },
    FileLimitExceeded,
}

#[derive(Debug, Clone)]
pub struct CreateSharedFileInput<'a> {
    pub user_id: i64,
    pub original_filename: &'a str,
    pub content_type: &'a str,
    pub file_size: u64,
    pub max_downloads: NumericInput,
    pub ttl_hours: NumericInput,
    pub blob_key: &'a str,
    pub blob_checksum: &'a str,
    pub service_name: &'a str,
    pub default_disk_quota_bytes: u64,
    pub disk_quota_grace_bytes: u64,
    pub max_upload_size_bytes: u64,
    pub max_active_files_per_user: usize,
}

/// Limits shared by every `SharedFile` validation pass.
#[derive(Debug, Clone, Copy)]
pub struct SharedFileLimits {
    pub default_disk_quota_bytes: u64,
    pub disk_quota_grace_bytes: u64,
    pub max_upload_size_bytes: u64,
    pub max_active_files_per_user: usize,
}

/// Attachment-dependent fields; `None` models a form submitted without a file.
#[derive(Debug, Clone, Copy)]
struct AttachedFile<'a> {
    original_filename: &'a str,
    content_type: &'a str,
    file_size: u64,
}

fn push_numeric_violations(
    out: &mut Vec<SharedFileViolation>,
    input: NumericInput,
    range: std::ops::RangeInclusive<i64>,
    violations: [SharedFileViolation; 3],
) {
    let [blank, nan, out_of_range] = violations;
    match input {
        NumericInput::Blank => {
            out.push(blank);
            out.push(nan);
        }
        NumericInput::NotANumber => out.push(nan),
        NumericInput::Value(v) if !range.contains(&v) => out.push(out_of_range),
        NumericInput::Value(_) => {}
    }
}

/// Runs every `SharedFile` validation (`on: :create`) against an open transaction, in Rails order.
async fn collect_violations(
    conn: &mut sqlx::SqliteConnection,
    user_id: i64,
    max_downloads: NumericInput,
    ttl_hours: NumericInput,
    file: Option<AttachedFile<'_>>,
    limits: SharedFileLimits,
    now: SqliteTimestamp,
) -> AppResult<Vec<SharedFileViolation>> {
    use SharedFileViolation as V;
    let mut out = Vec::new();

    push_numeric_violations(
        &mut out,
        max_downloads,
        1..=10,
        [
            V::MaxDownloadsBlank,
            V::MaxDownloadsNotANumber,
            V::MaxDownloadsRange,
        ],
    );
    push_numeric_violations(
        &mut out,
        ttl_hours,
        1..=24,
        [V::TtlHoursBlank, V::TtlHoursNotANumber, V::TtlHoursRange],
    );

    let filename = file.map_or("", |f| f.original_filename);
    if filename.trim().is_empty() {
        out.push(V::OriginalFilenameBlank);
    } else if filename.chars().count() > 255 {
        out.push(V::OriginalFilenameTooLong);
    }
    let content_type = file.map_or("", |f| f.content_type);
    if content_type.trim().is_empty() {
        out.push(V::ContentTypeBlank);
    }
    match file.map(|f| f.file_size) {
        None => {
            out.push(V::FileSizeBlank);
            out.push(V::FileSizeNotANumber);
        }
        Some(0) => out.push(V::FileSizePositive),
        Some(size) if size > limits.max_upload_size_bytes => out.push(V::FileSizeTooLarge {
            max: limits.max_upload_size_bytes,
        }),
        Some(_) => {}
    }

    if !content_type.trim().is_empty() {
        let mime_ok: Option<(i64,)> = sqlx::query_as(
            r#"SELECT "id" FROM "allowed_mime_types" WHERE "mime_type" = ? AND "enabled" = 1 LIMIT 1"#,
        )
        .bind(content_type)
        .fetch_optional(&mut *conn)
        .await?;
        if mime_ok.is_none() {
            out.push(V::ContentTypeNotAllowed {
                content_type: content_type.to_owned(),
            });
        }
    }

    if file.is_none() {
        out.push(V::FileMustBeAttached);
    }

    let user_quota_opt: Option<(Option<i64>,)> =
        sqlx::query_as(r#"SELECT "disk_quota_bytes" FROM "users" WHERE "id" = ?"#)
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some((custom_quota,)) = user_quota_opt else {
        return Err(AppError::NotFound("user not found".to_owned()));
    };

    if let Some(size) = file.map(|f| f.file_size) {
        let effective_quota = custom_quota
            .and_then(|q| u64::try_from(q).ok())
            .unwrap_or(limits.default_disk_quota_bytes);
        let (storage_used_i64,): (i64,) = sqlx::query_as(
            r#"SELECT COALESCE(SUM("file_size"), 0) FROM "shared_files" WHERE "user_id" = ?"#,
        )
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await?;
        let storage_used = u64::try_from(storage_used_i64.max(0)).unwrap_or(0);
        if storage_used.saturating_add(size)
            > effective_quota.saturating_add(limits.disk_quota_grace_bytes)
        {
            out.push(V::QuotaExceeded {
                quota: effective_quota,
            });
        }
    }

    let (active_count_i64,): (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "shared_files"
           WHERE "user_id" = ? AND "expires_at" > ? AND "download_count" < "max_downloads""#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_one(&mut *conn)
    .await?;
    if usize::try_from(active_count_i64.max(0)).unwrap_or(0) >= limits.max_active_files_per_user {
        out.push(V::FileLimitExceeded);
    }

    Ok(out)
}

/// Validation result for a direct upload submitted without any file (`params[:file]` blank).
pub async fn validate_without_file(
    db: &DbPool,
    user_id: i64,
    max_downloads: NumericInput,
    ttl_hours: NumericInput,
    limits: SharedFileLimits,
) -> AppResult<Vec<SharedFileViolation>> {
    let mut conn = db.pool().acquire().await?;
    collect_violations(
        &mut conn,
        user_id,
        max_downloads,
        ttl_hours,
        None,
        limits,
        SqliteTimestamp::now(),
    )
    .await
}

/// Atomically validates every `SharedFile` rule (numeric ranges, filename, size, MIME allowlist,
/// disk quota + grace, active file count) inside `BEGIN IMMEDIATE`, then inserts
/// `active_storage_blobs`, `shared_files`, and `active_storage_attachments`.
/// Returns `AppError::SharedFileInvalid` carrying all violations in Rails order.
pub async fn create_with_blob(
    db: &DbPool,
    input: &CreateSharedFileInput<'_>,
) -> AppResult<SharedFileRow> {
    let limits = SharedFileLimits {
        default_disk_quota_bytes: input.default_disk_quota_bytes,
        disk_quota_grace_bytes: input.disk_quota_grace_bytes,
        max_upload_size_bytes: input.max_upload_size_bytes,
        max_active_files_per_user: input.max_active_files_per_user,
    };

    let mut tx = db.begin_immediate().await?;
    let now = SqliteTimestamp::now();

    let violations = collect_violations(
        tx.conn(),
        input.user_id,
        input.max_downloads,
        input.ttl_hours,
        Some(AttachedFile {
            original_filename: input.original_filename,
            content_type: input.content_type,
            file_size: input.file_size,
        }),
        limits,
        now,
    )
    .await?;
    let (Some(max_downloads), Some(ttl_hours)) =
        (input.max_downloads.value(), input.ttl_hours.value())
    else {
        return Err(AppError::SharedFileInvalid(violations));
    };
    if !violations.is_empty() {
        return Err(AppError::SharedFileInvalid(violations));
    }

    let file_size_i64 = i64::try_from(input.file_size)
        .map_err(|_| AppError::Validation("File size overflow".to_owned()))?;

    let blob_id = active_storage::insert_blob_in_tx(
        tx.conn(),
        &NewBlobParams {
            key: input.blob_key,
            filename: input.original_filename,
            content_type: input.content_type,
            service_name: input.service_name,
            byte_size: file_size_i64,
            checksum: input.blob_checksum,
        },
        now,
    )
    .await?;

    let download_hash = urlsafe_base64_24();
    let expires_at = now.add_hours(ttl_hours);

    let done = sqlx::query(
        r#"INSERT INTO "shared_files"
           ("user_id", "download_hash", "original_filename", "content_type", "file_size",
            "max_downloads", "download_count", "ttl_hours", "expires_at", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)"#,
    )
    .bind(input.user_id)
    .bind(&download_hash)
    .bind(input.original_filename)
    .bind(input.content_type)
    .bind(file_size_i64)
    .bind(max_downloads)
    .bind(ttl_hours)
    .bind(expires_at)
    .bind(now)
    .bind(now)
    .execute(tx.conn())
    .await?;

    let shared_file_id = done.last_insert_rowid();
    active_storage::attach_blob_to_shared_file_in_tx(tx.conn(), shared_file_id, blob_id, now)
        .await?;

    let created = sqlx::query_as::<_, SharedFileRow>(
        r#"SELECT "id", "user_id", "download_hash", "original_filename", "content_type",
                  "file_size", "max_downloads", "download_count", "ttl_hours",
                  "expires_at", "created_at", "updated_at"
           FROM "shared_files" WHERE "id" = ?"#,
    )
    .bind(shared_file_id)
    .fetch_one(tx.conn())
    .await?;

    tx.commit().await?;
    Ok(created)
}

/// Atomic conditional download counter increment (`SharedFile#increment_download!`).
/// Only increments when `download_count < max_downloads AND expires_at > now`, preventing
/// concurrent downloads from exceeding `max_downloads`.
pub async fn increment_download(
    pool: &SqlitePool,
    shared_file_id: i64,
    now: SqliteTimestamp,
) -> AppResult<bool> {
    let res = sqlx::query(
        r#"UPDATE "shared_files"
           SET "download_count" = "download_count" + 1
           WHERE "id" = ? AND "download_count" < "max_downloads" AND "expires_at" > ?"#,
    )
    .bind(shared_file_id)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn find_by_id(pool: &SqlitePool, id: i64) -> AppResult<Option<SharedFileRow>> {
    let row = sqlx::query_as::<_, SharedFileRow>(
        r#"SELECT "id", "user_id", "download_hash", "original_filename", "content_type",
                  "file_size", "max_downloads", "download_count", "ttl_hours",
                  "expires_at", "created_at", "updated_at"
           FROM "shared_files" WHERE "id" = ?"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn find_by_id_for_user(
    pool: &SqlitePool,
    id: i64,
    user_id: i64,
) -> AppResult<Option<SharedFileRow>> {
    let row = sqlx::query_as::<_, SharedFileRow>(
        r#"SELECT "id", "user_id", "download_hash", "original_filename", "content_type",
                  "file_size", "max_downloads", "download_count", "ttl_hours",
                  "expires_at", "created_at", "updated_at"
           FROM "shared_files" WHERE "id" = ? AND "user_id" = ?"#,
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn find_by_download_hash_with_owner(
    pool: &SqlitePool,
    download_hash: &str,
) -> AppResult<Option<SharedFileWithOwner>> {
    let row = sqlx::query_as::<_, SharedFileWithOwner>(
        r#"SELECT sf."id", sf."user_id",
                  u."email_address" AS "owner_email",
                  u."banned" AS "owner_banned",
                  sf."download_hash", sf."original_filename", sf."content_type",
                  sf."file_size", sf."max_downloads", sf."download_count", sf."ttl_hours",
                  sf."expires_at", sf."created_at", sf."updated_at"
           FROM "shared_files" sf
           INNER JOIN "users" u ON u."id" = sf."user_id"
           WHERE sf."download_hash" = ?"#,
    )
    .bind(download_hash)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn find_by_id_with_owner(
    pool: &SqlitePool,
    id: i64,
) -> AppResult<Option<SharedFileWithOwner>> {
    let row = sqlx::query_as::<_, SharedFileWithOwner>(
        r#"SELECT sf."id", sf."user_id",
                  u."email_address" AS "owner_email",
                  u."banned" AS "owner_banned",
                  sf."download_hash", sf."original_filename", sf."content_type",
                  sf."file_size", sf."max_downloads", sf."download_count", sf."ttl_hours",
                  sf."expires_at", sf."created_at", sf."updated_at"
           FROM "shared_files" sf
           INNER JOIN "users" u ON u."id" = sf."user_id"
           WHERE sf."id" = ?"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_active_for_user(
    pool: &SqlitePool,
    user_id: i64,
    now: SqliteTimestamp,
) -> AppResult<Vec<SharedFileRow>> {
    let rows = sqlx::query_as::<_, SharedFileRow>(
        r#"SELECT "id", "user_id", "download_hash", "original_filename", "content_type",
                  "file_size", "max_downloads", "download_count", "ttl_hours",
                  "expires_at", "created_at", "updated_at"
           FROM "shared_files"
           WHERE "user_id" = ? AND "expires_at" > ? AND "download_count" < "max_downloads"
           ORDER BY "created_at" DESC"#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_inactive_for_user(
    pool: &SqlitePool,
    user_id: i64,
    now: SqliteTimestamp,
) -> AppResult<Vec<SharedFileRow>> {
    let rows = sqlx::query_as::<_, SharedFileRow>(
        r#"SELECT "id", "user_id", "download_hash", "original_filename", "content_type",
                  "file_size", "max_downloads", "download_count", "ttl_hours",
                  "expires_at", "created_at", "updated_at"
           FROM "shared_files"
           WHERE "user_id" = ? AND ("expires_at" <= ? OR "download_count" >= "max_downloads")
           ORDER BY "created_at" DESC"#,
    )
    .bind(user_id)
    .bind(now)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_all_for_user(pool: &SqlitePool, user_id: i64) -> AppResult<Vec<SharedFileRow>> {
    let rows = sqlx::query_as::<_, SharedFileRow>(
        r#"SELECT "id", "user_id", "download_hash", "original_filename", "content_type",
                  "file_size", "max_downloads", "download_count", "ttl_hours",
                  "expires_at", "created_at", "updated_at"
           FROM "shared_files"
           WHERE "user_id" = ?
           ORDER BY "created_at" DESC"#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_all_with_owner(pool: &SqlitePool) -> AppResult<Vec<SharedFileWithOwner>> {
    let rows = sqlx::query_as::<_, SharedFileWithOwner>(
        r#"SELECT sf."id", sf."user_id",
                  u."email_address" AS "owner_email",
                  u."banned" AS "owner_banned",
                  sf."download_hash", sf."original_filename", sf."content_type",
                  sf."file_size", sf."max_downloads", sf."download_count", sf."ttl_hours",
                  sf."expires_at", sf."created_at", sf."updated_at"
           FROM "shared_files" sf
           INNER JOIN "users" u ON u."id" = sf."user_id"
           ORDER BY sf."created_at" DESC"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Purges Active Storage blob/attachment/variant rows and the `shared_files` row inside `BEGIN IMMEDIATE`,
/// then unlinks the sharded file on disk if `storage_root` is supplied.
pub async fn purge_shared_file(
    db: &DbPool,
    shared_file_id: i64,
    storage_root: Option<&Path>,
) -> AppResult<Vec<String>> {
    let mut tx = db.begin_immediate().await?;
    let keys =
        active_storage::detach_and_delete_blobs_for_shared_file_in_tx(tx.conn(), shared_file_id)
            .await?;

    let res = sqlx::query(r#"DELETE FROM "shared_files" WHERE "id" = ?"#)
        .bind(shared_file_id)
        .execute(tx.conn())
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("shared_file not found".to_owned()));
    }

    tx.commit().await?;

    if let Some(root) = storage_root {
        for key in &keys {
            let _ = storage_disk::unlink_blob(root, key).await;
        }
    }

    Ok(keys)
}

/// Purges all expired files (`expires_at <= now`) from DB and disk (`CleanupExpiredFilesJob`).
pub async fn cleanup_expired_files(
    db: &DbPool,
    now: SqliteTimestamp,
    storage_root: Option<&Path>,
) -> AppResult<usize> {
    let expired_ids: Vec<(i64,)> =
        sqlx::query_as(r#"SELECT "id" FROM "shared_files" WHERE "expires_at" <= ?"#)
            .bind(now)
            .fetch_all(db.pool())
            .await?;

    let mut purged = 0;
    for (id,) in expired_ids {
        if purge_shared_file(db, id, storage_root).await.is_ok() {
            purged += 1;
        }
    }
    Ok(purged)
}
