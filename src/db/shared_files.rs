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
    i18n::format_human_size,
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

#[derive(Debug, Clone)]
pub struct CreateSharedFileInput<'a> {
    pub user_id: i64,
    pub original_filename: &'a str,
    pub content_type: &'a str,
    pub file_size: u64,
    pub max_downloads: i64,
    pub ttl_hours: i64,
    pub blob_key: &'a str,
    pub blob_checksum: &'a str,
    pub service_name: &'a str,
    pub default_disk_quota_bytes: u64,
    pub disk_quota_grace_bytes: u64,
    pub max_upload_size_bytes: u64,
    pub max_active_files_per_user: usize,
}

/// Atomically validates MIME allowlist, file size, TTL/max_downloads bounds, user disk quota + grace,
/// and active file count limit inside `BEGIN IMMEDIATE`, then inserts `active_storage_blobs`,
/// `shared_files`, and `active_storage_attachments`.
pub async fn create_with_blob(
    db: &DbPool,
    input: &CreateSharedFileInput<'_>,
) -> AppResult<SharedFileRow> {
    if input.original_filename.is_empty() || input.original_filename.chars().count() > 255 {
        return Err(AppError::Validation(
            "Original filename is invalid or exceeds 255 characters".to_owned(),
        ));
    }
    if !(1..=10).contains(&input.max_downloads) {
        return Err(AppError::Validation(
            "Max downloads must be in 1..10".to_owned(),
        ));
    }
    if !(1..=24).contains(&input.ttl_hours) {
        return Err(AppError::Validation(
            "Ttl hours must be in 1..24".to_owned(),
        ));
    }
    if input.file_size == 0 || input.file_size > input.max_upload_size_bytes {
        return Err(AppError::Validation(format!(
            "File size must be between 1 Byte and {}",
            format_human_size(input.max_upload_size_bytes)
        )));
    }

    let file_size_i64 = i64::try_from(input.file_size)
        .map_err(|_| AppError::Validation("File size overflow".to_owned()))?;

    let mut tx = db.begin_immediate().await?;
    let now = SqliteTimestamp::now();

    // 1. Verify MIME type is enabled
    let mime_ok: Option<(i64,)> = sqlx::query_as(
        r#"SELECT "id" FROM "allowed_mime_types" WHERE "mime_type" = ? AND "enabled" = 1 LIMIT 1"#,
    )
    .bind(input.content_type)
    .fetch_optional(tx.conn())
    .await?;
    if mime_ok.is_none() {
        return Err(AppError::Validation(format!(
            "{} is not an allowed file type",
            input.content_type
        )));
    }

    // 2. Verify user exists and check quota + 100 MiB grace buffer
    let user_quota_opt: Option<(Option<i64>,)> =
        sqlx::query_as(r#"SELECT "disk_quota_bytes" FROM "users" WHERE "id" = ?"#)
            .bind(input.user_id)
            .fetch_optional(tx.conn())
            .await?;
    let Some((custom_quota,)) = user_quota_opt else {
        return Err(AppError::NotFound("user not found".to_owned()));
    };
    let effective_quota = custom_quota
        .and_then(|q| u64::try_from(q).ok())
        .unwrap_or(input.default_disk_quota_bytes);

    let (storage_used_i64,): (i64,) = sqlx::query_as(
        r#"SELECT COALESCE(SUM("file_size"), 0) FROM "shared_files" WHERE "user_id" = ?"#,
    )
    .bind(input.user_id)
    .fetch_one(tx.conn())
    .await?;
    let storage_used = u64::try_from(storage_used_i64.max(0)).unwrap_or(0);

    if storage_used.saturating_add(input.file_size)
        > effective_quota.saturating_add(input.disk_quota_grace_bytes)
    {
        return Err(AppError::Validation(format!(
            "Upload would exceed your storage quota ({} limit)",
            format_human_size(effective_quota)
        )));
    }

    // 3. Verify active file count < max_active_files_per_user
    let (active_count_i64,): (i64,) = sqlx::query_as(
        r#"SELECT COUNT(*) FROM "shared_files"
           WHERE "user_id" = ? AND "expires_at" > ? AND "download_count" < "max_downloads""#,
    )
    .bind(input.user_id)
    .bind(now)
    .fetch_one(tx.conn())
    .await?;
    let active_count = usize::try_from(active_count_i64.max(0)).unwrap_or(0);
    if active_count >= input.max_active_files_per_user {
        return Err(AppError::Validation(
            "Upload would exceed your active file limit".to_owned(),
        ));
    }

    // 4. Insert blob, shared_file, and attachment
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
    let expires_at = now.add_hours(input.ttl_hours);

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
    .bind(input.max_downloads)
    .bind(input.ttl_hours)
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
