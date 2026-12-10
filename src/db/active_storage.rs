use sqlx::{FromRow, SqliteConnection, SqlitePool};

use crate::{db::timestamp::SqliteTimestamp, error::AppResult};

pub const SHARED_FILE_RECORD_TYPE: &str = "SharedFile";
pub const SHARED_FILE_ATTACHMENT_NAME: &str = "file";
pub const DEFAULT_BLOB_METADATA: &str = r#"{"identified":true,"analyzed":true}"#;

#[derive(Debug, Clone, FromRow)]
pub struct ActiveStorageBlobRow {
    pub id: i64,
    pub key: String,
    pub filename: String,
    pub content_type: Option<String>,
    pub metadata: Option<String>,
    pub service_name: String,
    pub byte_size: i64,
    pub checksum: Option<String>,
    pub created_at: SqliteTimestamp,
}

#[derive(Debug, Clone, FromRow)]
pub struct ActiveStorageAttachmentRow {
    pub id: i64,
    pub name: String,
    pub record_type: String,
    pub record_id: i64,
    pub blob_id: i64,
    pub created_at: SqliteTimestamp,
}

#[derive(Debug, Clone)]
pub struct NewBlobParams<'a> {
    pub key: &'a str,
    pub filename: &'a str,
    pub content_type: &'a str,
    pub service_name: &'a str,
    pub byte_size: i64,
    pub checksum: &'a str,
}

pub async fn insert_blob_in_tx(
    conn: &mut SqliteConnection,
    params: &NewBlobParams<'_>,
    now: SqliteTimestamp,
) -> AppResult<i64> {
    let done = sqlx::query(
        r#"INSERT INTO "active_storage_blobs"
           ("key", "filename", "content_type", "metadata", "service_name", "byte_size", "checksum", "created_at")
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(params.key)
    .bind(params.filename)
    .bind(params.content_type)
    .bind(DEFAULT_BLOB_METADATA)
    .bind(params.service_name)
    .bind(params.byte_size)
    .bind(params.checksum)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    Ok(done.last_insert_rowid())
}

pub async fn attach_blob_to_shared_file_in_tx(
    conn: &mut SqliteConnection,
    shared_file_id: i64,
    blob_id: i64,
    now: SqliteTimestamp,
) -> AppResult<i64> {
    let done = sqlx::query(
        r#"INSERT INTO "active_storage_attachments"
           ("name", "record_type", "record_id", "blob_id", "created_at")
           VALUES (?, ?, ?, ?, ?)"#,
    )
    .bind(SHARED_FILE_ATTACHMENT_NAME)
    .bind(SHARED_FILE_RECORD_TYPE)
    .bind(shared_file_id)
    .bind(blob_id)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    Ok(done.last_insert_rowid())
}

pub async fn find_blob_for_shared_file(
    pool: &SqlitePool,
    shared_file_id: i64,
) -> AppResult<Option<ActiveStorageBlobRow>> {
    let row = sqlx::query_as::<_, ActiveStorageBlobRow>(
        r#"SELECT b."id", b."key", b."filename", b."content_type", b."metadata",
                  b."service_name", b."byte_size", b."checksum", b."created_at"
           FROM "active_storage_attachments" a
           INNER JOIN "active_storage_blobs" b ON b."id" = a."blob_id"
           WHERE a."record_type" = ? AND a."record_id" = ? AND a."name" = ?
           LIMIT 1"#,
    )
    .bind(SHARED_FILE_RECORD_TYPE)
    .bind(shared_file_id)
    .bind(SHARED_FILE_ATTACHMENT_NAME)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Purges Active Storage DB rows (`variant_records`, `attachments`, `blobs`) for `shared_file_id`
/// inside an open transaction and returns the detached blob `key`s so the caller can unlink files on disk.
pub async fn detach_and_delete_blobs_for_shared_file_in_tx(
    conn: &mut SqliteConnection,
    shared_file_id: i64,
) -> AppResult<Vec<String>> {
    let blobs: Vec<(i64, String)> = sqlx::query_as(
        r#"SELECT b."id", b."key"
           FROM "active_storage_attachments" a
           INNER JOIN "active_storage_blobs" b ON b."id" = a."blob_id"
           WHERE a."record_type" = ? AND a."record_id" = ?"#,
    )
    .bind(SHARED_FILE_RECORD_TYPE)
    .bind(shared_file_id)
    .fetch_all(&mut *conn)
    .await?;

    let mut keys = Vec::with_capacity(blobs.len());
    for (blob_id, _) in &blobs {
        sqlx::query(r#"DELETE FROM "active_storage_variant_records" WHERE "blob_id" = ?"#)
            .bind(blob_id)
            .execute(&mut *conn)
            .await?;
    }

    sqlx::query(
        r#"DELETE FROM "active_storage_attachments" WHERE "record_type" = ? AND "record_id" = ?"#,
    )
    .bind(SHARED_FILE_RECORD_TYPE)
    .bind(shared_file_id)
    .execute(&mut *conn)
    .await?;

    for (blob_id, key) in blobs {
        sqlx::query(r#"DELETE FROM "active_storage_blobs" WHERE "id" = ?"#)
            .bind(blob_id)
            .execute(&mut *conn)
            .await?;
        keys.push(key);
    }

    Ok(keys)
}
