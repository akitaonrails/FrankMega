use sqlx::{FromRow, SqlitePool};

use crate::{
    db::timestamp::SqliteTimestamp,
    error::{AppError, AppResult},
};

/// Exact 33 default MIME types from `app/models/allowed_mime_type.rb:13-47`.
pub const DEFAULT_ALLOWED_MIME_TYPES: &[(&str, &str); 33] = &[
    ("application/pdf", "PDF Document"),
    ("application/zip", "ZIP Archive"),
    ("application/x-7z-compressed", "7-Zip Archive"),
    ("application/gzip", "GZip Archive"),
    ("application/x-tar", "TAR Archive"),
    ("application/x-xz", "XZ Archive"),
    ("application/x-bzip2", "BZip2 Archive"),
    ("application/x-rar-compressed", "RAR Archive"),
    ("application/x-apple-diskimage", "DMG Disk Image"),
    ("application/zlib", "Zlib Compressed Data (DMG/other)"),
    ("application/x-debian-package", "DEB Package"),
    ("application/x-rpm", "RPM Package"),
    ("application/x-executable", "Linux Executable"),
    ("application/x-ms-installer", "Windows Installer (MSI)"),
    ("application/x-dosexec", "Windows Executable (EXE/DLL)"),
    ("application/x-iso9660-image", "ISO Disk Image"),
    (
        "application/octet-stream",
        "Binary File (AppImage/pkg/other)",
    ),
    ("image/jpeg", "JPEG Image"),
    ("image/png", "PNG Image"),
    ("image/gif", "GIF Image"),
    ("image/webp", "WebP Image"),
    ("image/svg+xml", "SVG Image"),
    ("video/mp4", "MP4 Video"),
    ("video/webm", "WebM Video"),
    ("audio/mpeg", "MP3 Audio"),
    ("audio/ogg", "OGG Audio"),
    ("text/plain", "Plain Text"),
    ("text/csv", "CSV File"),
    ("application/json", "JSON File"),
    (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "Word Document",
    ),
    (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "Excel Spreadsheet",
    ),
    ("application/vnd.android.package-archive", "Android APK"),
    (
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "PowerPoint Presentation",
    ),
];

#[derive(Debug, Clone, FromRow)]
pub struct AllowedMimeTypeRow {
    pub id: i64,
    pub mime_type: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

/// Seeds the 33 default MIME types using `INSERT OR IGNORE` (`find_or_create_by!` semantics),
/// preserving any admin changes to `enabled` or `description` on existing rows.
pub async fn seed_defaults(pool: &SqlitePool) -> AppResult<()> {
    let now = SqliteTimestamp::now();
    for &(mime, desc) in DEFAULT_ALLOWED_MIME_TYPES {
        sqlx::query(
            r#"INSERT OR IGNORE INTO "allowed_mime_types"
               ("mime_type", "description", "enabled", "created_at", "updated_at")
               VALUES (?, ?, 1, ?, ?)"#,
        )
        .bind(mime)
        .bind(desc)
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
    }
    Ok(())
}

pub async fn list_all(pool: &SqlitePool) -> AppResult<Vec<AllowedMimeTypeRow>> {
    let rows = sqlx::query_as::<_, AllowedMimeTypeRow>(
        r#"SELECT "id", "mime_type", "description", "enabled", "created_at", "updated_at"
           FROM "allowed_mime_types"
           ORDER BY "mime_type" ASC"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn enabled_types(pool: &SqlitePool) -> AppResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"SELECT "mime_type" FROM "allowed_mime_types" WHERE "enabled" = 1 ORDER BY "mime_type" ASC"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(m,)| m).collect())
}

pub async fn is_enabled(pool: &SqlitePool, mime_type: &str) -> AppResult<bool> {
    let normalized = mime_type.trim();
    let exists: Option<(i64,)> = sqlx::query_as(
        r#"SELECT "id" FROM "allowed_mime_types" WHERE "mime_type" = ? AND "enabled" = 1 LIMIT 1"#,
    )
    .bind(normalized)
    .fetch_optional(pool)
    .await?;
    Ok(exists.is_some())
}

pub async fn find_by_id(pool: &SqlitePool, id: i64) -> AppResult<Option<AllowedMimeTypeRow>> {
    let row = sqlx::query_as::<_, AllowedMimeTypeRow>(
        r#"SELECT "id", "mime_type", "description", "enabled", "created_at", "updated_at"
           FROM "allowed_mime_types"
           WHERE "id" = ?"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn create(
    pool: &SqlitePool,
    mime_type: &str,
    description: Option<&str>,
    enabled: bool,
) -> AppResult<AllowedMimeTypeRow> {
    let normalized = mime_type.trim();
    if normalized.is_empty() {
        return Err(AppError::Validation("Mime type can't be blank".to_owned()));
    }
    let clean_desc = description.map(str::trim).filter(|d| !d.is_empty());
    let now = SqliteTimestamp::now();

    let res = sqlx::query(
        r#"INSERT INTO "allowed_mime_types"
           ("mime_type", "description", "enabled", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?)"#,
    )
    .bind(normalized)
    .bind(clean_desc)
    .bind(enabled)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await;

    let id = match res {
        Ok(done) => done.last_insert_rowid(),
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
            return Err(AppError::Validation(
                "Mime type has already been taken".to_owned(),
            ));
        }
        Err(e) => return Err(AppError::Database(e)),
    };

    find_by_id(pool, id)
        .await?
        .ok_or_else(|| AppError::NotFound("created allowed_mime_type missing".to_owned()))
}

pub async fn set_enabled(pool: &SqlitePool, id: i64, enabled: bool) -> AppResult<bool> {
    let now = SqliteTimestamp::now();
    let res = sqlx::query(
        r#"UPDATE "allowed_mime_types" SET "enabled" = ?, "updated_at" = ? WHERE "id" = ?"#,
    )
    .bind(enabled)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> AppResult<bool> {
    let res = sqlx::query(r#"DELETE FROM "allowed_mime_types" WHERE "id" = ?"#)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() == 1)
}
