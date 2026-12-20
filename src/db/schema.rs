use sqlx::SqlitePool;

use crate::{db::allowed_mime_types, error::AppResult};

/// Clean 7-table SQLite schema (`users`, `sessions`, `webauthn_credentials`, `invitations`,
/// `shared_files`, `allowed_mime_types`, `bans`) with `ON DELETE CASCADE` / `ON DELETE SET NULL`
/// foreign keys and `storage_key` directly on `shared_files` (retiring Rails' 5 metadata/ActiveStorage tables).
pub const SCHEMA_DDL: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS "users" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "banned" boolean DEFAULT FALSE NOT NULL,
        "banned_at" datetime(6),
        "created_at" datetime(6) NOT NULL,
        "disk_quota_bytes" bigint,
        "email_address" varchar NOT NULL,
        "last_otp_at" datetime(6),
        "otp_required" boolean DEFAULT FALSE NOT NULL,
        "otp_secret" text,
        "password_digest" varchar NOT NULL,
        "role" varchar DEFAULT 'user' NOT NULL,
        "terms_accepted_at" datetime(6),
        "updated_at" datetime(6) NOT NULL
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_users_on_email_address" ON "users" ("email_address")"#,
    r#"CREATE TABLE IF NOT EXISTS "sessions" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "expires_at" datetime(6) NOT NULL,
        "ip_address" varchar,
        "updated_at" datetime(6) NOT NULL,
        "user_agent" varchar,
        "user_id" integer NOT NULL,
        FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE CASCADE
    )"#,
    r#"CREATE INDEX IF NOT EXISTS "index_sessions_on_expires_at" ON "sessions" ("expires_at")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_sessions_on_user_id" ON "sessions" ("user_id")"#,
    r#"CREATE TABLE IF NOT EXISTS "webauthn_credentials" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "external_id" varchar NOT NULL,
        "nickname" varchar,
        "public_key" text NOT NULL,
        "sign_count" integer DEFAULT 0 NOT NULL,
        "updated_at" datetime(6) NOT NULL,
        "user_id" integer NOT NULL,
        FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE CASCADE
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_webauthn_credentials_on_external_id" ON "webauthn_credentials" ("external_id")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_webauthn_credentials_on_user_id" ON "webauthn_credentials" ("user_id")"#,
    r#"CREATE TABLE IF NOT EXISTS "invitations" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "code" varchar NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "created_by_id" integer NOT NULL,
        "expires_at" datetime(6) NOT NULL,
        "updated_at" datetime(6) NOT NULL,
        "used_at" datetime(6),
        "used_by_id" integer,
        FOREIGN KEY ("created_by_id") REFERENCES "users" ("id") ON DELETE CASCADE,
        FOREIGN KEY ("used_by_id") REFERENCES "users" ("id") ON DELETE SET NULL
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_invitations_on_code" ON "invitations" ("code")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_invitations_on_created_by_id" ON "invitations" ("created_by_id")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_invitations_on_used_by_id" ON "invitations" ("used_by_id")"#,
    r#"CREATE TABLE IF NOT EXISTS "shared_files" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "content_type" varchar NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "download_count" integer DEFAULT 0 NOT NULL,
        "download_hash" varchar NOT NULL,
        "expires_at" datetime(6) NOT NULL,
        "file_size" bigint NOT NULL,
        "max_downloads" integer DEFAULT 5 NOT NULL,
        "original_filename" varchar NOT NULL,
        "storage_key" varchar NOT NULL DEFAULT '',
        "ttl_hours" integer DEFAULT 24 NOT NULL,
        "updated_at" datetime(6) NOT NULL,
        "user_id" integer NOT NULL,
        FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE CASCADE
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_shared_files_on_download_hash" ON "shared_files" ("download_hash")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_shared_files_on_expires_at" ON "shared_files" ("expires_at")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_shared_files_on_user_id" ON "shared_files" ("user_id")"#,
    r#"CREATE TABLE IF NOT EXISTS "allowed_mime_types" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "description" varchar,
        "enabled" boolean DEFAULT TRUE NOT NULL,
        "mime_type" varchar NOT NULL,
        "updated_at" datetime(6) NOT NULL
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_allowed_mime_types_on_mime_type" ON "allowed_mime_types" ("mime_type")"#,
    r#"CREATE TABLE IF NOT EXISTS "bans" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "expires_at" datetime(6) NOT NULL,
        "ip_address" varchar NOT NULL,
        "reason" varchar,
        "updated_at" datetime(6) NOT NULL
    )"#,
    r#"CREATE INDEX IF NOT EXISTS "index_bans_on_expires_at" ON "bans" ("expires_at")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_bans_on_ip_address" ON "bans" ("ip_address")"#,
];

/// Idempotently bootstraps the 7-table SQLite schema, migrates any legacy Rails `active_storage_*`
/// blob keys onto `shared_files.storage_key` if upgrading an older database, and seeds the 33 MIME types.
pub async fn bootstrap_schema_and_seeds(pool: &SqlitePool, _env_name: &str) -> AppResult<()> {
    for ddl in SCHEMA_DDL {
        sqlx::query(sqlx::AssertSqlSafe(*ddl)).execute(pool).await?;
    }

    migrate_legacy_active_storage_if_present(pool).await?;
    allowed_mime_types::seed_defaults(pool).await?;
    Ok(())
}

async fn migrate_legacy_active_storage_if_present(pool: &SqlitePool) -> AppResult<()> {
    let has_storage_key: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM pragma_table_info('shared_files') WHERE name = 'storage_key'",
    )
    .fetch_optional(pool)
    .await?;
    if has_storage_key.is_none() {
        sqlx::query(
            r#"ALTER TABLE "shared_files" ADD COLUMN "storage_key" varchar NOT NULL DEFAULT ''"#,
        )
        .execute(pool)
        .await?;
    }

    let has_legacy_blobs: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'active_storage_blobs'",
    )
    .fetch_optional(pool)
    .await?;
    if has_legacy_blobs.is_some() {
        sqlx::query(
            r#"UPDATE "shared_files"
               SET "storage_key" = COALESCE((
                   SELECT b."key"
                   FROM "active_storage_attachments" a
                   INNER JOIN "active_storage_blobs" b ON b."id" = a."blob_id"
                   WHERE a."record_type" = 'SharedFile' AND a."record_id" = "shared_files"."id"
                   LIMIT 1
               ), "storage_key")
               WHERE "storage_key" = ''"#,
        )
        .execute(pool)
        .await?;

        for retired in [
            r#"DROP TABLE IF EXISTS "active_storage_variant_records""#,
            r#"DROP TABLE IF EXISTS "active_storage_attachments""#,
            r#"DROP TABLE IF EXISTS "active_storage_blobs""#,
            r#"DROP TABLE IF EXISTS "ar_internal_metadata""#,
            r#"DROP TABLE IF EXISTS "schema_migrations""#,
        ] {
            sqlx::query(sqlx::AssertSqlSafe(retired))
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}
