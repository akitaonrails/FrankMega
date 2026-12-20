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
        "token_hash" varchar NOT NULL DEFAULT '',
        "updated_at" datetime(6) NOT NULL,
        "user_agent" varchar,
        "user_id" integer NOT NULL,
        FOREIGN KEY ("user_id") REFERENCES "users" ("id") ON DELETE CASCADE
    )"#,
    r#"CREATE INDEX IF NOT EXISTS "index_sessions_on_expires_at" ON "sessions" ("expires_at")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_sessions_on_token_hash" ON "sessions" ("token_hash")"#,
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
    // Add new columns onto pre-existing legacy tables BEFORE `SCHEMA_DDL` creates indexes on them
    // (otherwise SQLite `DQS_DDL` treats a double-quoted missing column in `CREATE INDEX` as a string literal).
    upgrade_existing_table_columns(pool).await?;

    for ddl in SCHEMA_DDL {
        sqlx::query(sqlx::AssertSqlSafe(*ddl)).execute(pool).await?;
    }

    migrate_legacy_active_storage_if_present(pool).await?;
    allowed_mime_types::seed_defaults(pool).await?;
    Ok(())
}

async fn upgrade_existing_table_columns(pool: &SqlitePool) -> AppResult<()> {
    let sessions_exists: Option<(i64,)> =
        sqlx::query_as("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sessions'")
            .fetch_optional(pool)
            .await?;
    if sessions_exists.is_some() {
        let has_token_hash: Option<(i64,)> =
            sqlx::query_as("SELECT 1 FROM pragma_table_info('sessions') WHERE name = 'token_hash'")
                .fetch_optional(pool)
                .await?;
        if has_token_hash.is_none() {
            sqlx::query(
                r#"ALTER TABLE "sessions" ADD COLUMN "token_hash" varchar NOT NULL DEFAULT ''"#,
            )
            .execute(pool)
            .await?;
            sqlx::query(r#"DELETE FROM "sessions" WHERE "token_hash" = ''"#)
                .execute(pool)
                .await?;
        }
    }

    let files_exists: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'shared_files'",
    )
    .fetch_optional(pool)
    .await?;
    if files_exists.is_some() {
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
    }
    Ok(())
}

async fn migrate_legacy_active_storage_if_present(pool: &SqlitePool) -> AppResult<()> {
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
    // Reset any legacy Rails ActiveRecord::Encryption (`{"p":...}`) TOTP secrets and
    // legacy `webauthn-ruby` base64 COSE credentials so upgraded accounts are never
    // locked out after switching to Fernet tokens and `webauthn-rs` Passkey JSON.
    sqlx::query(
        r#"UPDATE "users"
           SET "otp_secret" = NULL, "otp_required" = 0, "last_otp_at" = NULL
           WHERE "otp_secret" LIKE '{%'"#,
    )
    .execute(pool)
    .await?;

    sqlx::query(r#"DELETE FROM "webauthn_credentials" WHERE "public_key" NOT LIKE '{%'"#)
        .execute(pool)
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::db::{DbPool, users};

    #[tokio::test]
    async fn bootstrap_migrates_legacy_rails_schema_blobs_2fa_and_cascade_deletes() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("legacy_prod.sqlite3");
        let raw_pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&db_path)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        // Simulate a legacy Rails 8.1 / v2.0.0 SQLite database (no ON DELETE CASCADE,
        // 3 Active Storage tables, legacy JSON otp_secret, and legacy base64 COSE passkey).
        for legacy_ddl in [
            r#"CREATE TABLE "users" (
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
            r#"CREATE TABLE "sessions" (
                "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
                "created_at" datetime(6) NOT NULL,
                "expires_at" datetime(6) NOT NULL,
                "ip_address" varchar,
                "updated_at" datetime(6) NOT NULL,
                "user_agent" varchar,
                "user_id" integer NOT NULL,
                FOREIGN KEY ("user_id") REFERENCES "users" ("id")
            )"#,
            r#"CREATE TABLE "webauthn_credentials" (
                "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
                "created_at" datetime(6) NOT NULL,
                "external_id" varchar NOT NULL,
                "nickname" varchar,
                "public_key" text NOT NULL,
                "sign_count" integer DEFAULT 0 NOT NULL,
                "updated_at" datetime(6) NOT NULL,
                "user_id" integer NOT NULL,
                FOREIGN KEY ("user_id") REFERENCES "users" ("id")
            )"#,
            r#"CREATE TABLE "invitations" (
                "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
                "code" varchar NOT NULL,
                "created_at" datetime(6) NOT NULL,
                "created_by_id" integer NOT NULL,
                "expires_at" datetime(6) NOT NULL,
                "updated_at" datetime(6) NOT NULL,
                "used_at" datetime(6),
                "used_by_id" integer,
                FOREIGN KEY ("created_by_id") REFERENCES "users" ("id"),
                FOREIGN KEY ("used_by_id") REFERENCES "users" ("id")
            )"#,
            r#"CREATE TABLE "shared_files" (
                "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
                "content_type" varchar NOT NULL,
                "created_at" datetime(6) NOT NULL,
                "download_count" integer DEFAULT 0 NOT NULL,
                "download_hash" varchar NOT NULL,
                "expires_at" datetime(6) NOT NULL,
                "file_size" bigint NOT NULL,
                "max_downloads" integer DEFAULT 5 NOT NULL,
                "original_filename" varchar NOT NULL,
                "ttl_hours" integer DEFAULT 24 NOT NULL,
                "updated_at" datetime(6) NOT NULL,
                "user_id" integer NOT NULL,
                FOREIGN KEY ("user_id") REFERENCES "users" ("id")
            )"#,
            r#"CREATE TABLE "active_storage_blobs" ("id" integer PRIMARY KEY, "key" varchar NOT NULL)"#,
            r#"CREATE TABLE "active_storage_attachments" ("id" integer PRIMARY KEY, "record_type" varchar NOT NULL, "record_id" bigint NOT NULL, "blob_id" bigint NOT NULL)"#,
            r#"CREATE TABLE "schema_migrations" ("version" varchar NOT NULL PRIMARY KEY)"#,
        ] {
            sqlx::query(sqlx::AssertSqlSafe(legacy_ddl))
                .execute(&raw_pool)
                .await
                .unwrap();
        }

        let ts = "2026-12-20 12:00:00.000000";
        sqlx::query(r#"INSERT INTO "users" ("id","email_address","password_digest","role","otp_required","otp_secret","created_at","updated_at") VALUES (1,'admin@example.com','x','admin',1,'{"p":"legacy"}',?,?),(2,'member@example.com','x','user',0,NULL,?,?)"#)
            .bind(ts).bind(ts).bind(ts).bind(ts)
            .execute(&raw_pool).await.unwrap();
        sqlx::query(r#"INSERT INTO "sessions" ("user_id","expires_at","created_at","updated_at") VALUES (2,?,?,?)"#)
            .bind(ts).bind(ts).bind(ts)
            .execute(&raw_pool).await.unwrap();
        sqlx::query(r#"INSERT INTO "webauthn_credentials" ("user_id","external_id","public_key","created_at","updated_at") VALUES (1,'ext1','pQECAyYgASFYLegacyCose==',?,?)"#)
            .bind(ts).bind(ts)
            .execute(&raw_pool).await.unwrap();
        sqlx::query(r#"INSERT INTO "shared_files" ("id","user_id","original_filename","content_type","file_size","download_hash","expires_at","created_at","updated_at") VALUES (10,2,'doc.pdf','application/pdf',42,'hash123',?,?,?)"#)
            .bind(ts).bind(ts).bind(ts)
            .execute(&raw_pool).await.unwrap();
        sqlx::query(r#"INSERT INTO "active_storage_blobs" ("id","key") VALUES (99,'ab12cd34ef56gh78ij90kl12mn34')"#)
            .execute(&raw_pool).await.unwrap();
        sqlx::query(r#"INSERT INTO "active_storage_attachments" ("id","record_type","record_id","blob_id") VALUES (1,'SharedFile',10,99)"#)
            .execute(&raw_pool).await.unwrap();
        raw_pool.close().await;

        let db = DbPool::connect_and_bootstrap(&db_path, "production")
            .await
            .unwrap();

        let (key,): (String,) =
            sqlx::query_as(r#"SELECT "storage_key" FROM "shared_files" WHERE "id" = 10"#)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(key, "ab12cd34ef56gh78ij90kl12mn34");

        let (otp_req, otp_sec): (bool, Option<String>) =
            sqlx::query_as(r#"SELECT "otp_required", "otp_secret" FROM "users" WHERE "id" = 1"#)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert!(!otp_req && otp_sec.is_none());

        let (cred_count,): (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "webauthn_credentials""#)
                .fetch_one(db.pool())
                .await
                .unwrap();
        assert_eq!(cred_count, 0);

        // Cascade user deletion succeeds even when legacy tables lacked ON DELETE CASCADE.
        let keys = users::delete_user_cascade(&db, 2, None).await.unwrap();
        assert_eq!(keys, vec!["ab12cd34ef56gh78ij90kl12mn34"]);
    }
}
