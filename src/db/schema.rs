use sqlx::SqlitePool;

use crate::{
    db::{allowed_mime_types, timestamp::SqliteTimestamp},
    error::AppResult,
};

/// All 13 Rails migration versions present in `FrankMega` v1.0.2 (`db/schema.rb` version `2026_08_15_195227`).
pub const RAILS_SCHEMA_MIGRATION_VERSIONS: &[&str; 13] = &[
    "20260221144155",
    "20260221144156",
    "20260221144217",
    "20260221144227",
    "20260221144228",
    "20260221144806",
    "20260221144807",
    "20260221145533",
    "20260221145649",
    "20260221170233",
    "20260221180000",
    "20260221200000",
    "20260815195227",
];

const SCHEMA_DDL: &[&str] = &[
    r#"CREATE TABLE IF NOT EXISTS "schema_migrations" (
        "version" varchar NOT NULL PRIMARY KEY
    )"#,
    r#"CREATE TABLE IF NOT EXISTS "ar_internal_metadata" (
        "key" varchar NOT NULL PRIMARY KEY,
        "value" varchar,
        "created_at" datetime(6) NOT NULL,
        "updated_at" datetime(6) NOT NULL
    )"#,
    r#"CREATE TABLE IF NOT EXISTS "users" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "banned" boolean DEFAULT FALSE NOT NULL,
        "banned_at" datetime(6),
        "created_at" datetime(6) NOT NULL,
        "disk_quota_bytes" bigint,
        "email_address" varchar NOT NULL,
        "last_otp_at" datetime(6),
        "otp_required" boolean DEFAULT FALSE NOT NULL,
        "otp_secret" varchar,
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
        CONSTRAINT "fk_rails_758836b4f0" FOREIGN KEY ("user_id") REFERENCES "users" ("id")
    )"#,
    r#"CREATE INDEX IF NOT EXISTS "index_sessions_on_expires_at" ON "sessions" ("expires_at")"#,
    r#"CREATE INDEX IF NOT EXISTS "index_sessions_on_user_id" ON "sessions" ("user_id")"#,
    r#"CREATE TABLE IF NOT EXISTS "webauthn_credentials" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "external_id" varchar NOT NULL,
        "nickname" varchar,
        "public_key" varchar NOT NULL,
        "sign_count" integer DEFAULT 0 NOT NULL,
        "updated_at" datetime(6) NOT NULL,
        "user_id" integer NOT NULL,
        CONSTRAINT "fk_rails_a4355aef77" FOREIGN KEY ("user_id") REFERENCES "users" ("id")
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
        CONSTRAINT "fk_rails_1e69da856c" FOREIGN KEY ("created_by_id") REFERENCES "users" ("id"),
        CONSTRAINT "fk_rails_826c252b32" FOREIGN KEY ("used_by_id") REFERENCES "users" ("id")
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
        "ttl_hours" integer DEFAULT 24 NOT NULL,
        "updated_at" datetime(6) NOT NULL,
        "user_id" integer NOT NULL,
        CONSTRAINT "fk_rails_e57b8890c3" FOREIGN KEY ("user_id") REFERENCES "users" ("id")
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
    r#"CREATE TABLE IF NOT EXISTS "active_storage_blobs" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "byte_size" bigint NOT NULL,
        "checksum" varchar,
        "content_type" varchar,
        "created_at" datetime(6) NOT NULL,
        "filename" varchar NOT NULL,
        "key" varchar NOT NULL,
        "metadata" text,
        "service_name" varchar NOT NULL
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_active_storage_blobs_on_key" ON "active_storage_blobs" ("key")"#,
    r#"CREATE TABLE IF NOT EXISTS "active_storage_attachments" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "blob_id" bigint NOT NULL,
        "created_at" datetime(6) NOT NULL,
        "name" varchar NOT NULL,
        "record_id" bigint NOT NULL,
        "record_type" varchar NOT NULL,
        CONSTRAINT "fk_rails_c3b3935057" FOREIGN KEY ("blob_id") REFERENCES "active_storage_blobs" ("id")
    )"#,
    r#"CREATE INDEX IF NOT EXISTS "index_active_storage_attachments_on_blob_id" ON "active_storage_attachments" ("blob_id")"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_active_storage_attachments_uniqueness" ON "active_storage_attachments" ("record_type", "record_id", "name", "blob_id")"#,
    r#"CREATE TABLE IF NOT EXISTS "active_storage_variant_records" (
        "id" integer PRIMARY KEY AUTOINCREMENT NOT NULL,
        "blob_id" bigint NOT NULL,
        "variation_digest" varchar NOT NULL,
        CONSTRAINT "fk_rails_993965df05" FOREIGN KEY ("blob_id") REFERENCES "active_storage_blobs" ("id")
    )"#,
    r#"CREATE UNIQUE INDEX IF NOT EXISTS "index_active_storage_variant_records_uniqueness" ON "active_storage_variant_records" ("blob_id", "variation_digest")"#,
];

/// Idempotently creates all 12 Rails 8.1 tables & indexes, records `schema_migrations` versions,
/// and seeds the 33 default `AllowedMimeType` rows via `find_or_create` semantics.
pub async fn bootstrap_schema_and_seeds(pool: &SqlitePool, env_name: &str) -> AppResult<()> {
    for ddl in SCHEMA_DDL {
        // Static DDL from `SCHEMA_DDL`, never user input.
        sqlx::query(sqlx::AssertSqlSafe(*ddl)).execute(pool).await?;
    }

    for &version in RAILS_SCHEMA_MIGRATION_VERSIONS {
        sqlx::query(r#"INSERT OR IGNORE INTO "schema_migrations" ("version") VALUES (?)"#)
            .bind(version)
            .execute(pool)
            .await?;
    }

    let now = SqliteTimestamp::now();
    sqlx::query(
        r#"INSERT OR IGNORE INTO "ar_internal_metadata" ("key", "value", "created_at", "updated_at") VALUES ('environment', ?, ?, ?)"#,
    )
    .bind(env_name)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    allowed_mime_types::seed_defaults(pool).await?;
    Ok(())
}
