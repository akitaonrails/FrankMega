use std::path::Path;

use jiff::Timestamp;
use sqlx::{FromRow, SqlitePool};

use crate::{
    crypto::{
        ar_encryption::ArEncryptor,
        passwords::{hash_password, password_salt_tail_10, verify_password},
        tokens::constant_time_eq,
        totp::verify_totp_with_drift,
    },
    db::{DbPool, active_storage, invitations, timestamp::SqliteTimestamp},
    error::{AppError, AppResult},
    services::storage_disk,
};

#[derive(Debug, Clone, FromRow)]
pub struct UserRow {
    pub id: i64,
    pub email_address: String,
    pub password_digest: String,
    pub role: String,
    pub banned: bool,
    pub banned_at: Option<SqliteTimestamp>,
    pub otp_required: bool,
    pub otp_secret: Option<String>,
    pub last_otp_at: Option<SqliteTimestamp>,
    pub disk_quota_bytes: Option<i64>,
    pub terms_accepted_at: Option<SqliteTimestamp>,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

#[derive(Debug, Clone, FromRow)]
pub struct AdminUserSummary {
    pub id: i64,
    pub email_address: String,
    pub role: String,
    pub banned: bool,
    pub otp_required: bool,
    pub disk_quota_bytes: Option<i64>,
    pub created_at: SqliteTimestamp,
    pub files_count: i64,
    pub total_storage: i64,
}

impl UserRow {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }

    pub fn is_banned(&self) -> bool {
        self.banned
    }

    pub fn effective_disk_quota(&self, default_quota_bytes: u64) -> u64 {
        self.disk_quota_bytes
            .and_then(|q| u64::try_from(q).ok())
            .unwrap_or(default_quota_bytes)
    }

    pub fn storage_remaining(&self, storage_used: u64, default_quota_bytes: u64) -> u64 {
        self.effective_disk_quota(default_quota_bytes)
            .saturating_sub(storage_used)
    }

    pub fn can_upload(
        &self,
        storage_used: u64,
        file_size: u64,
        default_quota_bytes: u64,
        grace_bytes: u64,
    ) -> bool {
        let limit = self
            .effective_disk_quota(default_quota_bytes)
            .saturating_add(grace_bytes);
        storage_used.saturating_add(file_size) <= limit
    }

    pub fn authenticate(&self, candidate_password: &str) -> bool {
        verify_password(candidate_password, &self.password_digest)
    }
}

pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Validates email format matching Ruby's `URI::MailTo::EMAIL_REGEXP`.
pub fn is_valid_email(email: &str) -> bool {
    if email.is_empty() || email.len() > 254 || email.contains(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
    {
        return false;
    }
    local.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#'
                    | '$'
                    | '%'
                    | '&'
                    | '\''
                    | '*'
                    | '+'
                    | '-'
                    | '/'
                    | '='
                    | '?'
                    | '^'
                    | '_'
                    | '`'
                    | '{'
                    | '|'
                    | '}'
                    | '~'
                    | '.'
            )
    }) && domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

pub async fn count_users(pool: &SqlitePool) -> AppResult<i64> {
    let (count,): (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "users""#)
        .fetch_one(pool)
        .await?;
    Ok(count)
}

pub async fn count_admins(pool: &SqlitePool) -> AppResult<i64> {
    let (count,): (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "users" WHERE "role" = 'admin'"#)
        .fetch_one(pool)
        .await?;
    Ok(count)
}

pub async fn is_sole_admin(pool: &SqlitePool, user: &UserRow) -> AppResult<bool> {
    if !user.is_admin() {
        return Ok(false);
    }
    Ok(count_admins(pool).await? <= 1)
}

pub async fn find_by_id(pool: &SqlitePool, id: i64) -> AppResult<Option<UserRow>> {
    let row = sqlx::query_as::<_, UserRow>(
        r#"SELECT "id", "email_address", "password_digest", "role", "banned", "banned_at",
                  "otp_required", "otp_secret", "last_otp_at", "disk_quota_bytes",
                  "terms_accepted_at", "created_at", "updated_at"
           FROM "users" WHERE "id" = ?"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn find_by_email(pool: &SqlitePool, email_address: &str) -> AppResult<Option<UserRow>> {
    let normalized = normalize_email(email_address);
    let row = sqlx::query_as::<_, UserRow>(
        r#"SELECT "id", "email_address", "password_digest", "role", "banned", "banned_at",
                  "otp_required", "otp_secret", "last_otp_at", "disk_quota_bytes",
                  "terms_accepted_at", "created_at", "updated_at"
           FROM "users" WHERE "email_address" = ?"#,
    )
    .bind(normalized)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn storage_used(pool: &SqlitePool, user_id: i64) -> AppResult<u64> {
    let (sum,): (i64,) = sqlx::query_as(
        r#"SELECT COALESCE(SUM("file_size"), 0) FROM "shared_files" WHERE "user_id" = ?"#,
    )
    .bind(user_id)
    .fetch_one(pool)
    .await?;
    Ok(u64::try_from(sum.max(0)).unwrap_or(0))
}

/// First-run `/setup` admin creation inside `BEGIN IMMEDIATE` verifying `User.count == 0`.
pub async fn create_first_admin(
    db: &DbPool,
    email_address: &str,
    password: &str,
) -> AppResult<UserRow> {
    let normalized = normalize_email(email_address);
    if normalized.is_empty() {
        return Err(AppError::Validation(
            "Email address can't be blank".to_owned(),
        ));
    }
    if !is_valid_email(&normalized) {
        return Err(AppError::Validation("Email address is invalid".to_owned()));
    }
    let digest = hash_password(password)?;
    let now = SqliteTimestamp::now();

    let mut tx = db.begin_immediate().await?;
    let (existing_count,): (i64,) = sqlx::query_as(r#"SELECT COUNT(*) FROM "users""#)
        .fetch_one(tx.conn())
        .await?;
    if existing_count > 0 {
        return Err(AppError::Conflict(
            "initial admin user already exists".to_owned(),
        ));
    }

    let done = sqlx::query(
        r#"INSERT INTO "users"
           ("email_address", "password_digest", "role", "banned", "otp_required", "created_at", "updated_at")
           VALUES (?, ?, 'admin', 0, 0, ?, ?)"#,
    )
    .bind(&normalized)
    .bind(&digest)
    .bind(now)
    .bind(now)
    .execute(tx.conn())
    .await?;

    let created = sqlx::query_as::<_, UserRow>(
        r#"SELECT "id", "email_address", "password_digest", "role", "banned", "banned_at",
                  "otp_required", "otp_secret", "last_otp_at", "disk_quota_bytes",
                  "terms_accepted_at", "created_at", "updated_at"
           FROM "users" WHERE "id" = ?"#,
    )
    .bind(done.last_insert_rowid())
    .fetch_one(tx.conn())
    .await?;

    tx.commit().await?;
    Ok(created)
}

/// Redeems a pending invitation and creates a standard user (`role = "user"`) atomically inside `BEGIN IMMEDIATE`.
pub async fn register_with_invitation(
    db: &DbPool,
    invitation_code: &str,
    email_address: &str,
    password: &str,
    terms_accepted: bool,
) -> AppResult<UserRow> {
    if !terms_accepted {
        return Err(AppError::Validation(
            "Terms accepted must be accepted".to_owned(),
        ));
    }
    let normalized = normalize_email(email_address);
    if normalized.is_empty() {
        return Err(AppError::Validation(
            "Email address can't be blank".to_owned(),
        ));
    }
    if !is_valid_email(&normalized) {
        return Err(AppError::Validation("Email address is invalid".to_owned()));
    }
    let digest = hash_password(password)?;
    let now = SqliteTimestamp::now();

    let mut tx = db.begin_immediate().await?;
    let res = sqlx::query(
        r#"INSERT INTO "users"
           ("email_address", "password_digest", "role", "banned", "otp_required",
            "terms_accepted_at", "created_at", "updated_at")
           VALUES (?, ?, 'user', 0, 0, ?, ?, ?)"#,
    )
    .bind(&normalized)
    .bind(&digest)
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(tx.conn())
    .await;

    let user_id = match res {
        Ok(done) => done.last_insert_rowid(),
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
            return Err(AppError::Validation(
                "Email address has already been taken".to_owned(),
            ));
        }
        Err(e) => return Err(AppError::Database(e)),
    };

    invitations::redeem_in_tx(tx.conn(), invitation_code, user_id, now).await?;

    let created = sqlx::query_as::<_, UserRow>(
        r#"SELECT "id", "email_address", "password_digest", "role", "banned", "banned_at",
                  "otp_required", "otp_secret", "last_otp_at", "disk_quota_bytes",
                  "terms_accepted_at", "created_at", "updated_at"
           FROM "users" WHERE "id" = ?"#,
    )
    .bind(user_id)
    .fetch_one(tx.conn())
    .await?;

    tx.commit().await?;
    Ok(created)
}

/// Direct user creation helper (for tests and administrative seeding).
pub async fn create_user_direct(
    pool: &SqlitePool,
    email_address: &str,
    password: &str,
    role: &str,
    disk_quota_bytes: Option<i64>,
) -> AppResult<UserRow> {
    let normalized = normalize_email(email_address);
    if !is_valid_email(&normalized) {
        return Err(AppError::Validation("Email address is invalid".to_owned()));
    }
    if role != "admin" && role != "user" {
        return Err(AppError::Validation(
            "Role is not included in the list".to_owned(),
        ));
    }
    let digest = hash_password(password)?;
    let now = SqliteTimestamp::now();

    let res = sqlx::query(
        r#"INSERT INTO "users"
           ("email_address", "password_digest", "role", "disk_quota_bytes",
            "terms_accepted_at", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(&normalized)
    .bind(&digest)
    .bind(role)
    .bind(disk_quota_bytes)
    .bind(now)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await;

    let id = match res {
        Ok(done) => done.last_insert_rowid(),
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
            return Err(AppError::Validation(
                "Email address has already been taken".to_owned(),
            ));
        }
        Err(e) => return Err(AppError::Database(e)),
    };

    find_by_id(pool, id)
        .await?
        .ok_or_else(|| AppError::NotFound("created user missing".to_owned()))
}

pub async fn list_admin_summaries(pool: &SqlitePool) -> AppResult<Vec<AdminUserSummary>> {
    let rows = sqlx::query_as::<_, AdminUserSummary>(
        r#"SELECT u."id", u."email_address", u."role", u."banned", u."otp_required",
                  u."disk_quota_bytes", u."created_at",
                  COUNT(sf."id") AS "files_count",
                  COALESCE(SUM(sf."file_size"), 0) AS "total_storage"
           FROM "users" u
           LEFT JOIN "shared_files" sf ON sf."user_id" = u."id"
           GROUP BY u."id"
           ORDER BY u."created_at" DESC"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn update_password(
    pool: &SqlitePool,
    user_id: i64,
    new_password: &str,
) -> AppResult<String> {
    let digest = hash_password(new_password)?;
    let now = SqliteTimestamp::now();
    sqlx::query(r#"UPDATE "users" SET "password_digest" = ?, "updated_at" = ? WHERE "id" = ?"#)
        .bind(&digest)
        .bind(now)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(digest)
}

/// `Admin::UsersController#reset_password`: sets a new password digest and destroys all sessions.
/// Returns `false` when the user does not exist.
pub async fn admin_reset_password(
    db: &DbPool,
    user_id: i64,
    new_password: &str,
) -> AppResult<bool> {
    let digest = hash_password(new_password)?;
    let now = SqliteTimestamp::now();
    let mut tx = db.begin_immediate().await?;
    let res =
        sqlx::query(r#"UPDATE "users" SET "password_digest" = ?, "updated_at" = ? WHERE "id" = ?"#)
            .bind(&digest)
            .bind(now)
            .bind(user_id)
            .execute(tx.conn())
            .await?;
    if res.rows_affected() == 0 {
        let _ = tx.rollback().await;
        return Ok(false);
    }
    sqlx::query(r#"DELETE FROM "sessions" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Atomically updates `password_digest` and revokes all active `sessions` for `user_id` inside
/// `BEGIN IMMEDIATE`, verifying in constant time that the user's current 10-character bcrypt salt tail
/// still matches `expected_salt`. Returns `Ok(false)` without mutating state if the user is missing or
/// the token salt has already been consumed.
pub async fn reset_password_with_salt_and_revoke_sessions(
    db: &DbPool,
    user_id: i64,
    expected_salt: &str,
    new_password_digest: &str,
    now: SqliteTimestamp,
) -> AppResult<bool> {
    let mut tx = db.begin_immediate().await?;

    let row: Option<(String,)> =
        sqlx::query_as(r#"SELECT "password_digest" FROM "users" WHERE "id" = ?"#)
            .bind(user_id)
            .fetch_optional(tx.conn())
            .await?;

    let salt_matches = row.as_ref().is_some_and(|(digest,)| {
        password_salt_tail_10(digest)
            .is_ok_and(|actual| constant_time_eq(actual.as_bytes(), expected_salt.as_bytes()))
    });

    if !salt_matches {
        let _ = tx.rollback().await;
        return Ok(false);
    }

    sqlx::query(r#"UPDATE "users" SET "password_digest" = ?, "updated_at" = ? WHERE "id" = ?"#)
        .bind(new_password_digest)
        .bind(now)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    sqlx::query(r#"DELETE FROM "sessions" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    tx.commit().await?;
    Ok(true)
}

pub async fn update_admin_fields(
    db: &DbPool,
    user_id: i64,
    email_address: &str,
    role: &str,
    disk_quota_bytes: Option<i64>,
) -> AppResult<UserRow> {
    let normalized = normalize_email(email_address);
    if normalized.is_empty() || !is_valid_email(&normalized) {
        return Err(AppError::Validation("Email address is invalid".to_owned()));
    }
    if role != "admin" && role != "user" {
        return Err(AppError::Validation(
            "Role is not included in the list".to_owned(),
        ));
    }

    let mut tx = db.begin_immediate().await?;
    let target: Option<(String,)> = sqlx::query_as(r#"SELECT "role" FROM "users" WHERE "id" = ?"#)
        .bind(user_id)
        .fetch_optional(tx.conn())
        .await?;
    let Some((current_role,)) = target else {
        return Err(AppError::NotFound("user not found".to_owned()));
    };

    if current_role == "admin" && role == "user" {
        let (admins,): (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "users" WHERE "role" = 'admin'"#)
                .fetch_one(tx.conn())
                .await?;
        if admins <= 1 {
            return Err(AppError::Forbidden(
                "Cannot remove admin role from the last admin.".to_owned(),
            ));
        }
    }

    let now = SqliteTimestamp::now();
    let res = sqlx::query(
        r#"UPDATE "users"
           SET "email_address" = ?, "role" = ?, "disk_quota_bytes" = ?, "updated_at" = ?
           WHERE "id" = ?"#,
    )
    .bind(&normalized)
    .bind(role)
    .bind(disk_quota_bytes)
    .bind(now)
    .bind(user_id)
    .execute(tx.conn())
    .await;

    if let Err(e) = res {
        return match e {
            sqlx::Error::Database(db_err) if db_err.is_unique_violation() => Err(
                AppError::Validation("Email address has already been taken".to_owned()),
            ),
            other => Err(AppError::Database(other)),
        };
    }

    let updated = sqlx::query_as::<_, UserRow>(
        r#"SELECT "id", "email_address", "password_digest", "role", "banned", "banned_at",
                  "otp_required", "otp_secret", "last_otp_at", "disk_quota_bytes",
                  "terms_accepted_at", "created_at", "updated_at"
           FROM "users" WHERE "id" = ?"#,
    )
    .bind(user_id)
    .fetch_one(tx.conn())
    .await?;

    tx.commit().await?;
    Ok(updated)
}

pub async fn save_encrypted_otp_secret(
    pool: &SqlitePool,
    user_id: i64,
    encryptor: &ArEncryptor,
    plaintext_secret: &str,
) -> AppResult<()> {
    let encrypted = encryptor.encrypt(plaintext_secret)?;
    let now = SqliteTimestamp::now();
    sqlx::query(r#"UPDATE "users" SET "otp_secret" = ?, "updated_at" = ? WHERE "id" = ?"#)
        .bind(encrypted)
        .bind(now)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn enable_otp(pool: &SqlitePool, user_id: i64) -> AppResult<()> {
    let now = SqliteTimestamp::now();
    sqlx::query(r#"UPDATE "users" SET "otp_required" = 1, "updated_at" = ? WHERE "id" = ?"#)
        .bind(now)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn disable_otp(pool: &SqlitePool, user_id: i64) -> AppResult<()> {
    let now = SqliteTimestamp::now();
    sqlx::query(
        r#"UPDATE "users"
           SET "otp_secret" = NULL, "otp_required" = 0, "last_otp_at" = NULL, "updated_at" = ?
           WHERE "id" = ?"#,
    )
    .bind(now)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Atomically verifies `otp_code` under `BEGIN IMMEDIATE` lock, decrypting `users.otp_secret`
/// with `ArEncryptor`, checking `+-1` 30s drift, rejecting replays (`<= last_otp_at`),
/// and updating `last_otp_at` (`User#verify_otp`).
pub async fn verify_and_consume_otp(
    db: &DbPool,
    user_id: i64,
    encryptor: &ArEncryptor,
    otp_code: &str,
    now: Timestamp,
) -> AppResult<bool> {
    let mut tx = db.begin_immediate().await?;
    let row: Option<(Option<String>, Option<SqliteTimestamp>)> =
        sqlx::query_as(r#"SELECT "otp_secret", "last_otp_at" FROM "users" WHERE "id" = ?"#)
            .bind(user_id)
            .fetch_optional(tx.conn())
            .await?;

    let Some((Some(encrypted_secret), last_otp_at)) = row else {
        return Ok(false);
    };
    if encrypted_secret.trim().is_empty() {
        return Ok(false);
    }

    let plaintext_secret = encryptor.decrypt(&encrypted_secret)?;
    let last_secs = last_otp_at.map(|ts| ts.as_timestamp().as_second());
    let Some(matched_step_secs) =
        verify_totp_with_drift(&plaintext_secret, otp_code, now.as_second(), last_secs)
    else {
        return Ok(false);
    };

    let matched_ts = Timestamp::from_second(matched_step_secs)
        .map(SqliteTimestamp::from_timestamp)
        .map_err(|e| AppError::Crypto(format!("invalid matched TOTP timestamp: {e}")))?;

    sqlx::query(r#"UPDATE "users" SET "last_otp_at" = ? WHERE "id" = ?"#)
        .bind(matched_ts)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    tx.commit().await?;
    Ok(true)
}

/// Bans a user inside `BEGIN IMMEDIATE` (protecting the last admin) and destroys all their sessions.
pub async fn ban_user(db: &DbPool, user_id: i64) -> AppResult<()> {
    let mut tx = db.begin_immediate().await?;
    let target: Option<(String,)> = sqlx::query_as(r#"SELECT "role" FROM "users" WHERE "id" = ?"#)
        .bind(user_id)
        .fetch_optional(tx.conn())
        .await?;
    let Some((role,)) = target else {
        return Err(AppError::NotFound("user not found".to_owned()));
    };

    if role == "admin" {
        let (admins,): (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "users" WHERE "role" = 'admin'"#)
                .fetch_one(tx.conn())
                .await?;
        if admins <= 1 {
            return Err(AppError::Forbidden("Cannot ban the last admin.".to_owned()));
        }
    }

    let now = SqliteTimestamp::now();
    sqlx::query(
        r#"UPDATE "users" SET "banned" = 1, "banned_at" = ?, "updated_at" = ? WHERE "id" = ?"#,
    )
    .bind(now)
    .bind(now)
    .bind(user_id)
    .execute(tx.conn())
    .await?;

    sqlx::query(r#"DELETE FROM "sessions" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn unban_user(pool: &SqlitePool, user_id: i64) -> AppResult<()> {
    let now = SqliteTimestamp::now();
    sqlx::query(
        r#"UPDATE "users" SET "banned" = 0, "banned_at" = NULL, "updated_at" = ? WHERE "id" = ?"#,
    )
    .bind(now)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// FK-safe cascade user deletion under `PRAGMA foreign_keys = ON` and `BEGIN IMMEDIATE`:
/// 1. Refuses to delete the sole remaining admin.
/// 2. Purges `active_storage_variant_records`, `active_storage_attachments`, `active_storage_blobs`, and `shared_files`.
/// 3. Deletes `sessions` and `webauthn_credentials`.
/// 4. Nullifies `invitations.used_by_id` and deletes `invitations` where `created_by_id = user_id`.
/// 5. Deletes the `users` row, commits, and unlinks sharded files on disk if `storage_root` is provided.
pub async fn delete_user_cascade(
    db: &DbPool,
    user_id: i64,
    storage_root: Option<&Path>,
) -> AppResult<Vec<String>> {
    let mut tx = db.begin_immediate().await?;

    let target: Option<(String,)> = sqlx::query_as(r#"SELECT "role" FROM "users" WHERE "id" = ?"#)
        .bind(user_id)
        .fetch_optional(tx.conn())
        .await?;
    let Some((role,)) = target else {
        return Err(AppError::NotFound("user not found".to_owned()));
    };

    if role == "admin" {
        let (admins,): (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "users" WHERE "role" = 'admin'"#)
                .fetch_one(tx.conn())
                .await?;
        if admins <= 1 {
            return Err(AppError::Forbidden(
                "Cannot delete the last admin.".to_owned(),
            ));
        }
    }

    let file_ids: Vec<(i64,)> =
        sqlx::query_as(r#"SELECT "id" FROM "shared_files" WHERE "user_id" = ?"#)
            .bind(user_id)
            .fetch_all(tx.conn())
            .await?;

    let mut blob_keys = Vec::new();
    for (file_id,) in file_ids {
        let keys =
            active_storage::detach_and_delete_blobs_for_shared_file_in_tx(tx.conn(), file_id)
                .await?;
        blob_keys.extend(keys);
    }

    sqlx::query(r#"DELETE FROM "shared_files" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    sqlx::query(r#"DELETE FROM "sessions" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    sqlx::query(r#"DELETE FROM "webauthn_credentials" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    sqlx::query(r#"UPDATE "invitations" SET "used_by_id" = NULL WHERE "used_by_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    sqlx::query(r#"DELETE FROM "invitations" WHERE "created_by_id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    sqlx::query(r#"DELETE FROM "users" WHERE "id" = ?"#)
        .bind(user_id)
        .execute(tx.conn())
        .await?;

    tx.commit().await?;

    if let Some(root) = storage_root {
        for key in &blob_keys {
            let _ = storage_disk::unlink_blob(root, key).await;
        }
    }

    Ok(blob_keys)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation_enforces_domain_label_hyphens_and_63_char_limit() {
        assert!(is_valid_email("alice+tag@sub-domain.example.com"));
        assert!(!is_valid_email("alice@-badlabel.example.com"));
        assert!(!is_valid_email("alice@badlabel-.example.com"));
        assert!(!is_valid_email("alice@example.-com"));

        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        assert!(is_valid_email(&format!("alice@{label_63}.com")));
        assert!(!is_valid_email(&format!("alice@{label_64}.com")));
    }
}
