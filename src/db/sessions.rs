use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sqlx::{FromRow, SqlitePool};
use topcoat::session::TokenHash;

use crate::{
    db::{
        timestamp::SqliteTimestamp,
        users::{self, UserRow},
    },
    error::{AppError, AppResult},
};

const SESSION_COLS: &str = r#""id", "user_id", "token_hash", "ip_address", "user_agent", "expires_at", "created_at", "updated_at""#;

#[derive(Debug, Clone, FromRow)]
pub struct SessionRow {
    pub id: i64,
    pub user_id: i64,
    pub token_hash: String,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub expires_at: SqliteTimestamp,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub session: SessionRow,
    pub user: UserRow,
}

pub fn encode_token_hash(hash: &TokenHash) -> String {
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

pub async fn create(
    pool: &SqlitePool,
    user_id: i64,
    token_hash: &str,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    lifetime_hours: u64,
) -> AppResult<SessionRow> {
    let now = SqliteTimestamp::now();
    let hours = i64::try_from(lifetime_hours).unwrap_or(720);
    let expires_at = now.add_hours(hours);

    let done = sqlx::query(
        r#"INSERT INTO "sessions"
           ("user_id", "token_hash", "ip_address", "user_agent", "expires_at", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(user_id)
    .bind(token_hash)
    .bind(ip_address)
    .bind(user_agent)
    .bind(expires_at)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    find_by_id(pool, done.last_insert_rowid())
        .await?
        .ok_or_else(|| AppError::NotFound("created session missing".to_owned()))
}

pub async fn find_by_id(pool: &SqlitePool, id: i64) -> AppResult<Option<SessionRow>> {
    let sql = format!(r#"SELECT {SESSION_COLS} FROM "sessions" WHERE "id" = ?"#);
    Ok(sqlx::query_as::<_, SessionRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

pub async fn find_by_token_hash(
    pool: &SqlitePool,
    token_hash: &str,
) -> AppResult<Option<SessionRow>> {
    if token_hash.is_empty() {
        return Ok(None);
    }
    let sql = format!(r#"SELECT {SESSION_COLS} FROM "sessions" WHERE "token_hash" = ? LIMIT 1"#);
    Ok(sqlx::query_as::<_, SessionRow>(sqlx::AssertSqlSafe(sql))
        .bind(token_hash)
        .fetch_optional(pool)
        .await?)
}

/// Looks up an active session by its SHA-256 `token_hash` (`topcoat::session::TokenHash`):
/// if the session is expired (`expires_at <= now`) or its user is banned (`user.banned`),
/// immediately destroys the `sessions` DB row and returns `Ok(None)`.
pub async fn authenticate_active_token(
    pool: &SqlitePool,
    token_hash: &str,
    now: SqliteTimestamp,
) -> AppResult<Option<AuthenticatedSession>> {
    let Some(session) = find_by_token_hash(pool, token_hash).await? else {
        return Ok(None);
    };

    validate_session_and_user(pool, session, now).await
}

pub async fn authenticate_active_session(
    pool: &SqlitePool,
    session_id: i64,
    now: SqliteTimestamp,
) -> AppResult<Option<AuthenticatedSession>> {
    let Some(session) = find_by_id(pool, session_id).await? else {
        return Ok(None);
    };
    validate_session_and_user(pool, session, now).await
}

async fn validate_session_and_user(
    pool: &SqlitePool,
    session: SessionRow,
    now: SqliteTimestamp,
) -> AppResult<Option<AuthenticatedSession>> {
    let Some(user) = users::find_by_id(pool, session.user_id).await? else {
        delete(pool, session.id).await?;
        return Ok(None);
    };

    if session.expires_at <= now || user.banned {
        delete(pool, session.id).await?;
        return Ok(None);
    }

    Ok(Some(AuthenticatedSession { session, user }))
}

pub async fn list_for_user(pool: &SqlitePool, user_id: i64) -> AppResult<Vec<SessionRow>> {
    let sql = format!(
        r#"SELECT {SESSION_COLS} FROM "sessions" WHERE "user_id" = ? ORDER BY "created_at" DESC"#
    );
    Ok(sqlx::query_as::<_, SessionRow>(sqlx::AssertSqlSafe(sql))
        .bind(user_id)
        .fetch_all(pool)
        .await?)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> AppResult<bool> {
    let res = sqlx::query(r#"DELETE FROM "sessions" WHERE "id" = ?"#)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn delete_by_token_hash(pool: &SqlitePool, token_hash: &str) -> AppResult<u64> {
    let res = sqlx::query(r#"DELETE FROM "sessions" WHERE "token_hash" = ?"#)
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn delete_all_for_user(pool: &SqlitePool, user_id: i64) -> AppResult<u64> {
    let res = sqlx::query(r#"DELETE FROM "sessions" WHERE "user_id" = ?"#)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn delete_other_sessions_for_user(
    pool: &SqlitePool,
    user_id: i64,
    keep_session_id: i64,
) -> AppResult<u64> {
    let res = sqlx::query(r#"DELETE FROM "sessions" WHERE "user_id" = ? AND "id" != ?"#)
        .bind(user_id)
        .bind(keep_session_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}
