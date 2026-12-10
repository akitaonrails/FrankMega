use sqlx::{FromRow, SqlitePool};

use crate::{
    db::{
        timestamp::SqliteTimestamp,
        users::{self, UserRow},
    },
    error::{AppError, AppResult},
};

#[derive(Debug, Clone, FromRow)]
pub struct SessionRow {
    pub id: i64,
    pub user_id: i64,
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

pub async fn create(
    pool: &SqlitePool,
    user_id: i64,
    ip_address: Option<&str>,
    user_agent: Option<&str>,
    lifetime_hours: u64,
) -> AppResult<SessionRow> {
    let now = SqliteTimestamp::now();
    let hours = i64::try_from(lifetime_hours).unwrap_or(720);
    let expires_at = now.add_hours(hours);

    let done = sqlx::query(
        r#"INSERT INTO "sessions"
           ("user_id", "ip_address", "user_agent", "expires_at", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?, ?)"#,
    )
    .bind(user_id)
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
    let row = sqlx::query_as::<_, SessionRow>(
        r#"SELECT "id", "user_id", "ip_address", "user_agent", "expires_at", "created_at", "updated_at"
           FROM "sessions" WHERE "id" = ?"#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Looks up a session by ID and enforces `Authentication#require_authentication` rules:
/// if the session is expired (`expires_at <= now`) or its user is banned (`user.banned`),
/// immediately destroys the `sessions` DB row and returns `Ok(None)`.
pub async fn authenticate_active_session(
    pool: &SqlitePool,
    session_id: i64,
    now: SqliteTimestamp,
) -> AppResult<Option<AuthenticatedSession>> {
    let Some(session) = find_by_id(pool, session_id).await? else {
        return Ok(None);
    };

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
    let rows = sqlx::query_as::<_, SessionRow>(
        r#"SELECT "id", "user_id", "ip_address", "user_agent", "expires_at", "created_at", "updated_at"
           FROM "sessions"
           WHERE "user_id" = ?
           ORDER BY "created_at" DESC"#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> AppResult<bool> {
    let res = sqlx::query(r#"DELETE FROM "sessions" WHERE "id" = ?"#)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() == 1)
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
