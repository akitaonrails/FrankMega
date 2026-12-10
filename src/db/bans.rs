use std::time::Duration;

use sqlx::{FromRow, SqlitePool};

use crate::{
    db::timestamp::SqliteTimestamp,
    error::{AppError, AppResult},
};

#[derive(Debug, Clone, FromRow)]
pub struct BanRow {
    pub id: i64,
    pub ip_address: String,
    pub reason: Option<String>,
    pub expires_at: SqliteTimestamp,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

impl BanRow {
    pub fn is_active(&self, now: SqliteTimestamp) -> bool {
        self.expires_at > now
    }
}

pub async fn is_ip_banned(
    pool: &SqlitePool,
    ip_address: &str,
    now: SqliteTimestamp,
) -> AppResult<bool> {
    let ip = ip_address.trim();
    if ip.is_empty() {
        return Ok(false);
    }
    let found: Option<(i64,)> = sqlx::query_as(
        r#"SELECT "id" FROM "bans" WHERE "ip_address" = ? AND "expires_at" > ? LIMIT 1"#,
    )
    .bind(ip)
    .bind(now)
    .fetch_optional(pool)
    .await?;
    Ok(found.is_some())
}

pub async fn ban_ip(
    pool: &SqlitePool,
    ip_address: &str,
    reason: Option<&str>,
    duration: Duration,
    now: SqliteTimestamp,
) -> AppResult<BanRow> {
    let ip = ip_address.trim();
    if ip.is_empty() {
        return Err(AppError::Validation("Ip address can't be blank".to_owned()));
    }
    let secs = i64::try_from(duration.as_secs()).unwrap_or(3600);
    let expires_at = now.add_seconds(secs);

    let done = sqlx::query(
        r#"INSERT INTO "bans" ("ip_address", "reason", "expires_at", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?)"#,
    )
    .bind(ip)
    .bind(reason)
    .bind(expires_at)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    let row = sqlx::query_as::<_, BanRow>(
        r#"SELECT "id", "ip_address", "reason", "expires_at", "created_at", "updated_at"
           FROM "bans" WHERE "id" = ?"#,
    )
    .bind(done.last_insert_rowid())
    .fetch_one(pool)
    .await?;

    Ok(row)
}

pub async fn cleanup_expired_bans(pool: &SqlitePool, now: SqliteTimestamp) -> AppResult<u64> {
    let res = sqlx::query(r#"DELETE FROM "bans" WHERE "expires_at" <= ?"#)
        .bind(now)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}
