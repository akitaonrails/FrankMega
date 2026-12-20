use sqlx::{FromRow, SqliteConnection, SqlitePool};

use crate::{
    crypto::tokens::urlsafe_base64_16,
    db::timestamp::SqliteTimestamp,
    error::{AppError, AppResult},
};

const INV_COLS: &str = r#""id", "code", "created_by_id", "used_by_id", "used_at", "expires_at", "created_at", "updated_at""#;

#[derive(Debug, Clone, FromRow)]
pub struct InvitationRow {
    pub id: i64,
    pub code: String,
    pub created_by_id: i64,
    pub used_by_id: Option<i64>,
    pub used_at: Option<SqliteTimestamp>,
    pub expires_at: SqliteTimestamp,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

#[derive(Debug, Clone, FromRow)]
pub struct InvitationWithUsedBy {
    pub id: i64,
    pub code: String,
    pub created_by_id: i64,
    pub used_by_id: Option<i64>,
    pub used_by_email: Option<String>,
    pub used_at: Option<SqliteTimestamp>,
    pub expires_at: SqliteTimestamp,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

impl InvitationRow {
    pub fn is_pending(&self, now: SqliteTimestamp) -> bool {
        self.used_by_id.is_none() && self.expires_at > now
    }
}

impl InvitationWithUsedBy {
    pub fn status(&self, now: SqliteTimestamp) -> &'static str {
        if self.used_by_id.is_some() {
            "used"
        } else if self.expires_at <= now {
            "expired"
        } else {
            "pending"
        }
    }
}

pub async fn create(
    pool: &SqlitePool,
    created_by_id: i64,
    expires_at: SqliteTimestamp,
) -> AppResult<InvitationRow> {
    let code = urlsafe_base64_16();
    let now = SqliteTimestamp::now();

    let done = sqlx::query(
        r#"INSERT INTO "invitations"
           ("code", "created_by_id", "expires_at", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?)"#,
    )
    .bind(&code)
    .bind(created_by_id)
    .bind(expires_at)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    find_by_id(pool, done.last_insert_rowid())
        .await?
        .ok_or_else(|| AppError::NotFound("created invitation missing".to_owned()))
}

pub async fn find_by_id(pool: &SqlitePool, id: i64) -> AppResult<Option<InvitationRow>> {
    let sql = format!(r#"SELECT {INV_COLS} FROM "invitations" WHERE "id" = ?"#);
    Ok(sqlx::query_as::<_, InvitationRow>(sqlx::AssertSqlSafe(sql))
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

pub async fn find_by_code(pool: &SqlitePool, code: &str) -> AppResult<Option<InvitationRow>> {
    let sql = format!(r#"SELECT {INV_COLS} FROM "invitations" WHERE "code" = ?"#);
    Ok(sqlx::query_as::<_, InvitationRow>(sqlx::AssertSqlSafe(sql))
        .bind(code)
        .fetch_optional(pool)
        .await?)
}

pub async fn redeem_in_tx(
    conn: &mut SqliteConnection,
    code: &str,
    used_by_id: i64,
    now: SqliteTimestamp,
) -> AppResult<InvitationRow> {
    let res = sqlx::query(
        r#"UPDATE "invitations"
           SET "used_by_id" = ?, "used_at" = ?, "updated_at" = ?
           WHERE "code" = ? AND "used_by_id" IS NULL AND "expires_at" > ?"#,
    )
    .bind(used_by_id)
    .bind(now)
    .bind(now)
    .bind(code)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    if res.rows_affected() != 1 {
        return Err(AppError::Validation(
            "Invalid or expired invitation.".to_owned(),
        ));
    }

    let sql = format!(r#"SELECT {INV_COLS} FROM "invitations" WHERE "code" = ?"#);
    Ok(sqlx::query_as::<_, InvitationRow>(sqlx::AssertSqlSafe(sql))
        .bind(code)
        .fetch_one(&mut *conn)
        .await?)
}

pub async fn list_all_with_used_by(pool: &SqlitePool) -> AppResult<Vec<InvitationWithUsedBy>> {
    let rows = sqlx::query_as::<_, InvitationWithUsedBy>(
        r#"SELECT i."id", i."code", i."created_by_id", i."used_by_id",
                  u."email_address" AS "used_by_email",
                  i."used_at", i."expires_at", i."created_at", i."updated_at"
           FROM "invitations" i
           LEFT JOIN "users" u ON u."id" = i."used_by_id"
           ORDER BY i."created_at" DESC"#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn delete(pool: &SqlitePool, id: i64) -> AppResult<bool> {
    let res = sqlx::query(r#"DELETE FROM "invitations" WHERE "id" = ?"#)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() == 1)
}
