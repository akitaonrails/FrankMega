use sqlx::{FromRow, SqlitePool};

use crate::{
    db::timestamp::SqliteTimestamp,
    error::{AppError, AppResult},
};

#[derive(Debug, Clone, FromRow)]
pub struct WebauthnCredentialRow {
    pub id: i64,
    pub user_id: i64,
    pub external_id: String,
    pub public_key: String,
    pub nickname: Option<String>,
    pub sign_count: i64,
    pub created_at: SqliteTimestamp,
    pub updated_at: SqliteTimestamp,
}

pub async fn create(
    pool: &SqlitePool,
    user_id: i64,
    external_id: &str,
    public_key: &str,
    nickname: Option<&str>,
    sign_count: i64,
) -> AppResult<WebauthnCredentialRow> {
    if external_id.trim().is_empty() || public_key.trim().is_empty() {
        return Err(AppError::Validation(
            "WebAuthn external_id and public_key are required".to_owned(),
        ));
    }
    if sign_count < 0 {
        return Err(AppError::Validation(
            "WebAuthn sign_count must be >= 0".to_owned(),
        ));
    }
    let resolved_nickname = nickname
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Passkey");
    let now = SqliteTimestamp::now();

    let res = sqlx::query(
        r#"INSERT INTO "webauthn_credentials"
           ("user_id", "external_id", "public_key", "nickname", "sign_count", "created_at", "updated_at")
           VALUES (?, ?, ?, ?, ?, ?, ?)"#,
    )
    .bind(user_id)
    .bind(external_id)
    .bind(public_key)
    .bind(resolved_nickname)
    .bind(sign_count)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await;

    let id = match res {
        Ok(done) => done.last_insert_rowid(),
        Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
            return Err(AppError::Conflict(
                "WebAuthn credential external_id already exists".to_owned(),
            ));
        }
        Err(e) => return Err(AppError::Database(e)),
    };

    let row = sqlx::query_as::<_, WebauthnCredentialRow>(
        r#"SELECT "id", "user_id", "external_id", "public_key", "nickname", "sign_count", "created_at", "updated_at"
           FROM "webauthn_credentials" WHERE "id" = ?"#,
    )
    .bind(id)
    .fetch_one(pool)
    .await?;

    Ok(row)
}

pub async fn find_by_external_id(
    pool: &SqlitePool,
    external_id: &str,
) -> AppResult<Option<WebauthnCredentialRow>> {
    let row = sqlx::query_as::<_, WebauthnCredentialRow>(
        r#"SELECT "id", "user_id", "external_id", "public_key", "nickname", "sign_count", "created_at", "updated_at"
           FROM "webauthn_credentials"
           WHERE "external_id" = ?"#,
    )
    .bind(external_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn find_by_id_for_user(
    pool: &SqlitePool,
    id: i64,
    user_id: i64,
) -> AppResult<Option<WebauthnCredentialRow>> {
    let row = sqlx::query_as::<_, WebauthnCredentialRow>(
        r#"SELECT "id", "user_id", "external_id", "public_key", "nickname", "sign_count", "created_at", "updated_at"
           FROM "webauthn_credentials"
           WHERE "id" = ? AND "user_id" = ?"#,
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn list_for_user(
    pool: &SqlitePool,
    user_id: i64,
) -> AppResult<Vec<WebauthnCredentialRow>> {
    let rows = sqlx::query_as::<_, WebauthnCredentialRow>(
        r#"SELECT "id", "user_id", "external_id", "public_key", "nickname", "sign_count", "created_at", "updated_at"
           FROM "webauthn_credentials"
           WHERE "user_id" = ?
           ORDER BY "created_at" DESC"#,
    )
    .bind(user_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_external_ids_for_user(
    pool: &SqlitePool,
    user_id: i64,
    limit: i64,
) -> AppResult<Vec<String>> {
    let rows: Vec<(String,)> = sqlx::query_as(
        r#"SELECT "external_id" FROM "webauthn_credentials"
           WHERE "user_id" = ?
           ORDER BY "id" ASC
           LIMIT ?"#,
    )
    .bind(user_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

pub async fn has_passkeys(pool: &SqlitePool, user_id: i64) -> AppResult<bool> {
    let row: Option<(i64,)> =
        sqlx::query_as(r#"SELECT "id" FROM "webauthn_credentials" WHERE "user_id" = ? LIMIT 1"#)
            .bind(user_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.is_some())
}

pub async fn update_sign_count(pool: &SqlitePool, id: i64, sign_count: i64) -> AppResult<bool> {
    let now = SqliteTimestamp::now();
    let res = sqlx::query(
        r#"UPDATE "webauthn_credentials" SET "sign_count" = ?, "updated_at" = ? WHERE "id" = ?"#,
    )
    .bind(sign_count)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn update_passkey_and_sign_count(
    pool: &SqlitePool,
    id: i64,
    passkey_json: &str,
    sign_count: i64,
) -> AppResult<bool> {
    let now = SqliteTimestamp::now();
    let res = sqlx::query(
        r#"UPDATE "webauthn_credentials" SET "public_key" = ?, "sign_count" = ?, "updated_at" = ? WHERE "id" = ?"#,
    )
    .bind(passkey_json)
    .bind(sign_count)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn delete_for_user(pool: &SqlitePool, id: i64, user_id: i64) -> AppResult<bool> {
    let res = sqlx::query(r#"DELETE FROM "webauthn_credentials" WHERE "id" = ? AND "user_id" = ?"#)
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() == 1)
}
