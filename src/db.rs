pub mod allowed_mime_types;
pub mod bans;
pub mod invitations;
pub mod schema;
pub mod sessions;
pub mod shared_files;
pub mod timestamp;
pub mod users;
pub mod webauthn_credentials;

use std::{ops::Deref, path::Path, str::FromStr, time::Duration};

use sqlx::{
    Sqlite, SqliteConnection, SqlitePool, Transaction,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

use crate::error::AppResult;
pub use timestamp::SqliteTimestamp;

#[derive(Debug, Clone)]
pub struct DbPool {
    pool: SqlitePool,
}

impl DbPool {
    /// Connects to a SQLite database file (creating parent directories and the file if missing),
    /// applying SQLite connection PRAGMAs (`busy_timeout = 5000`, `foreign_keys = ON`,
    /// `journal_mode = WAL`, `synchronous = NORMAL`, `mmap_size = 128 MiB`, `cache_size = 2000`).
    pub async fn connect_and_bootstrap(path: &Path, env_name: &str) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let opts = apply_pragmas(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal),
        );

        let pool = SqlitePoolOptions::new()
            .max_connections(16)
            .min_connections(1)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(opts)
            .await?;

        schema::bootstrap_schema_and_seeds(&pool, env_name).await?;
        Ok(Self { pool })
    }

    /// Creates an isolated in-memory SQLite pool with the 7-table schema and 33 MIME seeds.
    pub async fn connect_in_memory() -> AppResult<Self> {
        let opts = apply_pragmas(SqliteConnectOptions::from_str("sqlite::memory:")?);

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(opts)
            .await?;

        schema::bootstrap_schema_and_seeds(&pool, "test").await?;
        Ok(Self { pool })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Acquires a connection and starts a cancellation-safe SQLite `BEGIN IMMEDIATE` write transaction
    /// via `sqlx::Pool::begin_with`, waiting up to `busy_timeout = 5000ms` upfront rather than
    /// failing mid-transaction with `SQLITE_BUSY`.
    pub async fn begin_immediate(&self) -> AppResult<ImmediateTx> {
        let tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        Ok(ImmediateTx { tx })
    }
}

impl Deref for DbPool {
    type Target = SqlitePool;

    fn deref(&self) -> &Self::Target {
        &self.pool
    }
}

fn apply_pragmas(opts: SqliteConnectOptions) -> SqliteConnectOptions {
    opts.busy_timeout(Duration::from_millis(5000))
        .foreign_keys(true)
        .synchronous(SqliteSynchronous::Normal)
        .pragma("mmap_size", "134217728")
        .pragma("journal_size_limit", "67108864")
        .pragma("cache_size", "2000")
}

/// Cancellation-safe RAII SQLite `BEGIN IMMEDIATE` transaction guard backed by `sqlx::Transaction`.
/// Dropping an uncommitted `ImmediateTx` synchronously enqueues `ROLLBACK` on the SQLite worker thread.
pub struct ImmediateTx {
    tx: Transaction<'static, Sqlite>,
}

impl ImmediateTx {
    pub fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.tx
    }

    pub async fn commit(self) -> AppResult<()> {
        self.tx.commit().await?;
        Ok(())
    }

    pub async fn rollback(self) -> AppResult<()> {
        self.tx.rollback().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn file_backed_pool_sets_wal_pragmas_and_idempotently_seeds_33_mime_types() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("production.sqlite3");
        let db = DbPool::connect_and_bootstrap(&db_path, "production")
            .await
            .unwrap();

        let (fk,): (i64,) = sqlx::query_as("PRAGMA foreign_keys")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(fk, 1);

        let (jm,): (String,) = sqlx::query_as("PRAGMA journal_mode")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(jm.to_lowercase(), "wal");

        let (bt,): (i64,) = sqlx::query_as("PRAGMA busy_timeout")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(bt, 5000);

        let mimes = allowed_mime_types::list_all(db.pool()).await.unwrap();
        assert_eq!(mimes.len(), 33);

        // Idempotent re-bootstrap preserves admin edits to `enabled`
        let pdf = mimes
            .iter()
            .find(|m| m.mime_type == "application/pdf")
            .unwrap();
        allowed_mime_types::set_enabled(db.pool(), pdf.id, false)
            .await
            .unwrap();
        schema::bootstrap_schema_and_seeds(db.pool(), "production")
            .await
            .unwrap();
        assert!(
            !allowed_mime_types::is_enabled(db.pool(), "application/pdf")
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn dropping_uncommitted_immediate_tx_rolls_back_and_releases_write_lock() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("tx_drop.sqlite3");
        let db = DbPool::connect_and_bootstrap(&db_path, "test")
            .await
            .unwrap();

        {
            let mut tx1 = db.begin_immediate().await.unwrap();
            let now = SqliteTimestamp::now();
            sqlx::query(
                r#"INSERT INTO "bans" ("ip_address", "reason", "expires_at", "created_at", "updated_at")
                   VALUES ('198.51.100.42', 'dropped-tx', ?, ?, ?)"#,
            )
            .bind(now.add_hours(1))
            .bind(now)
            .bind(now)
            .execute(tx1.conn())
            .await
            .unwrap();
        }

        let mut tx2 = tokio::time::timeout(Duration::from_secs(2), db.begin_immediate())
            .await
            .expect("begin_immediate must not deadlock after dropped ImmediateTx")
            .unwrap();

        let (count,): (i64,) =
            sqlx::query_as(r#"SELECT COUNT(*) FROM "bans" WHERE "ip_address" = '198.51.100.42'"#)
                .fetch_one(tx2.conn())
                .await
                .unwrap();
        assert_eq!(
            count, 0,
            "dropped ImmediateTx must roll back uncommitted writes"
        );
        tx2.commit().await.unwrap();
    }
}
