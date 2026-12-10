pub mod active_storage;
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
    /// applying exact Rails 8.1 connection PRAGMAs on every connection:
    /// - `busy_timeout = 5000`
    /// - `foreign_keys = ON`
    /// - `journal_mode = WAL`
    /// - `synchronous = NORMAL`
    /// - `mmap_size = 134217728` (128 MiB)
    /// - `journal_size_limit = 67108864` (64 MiB)
    /// - `cache_size = 2000`
    pub async fn connect_and_bootstrap(path: &Path, env_name: &str) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let opts = apply_rails_pragmas(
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

    /// Creates an isolated in-memory SQLite pool with Rails PRAGMAs, 12-table schema, and 33 MIME seeds.
    pub async fn connect_in_memory() -> AppResult<Self> {
        let opts = apply_rails_pragmas(SqliteConnectOptions::from_str("sqlite::memory:")?);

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

fn apply_rails_pragmas(opts: SqliteConnectOptions) -> SqliteConnectOptions {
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
    use crate::{
        crypto::{ar_encryption::ArEncryptor, totp::generate_totp_code_at},
        db::shared_files::{CreateSharedFileInput, NumericInput},
        services::storage_disk,
    };

    #[tokio::test]
    async fn file_backed_pool_sets_exact_rails_pragmas_and_seeds_33_mime_types() {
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

        let (cs,): (i64,) = sqlx::query_as("PRAGMA cache_size")
            .fetch_one(db.pool())
            .await
            .unwrap();
        assert_eq!(cs, 2000);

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
    async fn cascade_user_deletion_satisfies_all_foreign_keys_and_unlinks_disk_blobs() {
        let dir = TempDir::new().unwrap();
        let storage_root = dir.path().join("uploads");
        let db = DbPool::connect_in_memory().await.unwrap();

        // Create two admins so deleting `admin2` or `user` doesn't hit sole-admin lock,
        // AND test that sole-admin deletion IS blocked when only 1 admin exists!
        let admin1 = users::create_first_admin(&db, "admin1@example.com", "AdminPass1234!")
            .await
            .unwrap();
        assert!(
            users::delete_user_cascade(&db, admin1.id, Some(&storage_root))
                .await
                .is_err(),
            "sole admin deletion must be blocked"
        );

        // Admin1 creates invitation -> User2 redeems it -> User2 creates another invitation, session, passkey, and file
        let inv1 = invitations::create(db.pool(), admin1.id, SqliteTimestamp::now().add_hours(24))
            .await
            .unwrap();
        let user2 = users::register_with_invitation(
            &db,
            &inv1.code,
            "Member@Example.com",
            "MemberPass1234!",
            true,
        )
        .await
        .unwrap();
        assert_eq!(user2.email_address, "member@example.com");

        // User2 also created an invitation (tests `created_by_id` FK cleanup) and redeemed inv1 (tests `used_by_id` FK nullification)
        let _inv2 = invitations::create(db.pool(), user2.id, SqliteTimestamp::now().add_hours(24))
            .await
            .unwrap();
        let _sess = sessions::create(db.pool(), user2.id, Some("127.0.0.1"), Some("TestUA"), 720)
            .await
            .unwrap();
        let _cred =
            webauthn_credentials::create(db.pool(), user2.id, "ZXh0MTIz", "cHViMTIz", None, 0)
                .await
                .unwrap();

        let blob_key = "wp9bmsrne69jtxd78w88cfacmnmi";
        let written = storage_disk::write_bytes(&storage_root, blob_key, b"hello cascade")
            .await
            .unwrap();
        assert!(written.path.exists());

        let sf = shared_files::create_with_blob(
            &db,
            &CreateSharedFileInput {
                user_id: user2.id,
                original_filename: "hello.txt",
                content_type: "text/plain",
                file_size: written.byte_size,
                max_downloads: NumericInput::Value(2),
                ttl_hours: NumericInput::Value(12),
                blob_key,
                blob_checksum: &written.checksum_md5_b64,
                service_name: "local",
                default_disk_quota_bytes: 5_368_709_120,
                disk_quota_grace_bytes: 104_857_600,
                max_upload_size_bytes: 1_073_741_824,
                max_active_files_per_user: 1000,
            },
        )
        .await
        .unwrap();

        // Atomic download counter stops at max_downloads = 2
        let now = SqliteTimestamp::now();
        assert!(
            shared_files::increment_download(db.pool(), sf.id, now)
                .await
                .unwrap()
        );
        assert!(
            shared_files::increment_download(db.pool(), sf.id, now)
                .await
                .unwrap()
        );
        assert!(
            !shared_files::increment_download(db.pool(), sf.id, now)
                .await
                .unwrap()
        );

        // Cascade delete user2 under foreign_keys = ON
        let purged_keys = users::delete_user_cascade(&db, user2.id, Some(&storage_root))
            .await
            .unwrap();
        assert_eq!(purged_keys, vec![blob_key.to_owned()]);
        assert!(!written.path.exists());
        assert!(
            users::find_by_id(db.pool(), user2.id)
                .await
                .unwrap()
                .is_none()
        );

        // inv1 created by admin1 still exists with used_by_id nullified!
        let inv1_after = invitations::find_by_id(db.pool(), inv1.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(inv1_after.used_by_id, None);
    }

    #[tokio::test]
    async fn user_otp_lifecycle_encrypts_and_blocks_replay_in_sqlite() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let enc = ArEncryptor::new(
            "11111111111111111111111111111111",
            "33333333333333333333333333333333",
        );
        let admin = users::create_first_admin(&db, "otp@example.com", "OtpAdminPass123!")
            .await
            .unwrap();

        let secret = "JBSWY3DPEHPK3PXP";
        users::save_encrypted_otp_secret(db.pool(), admin.id, &enc, secret)
            .await
            .unwrap();
        users::enable_otp(db.pool(), admin.id).await.unwrap();

        let now = jiff::Timestamp::from_second(1_700_000_105).unwrap();
        let code = generate_totp_code_at(secret, 1_700_000_100).unwrap();

        assert!(
            users::verify_and_consume_otp(&db, admin.id, &enc, &code, now)
                .await
                .unwrap()
        );
        // Immediate replay of same 30s window rejected!
        assert!(
            !users::verify_and_consume_otp(&db, admin.id, &enc, &code, now)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn bans_sessions_quotas_grace_and_sole_admin_invariants() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let now = SqliteTimestamp::now();

        // 1. Bans lifecycle
        assert!(
            !bans::is_ip_banned(db.pool(), "203.0.113.9", now)
                .await
                .unwrap()
        );
        bans::ban_ip(
            db.pool(),
            "203.0.113.9",
            Some("Repeated invalid download hash access"),
            Duration::from_secs(3600),
            now,
        )
        .await
        .unwrap();
        assert!(
            bans::is_ip_banned(db.pool(), "203.0.113.9", now)
                .await
                .unwrap()
        );
        // Not yet expired
        assert_eq!(bans::cleanup_expired_bans(db.pool(), now).await.unwrap(), 0);
        // After 2 hours -> cleaned up
        assert_eq!(
            bans::cleanup_expired_bans(db.pool(), now.add_hours(2))
                .await
                .unwrap(),
            1
        );
        assert!(
            !bans::is_ip_banned(db.pool(), "203.0.113.9", now.add_hours(2))
                .await
                .unwrap()
        );

        // 2. Sole admin cannot be banned or demoted
        let admin = users::create_first_admin(&db, "sole@example.com", "SoleAdminPass123!")
            .await
            .unwrap();
        assert!(users::ban_user(&db, admin.id).await.is_err());
        assert!(
            users::update_admin_fields(&db, admin.id, "sole@example.com", "user", None)
                .await
                .is_err()
        );

        // 3. Standard user session auto-revokes on ban
        let member = users::create_user_direct(
            db.pool(),
            "user@example.com",
            "UserPassword123!",
            "user",
            Some(1024 * 1024), // 1 MiB custom quota
        )
        .await
        .unwrap();
        let s1 = sessions::create(db.pool(), member.id, Some("10.0.0.1"), Some("UA1"), 24)
            .await
            .unwrap();
        let s2 = sessions::create(db.pool(), member.id, Some("10.0.0.2"), Some("UA2"), 24)
            .await
            .unwrap();
        assert!(
            sessions::authenticate_active_session(db.pool(), s1.id, now)
                .await
                .unwrap()
                .is_some()
        );
        sessions::delete_other_sessions_for_user(db.pool(), member.id, s1.id)
            .await
            .unwrap();
        assert!(
            sessions::find_by_id(db.pool(), s2.id)
                .await
                .unwrap()
                .is_none()
        );

        users::ban_user(&db, member.id).await.unwrap();
        assert!(
            sessions::authenticate_active_session(db.pool(), s1.id, now)
                .await
                .unwrap()
                .is_none()
        );
        users::unban_user(db.pool(), member.id).await.unwrap();

        // 4. Quota (1 MiB) + Grace (512 KiB) allows 1.4 MiB upload, rejects additional 200 KiB,
        // and rejects disallowed MIME type (`text/html`).
        let disallowed = shared_files::create_with_blob(
            &db,
            &CreateSharedFileInput {
                user_id: member.id,
                original_filename: "evil.html",
                content_type: "text/html",
                file_size: 100,
                max_downloads: NumericInput::Value(5),
                ttl_hours: NumericInput::Value(12),
                blob_key: "key0000000000000000000000001",
                blob_checksum: "XrY7u+Ae7tCTyyK7j1rNww==",
                service_name: "local",
                default_disk_quota_bytes: 5_368_709_120,
                disk_quota_grace_bytes: 512 * 1024,
                max_upload_size_bytes: 1_073_741_824,
                max_active_files_per_user: 2,
            },
        )
        .await;
        assert!(disallowed.is_err());

        let allowed_in_grace = shared_files::create_with_blob(
            &db,
            &CreateSharedFileInput {
                user_id: member.id,
                original_filename: "within_grace.pdf",
                content_type: "application/pdf",
                file_size: 1400 * 1024, // 1.4 MiB <= 1 MiB + 0.5 MiB grace
                max_downloads: NumericInput::Value(5),
                ttl_hours: NumericInput::Value(1),
                blob_key: "key0000000000000000000000002",
                blob_checksum: "XrY7u+Ae7tCTyyK7j1rNww==",
                service_name: "local",
                default_disk_quota_bytes: 5_368_709_120,
                disk_quota_grace_bytes: 512 * 1024,
                max_upload_size_bytes: 1_073_741_824,
                max_active_files_per_user: 2,
            },
        )
        .await
        .unwrap();

        let over_grace = shared_files::create_with_blob(
            &db,
            &CreateSharedFileInput {
                user_id: member.id,
                original_filename: "over_grace.pdf",
                content_type: "application/pdf",
                file_size: 200 * 1024, // 1400 + 200 = 1600 KiB > 1536 KiB
                max_downloads: NumericInput::Value(5),
                ttl_hours: NumericInput::Value(1),
                blob_key: "key0000000000000000000000003",
                blob_checksum: "XrY7u+Ae7tCTyyK7j1rNww==",
                service_name: "local",
                default_disk_quota_bytes: 5_368_709_120,
                disk_quota_grace_bytes: 512 * 1024,
                max_upload_size_bytes: 1_073_741_824,
                max_active_files_per_user: 2,
            },
        )
        .await;
        assert!(over_grace.is_err());

        // Cleanup expired files purges past-expiry files and frees user storage
        let purged = shared_files::cleanup_expired_files(&db, now.add_hours(2), None)
            .await
            .unwrap();
        assert_eq!(purged, 1);
        assert!(
            shared_files::find_by_id(db.pool(), allowed_in_grace.id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(users::storage_used(db.pool(), member.id).await.unwrap(), 0);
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
            // Drop `tx1` without `.commit()` or `.rollback()`
        }

        // Subsequent `begin_immediate` immediately acquires the write lock without deadlocking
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

    fn test_encryptor() -> ArEncryptor {
        ArEncryptor::new(
            "11111111111111111111111111111111",
            "33333333333333333333333333333333",
        )
    }

    #[tokio::test]
    async fn user_row_helpers_quota_and_email_rules() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let admin = users::create_user_direct(
            db.pool(),
            "  Boss@Example.COM ",
            "BossPass1234!",
            "admin",
            None,
        )
        .await
        .unwrap();
        assert_eq!(admin.email_address, "boss@example.com");
        assert!(admin.is_admin());
        assert!(!admin.is_banned());
        assert!(admin.authenticate("BossPass1234!"));
        assert!(!admin.authenticate("wrong"));
        assert_eq!(admin.effective_disk_quota(100), 100);
        assert_eq!(admin.storage_remaining(30, 100), 70);
        assert_eq!(admin.storage_remaining(300, 100), 0);
        assert!(admin.can_upload(90, 10, 100, 0));
        assert!(!admin.can_upload(90, 11, 100, 0));
        assert!(admin.can_upload(90, 20, 100, 10));

        let neg = users::create_user_direct(
            db.pool(),
            "neg@example.com",
            "NegPass1234!",
            "user",
            Some(-5),
        )
        .await
        .unwrap();
        assert_eq!(neg.effective_disk_quota(777), 777);
        let custom = users::create_user_direct(
            db.pool(),
            "cust@example.com",
            "CustPass1234!",
            "user",
            Some(50),
        )
        .await
        .unwrap();
        assert_eq!(custom.effective_disk_quota(777), 50);

        assert!(!users::is_sole_admin(db.pool(), &custom).await.unwrap());
        assert!(users::is_sole_admin(db.pool(), &admin).await.unwrap());
        assert_eq!(users::count_admins(db.pool()).await.unwrap(), 1);
        assert_eq!(users::count_users(db.pool()).await.unwrap(), 3);

        // Lookup normalizes the email.
        let found = users::find_by_email(db.pool(), " CUST@example.com ")
            .await
            .unwrap();
        assert_eq!(found.unwrap().id, custom.id);
        assert!(
            users::find_by_email(db.pool(), "nobody@example.com")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            users::find_by_id(db.pool(), 99_999)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn create_user_direct_validates_and_rejects_duplicates() {
        let db = DbPool::connect_in_memory().await.unwrap();
        assert!(matches!(
            users::create_user_direct(db.pool(), "not-an-email", "Pass12345678!", "user", None)
                .await,
            Err(crate::error::AppError::Validation(_))
        ));
        assert!(matches!(
            users::create_user_direct(db.pool(), "a@example.com", "Pass12345678!", "root", None).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("Role")
        ));
        users::create_user_direct(db.pool(), "a@example.com", "Pass12345678!", "user", None)
            .await
            .unwrap();
        assert!(matches!(
            users::create_user_direct(db.pool(), "A@example.com", "Pass12345678!", "user", None).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("already been taken")
        ));
    }

    #[tokio::test]
    async fn create_first_admin_validates_and_only_succeeds_once() {
        let db = DbPool::connect_in_memory().await.unwrap();
        assert!(matches!(
            users::create_first_admin(&db, "   ", "AdminPass1234!").await,
            Err(crate::error::AppError::Validation(m)) if m.contains("blank")
        ));
        assert!(matches!(
            users::create_first_admin(&db, "bad@@x", "AdminPass1234!").await,
            Err(crate::error::AppError::Validation(m)) if m.contains("invalid")
        ));
        users::create_first_admin(&db, "first@example.com", "AdminPass1234!")
            .await
            .unwrap();
        assert!(matches!(
            users::create_first_admin(&db, "second@example.com", "AdminPass1234!").await,
            Err(crate::error::AppError::Conflict(_))
        ));
        assert_eq!(users::count_users(db.pool()).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn register_with_invitation_guards_terms_email_duplicates_and_invitation_state() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let admin = users::create_first_admin(&db, "admin@example.com", "AdminPass1234!")
            .await
            .unwrap();
        let inv = invitations::create(db.pool(), admin.id, SqliteTimestamp::now().add_hours(1))
            .await
            .unwrap();

        assert!(matches!(
            users::register_with_invitation(&db, &inv.code, "u@example.com", "UserPass1234!", false).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("Terms")
        ));
        assert!(matches!(
            users::register_with_invitation(&db, &inv.code, " ", "UserPass1234!", true).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("blank")
        ));
        assert!(matches!(
            users::register_with_invitation(&db, &inv.code, "nope", "UserPass1234!", true).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("invalid")
        ));
        // Duplicate email (admin's) is rejected and the invitation stays unused.
        assert!(matches!(
            users::register_with_invitation(&db, &inv.code, "ADMIN@example.com", "UserPass1234!", true).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("already been taken")
        ));
        assert!(
            invitations::find_by_id(db.pool(), inv.id)
                .await
                .unwrap()
                .unwrap()
                .used_by_id
                .is_none()
        );

        // Unknown code: user insert is rolled back.
        assert!(
            users::register_with_invitation(&db, "bogus", "u@example.com", "UserPass1234!", true)
                .await
                .is_err()
        );
        assert!(
            users::find_by_email(db.pool(), "u@example.com")
                .await
                .unwrap()
                .is_none()
        );

        let user =
            users::register_with_invitation(&db, &inv.code, "u@example.com", "UserPass1234!", true)
                .await
                .unwrap();
        assert_eq!(user.role, "user");
        assert!(user.terms_accepted_at.is_some());

        // Reuse of a redeemed invitation fails and rolls back the second user.
        assert!(
            users::register_with_invitation(&db, &inv.code, "v@example.com", "UserPass1234!", true)
                .await
                .is_err()
        );
        assert!(
            users::find_by_email(db.pool(), "v@example.com")
                .await
                .unwrap()
                .is_none()
        );

        // Expired invitation.
        let expired =
            invitations::create(db.pool(), admin.id, SqliteTimestamp::now().add_hours(-1))
                .await
                .unwrap();
        assert!(
            users::register_with_invitation(
                &db,
                &expired.code,
                "w@example.com",
                "UserPass1234!",
                true
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn invitation_status_lifecycle_listing_and_delete() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let admin = users::create_first_admin(&db, "admin@example.com", "AdminPass1234!")
            .await
            .unwrap();
        let now = SqliteTimestamp::now();
        let pending = invitations::create(db.pool(), admin.id, now.add_hours(2))
            .await
            .unwrap();
        let expired = invitations::create(db.pool(), admin.id, now.add_hours(-2))
            .await
            .unwrap();
        let to_use = invitations::create(db.pool(), admin.id, now.add_hours(2))
            .await
            .unwrap();

        assert!(pending.is_pending(now));
        assert!(!pending.is_used());
        assert!(!pending.is_expired(now));
        assert_eq!(pending.status(now), "pending");
        assert!(expired.is_expired(now));
        assert!(!expired.is_pending(now));
        assert_eq!(expired.status(now), "expired");

        users::register_with_invitation(&db, &to_use.code, "u@example.com", "UserPass1234!", true)
            .await
            .unwrap();

        let by_code = invitations::find_by_code(db.pool(), &to_use.code)
            .await
            .unwrap()
            .unwrap();
        assert!(by_code.is_used());
        assert!(!by_code.is_pending(now));
        assert!(!by_code.is_expired(now));
        assert_eq!(by_code.status(now), "used");
        assert!(
            invitations::find_by_code(db.pool(), "missing")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            invitations::find_by_id(db.pool(), 99_999)
                .await
                .unwrap()
                .is_none()
        );

        let all = invitations::list_all_with_used_by(db.pool()).await.unwrap();
        assert_eq!(all.len(), 3);
        let used = all.iter().find(|i| i.id == to_use.id).unwrap();
        assert_eq!(used.used_by_email.as_deref(), Some("u@example.com"));
        assert_eq!(used.status(now), "used");
        assert_eq!(
            all.iter().find(|i| i.id == pending.id).unwrap().status(now),
            "pending"
        );
        let exp = all.iter().find(|i| i.id == expired.id).unwrap();
        assert_eq!(exp.status(now), "expired");
        assert!(exp.used_by_email.is_none());

        assert!(invitations::delete(db.pool(), pending.id).await.unwrap());
        assert!(!invitations::delete(db.pool(), pending.id).await.unwrap());
    }

    #[tokio::test]
    async fn password_updates_and_resets_revoke_sessions_and_check_salt() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let user =
            users::create_user_direct(db.pool(), "pw@example.com", "OldPass12345!", "user", None)
                .await
                .unwrap();
        sessions::create(db.pool(), user.id, None, None, 24)
            .await
            .unwrap();

        let digest = users::update_password(db.pool(), user.id, "NewPass12345!")
            .await
            .unwrap();
        let reloaded = users::find_by_id(db.pool(), user.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.password_digest, digest);
        assert!(reloaded.authenticate("NewPass12345!"));
        assert!(!reloaded.authenticate("OldPass12345!"));

        // admin_reset_password: missing user -> false; existing -> revokes sessions.
        assert!(
            !users::admin_reset_password(&db, 99_999, "Whatever12345!")
                .await
                .unwrap()
        );
        assert_eq!(
            sessions::list_for_user(db.pool(), user.id)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            users::admin_reset_password(&db, user.id, "Reset12345678!")
                .await
                .unwrap()
        );
        assert!(
            sessions::list_for_user(db.pool(), user.id)
                .await
                .unwrap()
                .is_empty()
        );
        let reloaded = users::find_by_id(db.pool(), user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(reloaded.authenticate("Reset12345678!"));

        // Salt-checked reset.
        let salt =
            crate::crypto::passwords::password_salt_tail_10(&reloaded.password_digest).unwrap();
        let new_digest = crate::crypto::passwords::hash_password("Final12345678!").unwrap();
        let now = SqliteTimestamp::now();
        sessions::create(db.pool(), user.id, None, None, 24)
            .await
            .unwrap();
        assert!(
            !users::reset_password_with_salt_and_revoke_sessions(
                &db,
                user.id,
                "wrongsalt!",
                &new_digest,
                now
            )
            .await
            .unwrap()
        );
        assert!(
            !users::reset_password_with_salt_and_revoke_sessions(
                &db,
                99_999,
                salt,
                &new_digest,
                now
            )
            .await
            .unwrap()
        );
        assert_eq!(
            sessions::list_for_user(db.pool(), user.id)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            users::reset_password_with_salt_and_revoke_sessions(
                &db,
                user.id,
                salt,
                &new_digest,
                now
            )
            .await
            .unwrap()
        );
        assert!(
            sessions::list_for_user(db.pool(), user.id)
                .await
                .unwrap()
                .is_empty()
        );
        // Token salt is consumed: replay fails.
        assert!(
            !users::reset_password_with_salt_and_revoke_sessions(
                &db,
                user.id,
                salt,
                &new_digest,
                now
            )
            .await
            .unwrap()
        );
        assert!(
            users::find_by_id(db.pool(), user.id)
                .await
                .unwrap()
                .unwrap()
                .authenticate("Final12345678!")
        );
    }

    #[tokio::test]
    async fn update_admin_fields_validates_and_guards_last_admin_and_uniqueness() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let admin = users::create_first_admin(&db, "admin@example.com", "AdminPass1234!")
            .await
            .unwrap();
        let other = users::create_user_direct(
            db.pool(),
            "other@example.com",
            "OtherPass1234!",
            "user",
            None,
        )
        .await
        .unwrap();

        assert!(matches!(
            users::update_admin_fields(&db, other.id, "bad", "user", None).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("invalid")
        ));
        assert!(matches!(
            users::update_admin_fields(&db, other.id, " ", "user", None).await,
            Err(crate::error::AppError::Validation(_))
        ));
        assert!(matches!(
            users::update_admin_fields(&db, other.id, "other@example.com", "god", None).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("Role")
        ));
        assert!(matches!(
            users::update_admin_fields(&db, 99_999, "x@example.com", "user", None).await,
            Err(crate::error::AppError::NotFound(_))
        ));
        assert!(matches!(
            users::update_admin_fields(&db, other.id, "admin@example.com", "user", None).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("already been taken")
        ));
        assert!(matches!(
            users::update_admin_fields(&db, admin.id, "admin@example.com", "user", None).await,
            Err(crate::error::AppError::Forbidden(_))
        ));

        let updated =
            users::update_admin_fields(&db, other.id, "New@Example.com", "admin", Some(1234))
                .await
                .unwrap();
        assert_eq!(updated.email_address, "new@example.com");
        assert_eq!(updated.role, "admin");
        assert_eq!(updated.disk_quota_bytes, Some(1234));

        // With two admins, demotion is now allowed.
        let demoted = users::update_admin_fields(&db, admin.id, "admin@example.com", "user", None)
            .await
            .unwrap();
        assert_eq!(demoted.role, "user");
    }

    #[tokio::test]
    async fn otp_verification_rejects_missing_blank_and_wrong_codes_then_disable_clears_state() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let enc = test_encryptor();
        let user =
            users::create_user_direct(db.pool(), "otp@example.com", "OtpPass12345!", "user", None)
                .await
                .unwrap();
        let secret = "JBSWY3DPEHPK3PXP";
        let now = jiff::Timestamp::from_second(1_700_000_105).unwrap();
        let code = generate_totp_code_at(secret, 1_700_000_100).unwrap();

        // No secret stored yet / unknown user.
        assert!(
            !users::verify_and_consume_otp(&db, user.id, &enc, &code, now)
                .await
                .unwrap()
        );
        assert!(
            !users::verify_and_consume_otp(&db, 99_999, &enc, &code, now)
                .await
                .unwrap()
        );

        // Blank stored secret.
        sqlx::query(r#"UPDATE "users" SET "otp_secret" = '   ' WHERE "id" = ?"#)
            .bind(user.id)
            .execute(db.pool())
            .await
            .unwrap();
        assert!(
            !users::verify_and_consume_otp(&db, user.id, &enc, &code, now)
                .await
                .unwrap()
        );

        users::save_encrypted_otp_secret(db.pool(), user.id, &enc, secret)
            .await
            .unwrap();
        let stored = users::find_by_id(db.pool(), user.id)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(stored.otp_secret.as_deref(), Some(secret));
        assert!(
            !users::verify_and_consume_otp(&db, user.id, &enc, "000000", now)
                .await
                .unwrap()
        );
        assert!(
            users::verify_and_consume_otp(&db, user.id, &enc, &code, now)
                .await
                .unwrap()
        );
        assert!(
            users::find_by_id(db.pool(), user.id)
                .await
                .unwrap()
                .unwrap()
                .last_otp_at
                .is_some()
        );

        users::enable_otp(db.pool(), user.id).await.unwrap();
        assert!(
            users::find_by_id(db.pool(), user.id)
                .await
                .unwrap()
                .unwrap()
                .otp_required
        );
        users::disable_otp(db.pool(), user.id).await.unwrap();
        let after = users::find_by_id(db.pool(), user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(!after.otp_required);
        assert!(after.otp_secret.is_none());
        assert!(after.last_otp_at.is_none());
    }

    #[tokio::test]
    async fn ban_and_delete_report_missing_users_and_unban_clears_state() {
        let db = DbPool::connect_in_memory().await.unwrap();
        assert!(matches!(
            users::ban_user(&db, 99_999).await,
            Err(crate::error::AppError::NotFound(_))
        ));
        assert!(matches!(
            users::delete_user_cascade(&db, 99_999, None).await,
            Err(crate::error::AppError::NotFound(_))
        ));

        let admin = users::create_first_admin(&db, "admin@example.com", "AdminPass1234!")
            .await
            .unwrap();
        let user =
            users::create_user_direct(db.pool(), "u@example.com", "UserPass12345!", "user", None)
                .await
                .unwrap();
        assert!(matches!(
            users::delete_user_cascade(&db, admin.id, None).await,
            Err(crate::error::AppError::Forbidden(_))
        ));

        users::ban_user(&db, user.id).await.unwrap();
        let banned = users::find_by_id(db.pool(), user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(banned.is_banned());
        assert!(banned.banned_at.is_some());
        users::unban_user(db.pool(), user.id).await.unwrap();
        let unbanned = users::find_by_id(db.pool(), user.id)
            .await
            .unwrap()
            .unwrap();
        assert!(!unbanned.is_banned());
        assert!(unbanned.banned_at.is_none());

        // Deleting without storage root returns no blob keys for a file-less user.
        assert_eq!(
            users::delete_user_cascade(&db, user.id, None)
                .await
                .unwrap(),
            Vec::<String>::new()
        );
        assert!(
            users::find_by_id(db.pool(), user.id)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn admin_summaries_aggregate_files_and_storage_used() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let user =
            users::create_user_direct(db.pool(), "s@example.com", "SumPass123456!", "user", None)
                .await
                .unwrap();
        users::create_user_direct(
            db.pool(),
            "empty@example.com",
            "SumPass123456!",
            "user",
            None,
        )
        .await
        .unwrap();
        shared_files::create_with_blob(
            &db,
            &CreateSharedFileInput {
                user_id: user.id,
                original_filename: "a.pdf",
                content_type: "application/pdf",
                file_size: 2048,
                max_downloads: NumericInput::Value(5),
                ttl_hours: NumericInput::Value(1),
                blob_key: "key0000000000000000000000010",
                blob_checksum: "XrY7u+Ae7tCTyyK7j1rNww==",
                service_name: "local",
                default_disk_quota_bytes: 5_368_709_120,
                disk_quota_grace_bytes: 0,
                max_upload_size_bytes: 1_073_741_824,
                max_active_files_per_user: 10,
            },
        )
        .await
        .unwrap();

        assert_eq!(users::storage_used(db.pool(), user.id).await.unwrap(), 2048);
        assert_eq!(users::storage_used(db.pool(), 99_999).await.unwrap(), 0);
        let summaries = users::list_admin_summaries(db.pool()).await.unwrap();
        assert_eq!(summaries.len(), 2);
        let s = summaries.iter().find(|s| s.id == user.id).unwrap();
        assert_eq!((s.files_count, s.total_storage), (1, 2048));
        let e = summaries.iter().find(|s| s.id != user.id).unwrap();
        assert_eq!((e.files_count, e.total_storage), (0, 0));
    }

    #[tokio::test]
    async fn webauthn_credentials_crud_validation_and_ownership_scoping() {
        let db = DbPool::connect_in_memory().await.unwrap();
        let a =
            users::create_user_direct(db.pool(), "a@example.com", "APass12345678!", "user", None)
                .await
                .unwrap();
        let b =
            users::create_user_direct(db.pool(), "b@example.com", "BPass12345678!", "user", None)
                .await
                .unwrap();
        let pool = db.pool();

        assert!(matches!(
            webauthn_credentials::create(pool, a.id, "  ", "pk", None, 0).await,
            Err(crate::error::AppError::Validation(_))
        ));
        assert!(matches!(
            webauthn_credentials::create(pool, a.id, "ext", "", None, 0).await,
            Err(crate::error::AppError::Validation(_))
        ));
        assert!(matches!(
            webauthn_credentials::create(pool, a.id, "ext", "pk", None, -1).await,
            Err(crate::error::AppError::Validation(m)) if m.contains("sign_count")
        ));

        assert!(
            !webauthn_credentials::has_passkeys(pool, a.id)
                .await
                .unwrap()
        );
        let c1 = webauthn_credentials::create(pool, a.id, "ext1", "pk1", Some("  Laptop  "), 3)
            .await
            .unwrap();
        assert_eq!(c1.nickname.as_deref(), Some("Laptop"));
        assert_eq!(c1.sign_count, 3);
        let c2 = webauthn_credentials::create(pool, a.id, "ext2", "pk2", Some("   "), 0)
            .await
            .unwrap();
        assert_eq!(c2.nickname.as_deref(), Some("Passkey"));
        let c3 = webauthn_credentials::create(pool, a.id, "ext3", "pk3", None, 0)
            .await
            .unwrap();
        assert_eq!(c3.nickname.as_deref(), Some("Passkey"));

        assert!(matches!(
            webauthn_credentials::create(pool, b.id, "ext1", "pkx", None, 0).await,
            Err(crate::error::AppError::Conflict(_))
        ));

        assert!(
            webauthn_credentials::has_passkeys(pool, a.id)
                .await
                .unwrap()
        );
        assert!(
            !webauthn_credentials::has_passkeys(pool, b.id)
                .await
                .unwrap()
        );

        let found = webauthn_credentials::find_by_external_id(pool, "ext2")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, c2.id);
        assert!(
            webauthn_credentials::find_by_external_id(pool, "nope")
                .await
                .unwrap()
                .is_none()
        );

        assert!(
            webauthn_credentials::find_by_id_for_user(pool, c1.id, a.id)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            webauthn_credentials::find_by_id_for_user(pool, c1.id, b.id)
                .await
                .unwrap()
                .is_none()
        );

        assert_eq!(
            webauthn_credentials::list_for_user(pool, a.id)
                .await
                .unwrap()
                .len(),
            3
        );
        assert!(
            webauthn_credentials::list_for_user(pool, b.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            webauthn_credentials::list_external_ids_for_user(pool, a.id, 2)
                .await
                .unwrap(),
            vec!["ext1".to_owned(), "ext2".to_owned()]
        );

        assert!(
            webauthn_credentials::update_sign_count(pool, c1.id, 9)
                .await
                .unwrap()
        );
        assert!(
            !webauthn_credentials::update_sign_count(pool, 99_999, 9)
                .await
                .unwrap()
        );
        assert_eq!(
            webauthn_credentials::find_by_external_id(pool, "ext1")
                .await
                .unwrap()
                .unwrap()
                .sign_count,
            9
        );

        // Another user cannot delete it.
        assert!(
            !webauthn_credentials::delete_for_user(pool, c1.id, b.id)
                .await
                .unwrap()
        );
        assert!(
            webauthn_credentials::delete_for_user(pool, c1.id, a.id)
                .await
                .unwrap()
        );
        assert!(
            !webauthn_credentials::delete_for_user(pool, c1.id, a.id)
                .await
                .unwrap()
        );
    }
}
