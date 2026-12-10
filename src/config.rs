use std::{
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    time::Duration,
};

use topcoat::l10n::{Locale, locale};
use url::Url;

use crate::error::{AppError, AppResult};

pub const DEFAULT_USER_DISK_QUOTA_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GiB
pub const DEFAULT_DISK_QUOTA_GRACE_BYTES: u64 = 100 * 1024 * 1024; // 100 MiB
pub const DEFAULT_MAX_UPLOAD_SIZE_BYTES: u64 = 1024 * 1024 * 1024; // 1 GiB
pub const DEFAULT_UPLOAD_CHUNK_SIZE_BYTES: u64 = 90 * 1024 * 1024; // 90 MiB
pub const DEFAULT_MAX_ACTIVE_FILES_PER_USER: usize = 1000;
pub const DEFAULT_SESSION_LIFETIME_HOURS: u64 = 720; // 30 days
pub const DEFAULT_MAX_REQUEST_BODY: usize = 1_181_116_006; // ~1.1 GiB

const DEV_SECRET_KEY_BASE: &str =
    "dev-only-secret-key-base-64-characters-long-0123456789abcdef0123";
const DEV_AR_PRIMARY_KEY: &str = "dev-only-primary-key-32chars-long!";
const DEV_AR_DETERMINISTIC_KEY: &str = "dev-only-deterministic-key-32ch!";
const DEV_AR_DERIVATION_SALT: &str = "dev-only-derivation-salt-32char!";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnv {
    Production,
    Development,
    Test,
}

impl AppEnv {
    pub fn is_production(self) -> bool {
        self == Self::Production
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::Development => "development",
            Self::Test => "test",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub env: AppEnv,
    pub secret_key_base: String,
    pub rails_master_key: Option<String>,
    pub setup_token: Option<String>,
    /// Public domain name for `Host` header validation and generated URLs (e.g. `mega.akitando.io`).
    /// Never used as a TCP socket bind address.
    pub host: String,
    /// TCP listener bind IP (`0.0.0.0` in production, `127.0.0.1` in dev/test).
    pub bind_addr: IpAddr,
    /// TCP listener bind port (`80` in production, `3000` in dev/test).
    pub port: u16,
    pub database_path: PathBuf,
    pub storage_path: PathBuf,
    pub tmp_chunk_dir: PathBuf,
    pub webauthn_origin: Url,
    pub webauthn_rp_id: String,
    pub ar_encryption_primary_key: String,
    pub ar_encryption_deterministic_key: String,
    pub ar_encryption_key_derivation_salt: String,
    pub app_locale: String,
    pub force_ssl: bool,
    pub user_disk_quota_bytes: u64,
    pub disk_quota_grace_bytes: u64,
    pub max_upload_size_bytes: u64,
    pub upload_chunk_size_bytes: u64,
    pub max_active_files_per_user: usize,
    pub session_lifetime_hours: u64,
    pub max_request_body: usize,
    pub smtp_address: String,
    pub smtp_port: u16,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub rate_limit_multiplier: u32,
    pub ban_duration: Duration,
    pub enable_banning: bool,
    pub max_invalid_hash_attempts: u32,
}

impl AppConfig {
    pub fn from_env() -> AppResult<Self> {
        Self::from_lookup_with_fs(
            |key| std::env::var(key).ok(),
            Path::new("/rails/storage").exists(),
        )
    }

    pub fn from_lookup<F>(lookup: F) -> AppResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_lookup_with_fs(lookup, Path::new("/rails/storage").exists())
    }

    pub fn from_lookup_with_fs<F>(lookup: F, rails_storage_dir_exists: bool) -> AppResult<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let non_empty = |key: &str| -> Option<String> {
            lookup(key).and_then(|v| {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
        };

        let env = match non_empty("APP_ENV")
            .or_else(|| non_empty("RAILS_ENV"))
            .as_deref()
        {
            Some("production") => AppEnv::Production,
            Some("test") => AppEnv::Test,
            Some("development") | None => AppEnv::Development,
            Some(other) => {
                return Err(AppError::Config(format!(
                    "unsupported APP_ENV/RAILS_ENV value: {other}"
                )));
            }
        };

        let is_prod = env.is_production();
        let dummy_secret = non_empty("SECRET_KEY_BASE_DUMMY").as_deref() == Some("1");

        let require_in_prod = |key: &str, dev_default: &str| -> AppResult<String> {
            match non_empty(key) {
                Some(val) => Ok(val),
                None if !is_prod || dummy_secret => Ok(dev_default.to_owned()),
                None => Err(AppError::Config(format!(
                    "missing required environment variable {key} in production"
                ))),
            }
        };

        let secret_key_base = require_in_prod("SECRET_KEY_BASE", DEV_SECRET_KEY_BASE)?;
        let rails_master_key = non_empty("RAILS_MASTER_KEY");
        let setup_token = non_empty("SETUP_TOKEN");

        let default_port: u16 = if is_prod { 80 } else { 3000 };
        let port = parse_optional_num(&non_empty, "PORT", default_port)?;

        let default_bind = if is_prod {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let bind_addr = match non_empty("BIND_ADDR") {
            Some(raw) => raw.parse::<IpAddr>().map_err(|e| {
                AppError::Config(format!("BIND_ADDR must be a valid IP address ({raw}): {e}"))
            })?,
            None => default_bind,
        };

        let host = match non_empty("HOST") {
            Some(h) => h,
            None if !is_prod || dummy_secret => "localhost".to_owned(),
            None => {
                return Err(AppError::Config(
                    "missing required environment variable HOST in production".to_owned(),
                ));
            }
        };

        let explicit_storage_path = non_empty("STORAGE_PATH").map(PathBuf::from);
        let storage_path = match explicit_storage_path.clone() {
            Some(path) => path,
            None if is_prod => {
                if rails_storage_dir_exists {
                    PathBuf::from("/rails/storage/uploads")
                } else {
                    PathBuf::from("storage/uploads")
                }
            }
            None => PathBuf::from("storage"),
        };

        let database_path = match non_empty("DATABASE_PATH") {
            Some(path) => PathBuf::from(path),
            None => match env {
                AppEnv::Production => {
                    if rails_storage_dir_exists {
                        PathBuf::from("/rails/storage/production.sqlite3")
                    } else if let Some(ref sp) = explicit_storage_path {
                        sp.parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("storage"))
                            .join("production.sqlite3")
                    } else {
                        PathBuf::from("storage/production.sqlite3")
                    }
                }
                AppEnv::Development => PathBuf::from("storage/development.sqlite3"),
                AppEnv::Test => PathBuf::from("storage/test.sqlite3"),
            },
        };

        let tmp_chunk_dir = non_empty("TMP_CHUNK_DIR")
            .map_or_else(|| PathBuf::from("tmp/chunked_uploads"), PathBuf::from);

        let default_origin = format!("http://localhost:{port}");
        let webauthn_origin_raw = require_in_prod("WEBAUTHN_ORIGIN", &default_origin)?;
        let webauthn_origin = Url::parse(&webauthn_origin_raw).map_err(|e| {
            AppError::Config(format!(
                "WEBAUTHN_ORIGIN must be a valid URL ({webauthn_origin_raw}): {e}"
            ))
        })?;
        let webauthn_rp_id = require_in_prod("WEBAUTHN_RP_ID", "localhost")?;

        let ar_encryption_primary_key =
            require_in_prod("ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY", DEV_AR_PRIMARY_KEY)?;
        let ar_encryption_deterministic_key = require_in_prod(
            "ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY",
            DEV_AR_DETERMINISTIC_KEY,
        )?;
        let ar_encryption_key_derivation_salt = require_in_prod(
            "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT",
            DEV_AR_DERIVATION_SALT,
        )?;

        let app_locale = match non_empty("APP_LOCALE").as_deref() {
            Some("pt-BR") => "pt-BR".to_owned(),
            _ => "en".to_owned(),
        };

        let force_ssl = match non_empty("FORCE_SSL").as_deref() {
            Some(val) => val == "true",
            None => is_prod,
        };

        let user_disk_quota_bytes = parse_optional_num(
            &non_empty,
            "USER_DISK_QUOTA_BYTES",
            DEFAULT_USER_DISK_QUOTA_BYTES,
        )?;
        let disk_quota_grace_bytes = parse_optional_num(
            &non_empty,
            "DISK_QUOTA_GRACE_BYTES",
            DEFAULT_DISK_QUOTA_GRACE_BYTES,
        )?;
        let max_upload_size_bytes = parse_optional_num(
            &non_empty,
            "MAX_UPLOAD_SIZE_BYTES",
            DEFAULT_MAX_UPLOAD_SIZE_BYTES,
        )?;
        let upload_chunk_size_bytes = parse_optional_num(
            &non_empty,
            "UPLOAD_CHUNK_SIZE_BYTES",
            DEFAULT_UPLOAD_CHUNK_SIZE_BYTES,
        )?;
        if upload_chunk_size_bytes == 0 {
            return Err(AppError::Config(
                "UPLOAD_CHUNK_SIZE_BYTES must be greater than 0".to_owned(),
            ));
        }

        let max_active_files_per_user = parse_optional_num(
            &non_empty,
            "MAX_ACTIVE_FILES_PER_USER",
            DEFAULT_MAX_ACTIVE_FILES_PER_USER,
        )?;
        let session_lifetime_hours = parse_optional_num(
            &non_empty,
            "SESSION_LIFETIME_HOURS",
            DEFAULT_SESSION_LIFETIME_HOURS,
        )?;
        let max_request_body =
            parse_optional_num(&non_empty, "MAX_REQUEST_BODY", DEFAULT_MAX_REQUEST_BODY)?;

        let smtp_address = non_empty("SMTP_ADDRESS").unwrap_or_else(|| "localhost".to_owned());
        let smtp_port = parse_optional_num(&non_empty, "SMTP_PORT", 587_u16)?;
        let smtp_username = non_empty("SMTP_USERNAME");
        let smtp_password = non_empty("SMTP_PASSWORD");

        let (
            default_multiplier,
            default_ban_secs,
            default_enable_banning,
            default_max_invalid_hash,
        ) = if is_prod {
            (1_u32, 3600_u64, true, 3_u32)
        } else {
            (10_u32, 60_u64, false, 10_u32)
        };

        let rate_limit_multiplier =
            parse_optional_num(&non_empty, "RATE_LIMIT_MULTIPLIER", default_multiplier)?;
        let ban_duration_secs =
            parse_optional_num(&non_empty, "BAN_DURATION_SECONDS", default_ban_secs)?;
        let enable_banning = match non_empty("ENABLE_BANNING").as_deref() {
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            Some(other) => {
                return Err(AppError::Config(format!(
                    "ENABLE_BANNING must be true or false (got {other})"
                )));
            }
            None => default_enable_banning,
        };
        let max_invalid_hash_attempts = parse_optional_num(
            &non_empty,
            "MAX_INVALID_HASH_ATTEMPTS",
            default_max_invalid_hash,
        )?;

        Ok(Self {
            env,
            secret_key_base,
            rails_master_key,
            setup_token,
            host,
            bind_addr,
            port,
            database_path,
            storage_path,
            tmp_chunk_dir,
            webauthn_origin,
            webauthn_rp_id,
            ar_encryption_primary_key,
            ar_encryption_deterministic_key,
            ar_encryption_key_derivation_salt,
            app_locale,
            force_ssl,
            user_disk_quota_bytes,
            disk_quota_grace_bytes,
            max_upload_size_bytes,
            upload_chunk_size_bytes,
            max_active_files_per_user,
            session_lifetime_hours,
            max_request_body,
            smtp_address,
            smtp_port,
            smtp_username,
            smtp_password,
            rate_limit_multiplier,
            ban_duration: Duration::from_secs(ban_duration_secs),
            enable_banning,
            max_invalid_hash_attempts,
        })
    }

    pub fn locale(&self) -> Locale {
        if self.app_locale == "pt-BR" {
            locale!("pt-BR")
        } else {
            locale!("en")
        }
    }

    /// Public base URL used for share links, invitations, and password reset emails.
    pub fn base_url(&self) -> String {
        let scheme = if self.force_ssl { "https" } else { "http" };
        if self.host.contains(':')
            || (self.force_ssl && self.port == 443)
            || (!self.force_ssl && self.port == 80)
            || self.env.is_production()
        {
            format!("{scheme}://{}", self.host)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }

    pub fn active_storage_service_name(&self) -> &'static str {
        if self.env.is_production() {
            "production"
        } else {
            "local"
        }
    }
}

fn parse_optional_num<T, F>(non_empty: &F, key: &str, default: T) -> AppResult<T>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
    F: Fn(&str) -> Option<String>,
{
    match non_empty(key) {
        Some(raw) => raw
            .parse::<T>()
            .map_err(|e| AppError::Config(format!("invalid numeric value for {key} ({raw}): {e}"))),
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn prod_vars() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("RAILS_ENV", "production"),
            (
                "SECRET_KEY_BASE",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            ("RAILS_MASTER_KEY", "masterkey123"),
            ("SETUP_TOKEN", "setup-secret"),
            ("HOST", "mega.akitando.io"),
            ("WEBAUTHN_ORIGIN", "https://mega.akitando.io"),
            ("WEBAUTHN_RP_ID", "mega.akitando.io"),
            (
                "ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY",
                "11111111111111111111111111111111",
            ),
            (
                "ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY",
                "22222222222222222222222222222222",
            ),
            (
                "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT",
                "33333333333333333333333333333333",
            ),
            ("STORAGE_PATH", "/rails/storage/uploads"),
            ("MAX_REQUEST_BODY", ""),
        ])
    }

    #[test]
    fn host_env_never_used_as_tcp_bind_ip() {
        let vars = prod_vars();
        let cfg =
            AppConfig::from_lookup_with_fs(|k| vars.get(k).map(|v| (*v).to_owned()), true).unwrap();

        assert_eq!(cfg.env, AppEnv::Production);
        assert_eq!(cfg.host, "mega.akitando.io");
        assert_eq!(cfg.bind_addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(cfg.port, 80);
        assert_eq!(
            cfg.database_path,
            PathBuf::from("/rails/storage/production.sqlite3")
        );
        assert_eq!(cfg.storage_path, PathBuf::from("/rails/storage/uploads"));
        assert_eq!(cfg.max_request_body, DEFAULT_MAX_REQUEST_BODY);
        assert!(cfg.force_ssl);
        assert_eq!(cfg.rate_limit_multiplier, 1);
        assert_eq!(cfg.ban_duration, Duration::from_secs(3600));
        assert!(cfg.enable_banning);
        assert_eq!(cfg.max_invalid_hash_attempts, 3);
        assert_eq!(cfg.base_url(), "https://mega.akitando.io");
    }

    #[test]
    fn production_local_storage_path_fallback_when_rails_dir_absent() {
        let mut vars = prod_vars();
        vars.insert("STORAGE_PATH", "/tmp/local_bench/uploads");
        let cfg = AppConfig::from_lookup_with_fs(|k| vars.get(k).map(|v| (*v).to_owned()), false)
            .unwrap();

        assert_eq!(
            cfg.database_path,
            PathBuf::from("/tmp/local_bench/production.sqlite3")
        );
        assert_eq!(cfg.storage_path, PathBuf::from("/tmp/local_bench/uploads"));
    }

    #[test]
    fn development_defaults_work_with_empty_env() {
        let cfg = AppConfig::from_lookup_with_fs(|_| None, false).unwrap();

        assert_eq!(cfg.env, AppEnv::Development);
        assert_eq!(cfg.bind_addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(cfg.port, 3000);
        assert_eq!(cfg.host, "localhost");
        assert_eq!(
            cfg.database_path,
            PathBuf::from("storage/development.sqlite3")
        );
        assert!(!cfg.force_ssl);
        assert_eq!(cfg.app_locale, "en");
        assert_eq!(cfg.rate_limit_multiplier, 10);
        assert_eq!(cfg.ban_duration, Duration::from_secs(60));
        assert!(!cfg.enable_banning);
        assert_eq!(cfg.max_invalid_hash_attempts, 10);
        assert_eq!(cfg.base_url(), "http://localhost:3000");
    }

    #[test]
    fn production_rejects_missing_secrets() {
        let vars = HashMap::from([("RAILS_ENV", "production")]);
        let err = AppConfig::from_lookup_with_fs(|k| vars.get(k).map(|v| (*v).to_owned()), true)
            .unwrap_err();
        assert!(err.to_string().contains("SECRET_KEY_BASE"));
    }

    #[test]
    fn locale_selection_supports_pt_br_and_falls_back_to_en() {
        let vars = HashMap::from([("APP_LOCALE", "pt-BR")]);
        let cfg = AppConfig::from_lookup_with_fs(|k| vars.get(k).map(|v| (*v).to_owned()), false)
            .unwrap();
        assert_eq!(cfg.app_locale, "pt-BR");
        assert_eq!(cfg.locale(), locale!("pt-BR"));

        let vars_invalid = HashMap::from([("APP_LOCALE", "fr")]);
        let cfg_fallback =
            AppConfig::from_lookup_with_fs(|k| vars_invalid.get(k).map(|v| (*v).to_owned()), false)
                .unwrap();
        assert_eq!(cfg_fallback.app_locale, "en");
        assert_eq!(cfg_fallback.locale(), locale!("en"));
    }

    fn load(pairs: &[(&str, &str)], rails_dir: bool) -> AppResult<AppConfig> {
        let vars: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        AppConfig::from_lookup_with_fs(|k| vars.get(k).cloned(), rails_dir)
    }

    fn err_of(pairs: &[(&str, &str)]) -> String {
        load(pairs, false).unwrap_err().to_string()
    }

    #[test]
    fn app_env_helpers() {
        assert!(AppEnv::Production.is_production());
        assert!(!AppEnv::Development.is_production());
        assert!(!AppEnv::Test.is_production());
        assert_eq!(AppEnv::Production.as_str(), "production");
        assert_eq!(AppEnv::Development.as_str(), "development");
        assert_eq!(AppEnv::Test.as_str(), "test");
    }

    #[test]
    fn from_env_and_from_lookup_agree_with_process_env() {
        let from_env = AppConfig::from_env();
        let from_lookup = AppConfig::from_lookup(|k| std::env::var(k).ok());
        match (from_env, from_lookup) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.env, b.env);
                assert_eq!(a.port, b.port);
                assert_eq!(a.storage_path, b.storage_path);
            }
            (Err(a), Err(b)) => assert_eq!(a.to_string(), b.to_string()),
            _ => panic!("from_env and from_lookup disagreed"),
        }
    }

    #[test]
    fn env_selection_prefers_app_env_and_rejects_unknown() {
        let cfg = load(&[("APP_ENV", "test"), ("RAILS_ENV", "production")], false).unwrap();
        assert_eq!(cfg.env, AppEnv::Test);
        assert_eq!(cfg.database_path, PathBuf::from("storage/test.sqlite3"));
        assert_eq!(cfg.active_storage_service_name(), "local");

        let cfg = load(&[("RAILS_ENV", "development")], false).unwrap();
        assert_eq!(cfg.env, AppEnv::Development);

        let cfg = load(&[("APP_ENV", "   "), ("RAILS_ENV", "test")], false).unwrap();
        assert_eq!(cfg.env, AppEnv::Test);

        assert!(
            err_of(&[("APP_ENV", "staging")])
                .contains("unsupported APP_ENV/RAILS_ENV value: staging")
        );
    }

    #[test]
    fn bind_addr_override_and_validation() {
        let cfg = load(&[("BIND_ADDR", "::1")], false).unwrap();
        assert_eq!(cfg.bind_addr, "::1".parse::<IpAddr>().unwrap());

        let cfg = load(&[("BIND_ADDR", " 10.1.2.3 ")], false).unwrap();
        assert_eq!(cfg.bind_addr, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));

        let msg = err_of(&[("BIND_ADDR", "mega.example.com")]);
        assert!(msg.contains("BIND_ADDR must be a valid IP address"));
        assert!(msg.contains("mega.example.com"));
    }

    #[test]
    fn port_override_and_invalid_numbers() {
        let cfg = load(&[("PORT", "8080")], false).unwrap();
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.base_url(), "http://localhost:8080");
        assert_eq!(cfg.webauthn_origin.as_str(), "http://localhost:8080/");

        let msg = err_of(&[("PORT", "abc")]);
        assert!(msg.contains("invalid numeric value for PORT (abc)"));
        assert!(err_of(&[("PORT", "70000")]).contains("PORT"));
        assert!(err_of(&[("USER_DISK_QUOTA_BYTES", "-1")]).contains("USER_DISK_QUOTA_BYTES"));
    }

    #[test]
    fn production_requires_host_and_each_secret() {
        let mut vars = prod_vars();
        for key in [
            "HOST",
            "WEBAUTHN_ORIGIN",
            "WEBAUTHN_RP_ID",
            "ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY",
            "ACTIVE_RECORD_ENCRYPTION_DETERMINISTIC_KEY",
            "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT",
        ] {
            let removed = vars.remove(key).unwrap();
            let err =
                AppConfig::from_lookup_with_fs(|k| vars.get(k).map(|v| (*v).to_owned()), true)
                    .unwrap_err()
                    .to_string();
            assert!(err.contains(key), "expected error naming {key}, got {err}");
            vars.insert(key, removed);
        }
    }

    #[test]
    fn secret_key_base_dummy_relaxes_production_requirements() {
        let cfg = load(
            &[("RAILS_ENV", "production"), ("SECRET_KEY_BASE_DUMMY", "1")],
            false,
        )
        .unwrap();
        assert_eq!(cfg.env, AppEnv::Production);
        assert_eq!(cfg.host, "localhost");
        assert!(cfg.secret_key_base.starts_with("dev-only"));
        assert_eq!(cfg.webauthn_rp_id, "localhost");
        assert_eq!(cfg.ar_encryption_primary_key, DEV_AR_PRIMARY_KEY);
        assert_eq!(cfg.active_storage_service_name(), "production");

        let cfg = load(
            &[("RAILS_ENV", "production"), ("SECRET_KEY_BASE_DUMMY", "0")],
            false,
        );
        assert!(cfg.is_err());
    }

    #[test]
    fn production_storage_and_database_derivation() {
        let base = [("RAILS_ENV", "production"), ("SECRET_KEY_BASE_DUMMY", "1")];

        let cfg = load(&base, true).unwrap();
        assert_eq!(cfg.storage_path, PathBuf::from("/rails/storage/uploads"));
        assert_eq!(
            cfg.database_path,
            PathBuf::from("/rails/storage/production.sqlite3")
        );

        let cfg = load(&base, false).unwrap();
        assert_eq!(cfg.storage_path, PathBuf::from("storage/uploads"));
        assert_eq!(
            cfg.database_path,
            PathBuf::from("storage/production.sqlite3")
        );

        let mut with_storage = base.to_vec();
        with_storage.push(("STORAGE_PATH", "uploads"));
        let cfg = load(&with_storage, false).unwrap();
        assert_eq!(cfg.storage_path, PathBuf::from("uploads"));
        assert_eq!(
            cfg.database_path,
            PathBuf::from("storage/production.sqlite3")
        );

        let mut with_db = base.to_vec();
        with_db.push(("DATABASE_PATH", "/data/app.db"));
        let cfg = load(&with_db, true).unwrap();
        assert_eq!(cfg.database_path, PathBuf::from("/data/app.db"));
    }

    #[test]
    fn non_production_storage_defaults_and_overrides() {
        let cfg = load(&[], false).unwrap();
        assert_eq!(cfg.storage_path, PathBuf::from("storage"));
        assert_eq!(cfg.tmp_chunk_dir, PathBuf::from("tmp/chunked_uploads"));

        let cfg = load(
            &[
                ("STORAGE_PATH", "/srv/files"),
                ("DATABASE_PATH", "/srv/db.sqlite3"),
                ("TMP_CHUNK_DIR", "/srv/chunks"),
            ],
            true,
        )
        .unwrap();
        assert_eq!(cfg.storage_path, PathBuf::from("/srv/files"));
        assert_eq!(cfg.database_path, PathBuf::from("/srv/db.sqlite3"));
        assert_eq!(cfg.tmp_chunk_dir, PathBuf::from("/srv/chunks"));
    }

    #[test]
    fn webauthn_origin_must_be_valid_url() {
        let msg = err_of(&[("WEBAUTHN_ORIGIN", "not a url")]);
        assert!(msg.contains("WEBAUTHN_ORIGIN must be a valid URL"));
    }

    #[test]
    fn force_ssl_override_and_base_url_variants() {
        let cfg = load(&[("FORCE_SSL", "true")], false).unwrap();
        assert!(cfg.force_ssl);
        assert_eq!(cfg.base_url(), "https://localhost:3000");

        let cfg = load(&[("FORCE_SSL", "true"), ("PORT", "443")], false).unwrap();
        assert_eq!(cfg.base_url(), "https://localhost");

        let cfg = load(&[("PORT", "80")], false).unwrap();
        assert_eq!(cfg.base_url(), "http://localhost");

        let cfg = load(&[("HOST", "example.com:9000")], false).unwrap();
        assert_eq!(cfg.base_url(), "http://example.com:9000");

        let mut vars = prod_vars();
        vars.insert("FORCE_SSL", "false");
        let cfg =
            AppConfig::from_lookup_with_fs(|k| vars.get(k).map(|v| (*v).to_owned()), true).unwrap();
        assert!(!cfg.force_ssl);
        assert_eq!(cfg.base_url(), "http://mega.akitando.io");

        let cfg = load(&[("FORCE_SSL", "yes")], false).unwrap();
        assert!(!cfg.force_ssl);
    }

    #[test]
    fn numeric_limits_use_defaults_and_overrides() {
        let cfg = load(&[], false).unwrap();
        assert_eq!(cfg.user_disk_quota_bytes, DEFAULT_USER_DISK_QUOTA_BYTES);
        assert_eq!(cfg.disk_quota_grace_bytes, DEFAULT_DISK_QUOTA_GRACE_BYTES);
        assert_eq!(cfg.max_upload_size_bytes, DEFAULT_MAX_UPLOAD_SIZE_BYTES);
        assert_eq!(cfg.upload_chunk_size_bytes, DEFAULT_UPLOAD_CHUNK_SIZE_BYTES);
        assert_eq!(
            cfg.max_active_files_per_user,
            DEFAULT_MAX_ACTIVE_FILES_PER_USER
        );
        assert_eq!(cfg.session_lifetime_hours, DEFAULT_SESSION_LIFETIME_HOURS);
        assert_eq!(cfg.smtp_address, "localhost");
        assert_eq!(cfg.smtp_port, 587);
        assert!(cfg.smtp_username.is_none() && cfg.smtp_password.is_none());

        let cfg = load(
            &[
                ("USER_DISK_QUOTA_BYTES", "10"),
                ("DISK_QUOTA_GRACE_BYTES", "2"),
                ("MAX_UPLOAD_SIZE_BYTES", "5"),
                ("UPLOAD_CHUNK_SIZE_BYTES", "3"),
                ("MAX_ACTIVE_FILES_PER_USER", "7"),
                ("SESSION_LIFETIME_HOURS", "12"),
                ("MAX_REQUEST_BODY", "999"),
                ("SMTP_ADDRESS", "smtp.example.com"),
                ("SMTP_PORT", "465"),
                ("SMTP_USERNAME", "mailer"),
                ("SMTP_PASSWORD", "pw"),
                ("RATE_LIMIT_MULTIPLIER", "4"),
                ("BAN_DURATION_SECONDS", "30"),
                ("MAX_INVALID_HASH_ATTEMPTS", "2"),
                ("RAILS_MASTER_KEY", "mk"),
                ("SETUP_TOKEN", "tok"),
            ],
            false,
        )
        .unwrap();
        assert_eq!(cfg.user_disk_quota_bytes, 10);
        assert_eq!(cfg.disk_quota_grace_bytes, 2);
        assert_eq!(cfg.max_upload_size_bytes, 5);
        assert_eq!(cfg.upload_chunk_size_bytes, 3);
        assert_eq!(cfg.max_active_files_per_user, 7);
        assert_eq!(cfg.session_lifetime_hours, 12);
        assert_eq!(cfg.max_request_body, 999);
        assert_eq!(cfg.smtp_address, "smtp.example.com");
        assert_eq!(cfg.smtp_port, 465);
        assert_eq!(cfg.smtp_username.as_deref(), Some("mailer"));
        assert_eq!(cfg.smtp_password.as_deref(), Some("pw"));
        assert_eq!(cfg.rate_limit_multiplier, 4);
        assert_eq!(cfg.ban_duration, Duration::from_secs(30));
        assert_eq!(cfg.max_invalid_hash_attempts, 2);
        assert_eq!(cfg.rails_master_key.as_deref(), Some("mk"));
        assert_eq!(cfg.setup_token.as_deref(), Some("tok"));
    }

    #[test]
    fn zero_chunk_size_is_rejected() {
        assert!(
            err_of(&[("UPLOAD_CHUNK_SIZE_BYTES", "0")])
                .contains("UPLOAD_CHUNK_SIZE_BYTES must be greater than 0")
        );
    }

    #[test]
    fn enable_banning_parsing() {
        for (raw, expected) in [("true", true), ("1", true), ("false", false), ("0", false)] {
            let cfg = load(&[("ENABLE_BANNING", raw)], false).unwrap();
            assert_eq!(cfg.enable_banning, expected, "ENABLE_BANNING={raw}");
        }
        let cfg = load(
            &[
                ("RAILS_ENV", "production"),
                ("SECRET_KEY_BASE_DUMMY", "1"),
                ("ENABLE_BANNING", "false"),
            ],
            false,
        )
        .unwrap();
        assert!(!cfg.enable_banning);
        assert!(
            err_of(&[("ENABLE_BANNING", "maybe")])
                .contains("ENABLE_BANNING must be true or false (got maybe)")
        );
    }
}
