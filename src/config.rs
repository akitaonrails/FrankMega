use std::{
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    time::Duration,
};

use serde::Deserialize;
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
const DEFAULT_ENCRYPTION_SALT: &str = "frank_mega:totp_fernet_v1";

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

/// Raw environment variables deserialized via `envy` (`serde`).
/// Empty or whitespace-only environment variables are stripped prior to deserialization
/// so blank `.env` placeholders fall back to typed defaults cleanly.
#[derive(Debug, Default, Deserialize)]
struct RawEnv {
    app_env: Option<String>,
    rails_env: Option<String>,
    secret_key_base: Option<String>,
    secret_key_base_dummy: Option<String>,
    setup_token: Option<String>,
    host: Option<String>,
    bind_addr: Option<IpAddr>,
    port: Option<u16>,
    database_path: Option<PathBuf>,
    storage_path: Option<PathBuf>,
    tmp_chunk_dir: Option<PathBuf>,
    webauthn_origin: Option<String>,
    webauthn_rp_id: Option<String>,
    encryption_primary_key: Option<String>,
    active_record_encryption_primary_key: Option<String>,
    encryption_key_derivation_salt: Option<String>,
    active_record_encryption_key_derivation_salt: Option<String>,
    app_locale: Option<String>,
    force_ssl: Option<String>,
    user_disk_quota_bytes: Option<u64>,
    disk_quota_grace_bytes: Option<u64>,
    max_upload_size_bytes: Option<u64>,
    upload_chunk_size_bytes: Option<u64>,
    max_active_files_per_user: Option<usize>,
    session_lifetime_hours: Option<u64>,
    max_request_body: Option<usize>,
    smtp_address: Option<String>,
    smtp_port: Option<u16>,
    smtp_username: Option<String>,
    smtp_password: Option<String>,
    rate_limit_multiplier: Option<u32>,
    ban_duration_seconds: Option<u64>,
    enable_banning: Option<String>,
    max_invalid_hash_attempts: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub env: AppEnv,
    pub secret_key_base: String,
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
        Self::from_iter_with_fs(std::env::vars(), Path::new("/rails/storage").exists())
    }

    pub fn from_pairs(pairs: &[(&str, &str)], rails_storage_dir_exists: bool) -> AppResult<Self> {
        Self::from_iter_with_fs(pairs.iter().copied(), rails_storage_dir_exists)
    }

    pub fn from_iter_with_fs<I, K, V>(vars: I, rails_storage_dir_exists: bool) -> AppResult<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let cleaned = vars.into_iter().filter_map(|(k, v)| {
            let trimmed = v.as_ref().trim();
            (!trimmed.is_empty()).then(|| (k.as_ref().to_owned(), trimmed.to_owned()))
        });
        let raw: RawEnv = envy::from_iter(cleaned).map_err(|e| AppError::Config(e.to_string()))?;

        let env = match raw.app_env.or(raw.rails_env).as_deref() {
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
        let allow_dev_fallbacks = !is_prod || raw.secret_key_base_dummy.as_deref() == Some("1");
        let require_in_prod =
            |val: Option<String>, key: &str, dev_default: &str| -> AppResult<String> {
                match val {
                    Some(v) => Ok(v),
                    None if allow_dev_fallbacks => Ok(dev_default.to_owned()),
                    None => Err(AppError::Config(format!(
                        "missing required environment variable {key} in production"
                    ))),
                }
            };

        let secret_key_base =
            require_in_prod(raw.secret_key_base, "SECRET_KEY_BASE", DEV_SECRET_KEY_BASE)?;
        let port = raw.port.unwrap_or(if is_prod { 80 } else { 3000 });
        let bind_addr = raw.bind_addr.unwrap_or(if is_prod {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        });
        let host = require_in_prod(raw.host, "HOST", "localhost")?;

        let explicit_storage_path = raw.storage_path;
        let storage_path = match explicit_storage_path.clone() {
            Some(path) => path,
            None if is_prod && rails_storage_dir_exists => PathBuf::from("/rails/storage/uploads"),
            None if is_prod => PathBuf::from("storage/uploads"),
            None => PathBuf::from("storage"),
        };

        let database_path = raw.database_path.unwrap_or_else(|| match env {
            AppEnv::Production if rails_storage_dir_exists => {
                PathBuf::from("/rails/storage/production.sqlite3")
            }
            AppEnv::Production => explicit_storage_path
                .as_deref()
                .and_then(Path::parent)
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("storage"))
                .join("production.sqlite3"),
            AppEnv::Development => PathBuf::from("storage/development.sqlite3"),
            AppEnv::Test => PathBuf::from("storage/test.sqlite3"),
        });

        let tmp_chunk_dir = raw
            .tmp_chunk_dir
            .unwrap_or_else(|| PathBuf::from("tmp/chunked_uploads"));

        let default_origin = format!("http://localhost:{port}");
        let webauthn_origin_raw =
            require_in_prod(raw.webauthn_origin, "WEBAUTHN_ORIGIN", &default_origin)?;
        let webauthn_origin = Url::parse(&webauthn_origin_raw).map_err(|e| {
            AppError::Config(format!(
                "WEBAUTHN_ORIGIN must be a valid URL ({webauthn_origin_raw}): {e}"
            ))
        })?;
        let webauthn_rp_id = require_in_prod(raw.webauthn_rp_id, "WEBAUTHN_RP_ID", "localhost")?;

        let ar_encryption_primary_key = raw
            .encryption_primary_key
            .or(raw.active_record_encryption_primary_key)
            .unwrap_or_else(|| secret_key_base.clone());
        let ar_encryption_key_derivation_salt = raw
            .encryption_key_derivation_salt
            .or(raw.active_record_encryption_key_derivation_salt)
            .unwrap_or_else(|| DEFAULT_ENCRYPTION_SALT.to_owned());

        let app_locale = match raw.app_locale.as_deref() {
            Some("pt-BR") => "pt-BR".to_owned(),
            _ => "en".to_owned(),
        };
        let force_ssl = raw.force_ssl.as_deref().map_or(is_prod, |v| v == "true");

        let upload_chunk_size_bytes = raw
            .upload_chunk_size_bytes
            .unwrap_or(DEFAULT_UPLOAD_CHUNK_SIZE_BYTES);
        if upload_chunk_size_bytes == 0 {
            return Err(AppError::Config(
                "UPLOAD_CHUNK_SIZE_BYTES must be greater than 0".to_owned(),
            ));
        }

        let (default_multiplier, default_ban_secs, default_enable_banning, default_max_invalid) =
            if is_prod {
                (1_u32, 3600_u64, true, 3_u32)
            } else {
                (10_u32, 60_u64, false, 10_u32)
            };

        let enable_banning = match raw.enable_banning.as_deref() {
            Some("true" | "1") => true,
            Some("false" | "0") => false,
            Some(other) => {
                return Err(AppError::Config(format!(
                    "ENABLE_BANNING must be true or false (got {other})"
                )));
            }
            None => default_enable_banning,
        };

        Ok(Self {
            env,
            secret_key_base,
            setup_token: raw.setup_token,
            host,
            bind_addr,
            port,
            database_path,
            storage_path,
            tmp_chunk_dir,
            webauthn_origin,
            webauthn_rp_id,
            ar_encryption_primary_key,
            ar_encryption_key_derivation_salt,
            app_locale,
            force_ssl,
            user_disk_quota_bytes: raw
                .user_disk_quota_bytes
                .unwrap_or(DEFAULT_USER_DISK_QUOTA_BYTES),
            disk_quota_grace_bytes: raw
                .disk_quota_grace_bytes
                .unwrap_or(DEFAULT_DISK_QUOTA_GRACE_BYTES),
            max_upload_size_bytes: raw
                .max_upload_size_bytes
                .unwrap_or(DEFAULT_MAX_UPLOAD_SIZE_BYTES),
            upload_chunk_size_bytes,
            max_active_files_per_user: raw
                .max_active_files_per_user
                .unwrap_or(DEFAULT_MAX_ACTIVE_FILES_PER_USER),
            session_lifetime_hours: raw
                .session_lifetime_hours
                .unwrap_or(DEFAULT_SESSION_LIFETIME_HOURS),
            max_request_body: raw.max_request_body.unwrap_or(DEFAULT_MAX_REQUEST_BODY),
            smtp_address: raw.smtp_address.unwrap_or_else(|| "localhost".to_owned()),
            smtp_port: raw.smtp_port.unwrap_or(587),
            smtp_username: raw.smtp_username,
            smtp_password: raw.smtp_password,
            rate_limit_multiplier: raw.rate_limit_multiplier.unwrap_or(default_multiplier),
            ban_duration: Duration::from_secs(raw.ban_duration_seconds.unwrap_or(default_ban_secs)),
            enable_banning,
            max_invalid_hash_attempts: raw.max_invalid_hash_attempts.unwrap_or(default_max_invalid),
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
            ("SETUP_TOKEN", "setup-secret"),
            ("HOST", "mega.akitando.io"),
            ("WEBAUTHN_ORIGIN", "https://mega.akitando.io"),
            ("WEBAUTHN_RP_ID", "mega.akitando.io"),
            (
                "ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY",
                "11111111111111111111111111111111",
            ),
            (
                "ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT",
                "33333333333333333333333333333333",
            ),
            ("STORAGE_PATH", "/rails/storage/uploads"),
            ("MAX_REQUEST_BODY", ""),
        ])
    }

    fn load(pairs: &[(&str, &str)], rails_dir: bool) -> AppResult<AppConfig> {
        AppConfig::from_pairs(pairs, rails_dir)
    }

    fn err_of(pairs: &[(&str, &str)]) -> String {
        load(pairs, false).unwrap_err().to_string()
    }

    #[test]
    fn host_env_never_used_as_tcp_bind_ip() {
        let vars = prod_vars();
        let cfg = AppConfig::from_iter_with_fs(&vars, true).unwrap();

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
        let cfg = AppConfig::from_iter_with_fs(&vars, false).unwrap();

        assert_eq!(
            cfg.database_path,
            PathBuf::from("/tmp/local_bench/production.sqlite3")
        );
        assert_eq!(cfg.storage_path, PathBuf::from("/tmp/local_bench/uploads"));
    }

    #[test]
    fn development_defaults_work_with_empty_env() {
        let cfg = load(&[], false).unwrap();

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
    fn production_rejects_missing_secrets_and_derives_optional_encryption_keys() {
        let err = load(&[("RAILS_ENV", "production")], true).unwrap_err();
        assert!(err.to_string().contains("SECRET_KEY_BASE"));

        let mut vars = prod_vars();
        for key in ["HOST", "WEBAUTHN_ORIGIN", "WEBAUTHN_RP_ID"] {
            let removed = vars.remove(key).unwrap();
            let err = AppConfig::from_iter_with_fs(&vars, true)
                .unwrap_err()
                .to_string();
            assert!(err.contains(key), "expected error naming {key}, got {err}");
            vars.insert(key, removed);
        }

        // Encryption keys fall back to SECRET_KEY_BASE when omitted in production.
        vars.remove("ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY");
        vars.remove("ACTIVE_RECORD_ENCRYPTION_KEY_DERIVATION_SALT");
        let cfg = AppConfig::from_iter_with_fs(&vars, true).unwrap();
        assert_eq!(cfg.ar_encryption_primary_key, cfg.secret_key_base);
        assert_eq!(
            cfg.ar_encryption_key_derivation_salt,
            DEFAULT_ENCRYPTION_SALT
        );
    }

    #[test]
    fn locale_selection_supports_pt_br_and_falls_back_to_en() {
        let cfg = load(&[("APP_LOCALE", "pt-BR")], false).unwrap();
        assert_eq!(cfg.app_locale, "pt-BR");
        assert_eq!(cfg.locale(), locale!("pt-BR"));

        let cfg_fallback = load(&[("APP_LOCALE", "fr")], false).unwrap();
        assert_eq!(cfg_fallback.app_locale, "en");
        assert_eq!(cfg_fallback.locale(), locale!("en"));
    }

    #[test]
    fn env_selection_prefers_app_env_and_rejects_unknown() {
        let cfg = load(&[("APP_ENV", "test"), ("RAILS_ENV", "production")], false).unwrap();
        assert_eq!(cfg.env, AppEnv::Test);
        assert_eq!(cfg.database_path, PathBuf::from("storage/test.sqlite3"));

        let cfg = load(&[("APP_ENV", "   "), ("RAILS_ENV", "test")], false).unwrap();
        assert_eq!(cfg.env, AppEnv::Test);

        assert!(
            err_of(&[("APP_ENV", "staging")])
                .contains("unsupported APP_ENV/RAILS_ENV value: staging")
        );
    }

    #[test]
    fn bind_addr_and_numeric_validation_via_envy() {
        let cfg = load(&[("BIND_ADDR", "::1")], false).unwrap();
        assert_eq!(cfg.bind_addr, "::1".parse::<IpAddr>().unwrap());

        let cfg = load(&[("BIND_ADDR", " 10.1.2.3 ")], false).unwrap();
        assert_eq!(cfg.bind_addr, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));

        let msg = err_of(&[("BIND_ADDR", "mega.example.com")]);
        assert!(msg.contains("IP address"), "got: {msg}");

        let cfg = load(&[("PORT", "8080")], false).unwrap();
        assert_eq!(cfg.port, 8080);
        assert_eq!(cfg.base_url(), "http://localhost:8080");
        assert_eq!(cfg.webauthn_origin.as_str(), "http://localhost:8080/");

        assert!(
            err_of(&[("PORT", "abc")])
                .to_ascii_uppercase()
                .contains("PORT")
        );
        assert!(
            err_of(&[("PORT", "70000")])
                .to_ascii_uppercase()
                .contains("PORT")
        );
        assert!(
            err_of(&[("USER_DISK_QUOTA_BYTES", "-1")])
                .to_ascii_uppercase()
                .contains("USER_DISK_QUOTA_BYTES")
        );
        assert!(
            err_of(&[("UPLOAD_CHUNK_SIZE_BYTES", "0")])
                .contains("UPLOAD_CHUNK_SIZE_BYTES must be greater than 0")
        );
    }

    #[test]
    fn secret_key_base_dummy_and_storage_derivation() {
        let base = [("RAILS_ENV", "production"), ("SECRET_KEY_BASE_DUMMY", "1")];

        let cfg = load(&base, true).unwrap();
        assert_eq!(cfg.env, AppEnv::Production);
        assert_eq!(cfg.host, "localhost");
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

        assert!(
            load(
                &[("RAILS_ENV", "production"), ("SECRET_KEY_BASE_DUMMY", "0")],
                false
            )
            .is_err()
        );
    }

    #[test]
    fn force_ssl_banning_and_numeric_overrides() {
        let cfg = load(
            &[
                ("FORCE_SSL", "true"),
                ("PORT", "443"),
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
                ("ENABLE_BANNING", "1"),
                ("MAX_INVALID_HASH_ATTEMPTS", "2"),
                ("SETUP_TOKEN", "tok"),
            ],
            false,
        )
        .unwrap();
        assert!(cfg.force_ssl);
        assert_eq!(cfg.base_url(), "https://localhost");
        assert_eq!(cfg.user_disk_quota_bytes, 10);
        assert_eq!(cfg.max_request_body, 999);
        assert_eq!(cfg.smtp_address, "smtp.example.com");
        assert_eq!(cfg.smtp_port, 465);
        assert!(cfg.enable_banning);
        assert_eq!(cfg.setup_token.as_deref(), Some("tok"));

        assert!(
            err_of(&[("ENABLE_BANNING", "maybe")])
                .contains("ENABLE_BANNING must be true or false (got maybe)")
        );
    }
}
