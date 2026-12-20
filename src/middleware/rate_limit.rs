use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use moka::sync::Cache;
use sha2::{Digest, Sha256};
use topcoat::{
    context::{Cx, context, try_context},
    router::{
        Body, Layer, LayerFuture, Method, Next, Path, StatusCode, body_limit,
        header::{CONTENT_TYPE, HeaderValue},
        request::{content_type, method, uri},
        response::Response,
        to_bytes,
    },
};

use crate::{
    AppState,
    db::{bans, timestamp::SqliteTimestamp, users::normalize_email},
    middleware::{
        host_and_ssl::request_meta,
        session_csrf::{VerifiedMethodOverride, is_urlencoded_content_type, parse_method_override},
    },
};

const BAN_CACHE_TTL: Duration = Duration::from_secs(60);
const LOGIN_FORM_PEEK_LIMIT: usize = 64 * 1024;
const MAX_EMAIL_KEY_BYTES: usize = 254;
const MAX_COUNTER_BUCKETS: usize = 32_768;

/// Trusted reverse-proxy CIDRs passed to Topcoat's built-in `TrustedProxies`
/// (loopback/RFC1918/ULA + Cloudflare's 15 IPv4 and 7 IPv6 edge ranges).
pub const TRUSTED_PROXY_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

fn login_email_bucket_key(email: &str) -> String {
    if email.len() <= MAX_EMAIL_KEY_BYTES {
        format!("rack:logins/email:{email}")
    } else {
        let digest = Sha256::digest(email.as_bytes());
        let mut key = String::with_capacity("rack:logins/email:sha256:".len() + 64);
        key.push_str("rack:logins/email:sha256:");
        for byte in digest {
            let _ = write!(key, "{byte:02x}");
        }
        key
    }
}

#[derive(Debug, Clone)]
struct WindowEntry {
    count: u32,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct CounterStore {
    buckets: HashMap<String, WindowEntry>,
    ops_since_prune: usize,
}

impl CounterStore {
    fn check_and_increment(
        &mut self,
        key: &str,
        limit: u32,
        period: Duration,
        now: Instant,
    ) -> bool {
        if limit == 0 {
            return false;
        }

        self.ops_since_prune += 1;
        if self.ops_since_prune >= 512 || self.buckets.len() >= MAX_COUNTER_BUCKETS {
            self.ops_since_prune = 0;
            self.buckets.retain(|_, entry| entry.expires_at > now);
        }

        if let Some(entry) = self.buckets.get_mut(key)
            && entry.expires_at > now
        {
            if entry.count >= limit {
                return false;
            }
            entry.count += 1;
            return true;
        }

        if self.buckets.len() >= MAX_COUNTER_BUCKETS {
            self.evict_oldest_entries();
        }

        self.buckets.insert(
            key.to_owned(),
            WindowEntry {
                count: 1,
                expires_at: now + period,
            },
        );
        true
    }

    fn evict_oldest_entries(&mut self) {
        let target_evict = (self.buckets.len() / 8).max(1);
        let mut expiries: Vec<Instant> = self.buckets.values().map(|e| e.expires_at).collect();
        let nth = target_evict
            .saturating_sub(1)
            .min(expiries.len().saturating_sub(1));
        let (_, &mut cutoff, _) = expiries.select_nth_unstable(nth);

        let mut remaining_to_drop = target_evict;
        self.buckets.retain(|_, entry| {
            if entry.expires_at < cutoff && remaining_to_drop > 0 {
                remaining_to_drop -= 1;
                false
            } else {
                true
            }
        });
        if remaining_to_drop > 0 {
            self.buckets.retain(|_, entry| {
                if entry.expires_at == cutoff && remaining_to_drop > 0 {
                    remaining_to_drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }
}

/// Shared `moka`-backed Ban cache + rate-limit buckets.
#[derive(Debug)]
pub struct RateLimitState {
    ban_cache: Cache<String, bool>,
    counters: Mutex<CounterStore>,
}

impl Default for RateLimitState {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimitState {
    pub fn new() -> Self {
        Self {
            ban_cache: Cache::builder()
                .max_capacity(4096)
                .time_to_live(BAN_CACHE_TTL)
                .build(),
            counters: Mutex::new(CounterStore::default()),
        }
    }

    pub fn invalidate_ban_cache(&self, ip_address: &str) {
        self.ban_cache.invalidate(ip_address.trim());
    }

    /// Records a ban that was just written to the database so subsequent requests block immediately.
    pub fn mark_ip_banned(&self, ip_address: &str) {
        self.ban_cache.insert(ip_address.trim().to_owned(), true);
    }

    pub fn clear_ban_cache(&self) {
        self.ban_cache.invalidate_all();
    }

    pub async fn is_ip_banned(&self, state: &AppState, ip_address: &str) -> bool {
        if !state.config.enable_banning {
            return false;
        }
        let ip = ip_address.trim();
        if ip.is_empty() {
            return false;
        }
        if let Some(cached) = self.ban_cache.get(ip) {
            return cached;
        }

        let banned = bans::is_ip_banned(state.db.pool(), ip, SqliteTimestamp::now())
            .await
            .unwrap_or(false);
        if self.ban_cache.get(ip) == Some(true) {
            return true;
        }
        self.ban_cache.insert(ip.to_owned(), banned);
        banned
    }

    pub fn check_bucket(&self, key: &str, limit: u32, period: Duration) -> bool {
        let mut store = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        store.check_and_increment(key, limit, period, Instant::now())
    }

    /// `InvalidHashAccessJob`: counts invalid `/d/:hash` hits per IP inside a fixed window and
    /// returns `true` (resetting the counter) once `max_attempts` is reached.
    pub fn record_invalid_hash_access(
        &self,
        ip: &str,
        max_attempts: u32,
        window: Duration,
    ) -> bool {
        let key = format!("invalid_hash:{}", ip.trim());
        let mut store = self.counters.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let count = match store.buckets.get_mut(&key) {
            Some(entry) if entry.expires_at > now => {
                entry.count = entry.count.saturating_add(1);
                entry.count
            }
            _ => {
                store.buckets.insert(
                    key.clone(),
                    WindowEntry {
                        count: 1,
                        expires_at: now + window,
                    },
                );
                1
            }
        };
        if count >= max_attempts.max(1) {
            store.buckets.remove(&key);
            return true;
        }
        false
    }

    /// `SessionsController#create`: 10 requests / 3 minutes per IP.
    pub fn check_sessions_create_limit(&self, ip: &str) -> bool {
        self.check_bucket(
            &format!("ctrl:sessions:ip:{ip}"),
            10,
            Duration::from_secs(180),
        )
    }

    /// `PasswordsController#create`: 10 requests / 3 minutes per IP.
    pub fn check_passwords_create_limit(&self, ip: &str) -> bool {
        self.check_bucket(
            &format!("ctrl:passwords:ip:{ip}"),
            10,
            Duration::from_secs(180),
        )
    }

    /// `TwoFactorSessionsController#create`: 5 requests / 1 minute per IP.
    pub fn check_two_factor_session_ip_limit(&self, ip: &str) -> bool {
        self.check_bucket(&format!("ctrl:2fa:ip:{ip}"), 5, Duration::from_secs(60))
    }

    /// `TwoFactorSessionsController#create`: 5 requests / 5 minutes per `pending_user_id` or `"missing:{ip}"`.
    pub fn check_two_factor_session_user_limit(
        &self,
        pending_user_id: Option<i64>,
        ip: &str,
    ) -> bool {
        let discriminator = match pending_user_id {
            Some(uid) => uid.to_string(),
            None => format!("missing:{ip}"),
        };
        self.check_bucket(
            &format!("ctrl:2fa:user:{discriminator}"),
            5,
            Duration::from_secs(300),
        )
    }
}

/// Layer 3:
/// Enforces IP Ban blocklist (`403 Forbidden`) and all 9 `Rack::Attack` throttles (`429 Too Many Requests`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RateLimitLayer;

impl Layer for RateLimitLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    fn handle<'a>(&'a self, cx: &'a Cx, mut body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            // Skip re-counting when `_method` override internally redispatches the same request.
            if try_context::<VerifiedMethodOverride>(cx).is_some() {
                return next.run(cx, body).await;
            }

            let state = context::<AppState>(cx);
            let client_ip = request_meta(cx).client_ip.clone();

            // 1. Blocklist banned IPs (`403 Forbidden`, `"Forbidden.\n"`)
            if state.rate_limiter.is_ip_banned(state, &client_ip).await {
                return Ok(plain_status_response(StatusCode::FORBIDDEN, "Forbidden.\n"));
            }

            let mult = state.config.rate_limit_multiplier;
            if mult == 0 {
                return next.run(cx, body).await;
            }

            let req_path = uri(cx).path().to_owned();
            let req_method = method(cx).clone();
            let one_min = Duration::from_secs(60);
            let five_min = Duration::from_secs(300);

            // Peek URL-encoded form body on `POST /session` (and `/two_factor_session`) to extract
            // `email_address` and detect `_method=delete` logouts without consuming `Body`!
            let mut login_email: Option<String> = None;
            let mut effective_method = req_method.clone();

            if req_method == Method::POST
                && (req_path == "/session" || req_path == "/two_factor_session")
                && is_urlencoded_content_type(content_type(cx))
            {
                let limit = body_limit(cx).min(LOGIN_FORM_PEEK_LIMIT);
                if let Ok(bytes) = to_bytes(body, limit).await {
                    for (k, v) in url::form_urlencoded::parse(&bytes) {
                        if k == "_method" {
                            effective_method = parse_method_override(&v).unwrap_or(Method::POST);
                        } else if k == "email_address" && req_path == "/session" {
                            let norm = normalize_email(&v);
                            login_email = (!norm.is_empty()).then_some(norm);
                        }
                    }
                    body = Body::from(bytes);
                } else {
                    body = Body::empty();
                }
            }

            let rl = &state.rate_limiter;

            // Throttle 1 & 2: `logins/ip` & `logins/email` (`POST /session`: 5 / 1m)
            if req_path == "/session" && effective_method == Method::POST {
                if !rl.check_bucket(
                    &format!("rack:logins/ip:{client_ip}"),
                    5_u32.saturating_mul(mult),
                    one_min,
                ) {
                    return Ok(throttled_response());
                }
                if let Some(ref email) = login_email
                    && !rl.check_bucket(
                        &login_email_bucket_key(email),
                        5_u32.saturating_mul(mult),
                        one_min,
                    )
                {
                    return Ok(throttled_response());
                }
            }

            // Throttle 3: `2fa/ip` (`POST /two_factor_session`: 5 / 1m)
            if req_path == "/two_factor_session"
                && effective_method == Method::POST
                && !rl.check_bucket(
                    &format!("rack:2fa/ip:{client_ip}"),
                    5_u32.saturating_mul(mult),
                    one_min,
                )
            {
                return Ok(throttled_response());
            }

            // Throttle 4: `webauthn/ip` (`POST /webauthn/session`: 5 / 1m)
            if req_path == "/webauthn/session"
                && effective_method == Method::POST
                && !rl.check_bucket(
                    &format!("rack:webauthn/ip:{client_ip}"),
                    5_u32.saturating_mul(mult),
                    one_min,
                )
            {
                return Ok(throttled_response());
            }

            // Throttle 5: `password_resets/ip` (`POST /passwords`: 5 / 1m)
            if req_path == "/passwords"
                && effective_method == Method::POST
                && !rl.check_bucket(
                    &format!("rack:password_resets/ip:{client_ip}"),
                    5_u32.saturating_mul(mult),
                    one_min,
                )
            {
                return Ok(throttled_response());
            }

            // Throttle 6: `downloads_get/ip` (`GET|HEAD /d/*`: 60 / 1m)
            if req_path.starts_with("/d/")
                && matches!(effective_method, Method::GET | Method::HEAD)
                && !rl.check_bucket(
                    &format!("rack:downloads_get/ip:{client_ip}"),
                    60_u32.saturating_mul(mult),
                    one_min,
                )
            {
                return Ok(throttled_response());
            }

            // Throttle 7: `downloads/ip` (`POST /d/*`: 30 / 1m)
            if req_path.starts_with("/d/")
                && effective_method == Method::POST
                && !rl.check_bucket(
                    &format!("rack:downloads/ip:{client_ip}"),
                    30_u32.saturating_mul(mult),
                    one_min,
                )
            {
                return Ok(throttled_response());
            }

            // Throttle 8: `registrations/ip` (`POST /register/*`: 5 / 1m)
            if req_path.starts_with("/register/")
                && effective_method == Method::POST
                && !rl.check_bucket(
                    &format!("rack:registrations/ip:{client_ip}"),
                    5_u32.saturating_mul(mult),
                    one_min,
                )
            {
                return Ok(throttled_response());
            }

            // Throttle 9: `requests/ip` (300 / 5m, skipping static assets)
            let is_static_asset = req_path.starts_with("/assets")
                || req_path.starts_with("/_topcoat")
                || req_path.starts_with("/icon.");
            if !is_static_asset
                && !rl.check_bucket(
                    &format!("rack:requests/ip:{client_ip}"),
                    300_u32.saturating_mul(mult),
                    five_min,
                )
            {
                return Ok(throttled_response());
            }

            next.run(cx, body).await
        })
    }
}

fn throttled_response() -> Response {
    plain_status_response(
        StatusCode::TOO_MANY_REQUESTS,
        "Rate limit exceeded. Try again later.\n",
    )
}

fn plain_status_response(status: StatusCode, msg: &'static str) -> Response {
    let mut resp = Response::new(Body::from(msg));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_oversized_email_keys_and_validates_trusted_proxy_cidrs() {
        let _ = topcoat::router::TrustedProxies::new().networks(TRUSTED_PROXY_CIDRS);

        let short_key = login_email_bucket_key("alice@example.com");
        assert_eq!(short_key, "rack:logins/email:alice@example.com");

        let oversized = "a".repeat(4096);
        let hashed_key = login_email_bucket_key(&oversized);
        assert!(hashed_key.starts_with("rack:logins/email:sha256:"));
        assert_eq!(hashed_key.len(), "rack:logins/email:sha256:".len() + 64);
    }

    #[test]
    fn counter_store_enforces_max_bucket_cap_with_oldest_window_eviction() {
        let mut store = CounterStore::default();
        let now = Instant::now();
        for i in 0..(MAX_COUNTER_BUCKETS + 500) {
            let key = format!("bucket:{i}");
            assert!(store.check_and_increment(&key, 5, Duration::from_secs(60), now));
            assert!(store.buckets.len() <= MAX_COUNTER_BUCKETS);
        }
    }
}
