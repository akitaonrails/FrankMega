use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use frank_mega::{
    AppState, build_router,
    config::{AppConfig, AppEnv},
    crypto::{passwords::password_salt_tail_10, totp::generate_totp_code_at},
    db::{
        bans, invitations, sessions, shared_files, timestamp::SqliteTimestamp, users,
        webauthn_credentials,
    },
    services::notifications::NotificationEvent,
};
use jiff::Timestamp;
use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;
use topcoat::router::{
    Body, HeaderMap, Method, RemoteAddr, Router, StatusCode, request::Request, response::Response,
    to_bytes,
};
use url::Url;

struct TestHarness {
    _dir: TempDir,
    state: AppState,
    router: Router,
}

impl TestHarness {
    async fn new_with<F>(configure: F) -> Self
    where
        F: FnOnce(&mut AppConfig),
    {
        let dir = TempDir::new().expect("tempdir");
        let mut cfg = AppConfig::from_lookup_with_fs(|_| None, false).expect("default config");
        cfg.env = AppEnv::Test;
        cfg.host = "mega.akitando.io".to_owned();
        cfg.force_ssl = true;
        cfg.setup_token = Some("super-secret-setup-token".to_owned());
        cfg.database_path = dir.path().join("test.sqlite3");
        cfg.storage_path = dir.path().join("uploads");
        cfg.tmp_chunk_dir = dir.path().join("chunks");
        cfg.webauthn_rp_id = "mega.akitando.io".to_owned();
        cfg.webauthn_origin = Url::parse("https://mega.akitando.io").unwrap();
        cfg.smtp_address = "memory".to_owned();
        configure(&mut cfg);

        let state = AppState::from_config(cfg).await.expect("AppState");
        let router = build_router(state.clone());
        Self {
            _dir: dir,
            state,
            router,
        }
    }

    async fn new() -> Self {
        Self::new_with(|_| {}).await
    }

    fn client(&self, ip: &str) -> TestClient<'_> {
        TestClient {
            router: &self.router,
            host: self.state.config.host.clone(),
            client_ip: ip.to_owned(),
            remote_addr: None,
            user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_owned(),
            cookies: BTreeMap::new(),
            extra_headers: Vec::new(),
        }
    }
}

struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body_bytes: Vec<u8>,
}

impl TestResponse {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body_bytes).into_owned()
    }

    fn json(&self) -> JsonValue {
        serde_json::from_slice(&self.body_bytes).expect("valid JSON response")
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    fn location(&self) -> Option<&str> {
        self.header("location")
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }
}

struct TestClient<'a> {
    router: &'a Router,
    host: String,
    client_ip: String,
    remote_addr: Option<SocketAddr>,
    user_agent: String,
    cookies: BTreeMap<String, String>,
    extra_headers: Vec<(String, String)>,
}

impl<'a> TestClient<'a> {
    fn with_host(mut self, host: &str) -> Self {
        self.host = host.to_owned();
        self
    }

    fn with_user_agent(mut self, ua: &str) -> Self {
        self.user_agent = ua.to_owned();
        self
    }

    fn with_remote_addr(mut self, addr: &str) -> Self {
        self.remote_addr = Some(addr.parse().expect("valid SocketAddr"));
        self
    }

    fn set_cookie(&mut self, name: &str, value: &str) {
        self.cookies.insert(name.to_owned(), value.to_owned());
    }

    async fn send(
        &mut self,
        method: Method,
        uri: &str,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> TestResponse {
        let mut builder = Request::builder().method(method).uri(uri);
        if !self.host.is_empty() {
            builder = builder.header("host", &self.host);
        }
        if !self.user_agent.is_empty() {
            builder = builder.header("user-agent", &self.user_agent);
        }
        if !self.client_ip.is_empty() {
            builder = builder.header("x-forwarded-for", &self.client_ip);
        }
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        if !self.cookies.is_empty() {
            let cookie_hdr = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            builder = builder.header("cookie", cookie_hdr);
        }
        for (k, v) in &self.extra_headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        if let Some(addr) = self.remote_addr {
            builder = builder.extension(RemoteAddr(addr));
        }

        let req = builder.body(body.into()).expect("build request");
        let resp: Response = self.router.handle(req).await;
        self.absorb_cookies(&resp);

        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 10 * 1024 * 1024)
            .await
            .expect("read body")
            .to_vec();

        TestResponse {
            status,
            headers,
            body_bytes: bytes,
        }
    }

    fn absorb_cookies(&mut self, resp: &Response) {
        for val in resp.headers().get_all("set-cookie") {
            let Ok(raw) = val.to_str() else { continue };
            let mut segments = raw.split(';');
            let Some(nv) = segments.next() else { continue };
            let Some((name, value)) = nv.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            let is_removal = value.is_empty()
                || segments.any(|seg| {
                    let s = seg.trim().to_ascii_lowercase();
                    s.starts_with("max-age=0") || s.contains("1970")
                });
            if is_removal {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    async fn get(&mut self, uri: &str) -> TestResponse {
        self.send(Method::GET, uri, None, &[], Body::empty()).await
    }

    async fn post_form(&mut self, uri: &str, pairs: &[(&str, &str)]) -> TestResponse {
        let encoded = encode_form(pairs);
        self.send(
            Method::POST,
            uri,
            Some("application/x-www-form-urlencoded"),
            &[],
            encoded,
        )
        .await
    }

    async fn post_json(
        &mut self,
        uri: &str,
        csrf_token: &str,
        payload: &JsonValue,
    ) -> TestResponse {
        let body = serde_json::to_vec(payload).unwrap();
        self.send(
            Method::POST,
            uri,
            Some("application/json"),
            &[("x-csrf-token", csrf_token)],
            body,
        )
        .await
    }

    async fn delete_with_csrf(&mut self, uri: &str, csrf_token: &str) -> TestResponse {
        self.send(
            Method::DELETE,
            uri,
            None,
            &[("x-csrf-token", csrf_token)],
            Body::empty(),
        )
        .await
    }

    async fn fetch_csrf_from(&mut self, get_uri: &str) -> String {
        let resp = self.get(get_uri).await;
        extract_meta_content(&resp.text(), "csrf-token").unwrap_or_else(|| {
            panic!(
                "missing csrf-token meta on {get_uri} (status {})",
                resp.status
            )
        })
    }
}

fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

fn extract_meta_content(html: &str, meta_name: &str) -> Option<String> {
    let marker = format!("name=\"{meta_name}\" content=\"");
    let idx = html.find(&marker)?;
    let rest = &html[idx + marker.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

// ============================================================================
// 1. Health Fast-Path, Security Headers, Strict Nonce CSP, AssumeSSL, Host & Browser Gate
// ============================================================================

#[tokio::test]
async fn health_up_bypasses_host_browser_ban_and_ssl_checks() {
    let harness = TestHarness::new_with(|cfg| {
        cfg.env = AppEnv::Production;
        cfg.host = "mega.akitando.io".to_owned();
    })
    .await;

    bans::ban_ip(
        harness.state.db.pool(),
        "203.0.113.99",
        Some("banned"),
        Duration::from_secs(3600),
        SqliteTimestamp::now(),
    )
    .await
    .unwrap();

    // Unknown Host, IE 11 User-Agent, and banned IP still get 200 OK on GET /up and HEAD /up!
    let mut client = harness
        .client("203.0.113.99")
        .with_host("evil.invalid")
        .with_user_agent("Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko");

    let get_up = client.get("/up").await;
    assert_eq!(get_up.status, StatusCode::OK);
    assert!(get_up.text().contains("background-color: green"));

    let head_up = client
        .send(Method::HEAD, "/up", None, &[], Body::empty())
        .await;
    assert_eq!(head_up.status, StatusCode::OK);
    assert!(head_up.body_bytes.is_empty());
}

#[tokio::test]
async fn security_headers_strict_csp_nonce_no_unsafe_eval_and_static_icons() {
    let harness = TestHarness::new().await;
    let mut client = harness.client("198.51.100.10");

    let r1 = client.get("/setup").await;
    assert_eq!(r1.status, StatusCode::OK);
    assert_eq!(r1.header("x-frame-options"), Some("DENY"));
    assert_eq!(r1.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(r1.header("x-download-options"), Some("noopen"));
    assert_eq!(r1.header("x-permitted-cross-domain-policies"), Some("none"));
    assert_eq!(
        r1.header("referrer-policy"),
        Some("strict-origin-when-cross-origin")
    );
    assert_eq!(
        r1.header("strict-transport-security"),
        Some("max-age=31556952; includeSubDomains")
    );

    let csp1 = r1.header("content-security-policy").expect("CSP header");
    assert!(
        !csp1.contains("unsafe-eval"),
        "CSP MUST NEVER contain unsafe-eval: {csp1}"
    );
    assert!(csp1.contains("default-src 'self'"));
    assert!(csp1.contains("object-src 'none'"));
    assert!(csp1.contains("frame-ancestors 'none'"));

    let html1 = r1.text();
    let nonce1 = extract_meta_content(&html1, "csp-nonce").expect("csp-nonce meta");
    assert!(
        csp1.contains(&format!("script-src 'self' 'nonce-{nonce1}'")),
        "CSP script-src must match per-request nonce: {csp1}"
    );
    assert!(
        html1.contains(&format!("<script nonce=\"{nonce1}\">")),
        "inline dark-mode FOUC script must carry matching nonce"
    );
    assert!(
        html1.contains(&format!("nonce=\"{nonce1}\"></script>")),
        "module script tag must carry matching nonce"
    );

    // Next request must generate a distinct cryptographic nonce
    let r2 = client.get("/setup").await;
    let nonce2 = extract_meta_content(&r2.text(), "csp-nonce").expect("csp-nonce meta 2");
    assert_ne!(nonce1, nonce2);

    // Static icons `/icon.png` and `/icon.svg` serve with 1-year public Cache-Control
    let png = client.get("/icon.png").await;
    assert_eq!(png.status, StatusCode::OK);
    assert_eq!(png.header("content-type"), Some("image/png"));
    assert_eq!(
        png.header("cache-control"),
        Some("public, max-age=31556952")
    );
    assert!(png.body_bytes.starts_with(b"\x89PNG"));

    let svg = client.get("/icon.svg").await;
    assert_eq!(svg.status, StatusCode::OK);
    assert_eq!(svg.header("content-type"), Some("image/svg+xml"));
    assert!(svg.text().contains("<svg"));

    // Bundled Topcoat assets (`/_topcoat/assets/app-*.js` & `tailwind-*.css`) resolve and serve 200 OK
    if let Some(js_idx) = html1.find("/_topcoat/assets/") {
        let rest = &html1[js_idx..];
        let asset_url = &rest[..rest.find('"').unwrap()];
        let asset_resp = client.get(asset_url).await;
        assert_eq!(
            asset_resp.status,
            StatusCode::OK,
            "bundled asset {asset_url} should serve 200 OK"
        );
        assert!(!asset_resp.body_bytes.is_empty());
    }
}

#[tokio::test]
async fn assume_ssl_force_ssl_true_vs_false_and_host_authorization() {
    // 1. FORCE_SSL=true in production behind http://web:80 (no X-Forwarded-Proto needed):
    //    NEVER redirects to https://, sets HSTS, marks cookies `Secure`, and trusts `Origin: https://mega.akitando.io`!
    let prod_ssl = TestHarness::new_with(|cfg| {
        cfg.env = AppEnv::Production;
        cfg.host = "mega.akitando.io".to_owned();
        cfg.force_ssl = true;
    })
    .await;

    let mut client = prod_ssl.client("198.51.100.11");
    let resp = client.get("/setup").await;
    assert_eq!(resp.status, StatusCode::OK, "AssumeSSL must not redirect");
    assert_eq!(
        resp.header("strict-transport-security"),
        Some("max-age=31556952; includeSubDomains")
    );
    let set_cookies = resp.set_cookies();
    assert!(
        set_cookies
            .iter()
            .any(|c| c.starts_with("_frank_mega_session=")
                && c.to_ascii_lowercase().contains("secure")),
        "FORCE_SSL=true must mark _frank_mega_session Secure: {set_cookies:?}"
    );

    // Host header with `:80` behind cloudflared + `Origin: https://mega.akitando.io` POST passes OriginPolicy & Host check!
    let csrf = extract_meta_content(&resp.text(), "csrf-token").unwrap();
    let post_behind_tunnel = client
        .send(
            Method::POST,
            "/setup",
            Some("application/x-www-form-urlencoded"),
            &[
                ("origin", "https://mega.akitando.io"),
                ("sec-fetch-site", "same-origin"),
            ],
            encode_form(&[
                ("authenticity_token", &csrf),
                ("setup_token", "wrong-token"),
            ]),
        )
        .await;
    assert_eq!(
        post_behind_tunnel.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "Origin: https://mega.akitando.io behind HTTP tunnel must reach setup handler, not 403!"
    );

    // Unknown Host in production -> 403 Forbidden (even localhost is rejected in production!)
    let mut bad_host = prod_ssl
        .client("198.51.100.12")
        .with_host("evil.example.com");
    assert_eq!(bad_host.get("/setup").await.status, StatusCode::FORBIDDEN);
    let mut localhost_in_prod = prod_ssl.client("198.51.100.13").with_host("localhost:3000");
    assert_eq!(
        localhost_in_prod.get("/setup").await.status,
        StatusCode::FORBIDDEN
    );

    // 2. FORCE_SSL=false: plain HTTP has no HSTS and non-Secure cookies; X-Forwarded-Proto: https upgrades to Secure + HSTS
    let non_ssl = TestHarness::new_with(|cfg| {
        cfg.force_ssl = false;
    })
    .await;

    let mut plain_client = non_ssl.client("198.51.100.14").with_host("localhost:3000");
    let plain_resp = plain_client.get("/setup").await;
    assert_eq!(plain_resp.status, StatusCode::OK);
    assert!(plain_resp.header("strict-transport-security").is_none());
    assert!(
        plain_resp
            .set_cookies()
            .iter()
            .all(|c| !c.to_ascii_lowercase().contains("; secure")),
        "FORCE_SSL=false plain HTTP must NOT mark cookies Secure"
    );

    let mut xfp_client = non_ssl.client("198.51.100.15");
    let xfp_resp = xfp_client
        .send(
            Method::GET,
            "/setup",
            None,
            &[("x-forwarded-proto", "https")],
            Body::empty(),
        )
        .await;
    assert_eq!(xfp_resp.status, StatusCode::OK);
    assert!(xfp_resp.header("strict-transport-security").is_some());
    assert!(
        xfp_resp
            .set_cookies()
            .iter()
            .any(|c| c.to_ascii_lowercase().contains("secure"))
    );
}

#[tokio::test]
async fn modern_browser_gate_returns_406_html_for_legacy_browsers_and_allows_modern_and_cli() {
    let harness = TestHarness::new().await;

    for legacy_ua in [
        "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/105.0.0.0",
    ] {
        let mut c = harness.client("198.51.100.20").with_user_agent(legacy_ua);
        let resp = c.get("/terms").await;
        assert_eq!(
            resp.status,
            StatusCode::NOT_ACCEPTABLE,
            "UA should be 406: {legacy_ua}"
        );
        assert!(resp.text().contains("Your browser is not supported"));
    }

    for allowed_ua in [
        "curl/8.7.1",
        "",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    ] {
        let mut c = harness.client("198.51.100.21").with_user_agent(allowed_ua);
        let resp = c.get("/terms").await;
        assert_eq!(
            resp.status,
            StatusCode::OK,
            "UA should be allowed: {allowed_ua}"
        );
    }
}

// ============================================================================
// 2. Trusted Proxy Client IP, IP Ban Blocklist (with Cache Invalidation) & Rack::Attack Throttles
// ============================================================================

#[tokio::test]
async fn cloudflare_trusted_proxy_ip_extraction_ban_cache_and_rack_attack_throttles() {
    let harness = TestHarness::new_with(|cfg| {
        cfg.enable_banning = true;
        cfg.rate_limit_multiplier = 1;
    })
    .await;
    users::create_first_admin(
        &harness.state.db,
        "admin@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    // 1. IP Ban returns 403 "Forbidden.\n" and cache invalidation unblocks immediately
    let banned_ip = "203.0.113.77";
    let ban_row = bans::ban_ip(
        harness.state.db.pool(),
        banned_ip,
        Some("invalid_hash_abuse"),
        Duration::from_secs(3600),
        SqliteTimestamp::now(),
    )
    .await
    .unwrap();

    // Coming through Cloudflare edge proxy `172.64.0.10` with X-Forwarded-For -> extracts 203.0.113.77
    let mut cf_client = harness
        .client("203.0.113.77, 172.64.0.10")
        .with_remote_addr("172.64.0.10:443");
    let ban_resp = cf_client.get("/session/new").await;
    assert_eq!(ban_resp.status, StatusCode::FORBIDDEN);
    assert_eq!(ban_resp.text(), "Forbidden.\n");

    // Unbanning in DB + invalidating cache immediately restores access
    sqlx::query("DELETE FROM bans WHERE id = ?")
        .bind(ban_row.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();
    harness.state.rate_limiter.invalidate_ban_cache(banned_ip);
    assert_eq!(cf_client.get("/session/new").await.status, StatusCode::OK);

    // Untrusted public peer IP spoofing X-Forwarded-For with a banned IP is NOT tricked (peer IP is used)
    bans::ban_ip(
        harness.state.db.pool(),
        "203.0.113.88",
        Some("spoof_target"),
        Duration::from_secs(3600),
        SqliteTimestamp::now(),
    )
    .await
    .unwrap();
    let mut direct_public = harness
        .client("203.0.113.88")
        .with_remote_addr("198.51.100.250:54321");
    assert_eq!(
        direct_public.get("/session/new").await.status,
        StatusCode::OK
    );

    // 2. Rack::Attack `logins/ip` (5 / 1m -> 6th is 429)
    let mut attacker = harness.client("198.51.100.50");
    let csrf = attacker.fetch_csrf_from("/session/new").await;
    for i in 1..=5 {
        let r = attacker
            .post_form(
                "/session",
                &[
                    ("authenticity_token", &csrf),
                    ("email_address", &format!("user{i}@example.com")),
                    ("password", "wrong-password-123"),
                ],
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::FOUND,
            "attempt {i} should reach controller"
        );
    }
    let sixth = attacker
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "user6@example.com"),
                ("password", "wrong-password-123"),
            ],
        )
        .await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(sixth.text(), "Rate limit exceeded. Try again later.\n");

    // 3. Rack::Attack `logins/email` (5 / 1m across DIFFERENT IPs targeting the SAME normalized email!)
    for i in 1..=5 {
        let mut distributed = harness.client(&format!("198.51.101.{i}"));
        let tok = distributed.fetch_csrf_from("/session/new").await;
        let r = distributed
            .post_form(
                "/session",
                &[
                    ("authenticity_token", &tok),
                    ("email_address", "  TARGET@Example.COM "),
                    ("password", "wrong-password-123"),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::FOUND);
    }
    let mut distributed_6 = harness.client("198.51.101.6");
    let tok_6 = distributed_6.fetch_csrf_from("/session/new").await;
    let r6 = distributed_6
        .post_form(
            "/session",
            &[
                ("authenticity_token", &tok_6),
                ("email_address", "target@example.com"),
                ("password", "wrong-password-123"),
            ],
        )
        .await;
    assert_eq!(
        r6.status,
        StatusCode::TOO_MANY_REQUESTS,
        "6th login attempt for same email across different IPs must hit logins/email 429!"
    );
}

// ============================================================================
// 3. CSRF Enforcement (422), `_method` Override Parity & Zero-Logout Rails Cutover Proof
// ============================================================================

#[tokio::test]
async fn csrf_rejects_missing_or_wrong_token_with_422_and_zero_logout_rails_cookie_cutover_works() {
    let harness = TestHarness::new().await;
    let user = users::create_first_admin(
        &harness.state.db,
        "cutover@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    // 1. Missing or invalid CSRF token on POST -> 422 Unprocessable Entity
    let mut client = harness.client("198.51.100.60");
    let _ = client.get("/session/new").await;

    let missing_csrf = client
        .post_form(
            "/session",
            &[
                ("email_address", "cutover@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(missing_csrf.status, StatusCode::UNPROCESSABLE_ENTITY);

    let wrong_csrf = client
        .post_form(
            "/session",
            &[
                ("authenticity_token", "forged-csrf-token"),
                ("email_address", "cutover@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(wrong_csrf.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 2. ZERO-LOGOUT CUTOVER PROOF:
    //    Insert an active `sessions` row directly into SQLite (as left by Rails 8.1) and mint
    //    a Rails golden-format signed `session_id` cookie without ever visiting `/session`!
    let rails_session = sessions::create(
        harness.state.db.pool(),
        user.id,
        Some("198.51.100.61"),
        Some("Mozilla/5.0"),
        720,
    )
    .await
    .unwrap();

    let rails_signed_cookie = harness.state.rails_verifier.sign_session_cookie(
        rails_session.id,
        Some(Timestamp::now() + jiff::SignedDuration::from_hours(720)),
    );

    let mut cutover_client = harness.client("198.51.100.61");
    cutover_client.set_cookie("session_id", &rails_signed_cookie);

    let profile_resp = cutover_client.get("/profile").await;
    assert_eq!(
        profile_resp.status,
        StatusCode::OK,
        "existing Rails signed session_id cookie must authenticate immediately without re-login!"
    );
    assert!(profile_resp.text().contains("cutover@example.com"));

    // 3. Banned user auto-revokes SQLite `sessions` row and clears `session_id` cookie!
    sqlx::query("UPDATE users SET banned = 1 WHERE id = ?")
        .bind(user.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();

    let revoked_resp = cutover_client.get("/profile").await;
    assert_eq!(revoked_resp.status, StatusCode::FOUND);
    assert_eq!(revoked_resp.location(), Some("/session/new"));
    assert!(
        !cutover_client.cookies.contains_key("session_id"),
        "banned user's session_id cookie must be cleared"
    );
    let remaining = sessions::list_for_user(harness.state.db.pool(), user.id)
        .await
        .unwrap();
    assert!(
        remaining.is_empty(),
        "sessions row must be deleted from SQLite"
    );

    // 4. Expired session row also auto-deletes from SQLite and clears `session_id` cookie!
    sqlx::query("UPDATE users SET banned = 0 WHERE id = ?")
        .bind(user.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();
    let expired_sess = sessions::create(harness.state.db.pool(), user.id, None, None, 1)
        .await
        .unwrap();
    let past_ts = SqliteTimestamp::now().add_seconds(-60).to_string();
    sqlx::query("UPDATE sessions SET expires_at = ? WHERE id = ?")
        .bind(past_ts)
        .bind(expired_sess.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();

    let expired_cookie = harness.state.rails_verifier.sign_session_cookie(
        expired_sess.id,
        Some(Timestamp::now() + jiff::SignedDuration::from_hours(1)),
    );
    cutover_client.set_cookie("session_id", &expired_cookie);
    let exp_resp = cutover_client.get("/profile").await;
    assert_eq!(exp_resp.status, StatusCode::FOUND);
    assert_eq!(exp_resp.location(), Some("/session/new"));
    assert!(!cutover_client.cookies.contains_key("session_id"));

    let row_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM sessions WHERE id = ?")
        .bind(expired_sess.id)
        .fetch_one(harness.state.db.pool())
        .await
        .unwrap();
    assert_eq!(
        row_count.0, 0,
        "expired session row must be deleted from SQLite"
    );
}

// ============================================================================
// 4. First-Run `/setup` Token Validation, Admin Creation & Post-Setup Lockout
// ============================================================================

#[tokio::test]
async fn setup_flow_enforces_setup_token_creates_first_admin_and_locks_out_afterwards() {
    // Unconfigured SETUP_TOKEN fails closed with warning banner and 422
    let no_token_harness = TestHarness::new_with(|cfg| {
        cfg.setup_token = None;
    })
    .await;
    let mut c0 = no_token_harness.client("198.51.100.70");
    let get0 = c0.get("/setup").await;
    assert_eq!(get0.status, StatusCode::OK);
    assert!(
        get0.text()
            .contains("Setup is disabled until SETUP_TOKEN is configured and supplied.")
    );
    let csrf0 = extract_meta_content(&get0.text(), "csrf-token").unwrap();
    let post0 = c0
        .post_form(
            "/setup",
            &[
                ("authenticity_token", &csrf0),
                ("setup_token", ""),
                ("user[email_address]", "admin@example.com"),
                ("user[password]", "correct-horse-battery-staple"),
                (
                    "user[password_confirmation]",
                    "correct-horse-battery-staple",
                ),
            ],
        )
        .await;
    assert_eq!(post0.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        post0
            .text()
            .contains("Setup is disabled until SETUP_TOKEN is configured and supplied.")
    );

    // Configured SETUP_TOKEN flow
    let harness = TestHarness::new().await;
    let mut client = harness.client("198.51.100.71");

    // Before setup, unauthenticated `GET /` redirects to `/setup`!
    let root_before = client.get("/").await;
    assert_eq!(root_before.status, StatusCode::FOUND);
    assert_eq!(root_before.location(), Some("/setup"));

    let csrf = client.fetch_csrf_from("/setup").await;

    // Wrong token -> 422
    let bad_tok = client
        .post_form(
            "/setup",
            &[
                ("authenticity_token", &csrf),
                ("setup_token", "wrong-token"),
                ("user[email_address]", "admin@example.com"),
                ("user[password]", "correct-horse-battery-staple"),
                (
                    "user[password_confirmation]",
                    "correct-horse-battery-staple",
                ),
            ],
        )
        .await;
    assert_eq!(bad_tok.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Valid token + valid password -> creates admin, starts session, redirects 302 -> `/`
    let ok = client
        .post_form(
            "/setup",
            &[
                ("authenticity_token", &csrf),
                ("setup_token", "super-secret-setup-token"),
                ("user[email_address]", "Admin@Example.com"),
                ("user[password]", "correct-horse-battery-staple"),
                (
                    "user[password_confirmation]",
                    "correct-horse-battery-staple",
                ),
            ],
        )
        .await;
    assert_eq!(ok.status, StatusCode::FOUND);
    assert_eq!(ok.location(), Some("/"));
    assert!(client.cookies.contains_key("session_id"));

    let home = client.get("/").await;
    assert_eq!(home.status, StatusCode::OK);
    assert!(home.text().contains("Welcome to FrankMega!"));
    assert!(home.text().contains("admin@example.com"));

    // Post-setup lockout:
    // - Authenticated user hitting `/setup` gets `404 "Not Found"`
    let authed_setup = client.get("/setup").await;
    assert_eq!(authed_setup.status, StatusCode::NOT_FOUND);
    assert_eq!(authed_setup.text(), "Not Found");

    // - Unauthenticated user hitting `/setup` gets `302 -> /session/new`
    let mut anon = harness.client("198.51.100.72");
    let anon_setup = anon.get("/setup").await;
    assert_eq!(anon_setup.status, StatusCode::FOUND);
    assert_eq!(anon_setup.location(), Some("/session/new"));
}

// ============================================================================
// 5. Login, Return-To, Logout (`303 See Other` & `_method=delete`), 2FA Lifecycle & Security
// ============================================================================

#[tokio::test]
async fn login_logout_303_and_full_totp_2fa_enrollment_login_replay_expiry_and_salt_invalidation() {
    let harness = TestHarness::new_with(|cfg| {
        // Elevate Rack::Attack multiplier here so we can also test controller-specific 2FA rate limits cleanly
        cfg.rate_limit_multiplier = 1;
    })
    .await;
    let user = users::create_first_admin(
        &harness.state.db,
        "alice@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    let mut client = harness.client("198.51.100.80");

    // Unauthenticated hit to `/profile` saves `return_to_after_authenticating` and redirects 302 -> `/session/new`
    let gate = client.get("/profile").await;
    assert_eq!(gate.status, StatusCode::FOUND);
    assert_eq!(gate.location(), Some("/session/new"));

    let csrf = client.fetch_csrf_from("/session/new").await;
    let login = client
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "alice@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(login.status, StatusCode::FOUND);
    assert_eq!(
        login.location(),
        Some("/profile"),
        "must redirect to saved return_to_after_authenticating"
    );

    // `GET /two_factor/new?current_password=...` WITHOUT `POST /two_factor` step-up is rejected -> `/profile`
    let bypass_attempt = client
        .get("/two_factor/new?current_password=correct-horse-battery-staple")
        .await;
    assert_eq!(bypass_attempt.status, StatusCode::FOUND);
    assert_eq!(bypass_attempt.location(), Some("/profile"));

    // Step-up `POST /two_factor` with wrong password -> `/profile` with alert
    let csrf = client.fetch_csrf_from("/profile").await;
    let bad_stepup = client
        .post_form(
            "/two_factor",
            &[
                ("authenticity_token", &csrf),
                ("current_password", "wrong-password"),
            ],
        )
        .await;
    assert_eq!(bad_stepup.status, StatusCode::FOUND);
    assert_eq!(bad_stepup.location(), Some("/profile"));

    // Step-up `POST /two_factor` with valid password -> `302 /two_factor/new`
    let ok_stepup = client
        .post_form(
            "/two_factor",
            &[
                ("authenticity_token", &csrf),
                ("current_password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(ok_stepup.status, StatusCode::FOUND);
    assert_eq!(ok_stepup.location(), Some("/two_factor/new"));

    // `GET /two_factor/new` renders SVG QR code
    let tf_new = client.get("/two_factor/new").await;
    assert_eq!(tf_new.status, StatusCode::OK);
    assert!(tf_new.text().contains("<svg"));
    let csrf = extract_meta_content(&tf_new.text(), "csrf-token").unwrap();

    // Invalid TOTP code -> 422 Unprocessable Entity keeping QR SVG rendered
    let bad_otp = client
        .post_form(
            "/two_factor",
            &[("authenticity_token", &csrf), ("otp_code", "000000")],
        )
        .await;
    assert_eq!(bad_otp.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(bad_otp.text().contains("Invalid code. Please try again."));
    assert!(bad_otp.text().contains("<svg"));

    // Decrypt newly provisioned secret from SQLite and generate real 6-digit TOTP code
    let refreshed = users::find_by_id(harness.state.db.pool(), user.id)
        .await
        .unwrap()
        .unwrap();
    let secret = harness
        .state
        .ar_encryptor
        .decrypt(refreshed.otp_secret.as_deref().unwrap())
        .unwrap();
    let valid_code = generate_totp_code_at(&secret, Timestamp::now().as_second() as u64).unwrap();

    let enable_otp = client
        .post_form(
            "/two_factor",
            &[("authenticity_token", &csrf), ("otp_code", &valid_code)],
        )
        .await;
    assert_eq!(enable_otp.status, StatusCode::FOUND);
    assert_eq!(enable_otp.location(), Some("/profile"));

    // Logout via form `POST /session` with `_method=delete` -> `303 See Other` to `/session/new`!
    let csrf = client.fetch_csrf_from("/profile").await;
    let logout = client
        .post_form(
            "/session",
            &[("authenticity_token", &csrf), ("_method", "delete")],
        )
        .await;
    assert_eq!(logout.status, StatusCode::SEE_OTHER);
    assert_eq!(logout.location(), Some("/session/new"));
    assert!(!client.cookies.contains_key("session_id"));

    // Now logging in with password redirects to `/two_factor_session/new` (and regenerates ephemeral session)
    let mut login_2fa = harness.client("198.51.100.81");
    let csrf = login_2fa.fetch_csrf_from("/session/new").await;
    let step1 = login_2fa
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "alice@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(step1.status, StatusCode::FOUND);
    assert_eq!(step1.location(), Some("/two_factor_session/new"));
    assert!(!login_2fa.cookies.contains_key("session_id"));

    let challenge_page = login_2fa.get("/two_factor_session/new").await;
    assert_eq!(challenge_page.status, StatusCode::OK);
    let csrf2 = extract_meta_content(&challenge_page.text(), "csrf-token").unwrap();
    assert_ne!(
        csrf, csrf2,
        "ephemeral session must rotate on 2FA challenge"
    );

    // Replay of the SAME time-step TOTP code used during enrollment is BLOCKED (`last_otp_at`)!
    let replay = login_2fa
        .post_form(
            "/two_factor_session",
            &[("authenticity_token", &csrf2), ("otp_code", &valid_code)],
        )
        .await;
    assert_eq!(
        replay.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "replaying already-consumed TOTP time-step must fail with 422!"
    );

    // Advance `last_otp_at` back by 60s in SQLite to simulate the next 30s TOTP window
    sqlx::query("UPDATE users SET last_otp_at = ? WHERE id = ?")
        .bind(SqliteTimestamp::now().add_seconds(-60))
        .bind(user.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();

    let step2_ok = login_2fa
        .post_form(
            "/two_factor_session",
            &[("authenticity_token", &csrf2), ("otp_code", &valid_code)],
        )
        .await;
    assert_eq!(step2_ok.status, StatusCode::FOUND);
    assert_eq!(step2_ok.location(), Some("/"));
    assert!(login_2fa.cookies.contains_key("session_id"));

    // Password change invalidates an in-flight 2FA `pending_password_salt` challenge!
    let mut inflight = harness.client("198.51.100.82");
    let csrf_in = inflight.fetch_csrf_from("/session/new").await;
    let s1 = inflight
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf_in),
                ("email_address", "alice@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(s1.location(), Some("/two_factor_session/new"));

    // Change Alice's password in another session
    users::update_password(
        harness.state.db.pool(),
        user.id,
        "new-horse-battery-staple-99",
    )
    .await
    .unwrap();
    let invalidated = inflight.get("/two_factor_session/new").await;
    assert_eq!(invalidated.status, StatusCode::FOUND);
    assert_eq!(
        invalidated.location(),
        Some("/session/new"),
        "changed password_salt must invalidate pending 2FA session!"
    );

    // Disable 2FA via `POST /two_factor` with `_method=delete`, `current_password`, AND `otp_code`
    let mut authed = harness.client("198.51.100.83");
    sqlx::query("UPDATE users SET last_otp_at = ? WHERE id = ?")
        .bind(SqliteTimestamp::now().add_seconds(-60))
        .bind(user.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();
    let c_tok = authed.fetch_csrf_from("/session/new").await;
    let _ = authed
        .post_form(
            "/session",
            &[
                ("authenticity_token", &c_tok),
                ("email_address", "alice@example.com"),
                ("password", "new-horse-battery-staple-99"),
            ],
        )
        .await;
    let c_tok2 = authed.fetch_csrf_from("/two_factor_session/new").await;
    let fresh_code = generate_totp_code_at(&secret, Timestamp::now().as_second() as u64).unwrap();
    let _ = authed
        .post_form(
            "/two_factor_session",
            &[("authenticity_token", &c_tok2), ("otp_code", &fresh_code)],
        )
        .await;

    sqlx::query("UPDATE users SET last_otp_at = ? WHERE id = ?")
        .bind(SqliteTimestamp::now().add_seconds(-60))
        .bind(user.id)
        .execute(harness.state.db.pool())
        .await
        .unwrap();
    let disable_code = generate_totp_code_at(&secret, Timestamp::now().as_second() as u64).unwrap();
    let prof_csrf = authed.fetch_csrf_from("/profile").await;
    let disable = authed
        .post_form(
            "/two_factor",
            &[
                ("authenticity_token", &prof_csrf),
                ("_method", "delete"),
                ("current_password", "new-horse-battery-staple-99"),
                ("otp_code", &disable_code),
            ],
        )
        .await;
    assert_eq!(disable.status, StatusCode::FOUND);
    assert_eq!(disable.location(), Some("/profile"));
    let updated_user = users::find_by_id(harness.state.db.pool(), user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!updated_user.otp_required);
    assert!(updated_user.otp_secret.is_none());
}

// ============================================================================
// 6. WebAuthn Wire JSON Shape, 5-Credential Anti-Enumeration Padding & Credential Destroy
// ============================================================================

#[tokio::test]
async fn webauthn_options_top_level_json_5_dummy_padding_and_credential_destroy_password_guard() {
    let harness = TestHarness::new().await;
    let user = users::create_first_admin(
        &harness.state.db,
        "passkey@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    // 1. Unknown user -> 200 OK top-level JSON with 5 deterministic dummy allowCredentials
    let mut anon = harness.client("198.51.100.90");
    let unknown_opts = anon
        .get("/webauthn/session/new?email_address=nobody%40example.com")
        .await;
    assert_eq!(unknown_opts.status, StatusCode::OK);
    let j_unknown = unknown_opts.json();
    assert!(
        j_unknown.get("publicKey").is_none(),
        "must unwrap top-level options (no publicKey wrapper)"
    );
    assert!(j_unknown["challenge"].is_string());
    assert_eq!(j_unknown["allowCredentials"].as_array().unwrap().len(), 5);

    // 2. Existing user with 0 passkeys -> still 5 dummy allowCredentials
    let zero_opts = anon
        .get("/webauthn/session/new?email_address=passkey%40example.com")
        .await;
    assert_eq!(zero_opts.status, StatusCode::OK);
    assert_eq!(
        zero_opts.json()["allowCredentials"]
            .as_array()
            .unwrap()
            .len(),
        5
    );

    // 3. Insert 2 passkey rows in SQLite -> 2 real + 3 dummy = 5 allowCredentials!
    let cred1_ext = URL_SAFE_NO_PAD.encode(b"credential-raw-id-one-001");
    let cred2_ext = URL_SAFE_NO_PAD.encode(b"credential-raw-id-two-002");
    let dummy_pk = URL_SAFE_NO_PAD.encode([0xA5u8; 77]);
    let row1 = webauthn_credentials::create(
        harness.state.db.pool(),
        user.id,
        &cred1_ext,
        &dummy_pk,
        Some("YubiKey 5"),
        0,
    )
    .await
    .unwrap();
    let _row2 = webauthn_credentials::create(
        harness.state.db.pool(),
        user.id,
        &cred2_ext,
        &dummy_pk,
        Some("MacBook TouchID"),
        1,
    )
    .await
    .unwrap();

    let two_opts = anon
        .get("/webauthn/session/new?email_address=passkey%40example.com")
        .await;
    assert_eq!(two_opts.status, StatusCode::OK);
    let j_two = two_opts.json();
    let allow = j_two["allowCredentials"].as_array().unwrap();
    assert_eq!(allow.len(), 5);
    assert_eq!(allow[0]["id"].as_str(), Some(cred1_ext.as_str()));
    assert_eq!(allow[1]["id"].as_str(), Some(cred2_ext.as_str()));

    // Invalid WebAuthn assertion payload -> 422 JSON error
    let _ = anon.get("/session/new").await;
    let anon_csrf = anon.fetch_csrf_from("/session/new").await;
    let bad_assert = anon
        .post_json(
            "/webauthn/session",
            &anon_csrf,
            &json!({ "id": cred1_ext, "rawId": cred1_ext, "type": "public-key", "response": {} }),
        )
        .await;
    assert_eq!(bad_assert.status, StatusCode::UNPROCESSABLE_ENTITY);

    // 4. Authenticated `GET /webauthn/credentials/new` returns top-level CreationOptions excluding existing creds & omitting -37
    let mut authed = harness.client("198.51.100.91");
    let csrf = authed.fetch_csrf_from("/session/new").await;
    let _ = authed
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "passkey@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;

    let reg_opts = authed.get("/webauthn/credentials/new").await;
    assert_eq!(reg_opts.status, StatusCode::OK);
    let j_reg = reg_opts.json();
    assert!(j_reg.get("publicKey").is_none());
    assert!(j_reg["challenge"].is_string());
    assert_eq!(j_reg["rp"]["id"].as_str(), Some("mega.akitando.io"));
    assert_eq!(j_reg["user"]["name"].as_str(), Some("passkey@example.com"));
    assert_eq!(j_reg["excludeCredentials"].as_array().unwrap().len(), 2);
    let algs: Vec<i64> = j_reg["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["alg"].as_i64())
        .collect();
    assert!(algs.contains(&-7) && algs.contains(&-257));
    assert!(!algs.contains(&-37), "PS256 (-37) must not be advertised");

    // 5. Credential destroy requires `current_password`
    let prof_csrf = authed.fetch_csrf_from("/profile").await;
    let fail_del = authed
        .post_form(
            &format!("/webauthn/credentials/{}", row1.id),
            &[
                ("authenticity_token", &prof_csrf),
                ("_method", "delete"),
                ("current_password", "wrong-password"),
            ],
        )
        .await;
    assert_eq!(fail_del.status, StatusCode::FOUND);
    assert_eq!(fail_del.location(), Some("/profile"));
    assert_eq!(
        webauthn_credentials::list_for_user(harness.state.db.pool(), user.id)
            .await
            .unwrap()
            .len(),
        2
    );

    let ok_del = authed
        .post_form(
            &format!("/webauthn/credentials/{}", row1.id),
            &[
                ("authenticity_token", &prof_csrf),
                ("_method", "delete"),
                ("current_password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(ok_del.status, StatusCode::FOUND);
    assert_eq!(ok_del.location(), Some("/profile"));
    assert_eq!(
        webauthn_credentials::list_for_user(harness.state.db.pool(), user.id)
            .await
            .unwrap()
            .len(),
        1
    );

    // A missing credential is Rails' `RecordNotFound`: production serves `public/404.html`
    let gone = authed
        .post_form(
            &format!("/webauthn/credentials/{}", row1.id),
            &[
                ("authenticity_token", &prof_csrf),
                ("_method", "delete"),
                ("current_password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(
        gone.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert!(gone.text().contains("(404 Not found)</title>"));
}

// ============================================================================
// 7. Invitation `/register/{code}`, Password Reset (`MemoryTransport`), Profile & Catch-All
// ============================================================================

#[tokio::test]
async fn invitation_registration_with_duplicate_checkbox_keys_and_terms_enforcement() {
    let harness = TestHarness::new().await;
    let admin = users::create_first_admin(
        &harness.state.db,
        "admin@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    let inv = invitations::create(
        harness.state.db.pool(),
        admin.id,
        SqliteTimestamp::now().add_hours(24 * 7),
    )
    .await
    .unwrap();

    let mut invitee = harness.client("198.51.100.110");
    let reg_page = invitee.get(&format!("/register/{}", inv.code)).await;
    assert_eq!(reg_page.status, StatusCode::OK);
    let csrf = extract_meta_content(&reg_page.text(), "csrf-token").unwrap();

    // Missing terms acceptance (`user[terms_accepted]=0` hidden input only) -> 422
    let no_terms = invitee
        .post_form(
            &format!("/register/{}", inv.code),
            &[
                ("authenticity_token", &csrf),
                ("user[email_address]", "newbie@example.com"),
                ("user[password]", "correct-horse-battery-staple"),
                (
                    "user[password_confirmation]",
                    "correct-horse-battery-staple",
                ),
                ("user[terms_accepted]", "0"),
            ],
        )
        .await;
    assert_eq!(no_terms.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(no_terms.text().contains("Terms accepted must be accepted"));

    // Rails-style duplicate `user[terms_accepted]=0` + `user[terms_accepted]=1` -> succeeds!
    let ok_reg = invitee
        .post_form(
            &format!("/register/{}", inv.code),
            &[
                ("authenticity_token", &csrf),
                ("user[email_address]", "newbie@example.com"),
                ("user[password]", "correct-horse-battery-staple"),
                (
                    "user[password_confirmation]",
                    "correct-horse-battery-staple",
                ),
                ("user[terms_accepted]", "0"),
                ("user[terms_accepted]", "1"),
            ],
        )
        .await;
    assert_eq!(ok_reg.status, StatusCode::FOUND);
    assert_eq!(ok_reg.location(), Some("/"));
    assert!(invitee.cookies.contains_key("session_id"));

    // Reusing the consumed invitation code redirects `302 -> /session/new`
    let mut second = harness.client("198.51.100.111");
    let used_resp = second.get(&format!("/register/{}", inv.code)).await;
    assert_eq!(used_resp.status, StatusCode::FOUND);
    assert_eq!(used_resp.location(), Some("/session/new"));
}

#[tokio::test]
async fn password_reset_sends_memory_email_revokes_all_sessions_and_blocks_token_reuse() {
    let harness = TestHarness::new().await;
    let user = users::create_first_admin(
        &harness.state.db,
        "resetme@example.com",
        "old-password-123456",
    )
    .await
    .unwrap();

    // Pre-existing active session must be revoked upon password reset
    let _existing_sess = sessions::create(harness.state.db.pool(), user.id, None, None, 720)
        .await
        .unwrap();

    let mut client = harness.client("198.51.100.120");
    let csrf = client.fetch_csrf_from("/passwords/new").await;

    // Unknown email -> identical 302 -> `/session/new` without sending email (anti-enumeration)
    let unknown = client
        .post_form(
            "/passwords",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "ghost@example.com"),
            ],
        )
        .await;
    assert_eq!(unknown.status, StatusCode::FOUND);
    assert_eq!(unknown.location(), Some("/session/new"));
    assert!(harness.state.mailer.sent_mails().is_empty());

    // Known email -> sends reset email via Topcoat `MemoryTransport`
    let csrf = client.fetch_csrf_from("/passwords/new").await;
    let known = client
        .post_form(
            "/passwords",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "resetme@example.com"),
            ],
        )
        .await;
    assert_eq!(known.status, StatusCode::FOUND);
    assert_eq!(known.location(), Some("/session/new"));

    let mails = harness.state.mailer.sent_mails();
    assert_eq!(mails.len(), 1);
    let text_body = mails[0].text().expect("text part");
    let prefix = "https://mega.akitando.io/passwords/";
    let start = text_body.find(prefix).expect("reset link in email") + prefix.len();
    let end = text_body[start..].find("/edit").expect("/edit suffix") + start;
    let token = &text_body[start..end];

    // `GET /passwords/{token}/edit` -> 200 OK
    let edit_page = client.get(&format!("/passwords/{token}/edit")).await;
    assert_eq!(edit_page.status, StatusCode::OK);
    let edit_csrf = extract_meta_content(&edit_page.text(), "csrf-token").unwrap();

    // Submit `POST /passwords/{token}` with `_method=put`
    let reset_resp = client
        .post_form(
            &format!("/passwords/{token}"),
            &[
                ("authenticity_token", &edit_csrf),
                ("_method", "put"),
                ("password", "brand-new-password-789"),
                ("password_confirmation", "brand-new-password-789"),
            ],
        )
        .await;
    assert_eq!(reset_resp.status, StatusCode::FOUND);
    assert_eq!(reset_resp.location(), Some("/session/new"));

    // All sessions were revoked!
    let active_sessions = sessions::list_for_user(harness.state.db.pool(), user.id)
        .await
        .unwrap();
    assert!(active_sessions.is_empty());

    // Reusing the SAME reset token now fails (`password_salt` changed!) -> `302 /passwords/new`
    let reuse = client.get(&format!("/passwords/{token}/edit")).await;
    assert_eq!(reuse.status, StatusCode::FOUND);
    assert_eq!(reuse.location(), Some("/passwords/new"));

    // Confirm `password_salt_tail_10` indeed changed and new password authenticates
    let updated_user = users::find_by_id(harness.state.db.pool(), user.id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        password_salt_tail_10(&user.password_digest).unwrap(),
        password_salt_tail_10(&updated_user.password_digest).unwrap()
    );
    assert!(updated_user.authenticate("brand-new-password-789"));
}

#[tokio::test]
async fn profile_password_update_sole_admin_guard_cascade_delete_terms_locales_and_catch_all() {
    let harness = TestHarness::new().await;
    let admin = users::create_first_admin(
        &harness.state.db,
        "admin@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    // Create a second session for admin to prove password update revokes OTHER sessions while keeping current
    let other_session = sessions::create(harness.state.db.pool(), admin.id, None, None, 720)
        .await
        .unwrap();

    let mut admin_client = harness.client("198.51.100.130");
    let csrf = admin_client.fetch_csrf_from("/session/new").await;
    let _ = admin_client
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "admin@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;

    // 1. Update password via `POST /profile` + `_method=patch`
    let csrf = admin_client.fetch_csrf_from("/profile").await;
    let upd = admin_client
        .post_form(
            "/profile",
            &[
                ("authenticity_token", &csrf),
                ("_method", "patch"),
                ("current_password", "correct-horse-battery-staple"),
                ("user[password]", "updated-admin-password-42"),
                ("user[password_confirmation]", "updated-admin-password-42"),
            ],
        )
        .await;
    assert_eq!(upd.status, StatusCode::FOUND);
    assert_eq!(upd.location(), Some("/profile"));

    let remaining_sessions = sessions::list_for_user(harness.state.db.pool(), admin.id)
        .await
        .unwrap();
    assert_eq!(
        remaining_sessions.len(),
        1,
        "other sessions must be revoked while current session remains active"
    );
    assert_ne!(remaining_sessions[0].id, other_session.id);

    // 2. Sole admin cannot delete their own account!
    let csrf = admin_client.fetch_csrf_from("/profile").await;
    let sole_del = admin_client
        .post_form(
            "/profile",
            &[
                ("authenticity_token", &csrf),
                ("_method", "delete"),
                ("current_password", "updated-admin-password-42"),
            ],
        )
        .await;
    assert_eq!(sole_del.status, StatusCode::FOUND);
    assert_eq!(sole_del.location(), Some("/profile"));
    assert!(
        users::find_by_id(harness.state.db.pool(), admin.id)
            .await
            .unwrap()
            .is_some()
    );

    // 3. Create a regular user with an uploaded file + disk blob, subscribe to NotificationHub, and self-delete!
    let member = users::create_user_direct(
        harness.state.db.pool(),
        "member@example.com",
        "member-password-123456",
        "user",
        None,
    )
    .await
    .unwrap();

    let blob_key = "abcdef01234567890123456789ab";
    let blob_path = harness.state.storage_disk.path_for(blob_key).unwrap();
    tokio::fs::create_dir_all(blob_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&blob_path, b"encrypted-payload")
        .await
        .unwrap();
    shared_files::create_with_blob(
        &harness.state.db,
        &shared_files::CreateSharedFileInput {
            user_id: member.id,
            original_filename: "secret.txt",
            content_type: "text/plain",
            file_size: 17,
            max_downloads: 5,
            ttl_hours: 24,
            blob_key,
            blob_checksum: "dGVzdA==",
            service_name: "local",
            default_disk_quota_bytes: 5 * 1024 * 1024,
            disk_quota_grace_bytes: 1024 * 1024,
            max_upload_size_bytes: 5 * 1024 * 1024,
            max_active_files_per_user: 100,
        },
    )
    .await
    .unwrap();
    assert!(blob_path.exists());

    let mut notif_rx = harness.state.notifications.subscribe();

    let mut member_client = harness.client("198.51.100.131");
    let m_csrf = member_client.fetch_csrf_from("/session/new").await;
    let _ = member_client
        .post_form(
            "/session",
            &[
                ("authenticity_token", &m_csrf),
                ("email_address", "member@example.com"),
                ("password", "member-password-123456"),
            ],
        )
        .await;

    let m_csrf = member_client.fetch_csrf_from("/profile").await;
    let del_resp = member_client.delete_with_csrf("/profile", &m_csrf).await;
    // Direct DELETE without current_password form body fails password check -> redirects `/profile`
    assert_eq!(del_resp.status, StatusCode::FOUND);
    assert_eq!(del_resp.location(), Some("/profile"));

    // Form `POST /profile` with `_method=delete` + valid `current_password` cascades everything!
    let m_csrf = member_client.fetch_csrf_from("/profile").await;
    let cascade_resp = member_client
        .post_form(
            "/profile",
            &[
                ("authenticity_token", &m_csrf),
                ("_method", "delete"),
                ("current_password", "member-password-123456"),
            ],
        )
        .await;
    assert_eq!(cascade_resp.status, StatusCode::FOUND);
    assert_eq!(cascade_resp.location(), Some("/session/new"));
    assert!(!member_client.cookies.contains_key("session_id"));
    assert!(
        users::find_by_id(harness.state.db.pool(), member.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!blob_path.exists(), "blob on disk must be unlinked");
    assert_eq!(
        notif_rx.try_recv().unwrap(),
        NotificationEvent::UserDisconnected { user_id: member.id }
    );

    // 4. Auth-first catch-all `/{*unmatched}`:
    //    - Authenticated `admin_client` -> `404 "Not Found"` plain text
    //    - Unauthenticated `member_client` -> `302 -> /session/new`
    let authed_404 = admin_client.get("/does/not/exist").await;
    assert_eq!(authed_404.status, StatusCode::NOT_FOUND);
    assert_eq!(authed_404.text(), "Not Found");

    let unauthed_404 = member_client.get("/does/not/exist").await;
    assert_eq!(unauthed_404.status, StatusCode::FOUND);
    assert_eq!(unauthed_404.location(), Some("/session/new"));

    // 5. `/terms` in `en` and `pt-BR`
    let terms_en = admin_client.get("/terms").await;
    assert_eq!(terms_en.status, StatusCode::OK);
    assert!(terms_en.text().contains("Terms of Service"));
    assert!(terms_en.text().contains("1. Acceptance of Terms"));

    let pt_harness = TestHarness::new_with(|cfg| {
        cfg.app_locale = "pt-BR".to_owned();
    })
    .await;
    let mut pt_client = pt_harness.client("198.51.100.132");
    let terms_pt = pt_client.get("/terms").await;
    assert_eq!(terms_pt.status, StatusCode::OK);
    assert!(terms_pt.text().contains("Termos de Servi"));
    assert!(terms_pt.text().contains("1. Aceita"));
}

#[tokio::test]
async fn controller_rate_limits_and_two_factor_pending_user_limit_and_5min_expiry() {
    // With default test multiplier = 10, Rack::Attack `logins/ip` is 50/1m while
    // `SessionsController` controller-level rate limit remains 10/3m (`302 -> /session/new` + flash alert)!
    let harness = TestHarness::new_with(|cfg| {
        cfg.rate_limit_multiplier = 10;
    })
    .await;
    let user = users::create_first_admin(
        &harness.state.db,
        "ratelimit@example.com",
        "correct-horse-battery-staple",
    )
    .await
    .unwrap();

    // Enable 2FA for `user` so we can also test `TwoFactorSessionsController` per-pending-user rate limit & 5m expiry
    let secret = frank_mega::crypto::totp::generate_totp_secret();
    users::save_encrypted_otp_secret(
        harness.state.db.pool(),
        user.id,
        &harness.state.ar_encryptor,
        &secret,
    )
    .await
    .unwrap();
    users::enable_otp(harness.state.db.pool(), user.id)
        .await
        .unwrap();

    // 1. `SessionsController` 10 / 3m per IP -> 11th attempt redirects 302 with "Try again later."
    let mut c_sess = harness.client("198.51.100.200");
    let csrf = c_sess.fetch_csrf_from("/session/new").await;
    for i in 1..=10 {
        let r = c_sess
            .post_form(
                "/session",
                &[
                    ("authenticity_token", &csrf),
                    ("email_address", &format!("miss{i}@example.com")),
                    ("password", "wrong"),
                ],
            )
            .await;
        assert_eq!(r.status, StatusCode::FOUND);
    }
    let eleventh = c_sess
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "miss11@example.com"),
                ("password", "wrong"),
            ],
        )
        .await;
    assert_eq!(eleventh.status, StatusCode::FOUND);
    assert_eq!(eleventh.location(), Some("/session/new"));
    let after_11 = c_sess.get("/session/new").await;
    assert!(after_11.text().contains("Try again later."));

    // 2. `TwoFactorSessionsController` 5 / 5m per `pending_user_id` across DIFFERENT IPs!
    let mut c_2fa = harness.client("198.51.100.201");
    let csrf1 = c_2fa.fetch_csrf_from("/session/new").await;
    let s1 = c_2fa
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf1),
                ("email_address", "ratelimit@example.com"),
                ("password", "correct-horse-battery-staple"),
            ],
        )
        .await;
    assert_eq!(s1.location(), Some("/two_factor_session/new"));
    let csrf2 = c_2fa.fetch_csrf_from("/two_factor_session/new").await;

    for idx in 1..=5 {
        c_2fa.client_ip = format!("198.51.102.{idx}");
        let attempt = c_2fa
            .post_form(
                "/two_factor_session",
                &[("authenticity_token", &csrf2), ("otp_code", "000000")],
            )
            .await;
        assert_eq!(attempt.status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    // 6th attempt from yet another IP hits the `pending_user_id` 5/5m bucket -> 302 `/two_factor_session/new`!
    c_2fa.client_ip = "198.51.102.99".to_owned();
    let sixth = c_2fa
        .post_form(
            "/two_factor_session",
            &[("authenticity_token", &csrf2), ("otp_code", "000000")],
        )
        .await;
    assert_eq!(sixth.status, StatusCode::FOUND);
    assert_eq!(sixth.location(), Some("/two_factor_session/new"));
    let alert_page = c_2fa.get("/two_factor_session/new").await;
    assert!(
        alert_page
            .text()
            .contains("Too many attempts. Try again later.")
    );

    // 3. Expired 5-minute `pending_challenge_at` redirects 302 -> `/session/new` with "Please log in first."
    let expired_2fa_sess = frank_mega::middleware::EphemeralSession {
        csrf_token: "test-csrf-tok".to_owned(),
        pending_user_id: Some(user.id),
        pending_challenge_at: Some(Timestamp::now().as_second() - 301),
        pending_password_salt: Some(
            frank_mega::crypto::passwords::password_salt(&user.password_digest)
                .unwrap()
                .to_owned(),
        ),
        ..Default::default()
    };

    let (parts, ()) = Request::builder().uri("/").body(()).unwrap().into_parts();
    let jar_cell = topcoat::cookie::CookieJarCell::new();
    let cx_cookie = topcoat::context::Cx::new()
        .with(parts)
        .with(harness.state.cookie_key.clone())
        .with(jar_cell);
    topcoat::cookie::cookie_store::<frank_mega::middleware::EphemeralSession, _>(
        topcoat::cookie::private_cookies(&cx_cookie),
        "_frank_mega_session",
    )
    .set(expired_2fa_sess)
    .commit()
    .unwrap();
    let mut hdrs = HeaderMap::new();
    topcoat::cookie::write_cookies(&cx_cookie, &mut hdrs);
    let raw_set = hdrs.get("set-cookie").unwrap().to_str().unwrap();
    let enc_val = raw_set
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("_frank_mega_session=")
        .unwrap();

    let mut c_exp = harness.client("198.51.100.209");
    c_exp.set_cookie("_frank_mega_session", enc_val);
    let exp_get = c_exp.get("/two_factor_session/new").await;
    assert_eq!(exp_get.status, StatusCode::FOUND);
    assert_eq!(exp_get.location(), Some("/session/new"));
    let login_page = c_exp.get("/session/new").await;
    assert!(login_page.text().contains("Please log in first."));
}

// ============================================================================
// Gate 2 regression tests
// ============================================================================

async fn login(client: &mut TestClient<'_>, email: &str, password: &str) {
    let csrf = client.fetch_csrf_from("/session/new").await;
    let resp = client
        .post_form(
            "/session",
            &[
                ("authenticity_token", &csrf),
                ("email_address", email),
                ("password", password),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND, "login for {email} failed");
}

#[tokio::test]
async fn duplicate_method_override_params_cannot_dodge_login_throttle() {
    let harness = TestHarness::new_with(|cfg| cfg.rate_limit_multiplier = 1).await;
    let mut attacker = harness.client("198.51.100.60");
    let csrf = attacker.fetch_csrf_from("/session/new").await;

    // Rails reads the LAST `_method`, so this body is a POST /session login attempt. The throttle
    // must see the same method the router does, or `logins/ip` never counts it.
    let attempt = |n: u32| {
        let email = format!("victim{n}@example.com");
        encode_form(&[
            ("authenticity_token", &csrf),
            ("_method", "delete"),
            ("_method", "post"),
            ("email_address", &email),
            ("password", "wrong-password-123"),
        ])
    };
    for n in 1..=5 {
        let r = attacker
            .send(
                Method::POST,
                "/session",
                Some("application/x-www-form-urlencoded"),
                &[],
                attempt(n),
            )
            .await;
        assert_eq!(
            r.status,
            StatusCode::FOUND,
            "attempt {n} reaches the login handler"
        );
    }
    let sixth = attacker
        .send(
            Method::POST,
            "/session",
            Some("application/x-www-form-urlencoded"),
            &[],
            attempt(6),
        )
        .await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn login_rotates_csrf_token_and_drops_previous_users_two_factor_step_up() {
    let harness = TestHarness::new().await;
    users::create_first_admin(&harness.state.db, "alice@example.com", "alice-password-123")
        .await
        .unwrap();
    let bob = users::create_user_direct(
        harness.state.db.pool(),
        "bob@example.com",
        "bob-password-12345",
        "user",
        None,
    )
    .await
    .unwrap();

    let mut browser = harness.client("198.51.100.70");
    login(&mut browser, "alice@example.com", "alice-password-123").await;
    let alice_csrf = browser.fetch_csrf_from("/profile").await;

    // Alice passes the 2FA enrollment password step-up.
    let step_up = browser
        .post_form(
            "/two_factor",
            &[
                ("authenticity_token", &alice_csrf),
                ("current_password", "alice-password-123"),
            ],
        )
        .await;
    assert_eq!(step_up.location(), Some("/two_factor/new"));

    // Bob logs in on the same browser without Alice logging out first.
    let bob_login = browser
        .post_form(
            "/session",
            &[
                ("authenticity_token", &alice_csrf),
                ("email_address", "bob@example.com"),
                ("password", "bob-password-12345"),
            ],
        )
        .await;
    assert_eq!(bob_login.status, StatusCode::FOUND);

    // The pre-login CSRF token is dead.
    let stale = browser
        .post_form(
            "/two_factor",
            &[
                ("authenticity_token", &alice_csrf),
                ("current_password", "bob-password-12345"),
            ],
        )
        .await;
    assert_eq!(stale.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_ne!(browser.fetch_csrf_from("/profile").await, alice_csrf);

    // Alice's step-up does not let Bob reach 2FA enrollment without his own password.
    let enroll = browser.get("/two_factor/new").await;
    assert_eq!(enroll.location(), Some("/profile"));
    let bob_row = users::find_by_id(harness.state.db.pool(), bob.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        bob_row.otp_secret.is_none(),
        "no OTP secret may be minted for Bob"
    );
}

async fn cross_site_setup_post(
    client: &mut TestClient<'_>,
    csrf: &str,
    origin: &str,
) -> StatusCode {
    let body = encode_form(&[("authenticity_token", csrf), ("setup_token", "wrong")]);
    client
        .send(
            Method::POST,
            "/setup",
            Some("application/x-www-form-urlencoded"),
            &[("origin", origin), ("sec-fetch-site", "cross-site")],
            body,
        )
        .await
        .status
}

#[tokio::test]
async fn force_ssl_rejects_cross_scheme_origin_and_reset_links_ignore_host_port() {
    let ssl = TestHarness::new_with(|cfg| {
        cfg.env = AppEnv::Production;
        cfg.force_ssl = true;
    })
    .await;
    let mut client = ssl.client("198.51.100.80");
    let csrf = client.fetch_csrf_from("/setup").await;
    assert_eq!(
        cross_site_setup_post(&mut client, &csrf, "http://mega.akitando.io").await,
        StatusCode::FORBIDDEN,
        "http:// origin must not be trusted when FORCE_SSL=true"
    );
    assert_eq!(
        cross_site_setup_post(&mut client, &csrf, "https://mega.akitando.io").await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "https:// origin reaches the handler"
    );

    let plain = TestHarness::new_with(|cfg| {
        cfg.env = AppEnv::Production;
        cfg.force_ssl = false;
    })
    .await;
    let mut client = plain.client("198.51.100.81");
    let csrf = client.fetch_csrf_from("/setup").await;
    assert_eq!(
        cross_site_setup_post(&mut client, &csrf, "http://mega.akitando.io").await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "http:// origin is trusted when FORCE_SSL=false"
    );

    // A client-supplied Host port must not leak into the emailed reset link.
    let harness = TestHarness::new().await;
    users::create_first_admin(&harness.state.db, "porty@example.com", "porty-password-123")
        .await
        .unwrap();
    let mut client = harness
        .client("198.51.100.82")
        .with_host("mega.akitando.io:65535");
    let csrf = client.fetch_csrf_from("/passwords/new").await;
    let resp = client
        .post_form(
            "/passwords",
            &[
                ("authenticity_token", &csrf),
                ("email_address", "porty@example.com"),
            ],
        )
        .await;
    assert_eq!(resp.status, StatusCode::FOUND);
    let mails = harness.state.mailer.sent_mails();
    assert_eq!(mails.len(), 1);
    let body = mails[0].text().expect("text part");
    assert!(
        body.contains("https://mega.akitando.io/passwords/"),
        "{body}"
    );
    assert!(!body.contains(":65535"), "{body}");
}

/// Minimal FIDO2 software authenticator: one P-256 key, `none` attestation, UV always set.
struct SoftAuthenticator {
    key: p256::ecdsa::SigningKey,
    cred_id: Vec<u8>,
    rp_id: &'static str,
    origin: &'static str,
}

impl SoftAuthenticator {
    fn new(seed: u8) -> Self {
        Self {
            key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
            cred_id: (seed..seed + 32).collect(),
            rp_id: "mega.akitando.io",
            origin: "https://mega.akitando.io",
        }
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "type": kind,
            "challenge": challenge,
            "origin": self.origin,
            "crossOrigin": false,
        }))
        .unwrap()
    }

    fn auth_data_prefix(&self, flags: u8, counter: u32) -> Vec<u8> {
        use sha2::Digest;
        let mut data = sha2::Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    fn cose_public_key(&self) -> Vec<u8> {
        use serde_cbor_2::Value;
        let point = self.key.verifying_key().to_sec1_point(false);
        let xy = &point.as_bytes()[1..];
        let cose = Value::Map(
            [
                (Value::Integer(1), Value::Integer(2)),
                (Value::Integer(3), Value::Integer(-7)),
                (Value::Integer(-1), Value::Integer(1)),
                (Value::Integer(-2), Value::Bytes(xy[..32].to_vec())),
                (Value::Integer(-3), Value::Bytes(xy[32..].to_vec())),
            ]
            .into_iter()
            .collect(),
        );
        serde_cbor_2::to_vec(&cose).unwrap()
    }

    /// `navigator.credentials.create()` serialized the way `frontend/js/app.js` posts it.
    fn register(&self, options: &JsonValue) -> JsonValue {
        use serde_cbor_2::Value;
        let challenge = options["challenge"].as_str().unwrap();
        // UP | UV | AT
        let mut auth_data = self.auth_data_prefix(0x45, 0);
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
        auth_data.extend_from_slice(&self.cred_id);
        auth_data.extend_from_slice(&self.cose_public_key());
        let attestation = Value::Map(
            [
                (Value::Text("fmt".into()), Value::Text("none".into())),
                (
                    Value::Text("attStmt".into()),
                    Value::Map(Default::default()),
                ),
                (Value::Text("authData".into()), Value::Bytes(auth_data)),
            ]
            .into_iter()
            .collect(),
        );
        json!({
            "id": Self::b64(&self.cred_id),
            "rawId": Self::b64(&self.cred_id),
            "type": "public-key",
            "response": {
                "attestationObject": Self::b64(&serde_cbor_2::to_vec(&attestation).unwrap()),
                "clientDataJSON": Self::b64(&self.client_data("webauthn.create", challenge)),
            },
        })
    }

    /// `navigator.credentials.get()` serialized the way `frontend/js/app.js` posts it.
    fn assert(&self, options: &JsonValue, counter: u32) -> JsonValue {
        use p256::ecdsa::{Signature, signature::Signer};
        use sha2::Digest;
        let challenge = options["challenge"].as_str().unwrap();
        let client_data = self.client_data("webauthn.get", challenge);
        // UP | UV
        let auth_data = self.auth_data_prefix(0x05, counter);
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&sha2::Sha256::digest(&client_data));
        let sig: Signature = self.key.sign(&signed);
        json!({
            "id": Self::b64(&self.cred_id),
            "rawId": Self::b64(&self.cred_id),
            "type": "public-key",
            "response": {
                "authenticatorData": Self::b64(&auth_data),
                "clientDataJSON": Self::b64(&client_data),
                "signature": Self::b64(sig.to_der().as_bytes()),
            },
        })
    }
}

async fn passkey_login_options(client: &mut TestClient<'_>) -> JsonValue {
    client
        .get("/webauthn/session/new?email_address=passkey%40example.com")
        .await
        .json()
}

#[tokio::test]
async fn webauthn_software_authenticator_registers_and_logs_in_end_to_end() {
    let harness = TestHarness::new().await;
    users::create_first_admin(&harness.state.db, "root@example.com", "root-password-123")
        .await
        .unwrap();
    let user = users::create_user_direct(
        harness.state.db.pool(),
        "passkey@example.com",
        "passkey-pass-123",
        "user",
        None,
    )
    .await
    .unwrap();
    let authenticator = SoftAuthenticator::new(0x17);

    // Registration from the profile page
    let mut owner = harness.client("198.51.100.90");
    login(&mut owner, "passkey@example.com", "passkey-pass-123").await;
    let csrf = owner.fetch_csrf_from("/profile").await;
    let options = owner.get("/webauthn/credentials/new").await.json();
    let credential = authenticator.register(&options);
    let payload = json!({
        "credential": credential,
        "nickname": "Soft key",
        "current_password": "passkey-pass-123",
    });
    let created = owner
        .post_json("/webauthn/credentials", &csrf, &payload)
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text());
    assert_eq!(created.json(), json!({ "status": "ok" }));

    let stored = webauthn_credentials::list_for_user(harness.state.db.pool(), user.id)
        .await
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].external_id,
        base64::engine::general_purpose::STANDARD.encode(&authenticator.cred_id)
    );
    assert_eq!(stored[0].sign_count, 0);

    // The registration challenge is single-use: a different key answering the same challenge fails
    let second_key = json!({
        "credential": SoftAuthenticator::new(0x42).register(&options),
        "nickname": "Second key",
        "current_password": "passkey-pass-123",
    });
    let replayed = owner
        .post_json("/webauthn/credentials", &csrf, &second_key)
        .await;
    assert_eq!(replayed.status, StatusCode::UNPROCESSABLE_ENTITY);

    // Passkey login from a fresh browser
    let mut browser = harness.client("198.51.100.91");
    let csrf = browser.fetch_csrf_from("/session/new").await;

    // A failed attempt burns the challenge: a valid retry over the same challenge also fails
    let burned = passkey_login_options(&mut browser).await;
    let mut tampered = authenticator.assert(&burned, 1);
    tampered["response"]["signature"] = json!(SoftAuthenticator::b64(&[0x30, 0x00]));
    let failed = browser
        .post_json(
            "/webauthn/session",
            &csrf,
            &json!({ "credential": tampered }),
        )
        .await;
    assert_eq!(failed.status, StatusCode::UNPROCESSABLE_ENTITY);
    let retry = json!({ "credential": authenticator.assert(&burned, 1) });
    let retried = browser.post_json("/webauthn/session", &csrf, &retry).await;
    assert_eq!(retried.status, StatusCode::UNPROCESSABLE_ENTITY);

    let options = passkey_login_options(&mut browser).await;
    assert_eq!(options["allowCredentials"].as_array().unwrap().len(), 5);
    assert_eq!(options["allowCredentials"][0]["id"], stored[0].external_id);
    let assertion = json!({ "credential": authenticator.assert(&options, 1) });
    let ok = browser
        .post_json("/webauthn/session", &csrf, &assertion)
        .await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    assert_eq!(ok.json()["status"], "ok");
    let after = webauthn_credentials::list_for_user(harness.state.db.pool(), user.id)
        .await
        .unwrap();
    assert_eq!(after[0].sign_count, 1);
    assert_eq!(browser.get("/profile").await.status, StatusCode::OK);

    // The authentication challenge is single-use: a fresh, higher-counter signature over the
    // already-used challenge fails
    let csrf = browser.fetch_csrf_from("/profile").await;
    let reused = json!({ "credential": authenticator.assert(&options, 2) });
    let replayed = browser.post_json("/webauthn/session", &csrf, &reused).await;
    assert_eq!(replayed.status, StatusCode::UNPROCESSABLE_ENTITY);

    // A non-increasing counter on a fresh challenge looks like a cloned authenticator
    let options = passkey_login_options(&mut browser).await;
    let cloned = json!({ "credential": authenticator.assert(&options, 1) });
    let rejected = browser.post_json("/webauthn/session", &csrf, &cloned).await;
    assert_eq!(rejected.status, StatusCode::UNPROCESSABLE_ENTITY);

    // A banned user is refused even with a valid assertion
    users::ban_user(&harness.state.db, user.id).await.unwrap();
    let mut banned_browser = harness.client("198.51.100.92");
    let csrf = banned_browser.fetch_csrf_from("/session/new").await;
    let options = passkey_login_options(&mut banned_browser).await;
    let banned = json!({ "credential": authenticator.assert(&options, 2) });
    let refused = banned_browser
        .post_json("/webauthn/session", &csrf, &banned)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}
