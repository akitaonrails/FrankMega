#![allow(dead_code)]
//! Shared in-process test harness: drives the full Topcoat router (all security layers) without TCP.

use std::{collections::BTreeMap, net::SocketAddr};

use frank_mega::{
    AppState, build_router,
    config::{AppConfig, AppEnv},
};
use serde_json::Value as JsonValue;
use tempfile::TempDir;
use topcoat::router::{
    Body, HeaderMap, Method, RemoteAddr, Router, StatusCode, request::Request, response::Response,
    to_bytes,
};
use url::Url;

pub struct TestHarness {
    pub _dir: TempDir,
    pub state: AppState,
    pub router: Router,
}

impl TestHarness {
    pub async fn new_with<F>(configure: F) -> Self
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

    pub async fn new() -> Self {
        Self::new_with(|_| {}).await
    }

    pub fn client(&self, ip: &str) -> TestClient<'_> {
        TestClient {
            router: &self.router,
            host: self.state.config.host.clone(),
            client_ip: ip.to_owned(),
            remote_addr: Some(SocketAddr::from(([127, 0, 0, 1], 12345))),
            user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36".to_owned(),
            cookies: BTreeMap::new(),
            extra_headers: Vec::new(),
        }
    }
}

pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body_bytes: Vec<u8>,
}

impl TestResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body_bytes).into_owned()
    }

    pub fn json(&self) -> JsonValue {
        serde_json::from_slice(&self.body_bytes).expect("valid JSON response")
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn location(&self) -> Option<&str> {
        self.header("location")
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect()
    }
}

pub struct TestClient<'a> {
    pub router: &'a Router,
    pub host: String,
    pub client_ip: String,
    pub remote_addr: Option<SocketAddr>,
    pub user_agent: String,
    pub cookies: BTreeMap<String, String>,
    pub extra_headers: Vec<(String, String)>,
}

impl TestClient<'_> {
    pub fn with_host(mut self, host: &str) -> Self {
        self.host = host.to_owned();
        self
    }

    pub fn with_user_agent(mut self, ua: &str) -> Self {
        self.user_agent = ua.to_owned();
        self
    }

    pub fn with_remote_addr(mut self, addr: &str) -> Self {
        self.remote_addr = Some(addr.parse().expect("valid SocketAddr"));
        self
    }

    pub fn set_cookie(&mut self, name: &str, value: &str) {
        self.cookies.insert(name.to_owned(), value.to_owned());
    }

    /// Sends a request and returns the raw (unbuffered) response, absorbing `Set-Cookie`.
    pub async fn send_raw(
        &mut self,
        method: Method,
        uri: &str,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> Response {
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
        resp
    }

    pub async fn send(
        &mut self,
        method: Method,
        uri: &str,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
        body: impl Into<Body>,
    ) -> TestResponse {
        let resp = self
            .send_raw(method, uri, content_type, extra_headers, body)
            .await;

        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 64 * 1024 * 1024)
            .await
            .expect("read body")
            .to_vec();

        TestResponse {
            status,
            headers,
            body_bytes: bytes,
        }
    }

    pub fn absorb_cookies(&mut self, resp: &Response) {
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

    pub async fn get(&mut self, uri: &str) -> TestResponse {
        self.send(Method::GET, uri, None, &[], Body::empty()).await
    }

    pub async fn post_form(&mut self, uri: &str, pairs: &[(&str, &str)]) -> TestResponse {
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

    pub async fn post_json(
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

    pub async fn delete_with_csrf(&mut self, uri: &str, csrf_token: &str) -> TestResponse {
        self.send(
            Method::DELETE,
            uri,
            None,
            &[("x-csrf-token", csrf_token)],
            Body::empty(),
        )
        .await
    }

    pub async fn fetch_csrf_from(&mut self, get_uri: &str) -> String {
        let resp = self.get(get_uri).await;
        extract_meta_content(&resp.text(), "csrf-token").unwrap_or_else(|| {
            panic!(
                "missing csrf-token meta on {get_uri} (status {})",
                resp.status
            )
        })
    }
}

pub fn encode_form(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

pub fn extract_meta_content(html: &str, meta_name: &str) -> Option<String> {
    let marker = format!("name=\"{meta_name}\" content=\"");
    let idx = html.find(&marker)?;
    let rest = &html[idx + marker.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

pub async fn login(client: &mut TestClient<'_>, email: &str, password: &str) {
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

pub const MULTIPART_BOUNDARY: &str = "----FrankMegaTestBoundary7MA4YWxkTrZu0gW";

/// One `multipart/form-data` part: `(name, Some(filename) for file parts, bytes)`.
pub type Part<'a> = (&'a str, Option<&'a str>, &'a [u8]);

pub fn multipart_body(parts: &[Part<'_>]) -> (String, Vec<u8>) {
    let mut body = Vec::new();
    for (name, filename, data) in parts {
        body.extend_from_slice(format!("--{MULTIPART_BOUNDARY}\r\n").as_bytes());
        match filename {
            Some(f) => body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{MULTIPART_BOUNDARY}--\r\n").as_bytes());
    (
        format!("multipart/form-data; boundary={MULTIPART_BOUNDARY}"),
        body,
    )
}

impl TestClient<'_> {
    /// `multipart/form-data` POST; pass `csrf_header` to mimic `fetch` with `X-CSRF-Token`.
    pub async fn post_multipart(
        &mut self,
        uri: &str,
        csrf_header: Option<&str>,
        parts: &[Part<'_>],
    ) -> TestResponse {
        let (ct, body) = multipart_body(parts);
        let headers: Vec<(&str, &str)> = csrf_header
            .map_or_default(|t| vec![("x-csrf-token", t), ("accept", "application/json")]);
        self.send(Method::POST, uri, Some(&ct), &headers, body)
            .await
    }
}
