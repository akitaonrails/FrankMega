use topcoat::{
    context::{Cx, context},
    router::{
        Body, Layer, LayerFuture, Next, Path, StatusCode,
        header::{CONTENT_TYPE, HOST, HeaderValue},
        request::{client_ip, headers, remote_addr, uri},
        response::Response,
    },
};

use crate::AppState;

#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub client_ip: String,
    pub effective_scheme: &'static str,
    pub host_header: String,
    pub base_url: String,
}

pub fn request_meta(cx: &Cx) -> &RequestMeta {
    context::<RequestMeta>(cx)
}

/// Layer 2:
/// 1. Validates the `Host` header against `config.host` (plus `localhost`, `127.0.0.1`, `[::1]`
///    in non-production), returning `403 Forbidden` on mismatch.
/// 2. Implements Rails `ActionDispatch::AssumeSSL` when `FORCE_SSL=true`: unconditionally
///    assumes upstream Cloudflare Tunnel terminated TLS (`effective_scheme = "https"`, never
///    redirect-looping plain HTTP container traffic on port 80). When `FORCE_SSL=false`, derives
///    `effective_scheme` from `X-Forwarded-Proto == "https"`.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostAndSslLayer;

impl Layer for HostAndSslLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    #[allow(clippy::redundant_closure_for_method_calls)] // `Authority` is not re-exported by topcoat, so it cannot be named
    fn handle<'a>(&'a self, cx: &'a Cx, body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            let state = context::<AppState>(cx);
            let req_headers = headers(cx);

            // Reject multiple Host headers to prevent host-header smuggling.
            let mut host_iter = req_headers.get_all(HOST).iter();
            let raw_host_opt = match (host_iter.next(), host_iter.next()) {
                (Some(_), Some(_)) => return Ok(forbidden_host_response()),
                (Some(val), None) => match val.to_str() {
                    Ok(s) => Some(s.trim()),
                    Err(_) => return Ok(forbidden_host_response()),
                },
                (None, _) => uri(cx).authority().map(|a| a.as_str()),
            };

            let raw_host = match raw_host_opt {
                Some(h) if !h.is_empty() && is_syntactically_safe_host(h) => h,
                // In-process `Router::handle` tests that omit `Host` in non-production default to config.host
                None if !state.config.env.is_production() => state.config.host.as_str(),
                _ => return Ok(forbidden_host_response()),
            };

            if !is_allowed_host(
                raw_host,
                &state.config.host,
                state.config.env.is_production(),
            ) {
                return Ok(forbidden_host_response());
            }

            let effective_scheme = if state.config.force_ssl {
                "https"
            } else {
                let xfp = req_headers
                    .get("x-forwarded-proto")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next())
                    .map(str::trim);
                if xfp.is_some_and(|proto| proto.eq_ignore_ascii_case("https")) {
                    "https"
                } else {
                    "http"
                }
            };

            let host_header = canonicalize_host(
                raw_host,
                &state.config.host,
                state.config.env.is_production(),
            );
            let base_url = format!("{effective_scheme}://{host_header}");
            let resolved_ip = resolve_client_ip(cx);
            let meta = RequestMeta {
                client_ip: resolved_ip,
                effective_scheme,
                host_header,
                base_url,
            };

            let cx = cx.with(meta);
            next.run(&cx, body).await
        })
    }
}

fn resolve_client_ip(cx: &Cx) -> String {
    let resolved = client_ip(cx);
    let peer = remote_addr(cx).map(|sa| sa.ip().to_canonical());
    // When `cloudflared` connects from a trusted proxy without `X-Forwarded-For`,
    // `client_ip(cx)` equals `peer`; accept `CF-Connecting-IP` in that case.
    if resolved == peer
        && let Some(cf_ip) = headers(cx)
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
    {
        return cf_ip.to_canonical().to_string();
    }
    resolved.map_or_else(
        || "127.0.0.1".to_owned(),
        |ip| ip.to_canonical().to_string(),
    )
}

fn forbidden_host_response() -> Response {
    let mut resp = Response::new(Body::from("Blocked host\n"));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

pub(crate) fn is_syntactically_safe_host(host: &str) -> bool {
    if host.len() > 255 {
        return false;
    }
    let Some((hostname, port_opt)) = split_host_and_port(host) else {
        return false;
    };
    if hostname.is_empty() {
        return false;
    }
    if let Some(port_str) = port_opt
        && (port_str.is_empty() || port_str.parse::<u16>().is_err())
    {
        return false;
    }

    if hostname.starts_with('[') && hostname.ends_with(']') {
        let inner = &hostname[1..hostname.len() - 1];
        return !inner.is_empty()
            && inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.');
    }

    hostname
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}

pub fn split_host_and_port(raw_host: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = raw_host.strip_prefix('[') {
        let close_idx = rest.find(']')?;
        let bracketed = &raw_host[..=close_idx + 1];
        let after = &rest[close_idx + 1..];
        if after.is_empty() {
            return Some((bracketed, None));
        }
        if let Some(port) = after.strip_prefix(':') {
            return Some((bracketed, Some(port)));
        }
        return None;
    }

    match raw_host.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h, Some(p))),
        Some(_) => None,
        None => Some((raw_host, None)),
    }
}

pub fn is_allowed_host(incoming_host: &str, configured_host: &str, is_production: bool) -> bool {
    let Some((inc_name, inc_port)) = split_host_and_port(incoming_host) else {
        return false;
    };
    let Some((cfg_name, cfg_port)) = split_host_and_port(configured_host) else {
        return false;
    };

    let matches_configured = if let Some(expected_port) = cfg_port {
        inc_name.eq_ignore_ascii_case(cfg_name) && inc_port == Some(expected_port)
    } else {
        // Configured host has no explicit port (e.g. `mega.akitando.io`): strip `:port` on compare.
        inc_name.eq_ignore_ascii_case(cfg_name)
    };

    if matches_configured {
        return true;
    }

    if !is_production {
        return is_loopback_dev_host(inc_name);
    }

    false
}

fn canonicalize_host(incoming_host: &str, configured_host: &str, is_production: bool) -> String {
    let cfg_trimmed = configured_host.trim();
    if let (Some((inc_name, inc_port)), Some((cfg_name, cfg_port))) = (
        split_host_and_port(incoming_host),
        split_host_and_port(cfg_trimmed),
    ) {
        if let Some(expected_port) = cfg_port {
            if inc_name.eq_ignore_ascii_case(cfg_name) && inc_port == Some(expected_port) {
                return cfg_trimmed.to_owned();
            }
        } else if !is_production && is_loopback_dev_host(inc_name) && inc_port.is_some() {
            return incoming_host.to_owned();
        } else if inc_name.eq_ignore_ascii_case(cfg_name) {
            return cfg_trimmed.to_owned();
        }
    }
    incoming_host.to_owned()
}

fn is_loopback_dev_host(hostname: &str) -> bool {
    hostname.eq_ignore_ascii_case("localhost") || hostname == "127.0.0.1" || hostname == "[::1]"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_validation_strips_port_when_configured_host_has_no_port_and_restricts_prod() {
        assert!(is_allowed_host(
            "mega.akitando.io",
            "mega.akitando.io",
            true
        ));
        assert!(is_allowed_host(
            "MEGA.akitando.io:80",
            "mega.akitando.io",
            true
        ));
        assert!(!is_allowed_host(
            "evil.example.com",
            "mega.akitando.io",
            true
        ));
        assert!(!is_allowed_host("localhost:3000", "mega.akitando.io", true));

        // Non-production allows localhost, 127.0.0.1, [::1], and configured host
        assert!(is_allowed_host("localhost:3000", "mega.akitando.io", false));
        assert!(is_allowed_host("127.0.0.1:8080", "mega.akitando.io", false));
        assert!(is_allowed_host("[::1]:3000", "mega.akitando.io", false));
        assert!(!is_allowed_host(
            "evil.example.com",
            "mega.akitando.io",
            false
        ));
    }

    #[test]
    fn rejects_malformed_or_header_injection_hosts() {
        assert!(!is_syntactically_safe_host("mega.akitando.io/evil"));
        assert!(!is_syntactically_safe_host(
            "mega.akitando.io\r\nX-Injected: 1"
        ));
        assert!(!is_syntactically_safe_host("mega.akitando.io:99999"));
        assert!(is_syntactically_safe_host("[::1]:3000"));
    }

    #[test]
    fn canonicalize_host_strips_attacker_supplied_port_on_configured_host_and_preserves_dev_ports()
    {
        assert_eq!(
            canonicalize_host("MEGA.akitando.io:65535", "mega.akitando.io", true),
            "mega.akitando.io"
        );
        assert_eq!(
            canonicalize_host("mega.akitando.io:80", "mega.akitando.io", false),
            "mega.akitando.io"
        );
        assert_eq!(
            canonicalize_host("localhost:3000", "localhost", false),
            "localhost:3000"
        );
        assert_eq!(
            canonicalize_host("localhost:3000", "mega.akitando.io", false),
            "localhost:3000"
        );
    }
}
