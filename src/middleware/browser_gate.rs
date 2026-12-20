use topcoat::{
    context::Cx,
    router::{
        Body, Layer, LayerFuture, Next, Path, StatusCode,
        header::{CONTENT_TYPE, HeaderValue, USER_AGENT},
        request::headers,
        response::Response,
    },
};

pub const UNSUPPORTED_BROWSER_HTML: &str =
    include_str!("../../public/406-unsupported-browser.html");

/// Layer 4:
/// Matches Rails 8 `allow_browser versions: :modern` (`ApplicationController:4`).
///
/// Blocks IE/Trident, Safari < 17.2, Chrome/CriOS/Edg < 120, Firefox/FxiOS < 121,
/// and Opera/OPR < 106 with `406 Not Acceptable` and exact `public/406-unsupported-browser.html`.
/// Missing, empty, unversioned, bot, or CLI (`curl`, `python-urllib`, etc.) User-Agents are allowed.
#[derive(Debug, Clone, Copy, Default)]
pub struct BrowserGateLayer;

impl Layer for BrowserGateLayer {
    fn path(&self) -> Option<&Path> {
        None
    }

    fn handle<'a>(&'a self, cx: &'a Cx, body: Body, next: Next<'a>) -> LayerFuture<'a> {
        Box::pin(async move {
            let ua_opt = headers(cx).get(USER_AGENT).and_then(|v| v.to_str().ok());
            if let Some(ua) = ua_opt
                && !is_modern_browser_allowed(ua)
            {
                let mut resp = Response::new(Body::from(UNSUPPORTED_BROWSER_HTML));
                *resp.status_mut() = StatusCode::NOT_ACCEPTABLE;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                return Ok(resp);
            }

            next.run(cx, body).await
        })
    }
}

pub fn is_modern_browser_allowed(user_agent: &str) -> bool {
    let ua = user_agent.trim();
    if ua.is_empty() {
        return true;
    }

    let Some(parsed) = woothee::parser::Parser::new().parse(ua) else {
        return true;
    };
    if parsed.category == "crawler" {
        return true;
    }

    let (major, minor) = parse_version(parsed.version);
    match parsed.name {
        "Internet Explorer" => false,
        "Opera" => major >= 106,
        "Edge" | "Chrome" => major >= 120,
        "Firefox" => major >= 121,
        "Safari" => (major, minor) >= (17, 2),
        _ => true,
    }
}

fn parse_version(ver: &str) -> (u32, u32) {
    let mut parts = ver.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major, minor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_rails_8_modern_browser_minimums_and_allows_cli_and_bots() {
        // Allowed non-browser & empty UAs
        assert!(is_modern_browser_allowed(""));
        assert!(is_modern_browser_allowed("curl/8.7.1"));
        assert!(is_modern_browser_allowed("python-urllib/3.12"));
        assert!(is_modern_browser_allowed(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
        ));

        // IE blocked
        assert!(!is_modern_browser_allowed(
            "Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"
        ));
        assert!(!is_modern_browser_allowed(
            "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
        ));

        // Safari < 17.2 blocked, >= 17.2 allowed
        assert!(!is_modern_browser_allowed(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"
        ));
        assert!(is_modern_browser_allowed(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15"
        ));

        // Chrome < 120 blocked, >= 120 allowed
        assert!(!is_modern_browser_allowed(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36"
        ));
        assert!(is_modern_browser_allowed(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
        ));

        // Firefox < 121 blocked, >= 121 allowed
        assert!(!is_modern_browser_allowed(
            "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
        ));
        assert!(is_modern_browser_allowed(
            "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
        ));

        // Opera < 106 blocked even when its Chromium token is >= 120!
        assert!(!is_modern_browser_allowed(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 OPR/105.0.0.0"
        ));
        assert!(is_modern_browser_allowed(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0"
        ));

        // Edge < 120 blocked, >= 120 allowed
        assert!(!is_modern_browser_allowed(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36 Edg/119.0.2151.97"
        ));
        assert!(is_modern_browser_allowed(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36 Edg/120.0.2210.61"
        ));
    }
}
