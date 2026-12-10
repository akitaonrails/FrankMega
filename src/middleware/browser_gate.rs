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

    // 1. Internet Explorer (all versions blocked)
    if ua.contains("MSIE ") || ua.contains("Trident/") {
        return false;
    }

    // Ignore known bots/crawlers even if they render with a browser token
    let lower = ua.to_ascii_lowercase();
    if lower.contains("bot")
        || lower.contains("spider")
        || lower.contains("crawl")
        || lower.contains("slurp")
    {
        return true;
    }

    // 2. Opera (`OPR/<ver>` or `Opera/<ver>`) — must be checked before Chrome/Safari
    if let Some((major, _)) = extract_token_version(ua, "OPR/") {
        return major >= 106;
    }
    if ua.contains("Opera/") || ua.starts_with("Opera ") {
        if let Some((major, _)) = extract_token_version(ua, "Version/") {
            return major >= 106;
        }
        if let Some((major, _)) = extract_token_version(ua, "Opera/") {
            return major >= 106;
        }
    }

    // 3. Microsoft Edge (`Edg/`, `EdgiOS/`, `EdgA/`, legacy `Edge/`) — check before Chrome/Safari
    for token in ["Edg/", "EdgiOS/", "EdgA/", "Edge/"] {
        if let Some((major, _)) = extract_token_version(ua, token) {
            return major >= 120;
        }
    }

    // 4. Firefox (`Firefox/`, `FxiOS/`)
    for token in ["Firefox/", "FxiOS/"] {
        if let Some((major, _)) = extract_token_version(ua, token) {
            return major >= 121;
        }
    }

    // 5. Chrome / Chromium (`Chrome/`, `CriOS/`)
    for token in ["Chrome/", "CriOS/"] {
        if let Some((major, _)) = extract_token_version(ua, token) {
            return major >= 120;
        }
    }

    // 6. Safari (`Safari/` + `Version/<major>.<minor>`, when not Chrome/Firefox/Opera/Edge)
    if ua.contains("Safari/")
        && let Some((major, minor)) = extract_token_version(ua, "Version/")
    {
        return (major, minor) >= (17, 2);
    }

    // Non-browser clients (`curl`, `python-urllib`, `Wget`, native HTTP libraries) are allowed.
    true
}

fn extract_token_version(ua: &str, token: &str) -> Option<(u32, u32)> {
    let idx = ua.find(token)?;
    let rest = &ua[idx + token.len()..];
    let ver_token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if ver_token.is_empty() {
        return None;
    }
    let mut parts = ver_token.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some((major, minor))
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
