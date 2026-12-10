pub mod components;

use topcoat::{
    Result as TopcoatResult,
    asset::{Asset, AssetBundle, AssetConfig, MANIFEST_VERSION, Manifest, ManifestEntry, asset},
    context::Cx,
    l10n::locale,
    router::{
        Body, StatusCode,
        header::{CONTENT_TYPE, HeaderValue},
        response::Response,
    },
    view::{Child, Unescaped, View, ViewExt, component, view},
};

use crate::middleware::{csp_nonce, current_auth, session_csrf_token};
pub use components::*;

pub const APP_JS: Asset = asset!("../frontend/js/app.js");
pub const APP_CSS: Asset = topcoat::tailwind::stylesheet!();

/// Inline dark-mode FOUC prevention snippet executed in `<head>` with the per-request CSP `nonce`.
pub const FOUC_THEME_SCRIPT: &str = r#"(function(){try{var s=localStorage.getItem("theme");if(s==="dark"||(!s&&window.matchMedia("(prefers-color-scheme: dark)").matches)){document.documentElement.classList.add("dark")}else{document.documentElement.classList.remove("dark")}}catch(_){}})();"#;

/// Wraps trusted server-generated markup (e.g. server-rendered QR SVG) for unescaped insertion.
pub fn trusted_html(html: String) -> Unescaped<String> {
    Unescaped::new_unchecked(html)
}

/// Loads the bundled assets (`APP_JS` and `APP_CSS`):
/// 1. Tries `AssetBundle::load()` next to the executable (production deployment / `topcoat dev`).
/// 2. Walks up ancestor directories of `current_exe()` (covering both classic `target/<profile>/deps/`
///    and Cargo 1.99's `target/<profile>/build/<crate>/<hash>/out/` test runner paths).
/// 3. Falls back to an in-memory `Manifest` catalog if `topcoat asset bundle` has not been run yet
///    so `Router::handle` tests work seamlessly in both bundled and unbundled environments.
pub fn load_asset_config() -> AssetConfig {
    if let Ok(bundle) = AssetBundle::load()
        && bundle.get(APP_JS.id()).is_some()
        && bundle.get(APP_CSS.id()).is_some()
    {
        return AssetConfig::serve(bundle);
    }

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors().skip(1).take(6) {
            let dir = ancestor.join("assets");
            if let Ok(bundle) = AssetBundle::load_dir(&dir)
                && bundle.get(APP_JS.id()).is_some()
                && bundle.get(APP_CSS.id()).is_some()
            {
                return AssetConfig::serve(bundle);
            }
        }
    }

    // Without a bundle the URLs below are not served; only acceptable in tests.
    tracing::error!(
        "no asset bundle found next to the executable; run `topcoat asset bundle` \
         (CSS and JavaScript will not load)"
    );
    let fallback_manifest = Manifest {
        version: MANIFEST_VERSION,
        assets: vec![
            ManifestEntry {
                id: APP_JS.id(),
                file: "app.js".to_owned(),
                hash: "0".to_owned(),
                content_type: "text/javascript".to_owned(),
            },
            ManifestEntry {
                id: APP_CSS.id(),
                file: "tailwind.css".to_owned(),
                hash: "0".to_owned(),
                content_type: "text/css".to_owned(),
            },
        ],
    };
    AssetConfig::hosted_at("/_topcoat/assets", fallback_manifest)
}

/// Renders a Topcoat `View` to an HTTP `Response` with the specified `StatusCode`
/// and `Content-Type: text/html; charset=utf-8`.
pub async fn render_html_response(
    cx: &Cx,
    status: StatusCode,
    view: impl View,
) -> TopcoatResult<Response> {
    let html = view.single().await?.render(cx);
    let mut resp = Response::new(Body::from(html));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    Ok(resp)
}

/// Root HTML layout component matching `app/views/layouts/application.html.erb` 1:1.
#[component]
pub async fn app_shell(
    cx: &Cx,
    #[default] title: Option<String>,
    #[default] child: Child<'_>,
) -> TopcoatResult<impl View> {
    let page_title = title.unwrap_or_else(|| "FrankMega".to_owned());
    let lang = locale(cx).id().to_string();
    let csrf = session_csrf_token(cx);
    let nonce = csp_nonce(cx).to_owned();
    let auth = current_auth(cx);
    let is_authed = auth.is_some();

    Ok(view! {
        <!DOCTYPE html>
        <html class="h-full" lang=(lang) data-controller="theme">
            <head>
                <title>(page_title)</title>
                <meta name="viewport" content="width=device-width,initial-scale=1">
                <meta name="apple-mobile-web-app-capable" content="yes">
                <meta name="application-name" content="FrankMega">
                <meta name="mobile-web-app-capable" content="yes">
                <meta name="csrf-param" content="authenticity_token">
                <meta name="csrf-token" content=(csrf)>
                <meta name="csp-nonce" content=(&nonce)>

                <link rel="icon" href="/icon.png" type="image/png">
                <link rel="icon" href="/icon.svg" type="image/svg+xml">
                <link rel="apple-touch-icon" href="/icon.png">

                <script nonce=(&nonce)>
                    (Unescaped::new_unchecked(FOUC_THEME_SCRIPT))
                </script>
                <link rel="stylesheet" href=(APP_CSS)>
                <script type="module" src=(APP_JS) nonce=(&nonce)></script>
            </head>

            <body
                class="h-full bg-surface dark:bg-dark-bg text-gray-900 dark:text-gray-100"
            >
                if let Some(authed) = auth {
                    let is_admin = authed.user.is_admin();
                    navbar(email: authed.user.email_address, is_admin: is_admin)
                }

                <main class=(if is_authed { "pt-16" } else { "" })>(child)</main>
            </body>
        </html>
    })
}
