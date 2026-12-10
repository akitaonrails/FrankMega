use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, path_param, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    db::{
        shared_files::{self, SharedFileRow},
        timestamp::SqliteTimestamp,
        users,
    },
    i18n::{format_human_size, t},
    middleware::require_user,
    routes::plain_not_found,
    ui::{app_shell, flash_banners, render_html_response, shared_file_card},
};

path_param!(*unmatched);

/// Minimal authenticated dashboard placeholder for `GET /` (Phase 3 replaces with full upload form).
#[route(GET "/")]
pub async fn root_dashboard(cx: &Cx) -> TopcoatResult<Response> {
    render_dashboard_placeholder(cx).await
}

/// Minimal authenticated dashboard placeholder for `GET /uploads/new` (Phase 3 replaces with full upload form).
#[route(GET "/uploads/new")]
pub async fn uploads_new_placeholder(cx: &Cx) -> TopcoatResult<Response> {
    render_dashboard_placeholder(cx).await
}

async fn render_dashboard_placeholder(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);
    let now = SqliteTimestamp::now();

    let storage_used = users::storage_used(state.db.pool(), auth.user.id)
        .await
        .unwrap_or(0);
    let disk_quota = auth
        .user
        .effective_disk_quota(state.config.user_disk_quota_bytes);
    let active_files = shared_files::list_active_for_user(state.db.pool(), auth.user.id, now)
        .await
        .unwrap_or_default();
    let inactive_files = shared_files::list_inactive_for_user(state.db.pool(), auth.user.id, now)
        .await
        .unwrap_or_default();

    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(
                dashboard_placeholder_view(
                    storage_used: storage_used,
                    disk_quota: disk_quota,
                    active_files: active_files,
                    inactive_files: inactive_files,
                    now: now
                )
            )
        },
    )
    .await
}

/// Auth-first catch-all route matching Rails `match "*unmatched", to: "application#route_not_found", via: :all`:
/// - Unauthenticated -> `302 /setup` (when `users == 0`) or `302 /session/new`
/// - Authenticated -> `404 Not Found` plain text `"Not Found"`
#[route(* "/{*unmatched}")]
pub async fn catch_all_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _ = unmatched(cx);
    route_not_found(cx).await
}

#[route([POST, PUT, PATCH, DELETE] "/")]
pub async fn root_unmatched_method(cx: &Cx) -> TopcoatResult<Response> {
    route_not_found(cx).await
}

pub async fn route_not_found(cx: &Cx) -> TopcoatResult<Response> {
    let _auth = require_user(cx).await?;
    Ok(plain_not_found())
}

#[component]
async fn dashboard_placeholder_view(
    cx: &Cx,
    storage_used: u64,
    disk_quota: u64,
    active_files: Vec<SharedFileRow>,
    inactive_files: Vec<SharedFileRow>,
    now: SqliteTimestamp,
) -> TopcoatResult<impl View> {
    let _ = cx;
    let usage_pct = if disk_quota > 0 {
        ((storage_used as f64 / disk_quota as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let bar_color = if usage_pct > 90.0 {
        "bg-danger"
    } else if usage_pct > 70.0 {
        "bg-warning"
    } else {
        "bg-success"
    };
    let bar_cls = format!("{bar_color} h-2.5 rounded-full transition-all duration-300");
    let width_style = format!("width: {usage_pct:.1}%");
    let used_human = format_human_size(storage_used);
    let total_human = format_human_size(disk_quota);

    Ok(view! {
        <div class="max-w-2xl mx-auto py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-2xl font-bold text-gray-900 dark:text-white mb-6">
                    (t!(uploads_new_heading))
                </h1>

                <div class="mb-6 p-4 bg-gray-50 dark:bg-gray-800 rounded-lg">
                    <div class="flex justify-between items-center mb-2">
                        <span
                            class="text-sm font-medium text-gray-700 dark:text-gray-300"
                        >
                            (t!(shared_storage_label))
                        </span>
                        <span class="text-sm text-gray-500 dark:text-gray-400">
                            (t!(shared_storage_used, used: used_human, total: total_human))
                        </span>
                    </div>
                    <div class="w-full bg-gray-200 dark:bg-gray-700 rounded-full h-2.5">
                        <div class=(bar_cls) style=(width_style)></div>
                    </div>
                    if usage_pct > 90.0 {
                        <p class="mt-2 text-xs text-danger font-medium">
                            (t!(shared_storage_almost_full))
                        </p>
                    }
                </div>

                flash_banners()
            </div>

            <div id="toast_notifications" class="fixed top-20 right-4 z-50 space-y-2"></div>

            if !active_files.is_empty() {
                <h2
                    class="text-lg font-semibold text-gray-900 dark:text-white mt-8 mb-3"
                >
                    (t!(uploads_new_active_files))
                </h2>
                <div class="space-y-3">
                    for file in active_files {
                        shared_file_card(file: file, now: now)
                    }
                </div>
            }

            if !inactive_files.is_empty() {
                <h2
                    class="text-lg font-semibold text-gray-500 dark:text-gray-400 mt-8 mb-3"
                >
                    (t!(uploads_new_expired_exhausted))
                </h2>
                <div class="space-y-3 opacity-60">
                    for file in inactive_files {
                        shared_file_card(file: file, now: now)
                    }
                </div>
            }
        </div>
    })
}
