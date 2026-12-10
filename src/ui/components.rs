use topcoat::{
    Result as TopcoatResult,
    context::Cx,
    view::{Child, View, component, view},
};

use crate::{
    db::{shared_files::SharedFileRow, timestamp::SqliteTimestamp},
    i18n::{format_human_size, t},
    middleware::{current_flash, session_csrf_token},
};

pub const INPUT_CLASS: &str = "w-full px-4 py-3 rounded-lg border border-gray-300 dark:border-gray-600 dark:bg-gray-800 dark:text-white focus:ring-2 focus:ring-primary focus:border-transparent";
pub const LABEL_CLASS: &str = "block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1";
pub const PRIMARY_BTN_FULL_CLASS: &str = "w-full py-3 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors cursor-pointer";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusBadgeKind {
    Active,
    Inactive,
    Expired,
    Exhausted,
    Enabled,
    Disabled,
    Banned,
    Pending,
    Used,
}

#[component]
pub async fn csrf_input(cx: &Cx) -> TopcoatResult<impl View> {
    let token = session_csrf_token(cx);
    Ok(view! { <input type="hidden" name="authenticity_token" value=(token)> })
}

#[component]
pub async fn method_override_input(cx: &Cx, method: &'static str) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! { <input type="hidden" name="_method" value=(method)> })
}

/// Top navigation bar matching `app/views/shared/_navbar.html.erb` 1:1.
#[component]
pub async fn navbar(cx: &Cx, email: String, is_admin: bool) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! {
        <nav
            class="fixed top-0 left-0 right-0 z-40 bg-white dark:bg-dark-surface border-b border-gray-200 dark:border-gray-700 shadow-sm"
        >
            <div class="max-w-6xl mx-auto px-4">
                <div class="flex items-center justify-between h-16">
                    <div class="flex items-center gap-6">
                        <a href="/" class="flex items-center gap-2">
                            <span class="text-2xl font-bold text-primary">"Frank"</span>
                            <span
                                class="text-2xl font-bold text-gray-900 dark:text-white"
                            >
                                "Mega"
                            </span>
                        </a>

                        <div class="flex items-center gap-4">
                            if is_admin {
                                <a
                                    href="/admin"
                                    class="text-sm font-medium text-gray-600 dark:text-gray-300 hover:text-primary transition-colors"
                                >
                                    (t!(shared_navbar_admin))
                                </a>
                            }
                        </div>
                    </div>

                    <div class="flex items-center gap-3">
                        <button
                            type="button"
                            data-action="click->theme#toggle"
                            class="p-2 rounded-lg text-gray-500 dark:text-gray-400 hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
                        >
                            <svg
                                data-theme-target="lightIcon"
                                xmlns="http://www.w3.org/2000/svg"
                                class="h-5 w-5 hidden dark:block"
                                viewBox="0 0 20 20"
                                fill="currentColor"
                            >
                                <path
                                    fill-rule="evenodd"
                                    d="M10 2a1 1 0 011 1v1a1 1 0 11-2 0V3a1 1 0 011-1zm4 8a4 4 0 11-8 0 4 4 0 018 0zm-.464 4.95l.707.707a1 1 0 001.414-1.414l-.707-.707a1 1 0 00-1.414 1.414zm2.12-10.607a1 1 0 010 1.414l-.706.707a1 1 0 11-1.414-1.414l.707-.707a1 1 0 011.414 0zM17 11a1 1 0 100-2h-1a1 1 0 100 2h1zm-7 4a1 1 0 011 1v1a1 1 0 11-2 0v-1a1 1 0 011-1zM5.05 6.464A1 1 0 106.465 5.05l-.708-.707a1 1 0 00-1.414 1.414l.707.707zm1.414 8.486l-.707.707a1 1 0 01-1.414-1.414l.707-.707a1 1 0 011.414 1.414zM4 11a1 1 0 100-2H3a1 1 0 000 2h1z"
                                    clip-rule="evenodd"
                                ></path>
                            </svg>
                            <svg
                                data-theme-target="darkIcon"
                                xmlns="http://www.w3.org/2000/svg"
                                class="h-5 w-5 block dark:hidden"
                                viewBox="0 0 20 20"
                                fill="currentColor"
                            >
                                <path
                                    d="M17.293 13.293A8 8 0 016.707 2.707a8.001 8.001 0 1010.586 10.586z"
                                ></path>
                            </svg>
                        </button>

                        <div class="relative" data-controller="dropdown">
                            <button
                                type="button"
                                data-action="click->dropdown#toggle"
                                class="flex items-center gap-1 text-sm text-gray-600 dark:text-gray-300 hover:text-primary transition-colors cursor-pointer"
                            >
                                (email)
                                <svg
                                    xmlns="http://www.w3.org/2000/svg"
                                    class="h-4 w-4"
                                    viewBox="0 0 20 20"
                                    fill="currentColor"
                                >
                                    <path
                                        fill-rule="evenodd"
                                        d="M5.23 7.21a.75.75 0 011.06.02L10 11.168l3.71-3.938a.75.75 0 111.08 1.04l-4.25 4.5a.75.75 0 01-1.08 0l-4.25-4.5a.75.75 0 01.02-1.06z"
                                        clip-rule="evenodd"
                                    ></path>
                                </svg>
                            </button>
                            <div
                                data-dropdown-target="menu"
                                class="hidden absolute right-0 mt-2 w-48 bg-white dark:bg-dark-surface rounded-lg shadow-lg border border-gray-200 dark:border-gray-700 py-1 z-50"
                            >
                                <a
                                    href="/profile"
                                    class="block px-4 py-2 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800"
                                >
                                    (t!(shared_navbar_profile))
                                </a>
                                <a
                                    href="/terms"
                                    class="block px-4 py-2 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800"
                                >
                                    (t!(shared_navbar_terms))
                                </a>
                                <form method="post" action="/session" class="w-full">
                                    method_override_input(method: "delete")
                                    csrf_input()
                                    <button
                                        type="submit"
                                        class="w-full text-left px-4 py-2 text-sm text-gray-700 dark:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800 cursor-pointer"
                                    >
                                        (t!(shared_navbar_log_out))
                                    </button>
                                </form>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </nav>
    })
}

/// Shared centered authentication/form card wrapper (`min-h-screen flex items-center justify-center`).
#[component]
pub async fn centered_card(
    cx: &Cx,
    heading: String,
    #[default] subtitle: Option<String>,
    #[default] child: Child<'_>,
) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! {
        <div class="min-h-screen flex items-center justify-center">
            <div class="w-full max-w-md">
                <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                    <h1 class="text-3xl font-bold text-center text-primary mb-2">
                        (heading)
                    </h1>
                    if let Some(sub) = subtitle {
                        <p class="text-center text-gray-600 dark:text-gray-400 mb-8">
                            (sub)
                        </p>
                    }
                    (child)
                </div>
            </div>
        </div>
    })
}

/// Renders active flash `alert` and `notice` banners from `current_flash(cx)`.
#[component]
pub async fn flash_banners(
    cx: &Cx,
    #[default(true)] show_alert: bool,
    #[default(true)] show_notice: bool,
    #[default(true)] with_margin_bottom: bool,
) -> TopcoatResult<impl View> {
    let flash = current_flash(cx);
    let alert_cls = if with_margin_bottom {
        "bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-3 mb-4 text-sm text-red-700 dark:text-red-300"
    } else {
        "bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-3 text-sm text-red-700 dark:text-red-300"
    };
    let notice_cls = if with_margin_bottom {
        "bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg p-3 mb-4 text-sm text-green-700 dark:text-green-300"
    } else {
        "bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg p-3 text-sm text-green-700 dark:text-green-300"
    };

    Ok(view! {
        if show_alert && let Some(alert) = flash.alert {
            <div class=(alert_cls)>(alert)</div>
        }
        if show_notice && let Some(notice) = flash.notice {
            <div class=(notice_cls)>(notice)</div>
        }
    })
}

/// Validation errors summary box matching `app/views/shared/_form_errors.html.erb` 1:1.
#[component]
pub async fn form_errors(cx: &Cx, errors: Vec<String>) -> TopcoatResult<impl View> {
    let _ = cx;
    let count = errors.len();
    Ok(view! {
        if !errors.is_empty() {
            <div
                class="bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 rounded-lg p-4 mb-4"
            >
                <div class="flex">
                    <div class="ml-3">
                        <h3 class="text-sm font-medium text-red-800 dark:text-red-300">
                            (t!(shared_form_errors_heading, count: count))
                        </h3>
                        <ul
                            class="mt-2 text-sm text-red-700 dark:text-red-400 list-disc list-inside"
                        >
                            for msg in errors {
                                <li>(msg)</li>
                            }
                        </ul>
                    </div>
                </div>
            </div>
        }
    })
}

/// Copy-to-clipboard readonly input + button matching `uploads/show.html.erb` and `admin/invitations/index.html.erb`.
#[component]
pub async fn clipboard_box(
    cx: &Cx,
    value: String,
    #[default] label: Option<String>,
    #[default] compact: bool,
) -> TopcoatResult<impl View> {
    let _ = cx;
    let wrapper_cls = if compact { "mt-2" } else { "mb-6" };
    let input_cls = if compact {
        "flex-1 px-3 py-2 rounded-l-lg border border-green-300 dark:border-green-700 dark:bg-gray-800 dark:text-white bg-white text-sm font-mono"
    } else {
        "flex-1 px-4 py-3 rounded-l-lg border border-gray-300 dark:border-gray-600 dark:bg-gray-800 dark:text-white bg-gray-50 text-sm"
    };
    let btn_cls = if compact {
        "px-4 py-2 bg-primary hover:bg-primary-hover text-white font-semibold rounded-r-lg transition-colors text-sm"
    } else {
        "px-4 py-3 bg-primary hover:bg-primary-hover text-white font-semibold rounded-r-lg transition-colors text-sm"
    };

    Ok(view! {
        <div
            class=(wrapper_cls)
            data-controller="clipboard"
            data-clipboard-copied-text-value=(t!(js_copied))
        >
            if let Some(lbl) = label {
                <label class=(LABEL_CLASS)>(lbl)</label>
            }
            <div class="flex">
                <input
                    type="text"
                    readonly=""
                    value=(value)
                    data-clipboard-target="source"
                    class=(input_cls)
                >
                <button
                    type="button"
                    data-action="click->clipboard#copy"
                    class=(btn_cls)
                >
                    (t!(shared_actions_copy))
                </button>
            </div>
        </div>
    })
}

/// Reusable status badge pill across file cards, profile 2FA, and admin tables.
#[component]
pub async fn status_badge(
    cx: &Cx,
    kind: StatusBadgeKind,
    #[default] large: bool,
) -> TopcoatResult<impl View> {
    let _ = cx;
    let size_cls = if large {
        "inline-flex items-center px-3 py-1 rounded-full text-sm font-medium"
    } else {
        "inline-flex items-center px-2 py-1 rounded-full text-xs font-medium"
    };

    let color_cls = match kind {
        StatusBadgeKind::Active | StatusBadgeKind::Enabled | StatusBadgeKind::Used => {
            "bg-green-100 dark:bg-green-900/30 text-green-800 dark:text-green-300"
        }
        StatusBadgeKind::Expired => {
            "bg-yellow-100 dark:bg-yellow-900/30 text-yellow-800 dark:text-yellow-300"
        }
        StatusBadgeKind::Exhausted | StatusBadgeKind::Banned => {
            "bg-red-100 dark:bg-red-900/30 text-red-800 dark:text-red-300"
        }
        StatusBadgeKind::Pending => {
            "bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300"
        }
        StatusBadgeKind::Inactive | StatusBadgeKind::Disabled => {
            "bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300"
        }
    };

    let full_cls = format!("{size_cls} {color_cls}");

    Ok(view! {
        <span class=(full_cls)>
            match kind {
                StatusBadgeKind::Active => (t!(shared_status_active)),
                StatusBadgeKind::Inactive => (t!(shared_status_inactive)),
                StatusBadgeKind::Expired => (t!(shared_status_expired)),
                StatusBadgeKind::Exhausted => (t!(shared_status_exhausted)),
                StatusBadgeKind::Enabled => (t!(shared_status_enabled)),
                StatusBadgeKind::Disabled => (t!(shared_status_disabled)),
                StatusBadgeKind::Banned => (t!(shared_status_banned)),
                StatusBadgeKind::Pending => (t!(shared_status_pending)),
                StatusBadgeKind::Used => (t!(shared_status_used)),
            }
        </span>
    })
}

/// Shared file row card matching `app/views/uploads/_shared_file.html.erb` 1:1.
#[component]
pub async fn shared_file_card(
    cx: &Cx,
    file: SharedFileRow,
    now: SqliteTimestamp,
) -> TopcoatResult<impl View> {
    let _ = cx;
    let dom_id = format!("shared_file_{}", file.id);
    let human_size = format_human_size(u64::try_from(file.file_size.max(0)).unwrap_or(0));
    let badge_kind = if file.is_active(now) {
        StatusBadgeKind::Active
    } else if file.is_expired(now) {
        StatusBadgeKind::Expired
    } else {
        StatusBadgeKind::Exhausted
    };
    let upload_url = format!("/uploads/{}", file.id);

    Ok(view! {
        <div
            id=(dom_id)
            class="bg-white dark:bg-dark-surface rounded-xl shadow p-4 flex items-center justify-between"
        >
            <div class="flex-1 min-w-0">
                <h3
                    class="text-sm font-semibold text-gray-900 dark:text-white truncate"
                >
                    (file.original_filename)
                </h3>
                <p class="text-xs text-gray-500 dark:text-gray-400">
                    (human_size)
                    " \u{00b7} "
                    (file.download_count)
                    "/"
                    (file.max_downloads)
                    " "
                    (t!(uploads_shared_file_downloads))
                </p>
            </div>

            <div class="flex items-center gap-2 ml-4">
                status_badge(kind: badge_kind)

                <a href=(&upload_url) class="text-primary hover:text-primary-hover">
                    <svg
                        xmlns="http://www.w3.org/2000/svg"
                        class="h-5 w-5"
                        viewBox="0 0 20 20"
                        fill="currentColor"
                    >
                        <path
                            d="M11 3a1 1 0 100 2h2.586l-6.293 6.293a1 1 0 101.414 1.414L15 6.414V9a1 1 0 102 0V4a1 1 0 00-1-1h-5z"
                        ></path>
                        <path
                            d="M5 5a2 2 0 00-2 2v8a2 2 0 002 2h8a2 2 0 002-2v-3a1 1 0 10-2 0v3H5V7h3a1 1 0 000-2H5z"
                        ></path>
                    </svg>
                </a>

                <form method="post" action=(&upload_url)>
                    method_override_input(method: "delete")
                    csrf_input()
                    <button
                        type="submit"
                        class="text-red-500 hover:text-red-700"
                        data-turbo-confirm=(t!(shared_confirm_delete_file))
                    >
                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            class="h-5 w-5"
                            viewBox="0 0 20 20"
                            fill="currentColor"
                        >
                            <path
                                fill-rule="evenodd"
                                d="M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z"
                                clip-rule="evenodd"
                            ></path>
                        </svg>
                    </button>
                </form>
            </div>
        </div>
    })
}

/// Real-time download notification toast matching `app/views/shared/_download_toast.html.erb` 1:1.
#[component]
pub async fn download_toast(
    cx: &Cx,
    original_filename: String,
    download_count: i64,
    max_downloads: i64,
) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! {
        <div
            class="bg-white dark:bg-dark-surface rounded-lg shadow-lg p-4 border border-gray-200 dark:border-gray-700 max-w-sm"
            data-controller="notification"
            data-notification-duration-value="5000"
        >
            <div class="flex items-start gap-3">
                <div class="flex-shrink-0">
                    <svg
                        xmlns="http://www.w3.org/2000/svg"
                        class="h-5 w-5 text-primary"
                        viewBox="0 0 20 20"
                        fill="currentColor"
                    >
                        <path
                            fill-rule="evenodd"
                            d="M3 17a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zm3.293-7.707a1 1 0 011.414 0L9 10.586V3a1 1 0 112 0v7.586l1.293-1.293a1 1 0 111.414 1.414l-3 3a1 1 0 01-1.414 0l-3-3a1 1 0 010-1.414z"
                            clip-rule="evenodd"
                        ></path>
                    </svg>
                </div>
                <div class="flex-1 min-w-0">
                    <p class="text-sm font-medium text-gray-900 dark:text-white">
                        (t!(shared_download_toast_file_downloaded))
                    </p>
                    <p class="text-xs text-gray-500 dark:text-gray-400 truncate">
                        (original_filename)
                        " ("
                        (download_count)
                        "/"
                        (max_downloads)
                        ")"
                    </p>
                </div>
            </div>
        </div>
    })
}
