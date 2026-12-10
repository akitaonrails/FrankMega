use jiff::Timestamp;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    l10n::locale,
    router::{StatusCode, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    db::{
        sessions::{self, SessionRow},
        users::{self, UserRow},
        webauthn_credentials::{self, WebauthnCredentialRow},
    },
    error::AppError,
    i18n::{resolve_plain, t, time_ago_in_words, truncate_chars},
    middleware::{
        UrlForm, found_redirect, require_user, reset_ephemeral_session, set_flash_alert,
        set_flash_notice, terminate_session,
    },
    routes::collect_password_errors,
    ui::{
        INPUT_CLASS, LABEL_CLASS, StatusBadgeKind, app_shell, csrf_input, flash_banners,
        form_errors, method_override_input, render_html_response, status_badge,
    },
};

#[route(GET "/profile")]
pub async fn profile_show(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    let (credentials, active_sessions) = load_profile_lists(state, auth.user.id).await?;

    render_html_response(
        cx,
        StatusCode::OK,
        view! {
            app_shell(
                profile_page_content(
                    user: auth.user,
                    current_session_id: auth.session.id,
                    credentials: credentials,
                    sessions: active_sessions,
                    errors: Vec::new()
                )
            )
        },
    )
    .await
}

#[route([PATCH, PUT] "/profile")]
pub async fn profile_update(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    let current_password = form.get_str("current_password");
    let new_password = form.get_str("user[password]");
    let password_confirmation = form.get_str("user[password_confirmation]");

    let current_ok = auth.user.authenticate(current_password);
    let mut errors = Vec::new();
    if !current_ok {
        errors.push(resolve_plain(
            &t!(flash_profiles_current_password_required),
            cx,
        ));
    } else if !new_password.is_empty() || !password_confirmation.is_empty() {
        collect_password_errors(cx, new_password, password_confirmation, &mut errors);
    }

    if !errors.is_empty() {
        let (credentials, active_sessions) = load_profile_lists(state, auth.user.id).await?;
        return render_html_response(
            cx,
            StatusCode::UNPROCESSABLE_ENTITY,
            view! {
                app_shell(
                    profile_page_content(
                        user: auth.user,
                        current_session_id: auth.session.id,
                        credentials: credentials,
                        sessions: active_sessions,
                        errors: errors
                    )
                )
            },
        )
        .await;
    }

    if !new_password.is_empty() {
        users::update_password(state.db.pool(), auth.user.id, new_password)
            .await
            .map_err(|e| std::io::Error::other(format!("password update failed: {e}")))?;
    }

    sessions::delete_other_sessions_for_user(state.db.pool(), auth.user.id, auth.session.id)
        .await
        .map_err(|e| std::io::Error::other(format!("failed to revoke other sessions: {e}")))?;

    set_flash_notice(cx, resolve_plain(&t!(flash_profiles_update_notice), cx));
    Ok(found_redirect("/profile"))
}

#[route(DELETE "/profile")]
pub async fn profile_destroy(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    let current_password = form.get_str("current_password");
    if !auth.user.authenticate(current_password) {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_profiles_current_password_required), cx),
        );
        return Ok(found_redirect("/profile"));
    }

    if users::is_sole_admin(state.db.pool(), &auth.user)
        .await
        .unwrap_or(true)
    {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_profiles_destroy_sole_admin), cx),
        );
        return Ok(found_redirect("/profile"));
    }

    match users::delete_user_cascade(&state.db, auth.user.id, Some(&state.config.storage_path))
        .await
    {
        Ok(_) => {
            state.notifications.disconnect_user(auth.user.id);
            terminate_session(cx).await?;
            reset_ephemeral_session(cx);
            set_flash_notice(cx, resolve_plain(&t!(flash_profiles_destroy_notice), cx));
            Ok(found_redirect("/session/new"))
        }
        Err(AppError::Forbidden(_)) => {
            set_flash_alert(
                cx,
                resolve_plain(&t!(flash_profiles_destroy_sole_admin), cx),
            );
            Ok(found_redirect("/profile"))
        }
        Err(e) => Err(std::io::Error::other(format!("account deletion failed: {e}")).into()),
    }
}

async fn load_profile_lists(
    state: &AppState,
    user_id: i64,
) -> TopcoatResult<(Vec<WebauthnCredentialRow>, Vec<SessionRow>)> {
    let credentials = webauthn_credentials::list_for_user(state.db.pool(), user_id)
        .await
        .map_err(|e| std::io::Error::other(format!("failed to load credentials: {e}")))?;
    let active_sessions = sessions::list_for_user(state.db.pool(), user_id)
        .await
        .map_err(|e| std::io::Error::other(format!("failed to load sessions: {e}")))?;
    Ok((credentials, active_sessions))
}

#[component]
async fn profile_page_content(
    cx: &Cx,
    user: UserRow,
    current_session_id: i64,
    credentials: Vec<WebauthnCredentialRow>,
    sessions: Vec<SessionRow>,
    errors: Vec<String>,
) -> TopcoatResult<impl View> {
    let now = Timestamp::now();
    let loc_code = locale(cx).id().to_string();

    Ok(view! {
        <div class="max-w-4xl mx-auto py-8 space-y-8">
            <h1 class="text-3xl font-bold text-gray-900 dark:text-white">
                (t!(profiles_show_heading))
            </h1>

            flash_banners(with_margin_bottom: false)

            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6">
                <h2 class="text-xl font-semibold text-gray-900 dark:text-white mb-4">
                    (t!(profiles_show_change_password))
                </h2>

                form_errors(errors: errors)

                <form method="post" action="/profile" class="space-y-4">
                    method_override_input(method: "patch")
                    csrf_input()

                    <div>
                        <label for="current_password" class=(LABEL_CLASS)>
                            (t!(profiles_show_current_password))
                        </label>
                        <input
                            type="password"
                            name="current_password"
                            id="current_password"
                            required=""
                            autocomplete="current-password"
                            class=(INPUT_CLASS)
                        >
                    </div>

                    <div>
                        <label for="user_password" class=(LABEL_CLASS)>
                            (t!(profiles_show_new_password))
                        </label>
                        <input
                            type="password"
                            name="user[password]"
                            id="user_password"
                            autocomplete="new-password"
                            class=(INPUT_CLASS)
                        >
                    </div>

                    <div>
                        <label for="user_password_confirmation" class=(LABEL_CLASS)>
                            "Password confirmation"
                        </label>
                        <input
                            type="password"
                            name="user[password_confirmation]"
                            id="user_password_confirmation"
                            autocomplete="new-password"
                            class=(INPUT_CLASS)
                        >
                    </div>

                    <button
                        type="submit"
                        class="py-2 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors cursor-pointer"
                    >
                        (t!(profiles_show_update_password))
                    </button>
                </form>
            </div>

            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6">
                <h2 class="text-xl font-semibold text-gray-900 dark:text-white mb-4">
                    (t!(profiles_show_two_factor_auth))
                </h2>

                if user.otp_required {
                    <div class="flex items-center gap-3 mb-4">
                        status_badge(kind: StatusBadgeKind::Enabled, large: true)
                    </div>
                    <form method="post" action="/two_factor" class="space-y-4">
                        method_override_input(method: "delete")
                        csrf_input()

                        <div>
                            <label
                                for="two_factor_disable_password"
                                class=(LABEL_CLASS)
                            >
                                (t!(profiles_show_current_password))
                            </label>
                            <input
                                type="password"
                                name="current_password"
                                id="two_factor_disable_password"
                                required=""
                                autocomplete="current-password"
                                class=(INPUT_CLASS)
                            >
                        </div>

                        <div>
                            <label for="two_factor_disable_otp" class=(LABEL_CLASS)>
                                (t!(profiles_show_enter_code_to_disable))
                            </label>
                            <input
                                type="text"
                                name="otp_code"
                                id="two_factor_disable_otp"
                                required=""
                                inputmode="numeric"
                                pattern="[0-9]{6}"
                                maxlength="6"
                                class="w-64 px-4 py-3 rounded-lg border border-gray-300 dark:border-gray-600 dark:bg-gray-800 dark:text-white focus:ring-2 focus:ring-primary focus:border-transparent"
                            >
                        </div>

                        <button
                            type="submit"
                            data-turbo-confirm=(t!(shared_confirm_disable_2fa))
                            class="py-2 px-4 bg-danger hover:bg-red-700 text-white font-semibold rounded-lg transition-colors cursor-pointer"
                        >
                            (t!(profiles_show_disable_2fa))
                        </button>
                    </form>
                } else {
                    <p class="text-gray-600 dark:text-gray-400 mb-4">
                        (t!(profiles_show_two_factor_description))
                    </p>
                    <form method="post" action="/two_factor" class="space-y-4">
                        csrf_input()
                        <div>
                            <label for="two_factor_enable_password" class=(LABEL_CLASS)>
                                (t!(profiles_show_current_password))
                            </label>
                            <input
                                type="password"
                                name="current_password"
                                id="two_factor_enable_password"
                                required=""
                                autocomplete="current-password"
                                class=(INPUT_CLASS)
                            >
                        </div>
                        <button
                            type="submit"
                            class="py-2 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors cursor-pointer"
                        >
                            (t!(profiles_show_enable_2fa))
                        </button>
                    </form>
                }
            </div>

            <div
                class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6"
                data-controller="webauthn"
            >
                <div class="flex items-center justify-between mb-4">
                    <h2 class="text-xl font-semibold text-gray-900 dark:text-white">
                        (t!(profiles_show_passkeys))
                    </h2>
                    <button
                        type="button"
                        data-action="click->webauthn#register"
                        data-webauthn-prompt-value=(t!(js_passkey_name_prompt))
                        data-webauthn-default-name-value=(t!(js_passkey_default_name))
                        data-webauthn-register-failed-value=(t!(js_passkey_register_failed))
                        data-webauthn-auth-failed-value=(t!(js_passkey_auth_failed))
                        data-webauthn-unknown-error-value=(t!(js_unknown_error))
                        class="py-2 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors text-sm"
                    >
                        (t!(profiles_show_add_passkey))
                    </button>
                </div>

                <div class="mb-4">
                    <label for="webauthn_current_password" class=(LABEL_CLASS)>
                        (t!(profiles_show_current_password))
                    </label>
                    <input
                        type="password"
                        id="webauthn_current_password"
                        autocomplete="current-password"
                        required=""
                        data-webauthn-target="currentPassword"
                        class=(INPUT_CLASS)
                    >
                </div>

                if !credentials.is_empty() {
                    <div class="space-y-3">
                        for cred in credentials {
                            let cred_name = cred.nickname.unwrap_or_else(
                                || "Passkey".to_owned(),
                            );
                            let added_time = time_ago_in_words(
                                cred.created_at.as_timestamp(),
                                now,
                                &loc_code,
                            );
                            let delete_url = format!("/webauthn/credentials/{}", cred.id);

                            <div
                                class="flex items-center justify-between p-3 bg-gray-50 dark:bg-gray-800 rounded-lg"
                            >
                                <div>
                                    <p class="font-medium text-gray-900 dark:text-white">
                                        (cred_name)
                                    </p>
                                    <p class="text-sm text-gray-500 dark:text-gray-400">
                                        (t!(profiles_show_added_ago, time: added_time))
                                    </p>
                                </div>
                                <form
                                    method="post"
                                    action=(delete_url)
                                    class="flex items-center gap-2"
                                >
                                    method_override_input(method: "delete")
                                    csrf_input()
                                    <input
                                        type="password"
                                        name="current_password"
                                        required=""
                                        autocomplete="current-password"
                                        placeholder=(t!(profiles_show_current_password))
                                        class="w-36 px-3 py-2 text-sm rounded-lg border border-gray-300 dark:border-gray-600 dark:bg-gray-800 dark:text-white focus:ring-2 focus:ring-primary focus:border-transparent"
                                    >
                                    <button
                                        type="submit"
                                        data-turbo-confirm=(t!(shared_confirm_remove_passkey))
                                        class="text-sm text-red-600 hover:text-red-800 dark:text-red-400 cursor-pointer"
                                    >
                                        (t!(shared_actions_remove))
                                    </button>
                                </form>
                            </div>
                        }
                    </div>
                } else {
                    <p class="text-gray-500 dark:text-gray-400">
                        (t!(profiles_show_no_passkeys))
                    </p>
                }
            </div>

            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6">
                <h2 class="text-xl font-semibold text-gray-900 dark:text-white mb-4">
                    (t!(profiles_show_active_sessions))
                </h2>
                <div class="space-y-3">
                    for sess in sessions {
                        let ua_trunc = truncate_chars(
                            sess.user_agent.as_deref().unwrap_or(""),
                            60,
                        );
                        let ip_text = sess.ip_address.unwrap_or_default();
                        let created_ago = time_ago_in_words(
                            sess.created_at.as_timestamp(),
                            now,
                            &loc_code,
                        );
                        let is_current = sess.id == current_session_id;

                        <div
                            class="flex items-center justify-between p-3 bg-gray-50 dark:bg-gray-800 rounded-lg"
                        >
                            <div>
                                <p class="text-sm text-gray-700 dark:text-gray-300">
                                    (ua_trunc)
                                </p>
                                <p class="text-xs text-gray-500 dark:text-gray-400">
                                    (ip_text)
                                    " \u{00b7} "
                                    (created_ago)
                                    " ago"
                                    if is_current {
                                        " "
                                        <span
                                            class="text-green-600 dark:text-green-400 font-medium"
                                        >
                                            (t!(profiles_show_current_session))
                                        </span>
                                    }
                                </p>
                            </div>
                        </div>
                    }
                </div>
            </div>

            <div
                class="bg-white dark:bg-dark-surface rounded-2xl shadow p-6 border border-red-200 dark:border-red-800"
            >
                <h2 class="text-xl font-semibold text-danger mb-2">
                    (t!(profiles_show_delete_account))
                </h2>
                <p class="text-sm text-gray-600 dark:text-gray-400 mb-4">
                    (t!(profiles_show_delete_account_warning))
                </p>
                <form method="post" action="/profile" class="space-y-4">
                    method_override_input(method: "delete")
                    csrf_input()
                    <div>
                        <label for="delete_account_password" class=(LABEL_CLASS)>
                            (t!(profiles_show_current_password))
                        </label>
                        <input
                            type="password"
                            name="current_password"
                            id="delete_account_password"
                            required=""
                            autocomplete="current-password"
                            class=(INPUT_CLASS)
                        >
                    </div>
                    <button
                        type="submit"
                        data-turbo-confirm=(t!(shared_confirm_delete_account))
                        class="py-2 px-4 bg-danger hover:bg-red-700 text-white font-semibold rounded-lg transition-colors cursor-pointer"
                    >
                        (t!(profiles_show_delete_account_button))
                    </button>
                </form>
            </div>
        </div>
    })
}
