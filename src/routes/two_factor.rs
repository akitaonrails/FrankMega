use jiff::Timestamp;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    crypto::totp::{generate_totp_secret, provisioning_uri, render_qr_svg},
    db::users,
    i18n::{resolve_plain, t},
    middleware::{
        UrlForm, found_redirect, read_ephemeral_session, require_user, set_flash_alert,
        set_flash_notice, set_flash_now_alert, with_ephemeral_session,
    },
    ui::{LABEL_CLASS, app_shell, flash_banners, render_html_response, trusted_html},
};

const TWO_FACTOR_STEP_UP_TTL_SECS: i64 = 300; // 5 minutes

#[route(GET "/two_factor/new")]
pub async fn two_factor_new(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    if auth.user.otp_required || !recent_two_factor_step_up(cx, auth.user.id) {
        return Ok(found_redirect("/profile"));
    }

    let state = context::<AppState>(cx);
    let secret = generate_totp_secret();
    users::save_encrypted_otp_secret(state.db.pool(), auth.user.id, &state.ar_encryptor, &secret)
        .await
        .map_err(|e| std::io::Error::other(format!("failed to save otp_secret: {e}")))?;

    let uri = provisioning_uri(&secret, &auth.user.email_address, "FrankMega");
    let qr_svg = render_qr_svg(&uri).ok();

    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(two_factor_setup_card(qr_svg: qr_svg)) },
    )
    .await
}

#[route(POST "/two_factor")]
pub async fn two_factor_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    let otp_code = form.get_trimmed("otp_code");

    // Step 1: Step-up verification from `/profile` (`otp_code` blank)
    if otp_code.is_empty() {
        let current_password = form.get_str("current_password");
        if !auth.user.otp_required && auth.user.authenticate(current_password) {
            let now_secs = Timestamp::now().as_second();
            with_ephemeral_session(cx, |sess| {
                sess.two_factor_step_up_at = Some(now_secs);
                sess.two_factor_step_up_user_id = Some(auth.user.id);
            });
            return Ok(found_redirect("/two_factor/new"));
        }

        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_two_factor_current_password_required), cx),
        );
        return Ok(found_redirect("/profile"));
    }

    // Step 2: Confirming TOTP code
    if auth.user.otp_required {
        return Ok(found_redirect("/profile"));
    }

    if !recent_two_factor_step_up(cx, auth.user.id) {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_two_factor_current_password_required), cx),
        );
        return Ok(found_redirect("/profile"));
    }

    let verified = users::verify_and_consume_otp(
        &state.db,
        auth.user.id,
        &state.ar_encryptor,
        otp_code,
        Timestamp::now(),
    )
    .await
    .map_err(|e| std::io::Error::other(format!("2FA verification failed: {e}")))?;

    if verified {
        users::enable_otp(state.db.pool(), auth.user.id)
            .await
            .map_err(|e| std::io::Error::other(format!("failed to enable 2FA: {e}")))?;
        with_ephemeral_session(cx, |sess| {
            sess.two_factor_step_up_at = None;
            sess.two_factor_step_up_user_id = None;
        });
        set_flash_notice(cx, resolve_plain(&t!(flash_two_factor_create_notice), cx));
        return Ok(found_redirect("/profile"));
    }

    // Invalid code: rebuild QR SVG from existing encrypted secret and re-render with 422
    let qr_svg = rebuild_user_qr_svg(state, auth.user.id).await;
    set_flash_now_alert(cx, resolve_plain(&t!(flash_two_factor_create_alert), cx));

    render_html_response(
        cx,
        StatusCode::UNPROCESSABLE_ENTITY,
        view! { app_shell(two_factor_setup_card(qr_svg: qr_svg)) },
    )
    .await
}

#[route(POST "/two_factor/delete")]
pub async fn two_factor_destroy_post(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    destroy_two_factor_handler(cx, form).await
}

#[route(DELETE "/two_factor")]
pub async fn two_factor_destroy(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    destroy_two_factor_handler(cx, form).await
}

async fn destroy_two_factor_handler(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    let current_password = form.get_str("current_password");
    let otp_code = form.get_trimmed("otp_code");

    let password_ok = auth.user.authenticate(current_password);
    let otp_ok = if password_ok {
        users::verify_and_consume_otp(
            &state.db,
            auth.user.id,
            &state.ar_encryptor,
            otp_code,
            Timestamp::now(),
        )
        .await
        .unwrap_or(false)
    } else {
        false
    };

    if password_ok && otp_ok {
        users::disable_otp(state.db.pool(), auth.user.id)
            .await
            .map_err(|e| std::io::Error::other(format!("failed to disable 2FA: {e}")))?;
        set_flash_notice(cx, resolve_plain(&t!(flash_two_factor_destroy_notice), cx));
    } else {
        set_flash_alert(cx, resolve_plain(&t!(flash_two_factor_destroy_alert), cx));
    }

    Ok(found_redirect("/profile"))
}

fn recent_two_factor_step_up(cx: &Cx, user_id: i64) -> bool {
    let now = Timestamp::now().as_second();
    read_ephemeral_session(cx, |sess| {
        sess.two_factor_step_up_user_id == Some(user_id)
            && sess
                .two_factor_step_up_at
                .is_some_and(|ts| now - ts <= TWO_FACTOR_STEP_UP_TTL_SECS)
    })
}

async fn rebuild_user_qr_svg(state: &AppState, user_id: i64) -> Option<String> {
    let user = users::find_by_id(state.db.pool(), user_id).await.ok()??;
    let encrypted = user.otp_secret.as_deref()?;
    let secret = state.ar_encryptor.decrypt(encrypted).ok()?;
    let uri = provisioning_uri(&secret, &user.email_address, "FrankMega");
    render_qr_svg(&uri).ok()
}

#[component]
async fn two_factor_setup_card(cx: &Cx, qr_svg: Option<String>) -> TopcoatResult<impl View> {
    let _ = cx;
    Ok(view! {
        <div class="max-w-lg mx-auto py-8">
            <div class="bg-white dark:bg-dark-surface rounded-2xl shadow-xl p-8">
                <h1 class="text-2xl font-bold text-primary mb-2">
                    (t!(two_factor_new_heading))
                </h1>
                <p class="text-gray-600 dark:text-gray-400 mb-6">
                    (t!(two_factor_new_instructions))
                </p>

                flash_banners(show_notice: false)

                if let Some(svg) = qr_svg {
                    <div class="flex justify-center mb-6">
                        <div class="bg-white p-4 rounded-lg">(trusted_html(svg))</div>
                    </div>
                }

                <form method="post" action="/two_factor" class="space-y-6">
                    <div>
                        <label for="otp_code" class=(LABEL_CLASS)>
                            (t!(two_factor_new_verification_code))
                        </label>
                        <input
                            type="text"
                            name="otp_code"
                            id="otp_code"
                            required=""
                            autofocus=""
                            autocomplete="one-time-code"
                            inputmode="numeric"
                            pattern="[0-9]{6}"
                            maxlength="6"
                            class="w-full px-4 py-3 rounded-lg border border-gray-300 dark:border-gray-600 dark:bg-gray-800 dark:text-white focus:ring-2 focus:ring-primary focus:border-transparent text-center text-2xl tracking-widest"
                        >
                        <p class="mt-1 text-sm text-gray-500 dark:text-gray-400">
                            (t!(two_factor_new_code_hint))
                        </p>
                    </div>

                    <div class="flex gap-4">
                        <button
                            type="submit"
                            class="flex-1 py-3 px-4 bg-primary hover:bg-primary-hover text-white font-semibold rounded-lg transition-colors cursor-pointer"
                        >
                            (t!(two_factor_new_submit))
                        </button>
                        <a
                            href="/profile"
                            class="flex-1 py-3 px-4 border border-gray-300 dark:border-gray-600 text-gray-700 dark:text-gray-300 font-semibold rounded-lg hover:bg-gray-50 dark:hover:bg-gray-800 transition-colors text-center"
                        >
                            (t!(shared_actions_cancel))
                        </a>
                    </div>
                </form>
            </div>
        </div>
    })
}
