use jiff::Timestamp;
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{StatusCode, response::Response, route},
    view::{View, component, view},
};

use crate::{
    AppState,
    crypto::passwords::password_salt,
    db::users::{self, UserRow},
    i18n::{resolve_plain, t},
    middleware::{
        UrlForm, after_authentication_url, found_redirect, read_ephemeral_session, request_meta,
        set_flash_alert, set_flash_now_alert, start_new_session_for, with_ephemeral_session,
    },
    ui::{
        LABEL_CLASS, PRIMARY_BTN_FULL_CLASS, app_shell, centered_card, csrf_input, flash_banners,
        render_html_response,
    },
};

const PENDING_CHALLENGE_TTL_SECS: i64 = 300; // 5 minutes

#[route(GET "/two_factor_session/new")]
pub async fn two_factor_session_new(cx: &Cx) -> TopcoatResult<Response> {
    if let Err(redirect_resp) = ensure_pending_user(cx).await? {
        return Ok(redirect_resp);
    }

    render_html_response(
        cx,
        StatusCode::OK,
        view! { app_shell(two_factor_challenge_card()) },
    )
    .await
}

#[route(POST "/two_factor_session")]
pub async fn two_factor_session_create(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let ip = request_meta(cx).client_ip.clone();

    let pending_uid = read_ephemeral_session(cx, |sess| sess.pending_user_id);

    // Controller rate limits (evaluated before `ensure_pending_user` just like Rails):
    // 1. 5 req / 1 min per IP
    // 2. 5 req / 5 min per `pending_user_id` (or `"missing:{ip}"`)
    let ip_allowed = state.rate_limiter.check_two_factor_session_ip_limit(&ip);
    let user_allowed = state
        .rate_limiter
        .check_two_factor_session_user_limit(pending_uid, &ip);

    if !ip_allowed || !user_allowed {
        set_flash_alert(
            cx,
            resolve_plain(&t!(flash_two_factor_sessions_create_rate_limit), cx),
        );
        return Ok(found_redirect("/two_factor_session/new"));
    }

    let user = match ensure_pending_user(cx).await? {
        Ok(u) => u,
        Err(redirect_resp) => return Ok(redirect_resp),
    };

    let otp_code = form.get_trimmed("otp_code");
    let verified = users::verify_and_consume_otp(
        &state.db,
        user.id,
        &state.ar_encryptor,
        otp_code,
        Timestamp::now(),
    )
    .await
    .map_err(|e| std::io::Error::other(format!("2FA login verify error: {e}")))?;

    if verified && !user.is_banned() {
        clear_pending_challenge(cx);
        start_new_session_for(cx, &user).await?;
        let target = after_authentication_url(cx);
        return Ok(found_redirect(target));
    }

    set_flash_now_alert(
        cx,
        resolve_plain(&t!(flash_two_factor_sessions_create_alert), cx),
    );
    render_html_response(
        cx,
        StatusCode::UNPROCESSABLE_ENTITY,
        view! { app_shell(two_factor_challenge_card()) },
    )
    .await
}

async fn ensure_pending_user(cx: &Cx) -> TopcoatResult<Result<UserRow, Response>> {
    let (pending_uid, pending_at, pending_salt) = read_ephemeral_session(cx, |sess| {
        (
            sess.pending_user_id,
            sess.pending_challenge_at,
            sess.pending_password_salt.clone(),
        )
    });

    let state = context::<AppState>(cx);
    let cutoff = Timestamp::now().as_second() - PENDING_CHALLENGE_TTL_SECS;

    if let Some(uid) = pending_uid
        && let Some(challenged_at) = pending_at
        && challenged_at >= cutoff
        && let Some(user) = users::find_by_id(state.db.pool(), uid)
            .await
            .map_err(|e| std::io::Error::other(format!("pending user query error: {e}")))?
    {
        let salt_matches = password_salt(&user.password_digest).ok() == pending_salt.as_deref();
        if user.otp_required && !user.is_banned() && salt_matches {
            return Ok(Ok(user));
        }
    }

    clear_pending_challenge(cx);
    set_flash_alert(
        cx,
        resolve_plain(&t!(flash_two_factor_sessions_login_required), cx),
    );
    Ok(Err(found_redirect("/session/new")))
}

fn clear_pending_challenge(cx: &Cx) {
    with_ephemeral_session(cx, |sess| {
        sess.pending_user_id = None;
        sess.pending_challenge_at = None;
        sess.pending_password_salt = None;
    });
}

#[component]
async fn two_factor_challenge_card(cx: &Cx) -> TopcoatResult<impl View> {
    let heading = resolve_plain(&t!(two_factor_sessions_new_heading), cx);
    let subtitle = resolve_plain(&t!(two_factor_sessions_new_subtitle), cx);

    Ok(view! {
        centered_card(
            heading: heading,
            subtitle: Some(subtitle),
            flash_banners(show_notice: false)

            <form method="post" action="/two_factor_session" class="space-y-6">
                csrf_input()

                <div>
                    <label for="otp_code" class=(LABEL_CLASS)>
                        (t!(two_factor_sessions_new_label))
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
                </div>

                <button type="submit" class=(PRIMARY_BTN_FULL_CLASS)>
                    (t!(two_factor_sessions_new_submit))
                </button>
            </form>
        )
    })
}
