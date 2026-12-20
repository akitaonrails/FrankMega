use serde_json::{Value as JsonValue, json};
use topcoat::{
    Result as TopcoatResult,
    context::{Cx, context},
    router::{
        StatusCode, path_param,
        request::{Bytes, uri},
        response::Response,
        route,
    },
};

use crate::{
    AppState,
    db::{users, webauthn_credentials},
    i18n::{resolve_plain, t},
    middleware::{
        UrlForm, after_authentication_url, found_redirect, require_user, set_flash_alert,
        set_flash_notice, start_new_session_for, with_ephemeral_session,
    },
    routes::{json_response, record_not_found},
    services::webauthn::WebauthnService,
};

path_param!(cred_id: i64 else not_found);

#[route(GET "/webauthn/credentials/new")]
pub async fn webauthn_credentials_new(cx: &Cx) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    let creds = webauthn_credentials::list_for_user(state.db.pool(), auth.user.id)
        .await
        .map_err(|e| std::io::Error::other(format!("failed to list credentials: {e}")))?;
    let existing_ext_ids: Vec<String> = creds.into_iter().map(|c| c.external_id).collect();

    let (options_json, challenge_b64url, reg_state_json) = state
        .webauthn
        .start_registration(auth.user.id, &auth.user.email_address, &existing_ext_ids)
        .map_err(|e| std::io::Error::other(format!("webauthn options error: {e}")))?;

    with_ephemeral_session(cx, |sess| {
        sess.webauthn_creation_challenge = Some(challenge_b64url);
        sess.webauthn_creation_state = Some(reg_state_json);
    });

    Ok(json_response(StatusCode::OK, &options_json))
}

#[route(POST "/webauthn/credentials")]
pub async fn webauthn_credentials_create(cx: &Cx, raw_bytes: Bytes) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let state = context::<AppState>(cx);

    // Always consume and clear any pending creation challenge so challenges are strictly single-use
    let stored_state = with_ephemeral_session(cx, |sess| {
        sess.webauthn_creation_challenge = None;
        sess.webauthn_creation_state.take()
    });

    let payload: JsonValue = match serde_json::from_slice(&raw_bytes) {
        Ok(val) => val,
        Err(e) => {
            return Ok(json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                &json!({ "error": format!("Invalid JSON payload: {e}") }),
            ));
        }
    };

    let current_password = payload
        .get("current_password")
        .and_then(JsonValue::as_str)
        .unwrap_or("");

    if !auth.user.authenticate(current_password) {
        let msg = resolve_plain(
            &t!(flash_webauthn_credentials_current_password_required),
            cx,
        );
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": msg }),
        ));
    }

    let Some(reg_state_json) = stored_state else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": "Missing or expired WebAuthn registration challenge" }),
        ));
    };

    let cred_val = payload.get("credential").unwrap_or(&JsonValue::Null);
    let nickname = payload.get("nickname").and_then(JsonValue::as_str);

    let (external_id, public_key, sign_count) = match state
        .webauthn
        .finish_registration(cred_val, &reg_state_json)
    {
        Ok(res) => res,
        Err(e) => {
            return Ok(json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                &json!({ "error": e.to_string() }),
            ));
        }
    };

    match webauthn_credentials::create(
        state.db.pool(),
        auth.user.id,
        &external_id,
        &public_key,
        nickname,
        sign_count,
    )
    .await
    {
        Ok(_) => Ok(json_response(StatusCode::OK, &json!({ "status": "ok" }))),
        Err(e) => Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": e.to_string() }),
        )),
    }
}

#[route([POST, DELETE] "/webauthn/credentials/{cred_id}")]
pub async fn webauthn_credentials_destroy(cx: &Cx, form: UrlForm) -> TopcoatResult<Response> {
    let auth = require_user(cx).await?;
    let id = *cred_id(cx)?;
    let state = context::<AppState>(cx);

    let current_password = form.get_str("current_password");
    if !auth.user.authenticate(current_password) {
        set_flash_alert(
            cx,
            resolve_plain(
                &t!(flash_webauthn_credentials_current_password_required),
                cx,
            ),
        );
        return Ok(found_redirect("/profile"));
    }

    let deleted = webauthn_credentials::delete_for_user(state.db.pool(), id, auth.user.id)
        .await
        .map_err(|e| std::io::Error::other(format!("failed to delete credential: {e}")))?;

    if !deleted {
        return Ok(record_not_found());
    }

    set_flash_notice(
        cx,
        resolve_plain(&t!(flash_webauthn_credentials_destroy_notice), cx),
    );
    Ok(found_redirect("/profile"))
}

#[route(GET "/webauthn/session/new")]
pub async fn webauthn_session_new(cx: &Cx) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let raw_email = extract_query_param(uri(cx).query(), "email_address").unwrap_or_default();
    let normalized_email = users::normalize_email(&raw_email);

    let real_ids = if !normalized_email.is_empty()
        && let Ok(Some(user)) = users::find_by_email(state.db.pool(), &normalized_email).await
    {
        webauthn_credentials::list_external_ids_for_user(state.db.pool(), user.id, 5)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let (options_json, challenge_b64url, auth_state_json) = state
        .webauthn
        .start_authentication(&normalized_email, &real_ids)
        .map_err(|e| std::io::Error::other(format!("webauthn auth options error: {e}")))?;

    with_ephemeral_session(cx, |sess| {
        sess.webauthn_authentication_challenge = Some(challenge_b64url);
        sess.webauthn_authentication_state = Some(auth_state_json);
    });

    Ok(json_response(StatusCode::OK, &options_json))
}

#[route(POST "/webauthn/session")]
pub async fn webauthn_session_create(cx: &Cx, raw_bytes: Bytes) -> TopcoatResult<Response> {
    let state = context::<AppState>(cx);
    let generic_err_msg = resolve_plain(&t!(flash_webauthn_sessions_create_invalid_credential), cx);

    // Single-use challenge state consumption
    let stored_state = with_ephemeral_session(cx, |sess| {
        sess.webauthn_authentication_challenge = None;
        sess.webauthn_authentication_state.take()
    });

    let Ok(payload) = serde_json::from_slice::<JsonValue>(&raw_bytes) else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": generic_err_msg }),
        ));
    };

    let Some(auth_state_json) = stored_state else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": generic_err_msg }),
        ));
    };

    let cred_val = payload.get("credential").unwrap_or(&JsonValue::Null);
    let Ok((pkc, lookup_ext_id)) = WebauthnService::parse_assertion(cred_val) else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": generic_err_msg }),
        ));
    };

    let Ok(Some(stored_cred)) =
        webauthn_credentials::find_by_external_id(state.db.pool(), &lookup_ext_id).await
    else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": generic_err_msg }),
        ));
    };

    let Ok((updated_passkey_json, new_sign_count)) = state.webauthn.verify_assertion(
        &pkc,
        &auth_state_json,
        &stored_cred.public_key,
        stored_cred.sign_count,
    ) else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": generic_err_msg }),
        ));
    };

    let _ = webauthn_credentials::update_passkey_and_sign_count(
        state.db.pool(),
        stored_cred.id,
        &updated_passkey_json,
        new_sign_count,
    )
    .await;

    let Ok(Some(user)) = users::find_by_id(state.db.pool(), stored_cred.user_id).await else {
        return Ok(json_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            &json!({ "error": generic_err_msg }),
        ));
    };

    if user.is_banned() {
        let suspended_msg =
            resolve_plain(&t!(flash_webauthn_sessions_create_account_suspended), cx);
        return Ok(json_response(
            StatusCode::FORBIDDEN,
            &json!({ "error": suspended_msg }),
        ));
    }

    // Passkey assertion verified with UV=true -> directly starts authenticated session (bypasses TOTP 2FA)
    start_new_session_for(cx, &user).await?;
    let redirect_to = after_authentication_url(cx);
    Ok(json_response(
        StatusCode::OK,
        &json!({ "status": "ok", "redirect_to": redirect_to }),
    ))
}

fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    let mut found = None;
    for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
        if k == key {
            found = Some(v.into_owned());
        }
    }
    found
}
