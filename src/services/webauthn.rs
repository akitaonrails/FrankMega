//! High-level WebAuthn / Passkey service backed directly by `webauthn-rs` (`Webauthn` + `Passkey` JSON).

use std::time::Duration;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use url::Url;
use webauthn_rs::prelude::{
    CredentialID, DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Uuid, Webauthn, WebauthnBuilder,
};

use crate::error::{AppError, AppResult};

pub const WEBAUTHN_RP_NAME: &str = "FrankMega";
pub const WEBAUTHN_TIMEOUT_MS: u64 = 120_000;
const ALLOW_CREDENTIALS_LEN: usize = 5;

#[derive(Debug, Clone)]
pub struct WebauthnService {
    webauthn: Webauthn,
    rp_id: String,
}

impl WebauthnService {
    pub fn new(rp_id: &str, origin: &Url) -> Self {
        let webauthn = WebauthnBuilder::new(rp_id, origin)
            .expect("valid WebAuthn RP ID and origin")
            .rp_name(WEBAUTHN_RP_NAME)
            .timeout(Duration::from_millis(WEBAUTHN_TIMEOUT_MS))
            .build()
            .expect("valid WebAuthn configuration");
        Self {
            webauthn,
            rp_id: rp_id.to_owned(),
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn start_registration(
        &self,
        user_id: i64,
        email_address: &str,
        existing_external_ids: &[String],
    ) -> AppResult<(JsonValue, String, String)> {
        let exclude_ids: Vec<CredentialID> = existing_external_ids
            .iter()
            .filter_map(|id| decode_flexible_b64(id))
            .collect();

        let user_uuid = Uuid::from_u128(u128::try_from(user_id.max(0)).unwrap_or(0));
        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(
                user_uuid,
                email_address,
                email_address,
                (!exclude_ids.is_empty()).then_some(exclude_ids),
            )
            .map_err(|e| {
                AppError::Crypto(format!("WebAuthn registration challenge failed: {e}"))
            })?;

        let challenge_b64url = URL_SAFE_NO_PAD.encode(&ccr.public_key.challenge);
        let state_json = serde_json::to_string(&reg_state).map_err(|e| {
            AppError::Crypto(format!("failed to serialize PasskeyRegistration: {e}"))
        })?;

        let mut options_json = serde_json::to_value(&ccr.public_key)
            .map_err(|e| AppError::Crypto(format!("failed to serialize creation options: {e}")))?;

        if let Some(obj) = options_json.as_object_mut() {
            let exclude_arr: Vec<JsonValue> = existing_external_ids
                .iter()
                .map(|id| json!({ "type": "public-key", "id": id }))
                .collect();
            obj.insert(
                "excludeCredentials".to_owned(),
                JsonValue::Array(exclude_arr),
            );
            obj.entry("extensions".to_owned())
                .or_insert_with(|| json!({}));
        }

        Ok((options_json, challenge_b64url, state_json))
    }

    /// Verifies a passkey registration and returns `(external_id_b64url, passkey_json, sign_count)`.
    pub fn finish_registration(
        &self,
        credential_json: &JsonValue,
        serialized_state: &str,
    ) -> AppResult<(String, String, i64)> {
        let reg_state: PasskeyRegistration =
            serde_json::from_str(serialized_state).map_err(|e| {
                AppError::Validation(format!("Invalid registration challenge state: {e}"))
            })?;
        let reg_cred: RegisterPublicKeyCredential = serde_json::from_value(credential_json.clone())
            .map_err(|e| {
                AppError::Validation(format!("Invalid WebAuthn credential payload: {e}"))
            })?;

        let passkey = self
            .webauthn
            .finish_passkey_registration(&reg_cred, &reg_state)
            .map_err(|e| AppError::Validation(e.to_string()))?;

        let external_id = URL_SAFE_NO_PAD.encode(passkey.cred_id().as_slice());
        let passkey_json = serde_json::to_string(&passkey)
            .map_err(|e| AppError::Crypto(format!("failed to serialize Passkey: {e}")))?;

        Ok((external_id, passkey_json, 0))
    }

    /// Generates `PublicKeyCredentialRequestOptions` JSON with 5 `allowCredentials` entries
    /// (real IDs padded with deterministic SHA-256 dummy IDs for email anti-enumeration).
    pub fn start_authentication(
        &self,
        email_address: &str,
        real_external_ids: &[String],
    ) -> AppResult<(JsonValue, String, String)> {
        let padded_ids = padded_allow_credential_ids(email_address, real_external_ids);
        let (rcr, auth_state) = self
            .webauthn
            .start_discoverable_authentication()
            .map_err(|e| AppError::Crypto(format!("WebAuthn auth challenge failed: {e}")))?;

        let challenge_b64url = URL_SAFE_NO_PAD.encode(&rcr.public_key.challenge);
        let state_json = serde_json::to_string(&auth_state).map_err(|e| {
            AppError::Crypto(format!(
                "failed to serialize DiscoverableAuthentication: {e}"
            ))
        })?;

        let allow_arr: Vec<JsonValue> = padded_ids
            .into_iter()
            .map(|id| json!({ "type": "public-key", "id": id }))
            .collect();

        let options_json = json!({
            "challenge": challenge_b64url,
            "timeout": WEBAUTHN_TIMEOUT_MS,
            "extensions": {},
            "allowCredentials": allow_arr,
            "rpId": self.rp_id,
            "userVerification": "required",
        });

        Ok((options_json, challenge_b64url, state_json))
    }

    pub fn parse_assertion(
        credential_json: &JsonValue,
    ) -> AppResult<(PublicKeyCredential, String)> {
        let pkc: PublicKeyCredential =
            serde_json::from_value(credential_json.clone()).map_err(|e| {
                AppError::Validation(format!("Invalid WebAuthn assertion payload: {e}"))
            })?;
        let lookup_ext_id = URL_SAFE_NO_PAD.encode(&pkc.raw_id);
        Ok((pkc, lookup_ext_id))
    }

    /// Verifies an assertion against a stored `Passkey` JSON blob, returning
    /// `(updated_passkey_json, new_sign_count)` on success.
    pub fn verify_assertion(
        &self,
        pkc: &PublicKeyCredential,
        serialized_state: &str,
        stored_passkey_json: &str,
        stored_sign_count: i64,
    ) -> AppResult<(String, i64)> {
        let auth_state: DiscoverableAuthentication = serde_json::from_str(serialized_state)
            .map_err(|e| {
                AppError::Validation(format!("Invalid authentication challenge state: {e}"))
            })?;

        let mut passkey: Passkey = serde_json::from_str(stored_passkey_json)
            .map_err(|e| AppError::Validation(format!("Invalid stored Passkey JSON: {e}")))?;

        let result = self
            .webauthn
            .finish_discoverable_authentication_v2(pkc, auth_state, &passkey)
            .map_err(|e| AppError::Validation(format!("WebAuthn assertion failed: {e}")))?;

        if !result.user_verified() {
            return Err(AppError::Validation(
                "WebAuthn user verification required".to_owned(),
            ));
        }

        let new_sign_count = i64::from(result.counter());
        if (stored_sign_count > 0 || new_sign_count > 0) && new_sign_count <= stored_sign_count {
            return Err(AppError::Validation(
                "WebAuthn sign_count replay or cloned authenticator detected".to_owned(),
            ));
        }

        passkey.update_credential(&result);
        let updated_json = serde_json::to_string(&passkey)
            .map_err(|e| AppError::Crypto(format!("failed to serialize updated Passkey: {e}")))?;

        Ok((updated_json, new_sign_count))
    }
}

fn decode_flexible_b64(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()
}

fn padded_allow_credential_ids(email_address: &str, real_ids: &[String]) -> Vec<String> {
    let normalized = email_address.trim().to_ascii_lowercase();
    let mut out: Vec<String> = real_ids
        .iter()
        .take(ALLOW_CREDENTIALS_LEN)
        .cloned()
        .collect();
    let mut idx = 0_usize;
    while out.len() < ALLOW_CREDENTIALS_LEN {
        let mut hasher = Sha256::new();
        hasher.update(b"frankmega:webauthn-dummy:");
        hasher.update(normalized.as_bytes());
        hasher.update(b":");
        hasher.update(idx.to_string().as_bytes());
        let dummy = URL_SAFE_NO_PAD.encode(hasher.finalize());
        if !out.contains(&dummy) {
            out.push(dummy);
        }
        idx += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_and_authentication_options_keep_5_dummy_padding_and_contract() {
        let origin = Url::parse("https://mega.akitando.io").unwrap();
        let svc = WebauthnService::new("mega.akitando.io", &origin);

        let (reg_opts, reg_chal, reg_state) = svc
            .start_registration(1, "alice@example.com", &["dGVzdC1pZA".to_owned()])
            .unwrap();
        assert_ne!(reg_chal, "");
        assert_ne!(reg_state, "");
        assert_eq!(reg_opts["rp"]["id"], "mega.akitando.io");
        assert_eq!(reg_opts["excludeCredentials"].as_array().unwrap().len(), 1);

        let (auth_opts, auth_chal, auth_state) =
            svc.start_authentication("alice@example.com", &[]).unwrap();
        assert_ne!(auth_chal, "");
        assert_ne!(auth_state, "");
        assert_eq!(auth_opts["allowCredentials"].as_array().unwrap().len(), 5);

        // Deterministic anti-enumeration dummy IDs for the same email
        let (auth_opts_2, _, _) = svc.start_authentication("ALICE@example.com", &[]).unwrap();
        assert_eq!(
            auth_opts["allowCredentials"],
            auth_opts_2["allowCredentials"]
        );
    }
}
