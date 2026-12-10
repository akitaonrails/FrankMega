use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value as JsonValue, json};
use url::Url;
use webauthn_rs_core::{
    WebauthnCore,
    proto::{
        AttestationConveyancePreference, AuthenticationResult, AuthenticationState, COSEAlgorithm,
        Credential, PublicKeyCredential, RegisterPublicKeyCredential, RegistrationState,
        RequestRegistrationExtensions, UserVerificationPolicy,
    },
};
use webauthn_rs_proto::extensions::{CredProtect, CredentialProtectionPolicy};

use crate::{
    crypto::webauthn_compat::{
        decode_external_id, dehydrate_credential, encode_external_id,
        hydrate_credential_for_assertion, padded_allow_credential_ids,
    },
    error::{AppError, AppResult},
};

pub const WEBAUTHN_RP_NAME: &str = "FrankMega";
pub const WEBAUTHN_TIMEOUT_MS: u64 = 120_000;

/// Pre-configured WebAuthn Relying Party service compatible with existing Rails
/// `webauthn_credentials` rows and `app/javascript/controllers/webauthn_controller.js`.
#[derive(Debug, Clone)]
pub struct WebauthnService {
    core: WebauthnCore,
    rp_id: String,
}

impl WebauthnService {
    pub fn new(rp_id: &str, origin: &Url) -> Self {
        let core = WebauthnCore::new_unsafe_experts_only(
            WEBAUTHN_RP_NAME,
            rp_id,
            vec![origin.clone()],
            Duration::from_millis(WEBAUTHN_TIMEOUT_MS),
            Some(false),
            Some(false),
        );
        Self {
            core,
            rp_id: rp_id.to_owned(),
        }
    }

    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Generates top-level `PublicKeyCredentialCreationOptions` JSON (unwrapped from `{ publicKey: ... }`
    /// to match Rails `render json: create_options` and `webauthn_controller.js`) along with
    /// `(challenge_b64url, serialized_registration_state)`.
    ///
    /// Advertises `ES256 (-7)`, `RS256 (-257)`, and `EdDSA (-8)` (omitting `PS256 (-37)`, which
    /// `webauthn-rs-core 0.6.3` does not support).
    pub fn start_registration(
        &self,
        user_id: i64,
        email_address: &str,
        existing_external_ids: &[String],
    ) -> AppResult<(JsonValue, String, String)> {
        let mut exclude_raw_ids = Vec::with_capacity(existing_external_ids.len());
        for ext_id in existing_external_ids {
            if let Ok(raw) = decode_external_id(ext_id) {
                exclude_raw_ids.push(raw);
            }
        }

        let extensions = Some(RequestRegistrationExtensions {
            cred_protect: Some(CredProtect {
                credential_protection_policy: CredentialProtectionPolicy::UserVerificationRequired,
                enforce_credential_protection_policy: Some(false),
            }),
            uvm: Some(true),
            cred_props: Some(true),
            min_pin_length: None,
            hmac_create_secret: None,
        });

        let user_id_ascii = user_id.to_string();
        let builder = self
            .core
            .new_challenge_register_builder(user_id_ascii.as_bytes(), email_address, email_address)
            .map_err(|e| AppError::Crypto(format!("WebAuthn registration challenge failed: {e}")))?
            .attestation(AttestationConveyancePreference::None)
            .credential_algorithms(vec![
                COSEAlgorithm::ES256,
                COSEAlgorithm::RS256,
                COSEAlgorithm::EDDSA,
            ])
            .require_resident_key(false)
            .authenticator_attachment(None)
            .user_verification_policy(UserVerificationPolicy::Required)
            .reject_synchronised_authenticators(false)
            .exclude_credentials(if exclude_raw_ids.is_empty() {
                None
            } else {
                Some(exclude_raw_ids)
            })
            .hints(None)
            .extensions(extensions);

        let (ccr, reg_state) = self
            .core
            .generate_challenge_register(builder)
            .map_err(|e| AppError::Crypto(format!("WebAuthn challenge generation failed: {e}")))?;

        let challenge_b64url = URL_SAFE_NO_PAD.encode(&ccr.public_key.challenge);
        let state_json = serde_json::to_string(&reg_state)
            .map_err(|e| AppError::Crypto(format!("failed to serialize RegistrationState: {e}")))?;

        let mut options_json = serde_json::to_value(&ccr.public_key)
            .map_err(|e| AppError::Crypto(format!("failed to serialize creation options: {e}")))?;

        // Ensure `excludeCredentials` is always an array with exact stored `external_id`s
        // and `extensions` is always an object `{ ... }`, matching Rails `webauthn-ruby`.
        if let Some(obj) = options_json.as_object_mut() {
            let exclude_arr: Vec<JsonValue> = existing_external_ids
                .iter()
                .map(|id| json!({ "type": "public-key", "id": id }))
                .collect();
            obj.insert(
                "excludeCredentials".to_owned(),
                JsonValue::Array(exclude_arr),
            );
            if !obj.contains_key("extensions") {
                obj.insert("extensions".to_owned(), json!({}));
            }
        }

        Ok((options_json, challenge_b64url, state_json))
    }

    /// Verifies a registration attestation against serialized `RegistrationState` and returns
    /// `(external_id_std_b64, public_key_b64url, sign_count)` ready for `db::webauthn_credentials::create`.
    pub fn finish_registration(
        &self,
        credential_json: &JsonValue,
        serialized_state: &str,
    ) -> AppResult<(String, String, i64)> {
        let reg_state: RegistrationState = serde_json::from_str(serialized_state).map_err(|e| {
            AppError::Validation(format!("Invalid registration challenge state: {e}"))
        })?;
        let reg_cred: RegisterPublicKeyCredential = serde_json::from_value(credential_json.clone())
            .map_err(|e| {
                AppError::Validation(format!("Invalid WebAuthn credential payload: {e}"))
            })?;

        let cred = self
            .core
            .register_credential(&reg_cred, &reg_state, None)
            .map_err(|e| AppError::Validation(e.to_string()))?;

        dehydrate_credential(&cred)
    }

    /// Generates top-level `PublicKeyCredentialRequestOptions` JSON with **always 5**
    /// `allowCredentials` entries (real external_ids padded with deterministic SHA-256 dummy IDs)
    /// along with `(challenge_b64url, serialized_authentication_state)`.
    pub fn start_authentication(
        &self,
        email_address: &str,
        real_external_ids: &[String],
    ) -> AppResult<(JsonValue, String, String)> {
        let padded_ids = padded_allow_credential_ids(email_address, real_external_ids);

        let builder = self
            .core
            .new_challenge_authenticate_builder(vec![], Some(UserVerificationPolicy::Required))
            .map_err(|e| AppError::Crypto(format!("WebAuthn auth builder failed: {e}")))?
            .allow_backup_eligible_upgrade(true);

        let (rcr, auth_state) = self
            .core
            .generate_challenge_authenticate(builder)
            .map_err(|e| AppError::Crypto(format!("WebAuthn auth challenge failed: {e}")))?;

        let challenge_b64url = URL_SAFE_NO_PAD.encode(&rcr.public_key.challenge);
        let state_json = serde_json::to_string(&auth_state).map_err(|e| {
            AppError::Crypto(format!("failed to serialize AuthenticationState: {e}"))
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

    /// Parses `PublicKeyCredential` from client JSON and returns `(parsed_pkc, lookup_external_id_std_b64)`.
    pub fn parse_assertion(
        credential_json: &JsonValue,
    ) -> AppResult<(PublicKeyCredential, String)> {
        let pkc: PublicKeyCredential =
            serde_json::from_value(credential_json.clone()).map_err(|e| {
                AppError::Validation(format!("Invalid WebAuthn assertion payload: {e}"))
            })?;
        let lookup_ext_id = encode_external_id(&pkc.raw_id);
        Ok((pkc, lookup_ext_id))
    }

    /// Verifies an authentication assertion against a stored SQLite `webauthn_credentials` row,
    /// enforcing UV (`user_verification: true`) and strict monotonic `sign_count` progression
    /// whenever `stored_sign_count > 0 || authenticator_sign_count > 0`.
    pub fn verify_assertion(
        &self,
        pkc: &PublicKeyCredential,
        serialized_state: &str,
        stored_external_id: &str,
        stored_public_key: &str,
        stored_sign_count: i64,
    ) -> AppResult<i64> {
        let auth_state: AuthenticationState =
            serde_json::from_str(serialized_state).map_err(|e| {
                AppError::Validation(format!("Invalid authentication challenge state: {e}"))
            })?;

        let stored_counter_u32 = u32::try_from(stored_sign_count.max(0)).unwrap_or(u32::MAX);
        let hydrated: Credential = hydrate_credential_for_assertion(
            stored_external_id,
            stored_public_key,
            stored_counter_u32,
            &pkc.response.authenticator_data,
        )?;

        let result: AuthenticationResult = self
            .core
            .authenticate_single_credential(pkc, &auth_state, &hydrated)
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

        Ok(new_sign_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_and_authentication_options_match_rails_wire_json_contract() {
        let origin = Url::parse("https://mega.akitando.io").unwrap();
        let svc = WebauthnService::new("mega.akitando.io", &origin);

        let existing = vec!["ZXhpc3Rpbmc=".to_owned()];
        let (reg_json, reg_chal, reg_state) = svc
            .start_registration(42, "alice@example.com", &existing)
            .unwrap();

        assert!(!reg_chal.is_empty());
        assert!(!reg_state.is_empty());
        // Must be top-level (NOT wrapped in `{ "publicKey": ... }`)
        assert!(reg_json.get("publicKey").is_none());
        assert_eq!(reg_json["challenge"], reg_chal);
        assert_eq!(reg_json["rp"]["name"], "FrankMega");
        assert_eq!(reg_json["rp"]["id"], "mega.akitando.io");
        assert_eq!(reg_json["user"]["name"], "alice@example.com");
        assert_eq!(reg_json["user"]["displayName"], "alice@example.com");
        assert_eq!(reg_json["user"]["id"], URL_SAFE_NO_PAD.encode(b"42"));
        assert_eq!(reg_json["excludeCredentials"].as_array().unwrap().len(), 1);
        assert_eq!(reg_json["excludeCredentials"][0]["id"], "ZXhpc3Rpbmc=");

        // Omit PS256 (-37); advertise ES256 (-7) and RS256 (-257)
        let algs: Vec<i64> = reg_json["pubKeyCredParams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["alg"].as_i64().unwrap())
            .collect();
        assert!(algs.contains(&-7));
        assert!(algs.contains(&-257));
        assert!(!algs.contains(&-37));

        // Authentication options always pad allowCredentials to 5
        let (auth_json, auth_chal, auth_state) = svc
            .start_authentication("alice@example.com", &existing)
            .unwrap();
        assert!(auth_json.get("publicKey").is_none());
        assert_eq!(auth_json["challenge"], auth_chal);
        assert_eq!(auth_json["rpId"], "mega.akitando.io");
        assert_eq!(auth_json["userVerification"], "required");
        assert_eq!(auth_json["allowCredentials"].as_array().unwrap().len(), 5);
        assert_eq!(auth_json["allowCredentials"][0]["id"], "ZXhpc3Rpbmc=");
        // Compact server state in cookie (empty credentials list)
        assert!(auth_state.len() < 250, "got len {}", auth_state.len());
    }
}
