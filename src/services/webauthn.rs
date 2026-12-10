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
    /// `allowCredentials` entries (real `external_ids` padded with deterministic SHA-256 dummy IDs)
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

        assert_ne!(reg_chal, "");
        assert_ne!(reg_state, "");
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

    struct SoftAuthenticator {
        key: p256::ecdsa::SigningKey,
        cred_id: Vec<u8>,
    }

    const TEST_RP: &str = "mega.akitando.io";
    const TEST_ORIGIN: &str = "https://mega.akitando.io";

    impl SoftAuthenticator {
        fn new(seed: u8) -> Self {
            Self {
                key: p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap(),
                cred_id: (seed..seed + 32).collect(),
            }
        }

        fn b64(bytes: &[u8]) -> String {
            URL_SAFE_NO_PAD.encode(bytes)
        }

        fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
            serde_json::to_vec(&json!({
                "type": kind,
                "challenge": challenge,
                "origin": TEST_ORIGIN,
                "crossOrigin": false,
            }))
            .unwrap()
        }

        fn auth_data_prefix(flags: u8, counter: u32) -> Vec<u8> {
            use sha2::Digest;
            let mut data = sha2::Sha256::digest(TEST_RP.as_bytes()).to_vec();
            data.push(flags);
            data.extend_from_slice(&counter.to_be_bytes());
            data
        }

        fn cose_public_key(&self) -> Vec<u8> {
            use serde_cbor_2::Value;
            let point = self.key.verifying_key().to_sec1_point(false);
            let xy = &point.as_bytes()[1..];
            let cose = Value::Map(
                [
                    (Value::Integer(1), Value::Integer(2)),
                    (Value::Integer(3), Value::Integer(-7)),
                    (Value::Integer(-1), Value::Integer(1)),
                    (Value::Integer(-2), Value::Bytes(xy[..32].to_vec())),
                    (Value::Integer(-3), Value::Bytes(xy[32..].to_vec())),
                ]
                .into_iter()
                .collect(),
            );
            serde_cbor_2::to_vec(&cose).unwrap()
        }

        fn register(&self, challenge: &str) -> JsonValue {
            use serde_cbor_2::Value;
            // UP | UV | AT
            let mut auth_data = Self::auth_data_prefix(0x45, 0);
            auth_data.extend_from_slice(&[0u8; 16]);
            auth_data.extend_from_slice(&u16::try_from(self.cred_id.len()).unwrap().to_be_bytes());
            auth_data.extend_from_slice(&self.cred_id);
            auth_data.extend_from_slice(&self.cose_public_key());
            let attestation = Value::Map(
                [
                    (Value::Text("fmt".into()), Value::Text("none".into())),
                    (
                        Value::Text("attStmt".into()),
                        Value::Map(std::collections::BTreeMap::default()),
                    ),
                    (Value::Text("authData".into()), Value::Bytes(auth_data)),
                ]
                .into_iter()
                .collect(),
            );
            json!({
                "id": Self::b64(&self.cred_id),
                "rawId": Self::b64(&self.cred_id),
                "type": "public-key",
                "response": {
                    "attestationObject": Self::b64(&serde_cbor_2::to_vec(&attestation).unwrap()),
                    "clientDataJSON": Self::b64(&Self::client_data("webauthn.create", challenge)),
                },
            })
        }

        fn assert(&self, challenge: &str, flags: u8, counter: u32) -> JsonValue {
            use p256::ecdsa::{Signature, signature::Signer};
            use sha2::Digest;
            let client_data = Self::client_data("webauthn.get", challenge);
            let auth_data = Self::auth_data_prefix(flags, counter);
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&sha2::Sha256::digest(&client_data));
            let sig: Signature = self.key.sign(&signed);
            json!({
                "id": Self::b64(&self.cred_id),
                "rawId": Self::b64(&self.cred_id),
                "type": "public-key",
                "response": {
                    "authenticatorData": Self::b64(&auth_data),
                    "clientDataJSON": Self::b64(&client_data),
                    "signature": Self::b64(sig.to_der().as_bytes()),
                },
            })
        }
    }

    fn service() -> WebauthnService {
        WebauthnService::new(TEST_RP, &Url::parse(TEST_ORIGIN).unwrap())
    }

    #[test]
    fn rp_id_accessor_and_start_registration_skips_undecodable_excludes() {
        let svc = service();
        assert_eq!(svc.rp_id(), TEST_RP);

        let (opts, _, _) = svc.start_registration(7, "bob@example.com", &[]).unwrap();
        assert_eq!(opts["excludeCredentials"].as_array().unwrap().len(), 0);
        assert!(opts["extensions"].is_object());

        // Undecodable ids are dropped from the core's exclude list but still echoed in JSON.
        let bad = vec!["!!not base64!!".to_owned()];
        let (opts, _, _) = svc.start_registration(7, "bob@example.com", &bad).unwrap();
        assert_eq!(opts["excludeCredentials"][0]["id"], "!!not base64!!");
    }

    #[test]
    fn start_authentication_pads_to_five_deterministically_and_caps_real_ids() {
        let svc = service();
        let (a, _, _) = svc.start_authentication("Eve@Example.com ", &[]).unwrap();
        let (b, _, _) = svc.start_authentication("eve@example.com", &[]).unwrap();
        assert_eq!(a["allowCredentials"], b["allowCredentials"]);
        assert_eq!(a["allowCredentials"].as_array().unwrap().len(), 5);
        assert_eq!(a["timeout"], WEBAUTHN_TIMEOUT_MS);

        let many: Vec<String> = (0..8).map(|i| format!("id{i}")).collect();
        let (c, _, _) = svc.start_authentication("eve@example.com", &many).unwrap();
        assert_eq!(c["allowCredentials"].as_array().unwrap().len(), 5);
        assert_eq!(c["allowCredentials"][4]["id"], "id4");
    }

    #[test]
    fn finish_registration_rejects_bad_state_payload_and_challenge_mismatch() {
        let svc = service();
        let auth = SoftAuthenticator::new(11);
        let (_, challenge, state) = svc.start_registration(1, "a@example.com", &[]).unwrap();
        let cred = auth.register(&challenge);

        assert!(matches!(
            svc.finish_registration(&cred, "not json"),
            Err(AppError::Validation(m)) if m.contains("registration challenge state")
        ));
        assert!(matches!(
            svc.finish_registration(&json!({"id": 1}), &state),
            Err(AppError::Validation(m)) if m.contains("credential payload")
        ));
        let wrong = auth.register("d3JvbmctY2hhbGxlbmdl");
        assert!(matches!(
            svc.finish_registration(&wrong, &state),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn registration_then_assertion_round_trip_enforces_sign_count_progression() {
        let svc = service();
        let auth = SoftAuthenticator::new(21);
        let (_, challenge, state) = svc.start_registration(1, "a@example.com", &[]).unwrap();
        let (ext_id, public_key, count) = svc
            .finish_registration(&auth.register(&challenge), &state)
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(ext_id, encode_external_id(&auth.cred_id));

        // First login: counter 0 -> 5 accepted.
        let (_, chal, st) = svc
            .start_authentication("a@example.com", std::slice::from_ref(&ext_id))
            .unwrap();
        let (pkc, lookup) = WebauthnService::parse_assertion(&auth.assert(&chal, 0x05, 5)).unwrap();
        assert_eq!(lookup, ext_id);
        assert_eq!(
            svc.verify_assertion(&pkc, &st, &ext_id, &public_key, 0)
                .unwrap(),
            5
        );

        // Replay: authenticator counter equals stored counter.
        let (_, chal, st) = svc
            .start_authentication("a@example.com", std::slice::from_ref(&ext_id))
            .unwrap();
        let (pkc, _) = WebauthnService::parse_assertion(&auth.assert(&chal, 0x05, 5)).unwrap();
        assert!(matches!(
            svc.verify_assertion(&pkc, &st, &ext_id, &public_key, 5),
            Err(AppError::Validation(_))
        ));

        // Counter 0 with stored 0 is allowed (authenticators without counters).
        let (_, chal, st) = svc
            .start_authentication("a@example.com", std::slice::from_ref(&ext_id))
            .unwrap();
        let (pkc, _) = WebauthnService::parse_assertion(&auth.assert(&chal, 0x05, 0)).unwrap();
        assert_eq!(
            svc.verify_assertion(&pkc, &st, &ext_id, &public_key, 0)
                .unwrap(),
            0
        );

        // Missing user verification flag is rejected.
        let (_, chal, st) = svc
            .start_authentication("a@example.com", std::slice::from_ref(&ext_id))
            .unwrap();
        let (pkc, _) = WebauthnService::parse_assertion(&auth.assert(&chal, 0x01, 9)).unwrap();
        assert!(matches!(
            svc.verify_assertion(&pkc, &st, &ext_id, &public_key, 0),
            Err(AppError::Validation(_))
        ));

        // Assertion for a stale challenge fails signature/challenge check.
        let (_, _, other_state) = svc.start_authentication("a@example.com", &[]).unwrap();
        let (pkc, _) = WebauthnService::parse_assertion(&auth.assert(&chal, 0x05, 9)).unwrap();
        assert!(matches!(
            svc.verify_assertion(&pkc, &other_state, &ext_id, &public_key, 0),
            Err(AppError::Validation(m)) if m.contains("assertion failed")
        ));

        // A different key's public key cannot verify the assertion.
        let other = SoftAuthenticator::new(33);
        let other_pk = URL_SAFE_NO_PAD.encode(other.cose_public_key());
        assert!(
            svc.verify_assertion(&pkc, &st, &ext_id, &other_pk, 0)
                .is_err()
        );
    }

    #[test]
    fn parse_and_verify_assertion_reject_malformed_inputs() {
        assert!(matches!(
            WebauthnService::parse_assertion(&json!({"id": "x"})),
            Err(AppError::Validation(m)) if m.contains("assertion payload")
        ));

        let svc = service();
        let auth = SoftAuthenticator::new(44);
        let (_, chal, st) = svc.start_authentication("a@example.com", &[]).unwrap();
        let (pkc, _) = WebauthnService::parse_assertion(&auth.assert(&chal, 0x05, 1)).unwrap();
        assert!(matches!(
            svc.verify_assertion(&pkc, "garbage", "ext", "pk", 0),
            Err(AppError::Validation(m)) if m.contains("authentication challenge state")
        ));
        // Stored credential rows that cannot be hydrated surface as errors, not panics.
        assert!(svc.verify_assertion(&pkc, &st, "ext", "!!!", 0).is_err());
    }
}
