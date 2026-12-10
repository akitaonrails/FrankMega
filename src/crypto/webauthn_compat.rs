use std::collections::BTreeMap;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use serde_cbor_2::Value as CborValue;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::Passkey;
use webauthn_rs_core::proto::{
    COSEEC2Key, COSEKey, COSEKeyType, COSEKeyTypeId, COSEOKPKey, COSERSAKey, Credential,
    CredentialV3, ECDSACurve, EDDSACurve,
};
use webauthn_rs_proto::{cose::COSEAlgorithm, options::UserVerificationPolicy};

use crate::error::{AppError, AppResult};

pub const ALLOW_CREDENTIALS_PADDED_LEN: usize = 5;
const AUTH_DATA_FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const AUTH_DATA_FLAG_BACKUP_STATE: u8 = 0x10;

/// Extracts `(backup_eligible, backup_state)` (`BE` bit `0x08`, `BS` bit `0x10`) from the
/// flags byte (`authenticatorData[32]`, immediately following the 32-byte `rpIdHash`).
/// Preserves spec-invalid `(false, true)` (`BE=0, BS=1`) untouched so `webauthn-rs-core`
/// rejects malformed authenticator assertions.
pub fn backup_flags_from_authenticator_data(authenticator_data_bytes: &[u8]) -> (bool, bool) {
    let Some(&flags) = authenticator_data_bytes.get(32) else {
        return (false, false);
    };
    let be = (flags & AUTH_DATA_FLAG_BACKUP_ELIGIBLE) != 0;
    let bs = (flags & AUTH_DATA_FLAG_BACKUP_STATE) != 0;
    (be, bs)
}

/// Decodes a Rails `webauthn_credentials` row into a `webauthn-rs` `Credential`
/// with explicit `backup_eligible` and `backup_state` flags:
/// - `external_id`: strict standard Base64 (`Base64.strict_encode64(raw_id)`)
/// - `public_key`: unpadded Base64URL (`WebAuthn::Encoders::Base64UrlEncoder`) of CBOR `COSE_Key`
/// - `sign_count`: integer counter
pub fn hydrate_credential_with_backup_flags(
    external_id: &str,
    public_key_b64url: &str,
    sign_count: i64,
    backup_eligible: bool,
    backup_state: bool,
) -> AppResult<Credential> {
    let cred_id = decode_external_id(external_id)?;
    let cose_cbor_bytes = decode_public_key_b64url(public_key_b64url)?;
    let cbor_value: CborValue = serde_cbor_2::from_slice(&cose_cbor_bytes)
        .map_err(|e| AppError::Crypto(format!("invalid COSE_Key CBOR in public_key: {e}")))?;
    let cose_key = COSEKey::try_from(&cbor_value)
        .map_err(|e| AppError::Crypto(format!("invalid COSE_Key structure: {e}")))?;

    let counter = u32::try_from(sign_count.max(0)).unwrap_or(u32::MAX);

    let v3 = CredentialV3 {
        cred_id,
        cred: cose_key,
        counter,
        verified: true,
        registration_policy: UserVerificationPolicy::Required,
    };
    let mut cred = Credential::from(v3);
    cred.backup_eligible = backup_eligible;
    cred.backup_state = backup_state;
    Ok(cred)
}

/// Decodes a Rails `webauthn_credentials` row into a `webauthn-rs` `Credential` (defaulting `BE=0, BS=0`).
pub fn hydrate_credential(
    external_id: &str,
    public_key_b64url: &str,
    sign_count: i64,
) -> AppResult<Credential> {
    hydrate_credential_with_backup_flags(external_id, public_key_b64url, sign_count, false, false)
}

/// Hydrates a `webauthn-rs` `Credential` for an incoming authentication assertion.
/// Because Rails `webauthn_credentials` does not persist `BE`/`BS` columns, this inspects
/// `authenticatorData[32]` so both hardware security keys (`BE=0, BS=0`) and multi-device
/// synced passkeys (`BE=1, BS=1` / `BE=1, BS=0`) hydrate without `CredentialMayNotBeHardwareBound`,
/// while preserving invalid `(BE=0, BS=1)` flags for `webauthn-rs-core` to reject.
pub fn hydrate_credential_for_assertion(
    external_id_std_b64: &str,
    public_key_b64url: &str,
    sign_count: u32,
    authenticator_data_bytes: &[u8],
) -> AppResult<Credential> {
    let (be, bs) = backup_flags_from_authenticator_data(authenticator_data_bytes);
    hydrate_credential_with_backup_flags(
        external_id_std_b64,
        public_key_b64url,
        i64::from(sign_count),
        be,
        bs,
    )
}

/// Hydrates a `webauthn-rs` `Passkey` for an incoming authentication assertion, aligning
/// `backup_eligible` and `backup_state` with `authenticatorData[32]` (for legacy Rails rows that
/// do not store `BE`/`BS` columns).
pub fn hydrate_passkey_for_assertion(
    external_id_std_b64: &str,
    public_key_b64url: &str,
    sign_count: u32,
    authenticator_data_bytes: &[u8],
) -> AppResult<Passkey> {
    let cred = hydrate_credential_for_assertion(
        external_id_std_b64,
        public_key_b64url,
        sign_count,
        authenticator_data_bytes,
    )?;
    Ok(Passkey::from(cred))
}

/// Hydrates a `webauthn-rs` `Passkey` directly from Rails SQLite columns.
pub fn hydrate_passkey(
    external_id: &str,
    public_key_b64url: &str,
    sign_count: i64,
) -> AppResult<Passkey> {
    let cred = hydrate_credential(external_id, public_key_b64url, sign_count)?;
    Ok(Passkey::from(cred))
}

/// Extracts `(external_id, public_key, sign_count)` in exact Rails SQLite column encodings
/// from a registered `webauthn-rs` `Passkey`.
pub fn dehydrate_passkey(passkey: &Passkey) -> AppResult<(String, String, i64)> {
    let cred = Credential::from(passkey.clone());
    dehydrate_credential(&cred)
}

/// Extracts `(external_id, public_key, sign_count)` in exact Rails SQLite column encodings
/// from a `webauthn-rs` `Credential`.
/// - `external_id`: strict standard Base64 (`+`, `/`, `=`)
/// - `public_key`: unpadded Base64URL (`-`, `_`, no `=`) of CBOR-encoded `COSE_Key`
pub fn dehydrate_credential(cred: &Credential) -> AppResult<(String, String, i64)> {
    let external_id = encode_external_id(&cred.cred_id);
    let cbor_val = cose_key_to_cbor(&cred.cred)?;
    let cbor_bytes = serde_cbor_2::to_vec(&cbor_val)
        .map_err(|e| AppError::Crypto(format!("failed to encode COSE_Key CBOR: {e}")))?;
    let public_key = URL_SAFE_NO_PAD.encode(&cbor_bytes);
    let sign_count = i64::from(cred.counter);
    Ok((external_id, public_key, sign_count))
}

/// Encodes raw credential ID bytes as strict standard Base64 (`Base64.strict_encode64(raw_id)`),
/// used for `webauthn_credentials.external_id` lookups and storage.
pub fn encode_external_id(raw_id: &[u8]) -> String {
    STANDARD.encode(raw_id)
}

/// Decodes a stored `external_id` (standard Base64, with URL-safe fallback).
pub fn decode_external_id(external_id: &str) -> AppResult<Vec<u8>> {
    STANDARD
        .decode(external_id)
        .or_else(|_| STANDARD_NO_PAD.decode(external_id))
        .or_else(|_| URL_SAFE_NO_PAD.decode(external_id))
        .or_else(|_| URL_SAFE.decode(external_id))
        .map_err(|e| AppError::Crypto(format!("invalid external_id base64: {e}")))
}

fn decode_public_key_b64url(public_key: &str) -> AppResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(public_key)
        .or_else(|_| URL_SAFE.decode(public_key))
        .or_else(|_| STANDARD.decode(public_key))
        .or_else(|_| STANDARD_NO_PAD.decode(public_key))
        .map_err(|e| AppError::Crypto(format!("invalid public_key base64url: {e}")))
}

/// Generates `count` deterministic anti-enumeration dummy credential IDs matching
/// `Webauthn::SessionsController#dummy_credential_ids`:
/// `Base64.strict_encode64(Digest::SHA256.digest("#{normalized_email}:#{index}"))`.
pub fn dummy_credential_ids(normalized_email: &str, count: usize) -> Vec<String> {
    (0..count)
        .map(|index| {
            let seed = format!("{normalized_email}:{index}");
            let digest = Sha256::digest(seed.as_bytes());
            STANDARD.encode(digest)
        })
        .collect()
}

/// Normalizes `email_address` (`strip.downcase`), takes up to 5 real `external_id`s, and pads
/// to **exactly 5** IDs with deterministic SHA-256 dummy IDs to prevent email & passkey-count enumeration.
pub fn padded_allow_credential_ids(
    email_address: &str,
    real_external_ids: &[String],
) -> Vec<String> {
    let normalized = email_address.trim().to_lowercase();
    let mut out: Vec<String> = real_external_ids
        .iter()
        .take(ALLOW_CREDENTIALS_PADDED_LEN)
        .cloned()
        .collect();
    let needed = ALLOW_CREDENTIALS_PADDED_LEN.saturating_sub(out.len());
    if needed > 0 {
        out.extend(dummy_credential_ids(&normalized, needed));
    }
    out
}

fn cose_alg_to_i128(alg: COSEAlgorithm) -> AppResult<i128> {
    let val = match alg {
        COSEAlgorithm::ES256 => -7,
        COSEAlgorithm::ES384 => -35,
        COSEAlgorithm::ES521 => -36,
        COSEAlgorithm::RS256 => -257,
        COSEAlgorithm::RS384 => -258,
        COSEAlgorithm::RS512 => -259,
        COSEAlgorithm::PS256 => -37,
        COSEAlgorithm::PS384 => -38,
        COSEAlgorithm::PS512 => -39,
        COSEAlgorithm::EDDSA => -8,
        other => {
            return Err(AppError::Crypto(format!(
                "unsupported COSE algorithm for serialization: {other:?}"
            )));
        }
    };
    Ok(val)
}

fn cose_key_to_cbor(cose: &COSEKey) -> AppResult<CborValue> {
    let alg_int = cose_alg_to_i128(cose.type_)?;
    let mut map = BTreeMap::new();

    match &cose.key {
        COSEKeyType::EC_EC2(COSEEC2Key { curve, x, y }) => {
            let crv_int: i128 = match curve {
                ECDSACurve::SECP256R1 => 1,
                ECDSACurve::SECP384R1 => 2,
                ECDSACurve::SECP521R1 => 3,
            };
            map.insert(
                CborValue::Integer(1),
                CborValue::Integer(COSEKeyTypeId::EC_EC2 as i128),
            );
            map.insert(CborValue::Integer(3), CborValue::Integer(alg_int));
            map.insert(CborValue::Integer(-1), CborValue::Integer(crv_int));
            map.insert(CborValue::Integer(-2), CborValue::Bytes(x.clone()));
            map.insert(CborValue::Integer(-3), CborValue::Bytes(y.clone()));
        }
        COSEKeyType::RSA(COSERSAKey { n, e }) => {
            map.insert(
                CborValue::Integer(1),
                CborValue::Integer(COSEKeyTypeId::EC_RSA as i128),
            );
            map.insert(CborValue::Integer(3), CborValue::Integer(alg_int));
            map.insert(CborValue::Integer(-1), CborValue::Bytes(n.clone()));
            map.insert(CborValue::Integer(-2), CborValue::Bytes(e.to_vec()));
        }
        COSEKeyType::EC_OKP(COSEOKPKey { curve, x }) => {
            let crv_int: i128 = match curve {
                EDDSACurve::ED25519 => 6,
                EDDSACurve::ED448 => 7,
            };
            map.insert(
                CborValue::Integer(1),
                CborValue::Integer(COSEKeyTypeId::EC_OKP as i128),
            );
            map.insert(CborValue::Integer(3), CborValue::Integer(alg_int));
            map.insert(CborValue::Integer(-1), CborValue::Integer(crv_int));
            map.insert(CborValue::Integer(-2), CborValue::Bytes(x.clone()));
        }
    }

    Ok(CborValue::Map(map))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hydrates_and_dehydrates_es256_cose_key_with_rails_encoding_asymmetry() {
        // Real secp256r1 (P-256) generator point G = (Gx, Gy) (valid on curve!)
        let gx: [u8; 32] = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ];
        let gy: [u8; 32] = [
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
            0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
            0x37, 0xbf, 0x51, 0xf5,
        ];

        let mut map = BTreeMap::new();
        map.insert(CborValue::Integer(1), CborValue::Integer(2)); // kty: EC2
        map.insert(CborValue::Integer(3), CborValue::Integer(-7)); // alg: ES256
        map.insert(CborValue::Integer(-1), CborValue::Integer(1)); // crv: P-256
        map.insert(CborValue::Integer(-2), CborValue::Bytes(gx.to_vec()));
        map.insert(CborValue::Integer(-3), CborValue::Bytes(gy.to_vec()));

        let cbor_bytes = serde_cbor_2::to_vec(&CborValue::Map(map)).unwrap();
        let rails_public_key = URL_SAFE_NO_PAD.encode(&cbor_bytes);
        assert!(!rails_public_key.contains('='));

        // Raw credential ID chosen with high bytes 0xfb, 0xff so Standard Base64 has `+`, `/`, `=`
        let raw_cred_id = [0xfb_u8, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05];
        let rails_external_id = STANDARD.encode(raw_cred_id);
        assert!(rails_external_id.contains('+'));
        assert!(rails_external_id.contains('/'));
        assert!(rails_external_id.ends_with('='));

        let passkey = hydrate_passkey(&rails_external_id, &rails_public_key, 7).unwrap();
        assert_eq!(passkey.cred_id().as_slice(), &raw_cred_id);
        assert_eq!(*passkey.cred_algorithm(), COSEAlgorithm::ES256);

        let (out_ext_id, out_pub_key, out_count) = dehydrate_passkey(&passkey).unwrap();
        assert_eq!(out_ext_id, rails_external_id);
        assert_eq!(out_pub_key, rails_public_key);
        assert_eq!(out_count, 7);

        // Re-hydrating round-tripped columns yields identical passkey
        let rehydrated = hydrate_passkey(&out_ext_id, &out_pub_key, out_count).unwrap();
        assert_eq!(rehydrated.cred_id(), passkey.cred_id());
    }

    #[test]
    fn padded_allow_credentials_always_returns_five_deterministic_ids() {
        // Blank email still pads to 5 deterministic IDs for ":0" .. ":4"
        let blank = padded_allow_credential_ids("   ", &[]);
        assert_eq!(blank.len(), 5);
        assert_eq!(blank[0], STANDARD.encode(Sha256::digest(b":0")));

        // Case/whitespace normalization produces identical dummy IDs
        let a = padded_allow_credential_ids("  Alice@Example.COM ", &[]);
        let b = padded_allow_credential_ids("alice@example.com", &[]);
        assert_eq!(a, b);
        assert_eq!(a.len(), 5);

        // User with 2 real passkeys gets 2 real + 3 dummy (:0, :1, :2) = 5 total
        let real = vec!["cmVhbDE=".to_owned(), "cmVhbDI=".to_owned()];
        let mixed = padded_allow_credential_ids("alice@example.com", &real);
        assert_eq!(mixed.len(), 5);
        assert_eq!(mixed[0], "cmVhbDE=");
        assert_eq!(mixed[1], "cmVhbDI=");
        assert_eq!(
            mixed[2],
            STANDARD.encode(Sha256::digest(b"alice@example.com:0"))
        );
        assert_eq!(
            mixed[4],
            STANDARD.encode(Sha256::digest(b"alice@example.com:2"))
        );
    }

    #[test]
    fn hydrate_passkey_for_assertion_handles_hardware_keys_and_synced_passkeys() {
        let gx: [u8; 32] = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ];
        let gy: [u8; 32] = [
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
            0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
            0x37, 0xbf, 0x51, 0xf5,
        ];

        let mut map = BTreeMap::new();
        map.insert(CborValue::Integer(1), CborValue::Integer(2));
        map.insert(CborValue::Integer(3), CborValue::Integer(-7));
        map.insert(CborValue::Integer(-1), CborValue::Integer(1));
        map.insert(CborValue::Integer(-2), CborValue::Bytes(gx.to_vec()));
        map.insert(CborValue::Integer(-3), CborValue::Bytes(gy.to_vec()));

        let rails_public_key =
            URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&CborValue::Map(map)).unwrap());
        let rails_external_id = STANDARD.encode([0x10_u8, 0x20, 0x30, 0x40]);

        // 1. Hardware key authenticatorData: 32-byte rpIdHash + flags 0x05 (UP | UV, BE=0, BS=0) + 4-byte signCount
        let mut hw_auth_data = vec![0_u8; 37];
        hw_auth_data[32] = 0x05;
        let hw_pk =
            hydrate_passkey_for_assertion(&rails_external_id, &rails_public_key, 3, &hw_auth_data)
                .unwrap();
        let hw_cred = Credential::from(hw_pk);
        assert!(!hw_cred.backup_eligible);
        assert!(!hw_cred.backup_state);
        assert_eq!(hw_cred.counter, 3);

        // 2. Synced passkey authenticatorData: flags 0x1D (UP | UV | BE | BS, BE=1, BS=1)
        let mut synced_auth_data = vec![0_u8; 37];
        synced_auth_data[32] = 0x1D;
        let synced_pk = hydrate_passkey_for_assertion(
            &rails_external_id,
            &rails_public_key,
            0,
            &synced_auth_data,
        )
        .unwrap();
        let synced_cred = Credential::from(synced_pk);
        assert!(synced_cred.backup_eligible);
        assert!(synced_cred.backup_state);
        assert_eq!(synced_cred.counter, 0);

        // 3. Invalid protocol flags (BE=0, BS=1 -> 0x15) preserved so webauthn-rs-core rejects it
        let mut invalid_auth_data = vec![0_u8; 37];
        invalid_auth_data[32] = 0x15;
        let invalid_cred = hydrate_credential_for_assertion(
            &rails_external_id,
            &rails_public_key,
            1,
            &invalid_auth_data,
        )
        .unwrap();
        assert!(!invalid_cred.backup_eligible);
        assert!(invalid_cred.backup_state);
    }
}
