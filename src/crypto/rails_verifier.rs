use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use jiff::{SignedDuration, Timestamp};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::Sha256;

use crate::{
    crypto::tokens::{constant_time_eq, hex_decode, hex_encode},
    error::{AppError, AppResult},
};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

pub const SIGNED_COOKIE_SALT: &str = "signed cookie";
pub const SESSION_COOKIE_PURPOSE: &str = "cookie.session_id";

pub const TOKEN_FOR_SALT: &str = "active_record/token_for";
pub const PASSWORD_RESET_PURPOSE: &str = "User\npassword_reset\n900";
pub const PASSWORD_RESET_TTL_SECS: i64 = 900;

const RAILS_KEY_ITERATIONS_PRIMARY: u32 = 1_000;
const RAILS_KEY_ITERATIONS_FALLBACK: u32 = 65_536;

/// Pre-derives Rails `KeyGenerator` keys once at startup so signing and verification
/// run in microseconds without repeating PBKDF2 per HTTP request.
#[derive(Clone)]
pub struct RailsVerifier {
    cookie_key_1000: [u8; 64],
    cookie_key_65536: [u8; 64],
    token_key_1000: [u8; 64],
    token_key_65536: [u8; 64],
}

pub type RailsCookieSigner = RailsVerifier;

impl std::fmt::Debug for RailsVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RailsVerifier")
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize)]
struct OutgoingCookieEnvelope<'a> {
    #[serde(rename = "_rails")]
    rails: OutgoingCookieInner<'a>,
}

#[derive(Serialize)]
struct OutgoingCookieInner<'a> {
    message: String,
    exp: Option<String>,
    pur: &'a str,
}

#[derive(Serialize)]
struct OutgoingTokenEnvelope<'a> {
    #[serde(rename = "_rails")]
    rails: OutgoingTokenInner<'a>,
}

#[derive(Serialize)]
struct OutgoingTokenInner<'a> {
    data: (i64, &'a str),
    exp: String,
    pur: &'a str,
}

#[derive(Deserialize)]
struct IncomingEnvelope {
    #[serde(rename = "_rails")]
    rails: IncomingInner,
}

#[derive(Deserialize)]
struct IncomingInner {
    message: Option<String>,
    data: Option<serde_json::Value>,
    exp: Option<String>,
    pur: Option<String>,
}

impl RailsVerifier {
    pub fn new(secret_key_base: &str) -> Self {
        let skb = secret_key_base.as_bytes();
        let mut cookie_key_1000 = [0_u8; 64];
        let mut cookie_key_65536 = [0_u8; 64];
        let mut token_key_1000 = [0_u8; 64];
        let mut token_key_65536 = [0_u8; 64];

        pbkdf2_hmac::<Sha256>(
            skb,
            SIGNED_COOKIE_SALT.as_bytes(),
            RAILS_KEY_ITERATIONS_PRIMARY,
            &mut cookie_key_1000,
        );
        pbkdf2_hmac::<Sha256>(
            skb,
            SIGNED_COOKIE_SALT.as_bytes(),
            RAILS_KEY_ITERATIONS_FALLBACK,
            &mut cookie_key_65536,
        );
        pbkdf2_hmac::<Sha256>(
            skb,
            TOKEN_FOR_SALT.as_bytes(),
            RAILS_KEY_ITERATIONS_PRIMARY,
            &mut token_key_1000,
        );
        pbkdf2_hmac::<Sha256>(
            skb,
            TOKEN_FOR_SALT.as_bytes(),
            RAILS_KEY_ITERATIONS_FALLBACK,
            &mut token_key_65536,
        );

        Self {
            cookie_key_1000,
            cookie_key_65536,
            token_key_1000,
            token_key_65536,
        }
    }

    pub fn sign_session_cookie(&self, session_id: i64, expires_at: Option<Timestamp>) -> String {
        let msg_json = session_id.to_string();
        let env = OutgoingCookieEnvelope {
            rails: OutgoingCookieInner {
                message: STANDARD.encode(msg_json.as_bytes()),
                exp: expires_at.map(format_iso8601_millis),
                pur: SESSION_COOKIE_PURPOSE,
            },
        };
        let env_json =
            serde_json::to_string(&env).expect("serializing session cookie envelope cannot fail");
        let payload_b64 = STANDARD.encode(env_json.as_bytes());
        let sig_hex = hmac_sha1_hex(&self.cookie_key_1000, payload_b64.as_bytes());
        format!("{payload_b64}--{sig_hex}")
    }

    pub fn verify_session_cookie(&self, cookie_value: &str, now: Timestamp) -> AppResult<i64> {
        let normalized = percent_decode_base64_if_needed(cookie_value.trim());
        let (payload_b64, sig_hex) = normalized
            .rsplit_once("--")
            .ok_or_else(|| AppError::Crypto("malformed signed session cookie".to_owned()))?;

        if payload_b64.is_empty()
            || !verify_rails_mac(
                payload_b64.as_bytes(),
                sig_hex,
                &self.cookie_key_1000,
                &self.cookie_key_65536,
            )
        {
            return Err(AppError::Crypto(
                "invalid session cookie signature".to_owned(),
            ));
        }

        let envelope = decode_rails_envelope(payload_b64)?;
        if envelope.rails.pur.as_deref() != Some(SESSION_COOKIE_PURPOSE) {
            return Err(AppError::Crypto(
                "session cookie purpose mismatch".to_owned(),
            ));
        }

        if let Some(ref exp_str) = envelope.rails.exp {
            let exp_ts: Timestamp = exp_str.parse().map_err(|e| {
                AppError::Crypto(format!("invalid session cookie exp timestamp: {e}"))
            })?;
            if exp_ts <= now {
                return Err(AppError::Crypto("session cookie has expired".to_owned()));
            }
        }

        if let Some(ref msg_b64) = envelope.rails.message {
            let msg_bytes = decode_flexible_base64(msg_b64)?;
            let session_id: i64 = serde_json::from_slice(&msg_bytes).map_err(|e| {
                AppError::Crypto(format!("invalid session_id inside signed cookie: {e}"))
            })?;
            return Ok(session_id);
        }

        if let Some(data) = envelope.rails.data {
            let session_id: i64 = serde_json::from_value(data).map_err(|e| {
                AppError::Crypto(format!("invalid session_id data inside signed cookie: {e}"))
            })?;
            return Ok(session_id);
        }

        Err(AppError::Crypto(
            "missing message/data in signed session cookie".to_owned(),
        ))
    }

    pub fn generate_password_reset_token(
        &self,
        user_id: i64,
        password_salt_tail_10: &str,
        now: Timestamp,
    ) -> String {
        let expires_at = now
            .checked_add(SignedDuration::from_secs(PASSWORD_RESET_TTL_SECS))
            .expect("valid timestamp + 15 minutes");
        self.generate_password_reset_token_expiring_at(user_id, password_salt_tail_10, expires_at)
    }

    pub fn generate_password_reset_token_expiring_at(
        &self,
        user_id: i64,
        password_salt_tail_10: &str,
        expires_at: Timestamp,
    ) -> String {
        let env = OutgoingTokenEnvelope {
            rails: OutgoingTokenInner {
                data: (user_id, password_salt_tail_10),
                exp: format_iso8601_millis(expires_at),
                pur: PASSWORD_RESET_PURPOSE,
            },
        };
        let env_json =
            serde_json::to_string(&env).expect("serializing password reset token cannot fail");
        let payload_b64 = URL_SAFE.encode(env_json.as_bytes());
        let sig_hex = hmac_sha1_hex(&self.token_key_1000, payload_b64.as_bytes());
        format!("{payload_b64}--{sig_hex}")
    }

    pub fn verify_password_reset_token(
        &self,
        token: &str,
        now: Timestamp,
    ) -> AppResult<(i64, String)> {
        let normalized = percent_decode_base64_if_needed(token.trim());
        let (payload_b64, sig_hex) = normalized
            .rsplit_once("--")
            .ok_or_else(|| AppError::Crypto("malformed password reset token".to_owned()))?;

        if payload_b64.is_empty()
            || !verify_rails_mac(
                payload_b64.as_bytes(),
                sig_hex,
                &self.token_key_1000,
                &self.token_key_65536,
            )
        {
            return Err(AppError::Crypto(
                "invalid password reset token signature".to_owned(),
            ));
        }

        let envelope = decode_rails_envelope(payload_b64)?;
        if envelope.rails.pur.as_deref() != Some(PASSWORD_RESET_PURPOSE) {
            return Err(AppError::Crypto(
                "password reset token purpose mismatch".to_owned(),
            ));
        }

        let exp_str = envelope.rails.exp.ok_or_else(|| {
            AppError::Crypto("password reset token missing expiration".to_owned())
        })?;
        let exp_ts: Timestamp = exp_str.parse().map_err(|e| {
            AppError::Crypto(format!("invalid password reset token expiration: {e}"))
        })?;
        if exp_ts <= now {
            return Err(AppError::Crypto(
                "password reset token has expired".to_owned(),
            ));
        }

        if let Some(data) = envelope.rails.data {
            let parsed: (i64, String) = serde_json::from_value(data).map_err(|e| {
                AppError::Crypto(format!("invalid password reset token data payload: {e}"))
            })?;
            return Ok(parsed);
        }

        if let Some(ref msg_b64) = envelope.rails.message {
            let msg_bytes = decode_flexible_base64(msg_b64)?;
            let parsed: (i64, String) = serde_json::from_slice(&msg_bytes).map_err(|e| {
                AppError::Crypto(format!("invalid password reset token message payload: {e}"))
            })?;
            return Ok(parsed);
        }

        Err(AppError::Crypto(
            "password reset token missing data/message".to_owned(),
        ))
    }
}

pub fn sign_session_cookie(
    secret_key_base: &str,
    session_id: i64,
    expires_at: Option<Timestamp>,
) -> String {
    RailsVerifier::new(secret_key_base).sign_session_cookie(session_id, expires_at)
}

pub fn verify_session_cookie(
    secret_key_base: &str,
    cookie_value: &str,
    now: Timestamp,
) -> AppResult<i64> {
    RailsVerifier::new(secret_key_base).verify_session_cookie(cookie_value, now)
}

pub fn generate_password_reset_token(
    secret_key_base: &str,
    user_id: i64,
    password_salt_tail_10: &str,
    now: Timestamp,
) -> String {
    RailsVerifier::new(secret_key_base).generate_password_reset_token(
        user_id,
        password_salt_tail_10,
        now,
    )
}

pub fn verify_password_reset_token(
    secret_key_base: &str,
    token: &str,
    now: Timestamp,
) -> AppResult<(i64, String)> {
    RailsVerifier::new(secret_key_base).verify_password_reset_token(token, now)
}

fn format_iso8601_millis(ts: Timestamp) -> String {
    // Format UTC timestamp as "YYYY-MM-DDTHH:MM:SS.mmmZ" matching Rails Time#iso8601(3)
    let zdt = ts.to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let dt = zdt.datetime();
    let millis = dt.subsec_nanosecond() / 1_000_000;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        millis
    )
}

fn hmac_sha1_hex(key: &[u8], data: &[u8]) -> String {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC-SHA1 accepts any key size");
    mac.update(data);
    hex_encode(&mac.finalize().into_bytes())
}

fn hmac_sha1_bytes(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC-SHA1 accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn verify_rails_mac(
    payload_b64: &[u8],
    sig_hex: &str,
    key_1000: &[u8; 64],
    key_65536: &[u8; 64],
) -> bool {
    let Some(sig_bytes) = hex_decode(sig_hex) else {
        return false;
    };

    match sig_bytes.len() {
        // Primary Rails MessageVerifier digest: 20-byte HMAC-SHA1 (40 hex chars)
        20 => {
            let expected_1000 = hmac_sha1_bytes(key_1000, payload_b64);
            let expected_65536 = hmac_sha1_bytes(key_65536, payload_b64);
            let m1 = constant_time_eq(&sig_bytes, &expected_1000);
            let m2 = constant_time_eq(&sig_bytes, &expected_65536);
            m1 || m2
        }
        // Fallback: 32-byte HMAC-SHA256 (64 hex chars)
        32 => {
            let expected_1000 = hmac_sha256_bytes(key_1000, payload_b64);
            let expected_65536 = hmac_sha256_bytes(key_65536, payload_b64);
            let m1 = constant_time_eq(&sig_bytes, &expected_1000);
            let m2 = constant_time_eq(&sig_bytes, &expected_65536);
            m1 || m2
        }
        _ => false,
    }
}

fn decode_rails_envelope(payload_b64: &str) -> AppResult<IncomingEnvelope> {
    let decoded = decode_flexible_base64(payload_b64)?;
    serde_json::from_slice(&decoded)
        .map_err(|e| AppError::Crypto(format!("invalid _rails JSON envelope: {e}")))
}

fn decode_flexible_base64(input: &str) -> AppResult<Vec<u8>> {
    STANDARD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .map_err(|e| AppError::Crypto(format!("invalid base64 payload: {e}")))
}

fn percent_decode_base64_if_needed(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    raw.replace("%3D", "=")
        .replace("%3d", "=")
        .replace("%2B", "+")
        .replace("%2b", "+")
        .replace("%2F", "/")
        .replace("%2f", "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_SKB: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn session_cookie_matches_rails_golden_vector_both_directions() {
        let verifier = RailsVerifier::new(GOLDEN_SKB);
        let golden_cookie = "eyJfcmFpbHMiOnsibWVzc2FnZSI6Ik5EST0iLCJleHAiOm51bGwsInB1ciI6ImNvb2tpZS5zZXNzaW9uX2lkIn19--32f6910346ac9ee58136f48eb7d2dae0d8267f0c";

        let now: Timestamp = "2026-12-10T14:50:00Z".parse().unwrap();
        let session_id = verifier.verify_session_cookie(golden_cookie, now).unwrap();
        assert_eq!(session_id, 42);

        // Exact byte-for-byte emission parity
        let signed = verifier.sign_session_cookie(42, None);
        assert_eq!(signed, golden_cookie);
    }

    #[test]
    fn session_cookie_accepts_hmac_sha256_64_hex_fallback_and_percent_encoding() {
        let verifier = RailsVerifier::new(GOLDEN_SKB);
        let payload_b64 = "eyJfcmFpbHMiOnsibWVzc2FnZSI6Ik5EST0iLCJleHAiOm51bGwsInB1ciI6ImNvb2tpZS5zZXNzaW9uX2lkIn19";
        let sig_sha256 = hex_encode(&hmac_sha256_bytes(
            &verifier.cookie_key_65536,
            payload_b64.as_bytes(),
        ));
        assert_eq!(sig_sha256.len(), 64);

        let cookie = format!("{payload_b64}--{sig_sha256}");
        let now: Timestamp = "2026-12-10T14:50:00Z".parse().unwrap();
        assert_eq!(verifier.verify_session_cookie(&cookie, now).unwrap(), 42);

        // Also percent-encoded `=` inside Set-Cookie/Cookie header
        let exp: Timestamp = "2026-12-20T00:00:00Z".parse().unwrap();
        let signed_with_exp = verifier
            .sign_session_cookie(99, Some(exp))
            .replace('=', "%3D");
        assert_eq!(
            verifier
                .verify_session_cookie(&signed_with_exp, now)
                .unwrap(),
            99
        );
        // Expired cookie rejected
        let after_exp: Timestamp = "2026-12-21T00:00:00Z".parse().unwrap();
        assert!(
            verifier
                .verify_session_cookie(&signed_with_exp, after_exp)
                .is_err()
        );
    }

    #[test]
    fn password_reset_token_matches_rails_golden_vector_both_directions() {
        let verifier = RailsVerifier::new(GOLDEN_SKB);
        let golden_token = "eyJfcmFpbHMiOnsiZGF0YSI6WzEsIkNKT1R5Qk55Wk8iXSwiZXhwIjoiMjAyNi0xMi0xMFQxNDo1ODo0Ny4zOTNaIiwicHVyIjoiVXNlclxucGFzc3dvcmRfcmVzZXRcbjkwMCJ9fQ==--55c94afcf5064a2b3cdd4a5ef36d4e59bed224ff";

        let before_exp: Timestamp = "2026-12-10T14:50:00.000Z".parse().unwrap();
        let (user_id, salt_tail) = verifier
            .verify_password_reset_token(golden_token, before_exp)
            .unwrap();
        assert_eq!(user_id, 1);
        assert_eq!(salt_tail, "CJOTyBNyZO");

        // Exact byte-for-byte emission parity when issued 15m before golden exp
        let issued_at: Timestamp = "2026-12-10T14:43:47.393Z".parse().unwrap();
        let generated = verifier.generate_password_reset_token(1, "CJOTyBNyZO", issued_at);
        assert_eq!(generated, golden_token);

        // Rejects after 15-minute expiry
        let after_exp: Timestamp = "2026-12-10T14:58:48.000Z".parse().unwrap();
        assert!(
            verifier
                .verify_password_reset_token(golden_token, after_exp)
                .is_err()
        );
    }

    #[test]
    fn cross_purpose_token_replay_is_rejected() {
        let verifier = RailsVerifier::new(GOLDEN_SKB);
        let now: Timestamp = "2026-12-10T14:50:00Z".parse().unwrap();
        let reset_tok = verifier.generate_password_reset_token(1, "CJOTyBNyZO", now);
        assert!(verifier.verify_session_cookie(&reset_tok, now).is_err());

        let sess_cookie = verifier.sign_session_cookie(1, None);
        assert!(
            verifier
                .verify_password_reset_token(&sess_cookie, now)
                .is_err()
        );
    }

    fn now() -> Timestamp {
        "2026-12-10T14:50:00Z".parse().unwrap()
    }

    /// Signs an arbitrary envelope JSON the way Rails would (standard base64 + HMAC-SHA1).
    fn forge(key: &[u8; 64], envelope_json: &str) -> String {
        let payload = STANDARD.encode(envelope_json.as_bytes());
        let sig = hmac_sha1_hex(key, payload.as_bytes());
        format!("{payload}--{sig}")
    }

    fn cookie_err(v: &RailsVerifier, cookie: &str) -> String {
        match v.verify_session_cookie(cookie, now()) {
            Err(AppError::Crypto(m)) => m,
            other => panic!("expected crypto error, got {other:?}"),
        }
    }

    fn token_err(v: &RailsVerifier, token: &str) -> String {
        match v.verify_password_reset_token(token, now()) {
            Err(AppError::Crypto(m)) => m,
            other => panic!("expected crypto error, got {other:?}"),
        }
    }

    #[test]
    fn debug_output_redacts_keys() {
        let dbg = format!("{:?}", RailsVerifier::new(GOLDEN_SKB));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(GOLDEN_SKB));
    }

    #[test]
    fn free_functions_round_trip_and_reject_other_secrets() {
        let exp = now().checked_add(SignedDuration::from_secs(60)).unwrap();
        let cookie = sign_session_cookie(GOLDEN_SKB, 7, Some(exp));
        assert_eq!(
            verify_session_cookie(GOLDEN_SKB, &cookie, now()).unwrap(),
            7
        );
        assert!(verify_session_cookie("another-secret", &cookie, now()).is_err());

        let token = generate_password_reset_token(GOLDEN_SKB, 9, "abcdefghij", now());
        assert_eq!(
            verify_password_reset_token(GOLDEN_SKB, &token, now()).unwrap(),
            (9, "abcdefghij".to_owned())
        );
        assert!(verify_password_reset_token("another-secret", &token, now()).is_err());
    }

    #[test]
    fn session_cookie_rejects_malformed_and_badly_signed_input() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        assert!(cookie_err(&v, "").contains("malformed"));
        assert!(cookie_err(&v, "no-separator-here").contains("malformed"));
        assert!(cookie_err(&v, "--abcd").contains("signature"));

        let good = v.sign_session_cookie(5, None);
        let (payload, sig) = good.rsplit_once("--").unwrap();
        // non-hex signature
        assert!(cookie_err(&v, &format!("{payload}--zzzz")).contains("signature"));
        // hex but wrong digest length
        assert!(cookie_err(&v, &format!("{payload}--abcd")).contains("signature"));
        // correct length but wrong value
        assert!(cookie_err(&v, &format!("{payload}--{}", "0".repeat(40))).contains("signature"));
        assert!(cookie_err(&v, &format!("{payload}--{}", "0".repeat(64))).contains("signature"));
        // tampered payload with the original signature
        let other = v.sign_session_cookie(6, None);
        let other_payload = other.rsplit_once("--").unwrap().0;
        assert!(cookie_err(&v, &format!("{other_payload}--{sig}")).contains("signature"));
        // different secret
        assert!(cookie_err(&RailsVerifier::new("different"), &good).contains("signature"));
        // tolerates surrounding whitespace
        assert_eq!(
            v.verify_session_cookie(&format!("  {good}\n"), now())
                .unwrap(),
            5
        );
    }

    #[test]
    fn session_cookie_accepts_65536_iteration_fallback_key_with_sha1() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        let cookie = forge(
            &v.cookie_key_65536,
            r#"{"_rails":{"message":"NDI=","exp":null,"pur":"cookie.session_id"}}"#,
        );
        assert_eq!(v.verify_session_cookie(&cookie, now()).unwrap(), 42);
    }

    #[test]
    fn session_cookie_purpose_and_expiry_checks() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        let wrong = forge(
            &v.cookie_key_1000,
            r#"{"_rails":{"message":"NDI=","exp":null,"pur":"cookie.other"}}"#,
        );
        assert!(cookie_err(&v, &wrong).contains("purpose mismatch"));
        let none = forge(&v.cookie_key_1000, r#"{"_rails":{"message":"NDI="}}"#);
        assert!(cookie_err(&v, &none).contains("purpose mismatch"));

        let bad_exp = forge(
            &v.cookie_key_1000,
            r#"{"_rails":{"message":"NDI=","exp":"yesterday","pur":"cookie.session_id"}}"#,
        );
        assert!(cookie_err(&v, &bad_exp).contains("invalid session cookie exp"));

        // exp == now is already expired; one millisecond later is valid
        let at_now = v.sign_session_cookie(1, Some(now()));
        assert!(cookie_err(&v, &at_now).contains("expired"));
        let just_after = now().checked_add(SignedDuration::from_millis(1)).unwrap();
        let ok = v.sign_session_cookie(1, Some(just_after));
        assert_eq!(v.verify_session_cookie(&ok, now()).unwrap(), 1);
    }

    #[test]
    fn session_cookie_payload_shape_errors() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        let sign = |inner: &str| {
            forge(
                &v.cookie_key_1000,
                &format!(r#"{{"_rails":{{{inner},"pur":"cookie.session_id"}}}}"#),
            )
        };
        // message is not base64
        assert!(cookie_err(&v, &sign(r#""message":"@@@""#)).contains("invalid base64"));
        // message decodes to non-integer JSON ("abc" -> YWJj)
        assert!(cookie_err(&v, &sign(r#""message":"YWJj""#)).contains("invalid session_id inside"));
        // legacy `data` form
        assert_eq!(
            v.verify_session_cookie(&sign(r#""data":77"#), now())
                .unwrap(),
            77
        );
        assert!(cookie_err(&v, &sign(r#""data":"x""#)).contains("invalid session_id data"));
        // neither message nor data
        assert!(cookie_err(&v, &sign(r#""exp":null"#)).contains("missing message/data"));
        // unpadded / URL-safe base64 message is accepted (NDI without padding)
        assert_eq!(
            v.verify_session_cookie(&sign(r#""message":"NDI""#), now())
                .unwrap(),
            42
        );
    }

    #[test]
    fn session_cookie_envelope_decoding_errors() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        // signed, but payload is not base64
        let sig = hmac_sha1_hex(&v.cookie_key_1000, b"@@@@");
        assert!(cookie_err(&v, &format!("@@@@--{sig}")).contains("invalid base64"));
        // signed, valid base64, not JSON
        assert!(cookie_err(&v, &forge(&v.cookie_key_1000, "not json")).contains("_rails JSON"));
        // signed JSON without `_rails`
        assert!(cookie_err(&v, &forge(&v.cookie_key_1000, r#"{"x":1}"#)).contains("_rails JSON"));
    }

    #[test]
    fn password_reset_token_rejects_malformed_and_badly_signed_input() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        assert!(token_err(&v, "").contains("malformed"));
        assert!(token_err(&v, "abc").contains("malformed"));
        assert!(token_err(&v, "--abcd").contains("signature"));

        let good = v.generate_password_reset_token(3, "abcdefghij", now());
        let (payload, _) = good.rsplit_once("--").unwrap();
        assert!(token_err(&v, &format!("{payload}--nothex")).contains("signature"));
        assert!(token_err(&v, &format!("{payload}--{}", "1".repeat(40))).contains("signature"));
        assert!(token_err(&RailsVerifier::new("different"), &good).contains("signature"));
        assert_eq!(
            v.verify_password_reset_token(&good, now()).unwrap(),
            (3, "abcdefghij".to_owned())
        );
    }

    #[test]
    fn password_reset_token_expiry_boundary_and_purpose() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        let expiring_now = v.generate_password_reset_token_expiring_at(1, "abcdefghij", now());
        assert!(token_err(&v, &expiring_now).contains("expired"));
        let later = now().checked_add(SignedDuration::from_millis(1)).unwrap();
        let valid = v.generate_password_reset_token_expiring_at(1, "abcdefghij", later);
        assert!(v.verify_password_reset_token(&valid, now()).is_ok());

        let wrong_purpose = forge(
            &v.token_key_1000,
            r#"{"_rails":{"data":[1,"abcdefghij"],"exp":"2030-01-01T00:00:00.000Z","pur":"User\nother\n900"}}"#,
        );
        assert!(token_err(&v, &wrong_purpose).contains("purpose mismatch"));
    }

    #[test]
    fn password_reset_token_payload_shape_errors() {
        let v = RailsVerifier::new(GOLDEN_SKB);
        let sign = |inner: &str| {
            forge(
                &v.token_key_1000,
                &format!(r#"{{"_rails":{{{inner},"pur":"User\npassword_reset\n900"}}}}"#),
            )
        };
        let exp = r#""exp":"2030-01-01T00:00:00.000Z""#;

        assert!(token_err(&v, &sign(r#""data":[1,"a"]"#)).contains("missing expiration"));
        assert!(
            token_err(&v, &sign(r#""data":[1,"a"],"exp":"soon""#))
                .contains("invalid password reset token expiration")
        );
        assert!(token_err(&v, &sign(&format!(r#""data":"bad",{exp}"#))).contains("data payload"));
        assert!(token_err(&v, &sign(&format!(r#""data":[1],{exp}"#))).contains("data payload"));
        assert!(token_err(&v, &sign(exp)).contains("missing data/message"));
        assert!(
            token_err(&v, &sign(&format!(r#""message":"@@@",{exp}"#))).contains("invalid base64")
        );
        // "abc" JSON string is not a (i64, String) tuple
        assert!(
            token_err(&v, &sign(&format!(r#""message":"ImFiYyI=",{exp}"#)))
                .contains("message payload")
        );
        // message holding `[5,"zzzzzzzzzz"]` -> WzUsInp6enp6enp6eiJd
        let msg = STANDARD.encode(br#"[5,"zzzzzzzzzz"]"#);
        assert_eq!(
            v.verify_password_reset_token(&sign(&format!(r#""message":"{msg}",{exp}"#)), now())
                .unwrap(),
            (5, "zzzzzzzzzz".to_owned())
        );
    }

    #[test]
    fn verify_mac_supports_all_digest_and_key_combinations() {
        let k1 = [1_u8; 64];
        let k2 = [2_u8; 64];
        let data = b"payload";
        let ok = |sig: String| verify_rails_mac(data, &sig, &k1, &k2);
        assert!(ok(hex_encode(&hmac_sha1_bytes(&k1, data))));
        assert!(ok(hex_encode(&hmac_sha1_bytes(&k2, data))));
        assert!(ok(hex_encode(&hmac_sha256_bytes(&k1, data))));
        assert!(ok(hex_encode(&hmac_sha256_bytes(&k2, data))));
        assert!(!ok(hex_encode(&hmac_sha1_bytes(&[3_u8; 64], data))));
        assert!(!ok(hex_encode(&hmac_sha256_bytes(&[3_u8; 64], data))));
        assert!(!ok(String::new()));
        assert!(!verify_rails_mac(
            b"other",
            &hex_encode(&hmac_sha1_bytes(&k1, data)),
            &k1,
            &k2
        ));
    }

    #[test]
    fn percent_decoding_handles_upper_and_lower_case_escapes() {
        assert_eq!(percent_decode_base64_if_needed("abc"), "abc");
        assert_eq!(
            percent_decode_base64_if_needed("a%3Db%3dc%2Bd%2be%2Ff%2fg"),
            "a=b=c+d+e/f/g"
        );
        // unknown escapes are left untouched
        assert_eq!(percent_decode_base64_if_needed("a%20b"), "a%20b");
    }

    #[test]
    fn flexible_base64_accepts_all_alphabets_and_rejects_garbage() {
        let bytes = [0xfb_u8, 0xff, 0xfe, 0x01];
        for enc in [
            STANDARD.encode(bytes),
            URL_SAFE.encode(bytes),
            STANDARD_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
        ] {
            assert_eq!(decode_flexible_base64(&enc).unwrap(), bytes);
        }
        assert!(matches!(
            decode_flexible_base64("%%%"),
            Err(AppError::Crypto(_))
        ));
    }

    #[test]
    fn iso8601_millis_formatting_truncates_to_milliseconds() {
        let ts: Timestamp = "2026-12-10T14:58:47.393999Z".parse().unwrap();
        assert_eq!(format_iso8601_millis(ts), "2026-12-10T14:58:47.393Z");
        assert_eq!(
            format_iso8601_millis("2026-01-02T03:04:05Z".parse().unwrap()),
            "2026-01-02T03:04:05.000Z"
        );
    }
}
