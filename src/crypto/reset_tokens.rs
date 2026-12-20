//! Stateless HS256 JWT password-reset tokens backed by `jsonwebtoken`.

use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

pub const PASSWORD_RESET_TTL_SECS: i64 = 900;
const PASSWORD_RESET_PURPOSE: &str = "password_reset";

#[derive(Clone)]
pub struct ResetTokenSigner {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl std::fmt::Debug for ResetTokenSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetTokenSigner")
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PasswordResetClaims {
    sub: i64,
    salt: String,
    pur: String,
    exp: i64,
}

impl ResetTokenSigner {
    pub fn new(secret_key_base: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"frankmega:password-reset-jwt:v1:");
        h.update(secret_key_base.as_bytes());
        let secret = h.finalize();
        Self {
            encoding_key: EncodingKey::from_secret(&secret)
                .expect("32-byte HMAC secret is non-empty"),
            decoding_key: DecodingKey::from_secret(&secret)
                .expect("32-byte HMAC secret is non-empty"),
        }
    }

    pub fn generate(&self, user_id: i64, password_salt_tail_10: &str, now: Timestamp) -> String {
        let expires_at = now
            .checked_add(SignedDuration::from_secs(PASSWORD_RESET_TTL_SECS))
            .expect("valid timestamp + 15 minutes");
        self.generate_expiring_at(user_id, password_salt_tail_10, expires_at)
    }

    pub fn generate_expiring_at(
        &self,
        user_id: i64,
        password_salt_tail_10: &str,
        expires_at: Timestamp,
    ) -> String {
        let claims = PasswordResetClaims {
            sub: user_id,
            salt: password_salt_tail_10.to_owned(),
            pur: PASSWORD_RESET_PURPOSE.to_owned(),
            exp: expires_at.as_second(),
        };
        encode(&Header::new(Algorithm::HS256), &claims, &self.encoding_key)
            .expect("encoding HS256 JWT cannot fail")
    }

    pub fn verify(&self, token: &str, now: Timestamp) -> AppResult<(i64, String)> {
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = false;
        validation.required_spec_claims.clear();

        let data = decode::<PasswordResetClaims>(token.trim(), &self.decoding_key, &validation)
            .map_err(|e| AppError::Crypto(format!("invalid password reset JWT: {e}")))?;

        if data.claims.pur != PASSWORD_RESET_PURPOSE {
            return Err(AppError::Crypto(
                "password reset token purpose mismatch".to_owned(),
            ));
        }
        if data.claims.exp <= now.as_second() {
            return Err(AppError::Crypto(
                "password reset token has expired".to_owned(),
            ));
        }
        Ok((data.claims.sub, data.claims.salt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_verifies_password_reset_jwt_and_rejects_expiry_or_tampering() {
        let signer = ResetTokenSigner::new("test-secret-key-base");
        let other = ResetTokenSigner::new("different-secret-key-base");
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        let tok = signer.generate(42, "salttail10", now);
        assert_eq!(
            signer.verify(&tok, now).unwrap(),
            (42, "salttail10".to_owned())
        );
        assert!(other.verify(&tok, now).is_err());

        let expired_now = Timestamp::from_second(1_700_000_000 + PASSWORD_RESET_TTL_SECS).unwrap();
        assert!(signer.verify(&tok, expired_now).is_err());
        assert!(format!("{signer:?}").contains("[REDACTED]"));
    }
}
