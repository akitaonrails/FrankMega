//! Authenticated symmetric field encryption (used for `users.otp_secret`) backed by `fernet`.

use base64::{Engine as _, engine::general_purpose::URL_SAFE};
use fernet::Fernet;
use sha2::{Digest, Sha256};

use crate::error::{AppError, AppResult};

#[derive(Clone)]
pub struct ArEncryptor {
    fernet: Fernet,
}

impl std::fmt::Debug for ArEncryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArEncryptor")
            .field("fernet", &"[REDACTED]")
            .finish()
    }
}

impl ArEncryptor {
    pub fn new(primary_key: &str, key_derivation_salt: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"frankmega:field-encryption:v1:");
        hasher.update(primary_key.as_bytes());
        hasher.update(b":");
        hasher.update(key_derivation_salt.as_bytes());
        let key_b64 = URL_SAFE.encode(hasher.finalize());
        let fernet = Fernet::new(&key_b64).expect("32-byte URL-safe base64 key is always valid");
        Self { fernet }
    }

    pub fn encrypt(&self, plaintext: &str) -> AppResult<String> {
        Ok(self.fernet.encrypt(plaintext.as_bytes()))
    }

    pub fn decrypt(&self, token: &str) -> AppResult<String> {
        let bytes = self.fernet.decrypt(token).map_err(|_| {
            AppError::Crypto("Fernet decryption or MAC verification failed".to_owned())
        })?;
        String::from_utf8(bytes)
            .map_err(|e| AppError::Crypto(format!("decrypted value is not valid UTF-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_short_and_long_values_and_rejects_tampering() {
        let enc = ArEncryptor::new("test-primary-key", "test-salt");
        let wrong = ArEncryptor::new("other-primary-key", "test-salt");

        for sample in ["JBSWY3DPEHPK3PXP", &"LONG_SECRET_".repeat(40)] {
            let ct = enc.encrypt(sample).unwrap();
            assert_ne!(ct, sample);
            assert_eq!(enc.decrypt(&ct).unwrap(), sample);
            assert!(wrong.decrypt(&ct).is_err());
        }
        assert!(enc.decrypt("not-a-fernet-token").is_err());
        assert!(format!("{enc:?}").contains("[REDACTED]"));
    }
}
