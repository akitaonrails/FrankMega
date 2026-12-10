use std::io::{Read, Write};

use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit, Nonce, Tag};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{AppError, AppResult};

pub const AR_PBKDF2_ITERATIONS: u32 = 65_536;
/// Rails `ActiveRecord::Encryption::Encryptor::COMPRESSION_THRESHOLD` = 140 bytes.
pub const AR_COMPRESSION_THRESHOLD: usize = 140;
const MAX_DECOMPRESSED_BYTES: u64 = 1024 * 1024; // 1 MiB safety cap

#[derive(Clone)]
pub struct ArEncryptor {
    derived_key: [u8; 32],
}

impl std::fmt::Debug for ArEncryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArEncryptor")
            .field("derived_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct ArEnvelope {
    p: String,
    h: ArHeaders,
}

#[derive(Serialize, Deserialize)]
struct ArHeaders {
    iv: String,
    at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    c: Option<bool>,
}

impl ArEncryptor {
    pub fn new(primary_key: &str, key_derivation_salt: &str) -> Self {
        let mut derived_key = [0_u8; 32];
        pbkdf2_hmac::<Sha256>(
            primary_key.as_bytes(),
            key_derivation_salt.as_bytes(),
            AR_PBKDF2_ITERATIONS,
            &mut derived_key,
        );
        Self { derived_key }
    }

    pub fn derived_key(&self) -> &[u8; 32] {
        &self.derived_key
    }

    pub fn encrypt(&self, plaintext: &str) -> AppResult<String> {
        let raw = plaintext.as_bytes();
        let (mut buffer, compressed) = if raw.len() > AR_COMPRESSION_THRESHOLD {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(raw)
                .map_err(|e| AppError::Crypto(format!("zlib compress failed: {e}")))?;
            let deflated = encoder
                .finish()
                .map_err(|e| AppError::Crypto(format!("zlib finish failed: {e}")))?;
            (deflated, Some(true))
        } else {
            (raw.to_vec(), None)
        };

        let mut iv = [0_u8; 12];
        rand::rng().fill_bytes(&mut iv);

        let cipher = Aes256Gcm::new_from_slice(&self.derived_key)
            .map_err(|e| AppError::Crypto(format!("invalid AES-256 key: {e}")))?;

        let tag = cipher
            .encrypt_inout_detached(&Nonce::from(iv), b"", buffer.as_mut_slice().into())
            .map_err(|_| AppError::Crypto("AES-256-GCM encryption failed".to_owned()))?;

        let envelope = ArEnvelope {
            p: STANDARD.encode(&buffer),
            h: ArHeaders {
                iv: STANDARD.encode(iv),
                at: STANDARD.encode(tag),
                c: compressed,
            },
        };

        serde_json::to_string(&envelope)
            .map_err(|e| AppError::Crypto(format!("failed to serialize AR envelope: {e}")))
    }

    pub fn decrypt(&self, encrypted_json: &str) -> AppResult<String> {
        let envelope: ArEnvelope = serde_json::from_str(encrypted_json)
            .map_err(|e| AppError::Crypto(format!("invalid AR encryption JSON: {e}")))?;

        let mut buffer = STANDARD
            .decode(&envelope.p)
            .map_err(|e| AppError::Crypto(format!("invalid AR payload base64: {e}")))?;
        let iv = STANDARD
            .decode(&envelope.h.iv)
            .map_err(|e| AppError::Crypto(format!("invalid AR iv base64: {e}")))?;
        let at = STANDARD
            .decode(&envelope.h.at)
            .map_err(|e| AppError::Crypto(format!("invalid AR auth tag base64: {e}")))?;

        if iv.len() != 12 {
            return Err(AppError::Crypto(format!(
                "invalid AES-256-GCM IV length: expected 12, got {}",
                iv.len()
            )));
        }
        if at.len() != 16 {
            return Err(AppError::Crypto(format!(
                "invalid AES-256-GCM auth tag length: expected 16, got {}",
                at.len()
            )));
        }

        let cipher = Aes256Gcm::new_from_slice(&self.derived_key)
            .map_err(|e| AppError::Crypto(format!("invalid AES-256 key: {e}")))?;

        cipher
            .decrypt_inout_detached(
                &Nonce::try_from(iv.as_slice())
                    .map_err(|_| AppError::Crypto("invalid AES-256-GCM IV".to_owned()))?,
                b"",
                buffer.as_mut_slice().into(),
                &Tag::try_from(at.as_slice())
                    .map_err(|_| AppError::Crypto("invalid AES-256-GCM tag".to_owned()))?,
            )
            .map_err(|_| AppError::Crypto("AES-256-GCM authentication tag mismatch".to_owned()))?;

        let plaintext_bytes = if envelope.h.c == Some(true) {
            let decoder = ZlibDecoder::new(buffer.as_slice());
            let mut inflated = Vec::new();
            decoder
                .take(MAX_DECOMPRESSED_BYTES + 1)
                .read_to_end(&mut inflated)
                .map_err(|e| AppError::Crypto(format!("zlib inflate failed: {e}")))?;
            if inflated.len() as u64 > MAX_DECOMPRESSED_BYTES {
                return Err(AppError::Crypto(
                    "decompressed AR payload exceeds safety limit".to_owned(),
                ));
            }
            inflated
        } else {
            buffer
        };

        String::from_utf8(plaintext_bytes)
            .map_err(|e| AppError::Crypto(format!("decrypted AR value is not valid UTF-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::tokens::hex_encode;

    #[test]
    fn matches_rails_8_1_golden_vector() {
        let enc = ArEncryptor::new(
            "11111111111111111111111111111111",
            "33333333333333333333333333333333",
        );

        assert_eq!(
            hex_encode(enc.derived_key()),
            "47a57b8bd78275619b74ea9b6aa2bc60f76406ae27adacdbb484e98b14739eef"
        );

        let ciphertext = r#"{"p":"fsZNAOYPwPcgexfdzPzM4w==","h":{"iv":"Ja7cRC6Zl5IinQIS","at":"qM7bO6QhyQj3eGNeKpP87w=="}}"#;
        let decrypted = enc.decrypt(ciphertext).unwrap();
        assert_eq!(decrypted, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn round_trips_short_uncompressed_and_long_zlib_compressed_values() {
        let enc = ArEncryptor::new(
            "dev-only-primary-key-32chars-long!",
            "dev-only-derivation-salt-32char!",
        );

        let short = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        let short_ct = enc.encrypt(short).unwrap();
        assert!(!short_ct.contains(r#""c":true"#));
        assert_eq!(enc.decrypt(&short_ct).unwrap(), short);

        let long = "LONG_SECRET_PAYLOAD_".repeat(12);
        assert!(long.len() > AR_COMPRESSION_THRESHOLD);
        let long_ct = enc.encrypt(&long).unwrap();
        assert!(long_ct.contains(r#""c":true"#));
        assert_eq!(enc.decrypt(&long_ct).unwrap(), long);
    }

    #[test]
    fn rejects_tampered_tag_or_wrong_key() {
        let enc = ArEncryptor::new("key-a", "salt-a");
        let wrong = ArEncryptor::new("key-b", "salt-a");

        let ct = enc.encrypt("JBSWY3DPEHPK3PXP").unwrap();
        assert!(wrong.decrypt(&ct).is_err());

        let tampered = r#"{"p":"fsZNAOYPwPcgexfdzPzM4w==","h":{"iv":"Ja7cRC6Zl5IinQIS","at":"AAAAAAAAAAAAAAAAAAAAAA=="}}"#;
        assert!(enc.decrypt(tampered).is_err());
    }

    fn enc() -> ArEncryptor {
        ArEncryptor::new("test-primary-key", "test-salt")
    }

    fn envelope(p: &str, iv: &str, at: &str, c: Option<bool>) -> String {
        let c = c.map_or(String::new(), |v| format!(r#","c":{v}"#));
        format!(r#"{{"p":"{p}","h":{{"iv":"{iv}","at":"{at}"{c}}}}}"#)
    }

    #[test]
    fn debug_output_redacts_key() {
        let dbg = format!("{:?}", enc());
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&hex_encode(enc().derived_key())));
    }

    #[test]
    fn encrypt_uses_fresh_iv_each_time() {
        let e = enc();
        assert_ne!(e.encrypt("same").unwrap(), e.encrypt("same").unwrap());
    }

    #[test]
    fn threshold_boundary_compresses_only_above_140_bytes() {
        let e = enc();
        let at = "a".repeat(AR_COMPRESSION_THRESHOLD);
        assert!(!e.encrypt(&at).unwrap().contains(r#""c":true"#));
        let above = "a".repeat(AR_COMPRESSION_THRESHOLD + 1);
        let ct = e.encrypt(&above).unwrap();
        assert!(ct.contains(r#""c":true"#));
        assert_eq!(e.decrypt(&ct).unwrap(), above);
    }

    #[test]
    fn empty_and_unicode_round_trip() {
        let e = enc();
        assert_eq!(e.decrypt(&e.encrypt("").unwrap()).unwrap(), "");
        let uni = "segredo-çãõ-🔒";
        assert_eq!(e.decrypt(&e.encrypt(uni).unwrap()).unwrap(), uni);
    }

    #[test]
    fn decrypt_rejects_invalid_json() {
        for raw in ["", "not json", "{}", r#"{"p":"x"}"#, r#"{"p":1,"h":{}}"#] {
            assert!(
                matches!(enc().decrypt(raw), Err(AppError::Crypto(m)) if m.contains("invalid AR encryption JSON")),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn decrypt_rejects_invalid_base64_fields() {
        let ok_iv = STANDARD.encode([0_u8; 12]);
        let ok_at = STANDARD.encode([0_u8; 16]);
        let cases = [
            (envelope("!!!", &ok_iv, &ok_at, None), "payload base64"),
            (envelope("AAAA", "!!!", &ok_at, None), "iv base64"),
            (envelope("AAAA", &ok_iv, "!!!", None), "auth tag base64"),
        ];
        for (json, needle) in cases {
            assert!(
                matches!(enc().decrypt(&json), Err(AppError::Crypto(m)) if m.contains(needle)),
                "{needle}"
            );
        }
    }

    #[test]
    fn decrypt_rejects_wrong_iv_and_tag_lengths() {
        let iv11 = STANDARD.encode([0_u8; 11]);
        let iv12 = STANDARD.encode([0_u8; 12]);
        let at15 = STANDARD.encode([0_u8; 15]);
        let at16 = STANDARD.encode([0_u8; 16]);
        assert!(matches!(
            enc().decrypt(&envelope("AAAA", &iv11, &at16, None)),
            Err(AppError::Crypto(m)) if m.contains("IV length: expected 12, got 11")
        ));
        assert!(matches!(
            enc().decrypt(&envelope("AAAA", &iv12, &at15, None)),
            Err(AppError::Crypto(m)) if m.contains("auth tag length: expected 16, got 15")
        ));
    }

    #[test]
    fn decrypt_rejects_tampered_payload_iv_and_tag() {
        let e = enc();
        let ct = e.encrypt("JBSWY3DPEHPK3PXP").unwrap();
        let v: serde_json::Value = serde_json::from_str(&ct).unwrap();
        let flip = |field_path: &[&str]| {
            let mut v = v.clone();
            let slot = match field_path {
                ["p"] => &mut v["p"],
                [h, f] => &mut v[*h][*f],
                _ => unreachable!(),
            };
            let mut bytes = STANDARD.decode(slot.as_str().unwrap()).unwrap();
            bytes[0] ^= 0x01;
            *slot = serde_json::Value::String(STANDARD.encode(bytes));
            v.to_string()
        };
        for path in [&["p"][..], &["h", "iv"], &["h", "at"]] {
            assert!(
                matches!(e.decrypt(&flip(path)), Err(AppError::Crypto(m)) if m.contains("tag mismatch")),
                "{path:?}"
            );
        }
        assert_eq!(e.decrypt(&ct).unwrap(), "JBSWY3DPEHPK3PXP");
    }

    /// Encrypts raw bytes with the encryptor's key, bypassing `encrypt()`'s own framing.
    fn seal_raw(e: &ArEncryptor, data: &[u8], compressed: Option<bool>) -> String {
        let iv = [7_u8; 12];
        let mut buf = data.to_vec();
        let cipher = Aes256Gcm::new_from_slice(e.derived_key()).unwrap();
        let tag = cipher
            .encrypt_inout_detached(&Nonce::from(iv), b"", buf.as_mut_slice().into())
            .unwrap();
        envelope(
            &STANDARD.encode(&buf),
            &STANDARD.encode(iv),
            &STANDARD.encode(tag),
            compressed,
        )
    }

    #[test]
    fn decrypt_rejects_invalid_utf8_plaintext() {
        let e = enc();
        let json = seal_raw(&e, &[0xff, 0xfe, 0xfd], None);
        assert!(matches!(
            e.decrypt(&json),
            Err(AppError::Crypto(m)) if m.contains("not valid UTF-8")
        ));
    }

    #[test]
    fn decrypt_rejects_bad_zlib_stream_when_flagged_compressed() {
        let e = enc();
        let json = seal_raw(&e, b"definitely not zlib", Some(true));
        assert!(matches!(
            e.decrypt(&json),
            Err(AppError::Crypto(m)) if m.contains("zlib inflate failed")
        ));
    }

    #[test]
    fn compressed_flag_false_leaves_payload_untouched() {
        let e = enc();
        let json = seal_raw(&e, b"plain", Some(false));
        assert_eq!(e.decrypt(&json).unwrap(), "plain");
    }

    #[test]
    fn decrypt_enforces_decompression_size_cap() {
        let e = enc();
        let deflate = |n: usize| {
            let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
            z.write_all(&vec![b'a'; n]).unwrap();
            z.finish().unwrap()
        };
        let cap = usize::try_from(MAX_DECOMPRESSED_BYTES).unwrap();

        let at_cap = seal_raw(&e, &deflate(cap), Some(true));
        assert_eq!(e.decrypt(&at_cap).unwrap().len(), cap);

        let over = seal_raw(&e, &deflate(cap + 1), Some(true));
        assert!(matches!(
            e.decrypt(&over),
            Err(AppError::Crypto(m)) if m.contains("exceeds safety limit")
        ));
    }
}
