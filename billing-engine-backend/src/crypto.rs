use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use thiserror::Error;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const CURRENT_KEY_VERSION: i16 = 1;

/// A 32-byte AES-256 key.
///
/// `Debug` is implemented by hand and redacts the bytes, so the key can't
/// leak into logs or error output.
#[derive(Clone)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// Builds a key from raw bytes. Fails unless there are exactly 32.
    pub fn new(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKey);
        }
        let mut buf = [0u8; KEY_LEN];
        buf.copy_from_slice(bytes);
        Ok(Self(buf))
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key").field("bytes", &"<redacted>").finish()
    }
}

/// The three values stored per encrypted field: ciphertext (with the
/// authentication tag appended), the nonce, and the key version.
///
/// `key_version` is `i16` to match a Postgres `SMALLINT` column, so the
/// struct maps onto a row without a conversion.
#[derive(Debug, Clone)]
pub struct EncryptedValue {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub key_version: i16,
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key length")]
    InvalidKey,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed")]
    DecryptionFailed,
}

/// Encrypts `plaintext` under `key` with a fresh random nonce.
///
/// `associated_data` is authenticated alongside the ciphertext but not
/// encrypted. It must be byte-identical on the matching `decrypt` call. The
/// real value callers pass is the payment attempt id's bytes, which stops a
/// ciphertext copied into another row from decrypting.
pub fn encrypt(
    key: &Key,
    plaintext: &str,
    associated_data: &[u8],
) -> Result<EncryptedValue, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(&key.0).map_err(|_| CryptoError::InvalidKey)?;

    let generated = Aes256Gcm::generate_nonce(&mut OsRng);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&generated);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    Ok(EncryptedValue {
        ciphertext,
        nonce: nonce_bytes,
        key_version: CURRENT_KEY_VERSION,
    })
}

/// Decrypts `encrypted` under `key`, returning the original UTF-8 string.
///
/// `associated_data` must be byte-identical to what was passed to `encrypt`;
/// callers pass the payment attempt id's bytes. A `key_version` other than
/// the current one means the value was written under a different key, so it
/// is rejected before any decryption is attempted. All failures return the
/// same opaque error, so callers can't learn why decryption failed.
pub fn decrypt(
    key: &Key,
    encrypted: &EncryptedValue,
    associated_data: &[u8],
) -> Result<String, CryptoError> {
    if encrypted.key_version != CURRENT_KEY_VERSION {
        return Err(CryptoError::DecryptionFailed);
    }

    let cipher = Aes256Gcm::new_from_slice(&key.0).map_err(|_| CryptoError::InvalidKey)?;
    let nonce = Nonce::from_slice(&encrypted.nonce);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &encrypted.ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    String::from_utf8(plaintext).map_err(|_| CryptoError::DecryptionFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: [u8; KEY_LEN] = [0x42; KEY_LEN];
    const AAD: &[u8] = b"attempt-id-123";

    fn key() -> Key {
        Key::new(&TEST_KEY).unwrap()
    }

    #[test]
    fn round_trip() {
        let k = key();
        let ct = encrypt(&k, "secret-otp", AAD).unwrap();
        let pt = decrypt(&k, &ct, AAD).unwrap();
        assert_eq!(pt, "secret-otp");
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let k = key();
        let ct = encrypt(&k, "", AAD).unwrap();
        assert_eq!(decrypt(&k, &ct, AAD).unwrap(), "");
    }

    #[test]
    fn two_encryptions_differ() {
        let k = key();
        let a = encrypt(&k, "same", AAD).unwrap();
        let b = encrypt(&k, "same", AAD).unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn flipped_ciphertext_fails() {
        let k = key();
        let mut ct = encrypt(&k, "secret", AAD).unwrap();
        ct.ciphertext[0] ^= 0x01;
        assert!(decrypt(&k, &ct, AAD).is_err());
    }

    #[test]
    fn tampered_nonce_fails() {
        let k = key();
        let mut ct = encrypt(&k, "secret", AAD).unwrap();
        ct.nonce[0] ^= 0xFF;
        assert!(decrypt(&k, &ct, AAD).is_err());
    }

    #[test]
    fn truncated_ciphertext_fails() {
        let k = key();

        let empty = EncryptedValue {
            ciphertext: Vec::new(),
            nonce: [0u8; NONCE_LEN],
            key_version: CURRENT_KEY_VERSION,
        };
        assert!(decrypt(&k, &empty, AAD).is_err());

        let short = EncryptedValue {
            ciphertext: vec![0u8; 8],
            nonce: [0u8; NONCE_LEN],
            key_version: CURRENT_KEY_VERSION,
        };
        assert!(decrypt(&k, &short, AAD).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let k1 = key();
        let k2 = Key::new(&[0x99; KEY_LEN]).unwrap();
        let ct = encrypt(&k1, "secret", AAD).unwrap();
        assert!(decrypt(&k2, &ct, AAD).is_err());
    }

    #[test]
    fn wrong_aad_fails() {
        let k = key();
        let ct = encrypt(&k, "secret", AAD).unwrap();
        assert!(decrypt(&k, &ct, b"other-attempt").is_err());
    }

    #[test]
    fn wrong_key_version_fails() {
        let k = key();
        let mut ct = encrypt(&k, "secret", AAD).unwrap();
        ct.key_version = CURRENT_KEY_VERSION + 1;
        assert!(decrypt(&k, &ct, AAD).is_err());
    }

    #[test]
    fn bad_key_length_rejected() {
        assert!(Key::new(&[0u8; 31]).is_err());
        assert!(Key::new(&[0u8; 33]).is_err());
    }

    #[test]
    fn debug_redacts_key_bytes() {
        let k = Key::new(&TEST_KEY).unwrap();
        let formatted = format!("{:?}", k);
        assert_eq!(formatted, r#"Key { bytes: "<redacted>" }"#);
    }
}
