use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    crypto::{EncryptedValue, NONCE_LEN},
    error::AppError,
};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SavedAuthorization {
    pub id: Uuid,
    pub customer_id: Uuid,
    pub payment_attempt_id: Uuid,
    pub ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub key_version: i16,
    pub card_last_four: Option<String>,
    pub card_brand: Option<String>,
    pub card_expiry_month: Option<i16>,
    pub card_expiry_year: Option<i16>,
    pub created_at: DateTime<Utc>,
}

impl SavedAuthorization {
    pub fn to_encrypted_value(&self) -> Result<EncryptedValue, AppError> {
        let nonce: [u8; NONCE_LEN] = self.nonce.as_slice().try_into().map_err(|_| {
            AppError::Internal(format!(
                "payment attempt {} has a nonce of wrong length",
                self.payment_attempt_id
            ))
        })?;
        Ok(EncryptedValue {
            ciphertext: self.ciphertext.clone(),
            nonce,
            key_version: self.key_version,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved,
    AlreadySaved,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a `SavedAuthorization` with a nonce of the requested length.
    /// All other fields get fixed dummy values.
    fn saved_authorization_with_nonce_len(nonce_len: usize) -> SavedAuthorization {
        SavedAuthorization {
            id: Uuid::now_v7(),
            customer_id: Uuid::now_v7(),
            payment_attempt_id: Uuid::now_v7(),
            ciphertext: vec![0xAB; 32],
            nonce: vec![0xCD; nonce_len],
            key_version: 7,
            card_last_four: Some("4242".to_string()),
            card_brand: Some("visa".to_string()),
            card_expiry_month: Some(12),
            card_expiry_year: Some(2030),
            created_at: Utc::now(),
        }
    }

    #[test]
    fn to_encrypted_value_accepts_12_byte_nonce() {
        let row = saved_authorization_with_nonce_len(12);

        let encrypted = row
            .to_encrypted_value()
            .expect("12-byte nonce should convert");

        assert_eq!(encrypted.ciphertext, row.ciphertext);
        assert_eq!(encrypted.nonce, [0xCD; 12]);
        assert_eq!(encrypted.key_version, row.key_version);
    }

    #[test]
    fn to_encrypted_value_rejects_11_byte_nonce() {
        let row = saved_authorization_with_nonce_len(11);

        let err = row
            .to_encrypted_value()
            .expect_err("11-byte nonce should be rejected");

        assert!(matches!(err, AppError::Internal(_)));

        // The message names the attempt and never leaks the nonce bytes.
        let msg = err.to_string();
        assert!(
            msg.contains(&row.payment_attempt_id.to_string()),
            "error should name the payment attempt id: {msg}"
        );
        assert!(
            !msg.contains(&format!("{:?}", row.nonce))
                && !msg.contains("205"), // 0xCD = 205; the nonce is [0xCD; 11]
            "error should not contain nonce bytes: {msg}"
        );
    }

    #[test]
    fn to_encrypted_value_rejects_13_byte_nonce() {
        let row = saved_authorization_with_nonce_len(13);

        let err = row
            .to_encrypted_value()
            .expect_err("13-byte nonce should be rejected");

        assert!(matches!(err, AppError::Internal(_)));
    }

    #[test]
    fn to_encrypted_value_rejects_empty_nonce() {
        let row = saved_authorization_with_nonce_len(0);

        let err = row
            .to_encrypted_value()
            .expect_err("empty nonce should be rejected");

        assert!(matches!(err, AppError::Internal(_)));
    }
}